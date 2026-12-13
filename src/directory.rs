//! Connection ownership and bounded searches live here so authenticators and detail
//! providers enforce identical identity policy and cancel drivers on every exit path.

use crate::{DirectoryBuilder, Error, LdapAuthenticator, TransportFailure, error::transport_error};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions};
use std::{fmt, future::Future, sync::Arc};
use tokio::{sync::Semaphore, task::JoinHandle};
use url::Url;

struct Inner {
    url: Url,
    settings: LdapConnSettings,
    config: DirectoryBuilder,
    permits: Semaphore,
}

/// Shared validated directory settings and concurrency budget.
///
/// Cloning does not connect or share a bound LDAP session. Fresh connections keep
/// user binds isolated and avoid retaining credentials in an authentication cache.
#[derive(Clone)]
pub struct LdapDirectory(Arc<Inner>);

impl fmt::Debug for LdapDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapDirectory").finish_non_exhaustive()
    }
}

/// An owned LDAP entry with only requested attributes, independent of `ldap3` types.
///
/// Attribute names are normalized to ASCII lowercase. Binary values are retained
/// separately because directory attributes are not necessarily UTF-8 text.
#[derive(Clone)]
pub struct LdapEntry {
    pub(crate) dn: String,
    pub(crate) attributes: std::collections::BTreeMap<String, Vec<String>>,
    pub(crate) binary: std::collections::BTreeMap<String, Vec<Vec<u8>>>,
}

impl fmt::Debug for LdapEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Requested attributes can contain sensitive application data.
        f.debug_struct("LdapEntry").finish_non_exhaustive()
    }
}

impl LdapEntry {
    /// The distinguished name returned by the directory.
    pub fn dn(&self) -> &str {
        &self.dn
    }

    /// Text values for an attribute, looked up case-insensitively.
    pub fn values(&self, attribute: &str) -> Option<&[String]> {
        self.attributes.get(&attribute.to_ascii_lowercase()).map(Vec::as_slice)
    }

    /// Binary values for an attribute, looked up case-insensitively.
    /// Check both this and `values` for attributes whose syntax is binary.
    pub fn binary_values(&self, attribute: &str) -> Option<&[Vec<u8>]> {
        self.binary.get(&attribute.to_ascii_lowercase()).map(Vec::as_slice)
    }

    pub(crate) fn single(&self, attribute: &str) -> Result<&str, Error> {
        match self.values(attribute) {
            Some(values) if values.len() == 1 && !values[0].trim().is_empty() && !values[0].contains('\0') && self.binary_values(attribute).is_none() => {
                Ok(&values[0])
            }
            _ => Err(Error::InvalidAttribute("expected one nonempty text value")),
        }
    }
}

impl LdapDirectory {
    /// Configure a host URL and search base; see [`DirectoryBuilder`] for defaults.
    pub fn builder(url: impl Into<String>, base_dn: impl Into<String>) -> DirectoryBuilder {
        DirectoryBuilder::new(url.into(), base_dn.into())
    }

    pub(crate) fn from_builder(config: DirectoryBuilder, url: Url, settings: LdapConnSettings) -> Self {
        let permits = Semaphore::new(config.concurrency_value());
        Self(Arc::new(Inner {
            url,
            settings,
            config,
            permits,
        }))
    }

    /// Build an authenticator sharing this directory's configuration and limits.
    pub fn authenticator(&self) -> LdapAuthenticator {
        LdapAuthenticator { directory: self.clone() }
    }

    pub(crate) fn username_attribute(&self) -> &str {
        &self.0.config.username_attribute
    }

    pub(crate) async fn bounded<T>(&self, operation: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        tokio::time::timeout(self.0.config.operation_timeout, async {
            let _permit = self.0.permits.acquire().await.map_err(|_| Error::Transport {
                operation: "concurrency permit",
                kind: TransportFailure::Protocol,
            })?;
            operation.await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub(crate) async fn connect(&self) -> Result<Connection, Error> {
        let (driver, ldap) = LdapConnAsync::from_url_with_settings(self.0.settings.clone(), &self.0.url)
            .await
            .map_err(|error| transport_error("connect", error))?;
        let task = tokio::spawn(async move {
            // Errors surface through the operation handle. Avoid logging raw LDAP
            // diagnostics from the detached driver.
            let _ = driver.drive().await;
        });
        Ok(Connection { ldap, task })
    }

    pub(crate) fn filter(&self, username: &str) -> String {
        format!(
            "(&({}={}){})",
            self.username_attribute(),
            ldap3::ldap_escape(username),
            self.0.config.eligibility_filter
        )
    }

    pub(crate) async fn lookup(&self, username: &str, attributes: &[String]) -> Result<LdapEntry, Error> {
        if username.trim().is_empty() || username.contains('\0') {
            return Err(Error::UserNotFound);
        }
        let mut connection = self.connect().await?;
        if let Some(service) = &self.0.config.service {
            let result = connection
                .ldap
                .simple_bind(&service.dn, &service.password)
                .await
                .map_err(|error| transport_error("service bind", error))?;
            check_result("service bind", result)?;
        }
        let scope: Scope = self.0.config.scope.into();
        let mut attrs = attributes.to_vec();
        attrs.push(self.username_attribute().to_owned());
        attrs.sort_unstable();
        attrs.dedup();
        // Request at most two entries to establish uniqueness. A streaming search
        // also stops locally if a server ignores the requested size limit.
        let mut search = connection
            .ldap
            .with_search_options(SearchOptions::new().sizelimit(2))
            .streaming_search(&self.0.config.base, scope, &self.filter(username), attrs)
            .await
            .map_err(|error| transport_error("search", error))?;
        let mut found = None;
        while let Some(entry) = search.next().await.map_err(|error| transport_error("search", error))? {
            if entry.is_ref() || entry.is_intermediate() {
                return Err(Error::Referral);
            }
            if found.is_some() {
                return Err(Error::AmbiguousUser);
            }
            let entry = SearchEntry::construct(entry);
            let size = entry
                .dn
                .len()
                .saturating_add(
                    entry
                        .attrs
                        .iter()
                        .map(|(k, v)| k.len().saturating_add(v.iter().map(String::len).sum::<usize>()))
                        .sum::<usize>(),
                )
                .saturating_add(
                    entry
                        .bin_attrs
                        .iter()
                        .map(|(k, v)| k.len().saturating_add(v.iter().map(Vec::len).sum::<usize>()))
                        .sum::<usize>(),
                );
            if size > self.0.config.max_entry_bytes {
                return Err(Error::EntryTooLarge);
            }
            found = Some(LdapEntry {
                dn: entry.dn,
                attributes: entry.attrs.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect(),
                binary: entry.bin_attrs.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect(),
            });
        }
        // Never accept partial results from a failed or referred search.
        check_result("search", search.finish().await)?;
        let entry = found.ok_or(Error::UserNotFound)?;
        if entry.dn.trim().is_empty() {
            return Err(Error::InvalidAttribute("empty entry DN"));
        }
        entry.single(self.username_attribute())?;
        Ok(entry)
    }
}

pub(crate) struct Connection {
    pub ldap: Ldap,
    task: JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // A JoinHandle alone detaches on drop. Abort is essential when a deadline
        // or caller cancellation drops the pending bind/search future.
        self.task.abort();
    }
}

pub(crate) fn check_result(operation: &'static str, result: ldap3::LdapResult) -> Result<(), Error> {
    if !result.refs.is_empty() || result.rc == 10 {
        return Err(Error::Referral);
    }
    if result.rc == 0 {
        Ok(())
    } else {
        Err(Error::Server { operation, code: result.rc })
    }
}
