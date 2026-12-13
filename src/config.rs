//! Startup validation owns transport and search policy so request paths cannot
//! accidentally downgrade TLS or interpret a username as LDAP filter syntax.

use crate::{ConfigurationError, LdapDirectory};
use ldap3::{LdapConnSettings, Scope};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::{fmt, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use url::Url;

/// Directory search scope. Subtree is the default for user lookup.
#[derive(Debug, Clone, Copy, Default)]
pub enum SearchScope {
    /// Search only the base entry.
    Base,
    /// Search immediate children of the base.
    OneLevel,
    /// Search the base and all descendants.
    #[default]
    Subtree,
}

impl From<SearchScope> for Scope {
    fn from(value: SearchScope) -> Self {
        match value {
            SearchScope::Base => Self::Base,
            SearchScope::OneLevel => Self::OneLevel,
            SearchScope::Subtree => Self::Subtree,
        }
    }
}

pub(crate) struct ServiceAccount {
    pub dn: String,
    pub password: String,
}

/// Builds a directory configuration without performing network I/O.
///
/// `ldap://` uses mandatory StartTLS by default; `ldaps://` uses TLS immediately.
/// Certificate loading occurs synchronously at build time, never during login.
pub struct DirectoryBuilder {
    pub(crate) url: String,
    pub(crate) base: String,
    pub(crate) username_attribute: String,
    pub(crate) eligibility_filter: String,
    pub(crate) scope: SearchScope,
    pub(crate) service: Option<ServiceAccount>,
    anonymous: bool,
    plaintext: bool,
    connect_timeout: Duration,
    pub(crate) operation_timeout: Duration,
    concurrency: usize,
    pub(crate) max_entry_bytes: usize,
    system_roots: bool,
    ca_pem: Vec<u8>,
}

impl fmt::Debug for DirectoryBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // URLs, filters, and credentials are omitted rather than trusting every
        // caller to keep secrets out of configuration strings.
        f.debug_struct("DirectoryBuilder").finish_non_exhaustive()
    }
}

impl DirectoryBuilder {
    pub(crate) fn concurrency_value(&self) -> usize {
        self.concurrency
    }
    pub(crate) fn new(url: String, base: String) -> Self {
        Self {
            url,
            base,
            username_attribute: "uid".into(),
            eligibility_filter: "(objectClass=person)".into(),
            scope: SearchScope::Subtree,
            service: None,
            anonymous: false,
            plaintext: false,
            connect_timeout: Duration::from_secs(5),
            operation_timeout: Duration::from_secs(15),
            concurrency: 32,
            max_entry_bytes: 64 * 1024,
            system_roots: true,
            ca_pem: Vec::new(),
        }
    }

    /// Use a read-only service account for searches. An empty password is invalid.
    pub fn service_account(mut self, dn: impl Into<String>, password: impl Into<String>) -> Self {
        self.service = Some(ServiceAccount {
            dn: dn.into(),
            password: password.into(),
        });
        self
    }

    /// Explicitly permit anonymous searches when no service account is configured.
    pub fn anonymous_search(mut self) -> Self {
        self.anonymous = true;
        self
    }

    /// Select the attribute used for lookup and canonical identity, default `uid`.
    ///
    /// The selected attribute must have exactly one nonempty textual value per user,
    /// and should be unique and stable within the search base.
    pub fn username_attribute(mut self, attribute: impl Into<String>) -> Self {
        self.username_attribute = attribute.into();
        self
    }

    /// Add a trusted administrator-supplied LDAP filter, default `(objectClass=person)`.
    ///
    /// This is ANDed with the escaped identity assertion for both authentication
    /// and detail lookup. A nonmatching account is rejected. Never accept this
    /// filter directly from an FTP client.
    pub fn eligibility_filter(mut self, filter: impl Into<String>) -> Self {
        self.eligibility_filter = filter.into();
        self
    }

    /// Set the search scope; defaults to the entire subtree.
    pub fn search_scope(mut self, scope: SearchScope) -> Self {
        self.scope = scope;
        self
    }

    /// Explicitly allow unencrypted `ldap://` connections for local testing.
    ///
    /// This sends service and user passwords in cleartext. It has no effect on LDAPS.
    pub fn allow_plaintext_for_testing(mut self) -> Self {
        self.plaintext = true;
        self
    }

    /// Set connection/TLS establishment timeout, default five seconds.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Bound the entire directory operation, including concurrency waiting; default 15 seconds.
    pub fn operation_timeout(mut self, timeout: Duration) -> Self {
        self.operation_timeout = timeout;
        self
    }

    /// Bound simultaneous operations across clones, authenticators, and providers; default 32.
    pub fn max_concurrent_operations(mut self, limit: usize) -> Self {
        self.concurrency = limit;
        self
    }

    /// Bound the total DN and attribute bytes accepted per entry; default 64 KiB.
    ///
    /// The LDAP library decodes a protocol message before this check. This bounds
    /// accepted entry data, not allocation of a malicious oversized wire message.
    pub fn max_entry_bytes(mut self, limit: usize) -> Self {
        self.max_entry_bytes = limit;
        self
    }

    /// Add PEM-encoded private CA certificates to the trust store.
    pub fn ca_certificates_pem(mut self, pem: impl AsRef<[u8]>) -> Self {
        self.ca_pem.extend_from_slice(pem.as_ref());
        self
    }

    /// Choose whether to include system trust roots; defaults to true.
    /// Disable this when the directory must be trusted only through a private CA.
    pub fn system_roots(mut self, enabled: bool) -> Self {
        self.system_roots = enabled;
        self
    }

    /// Validate configuration and load trust roots without connecting to LDAP.
    pub fn build(self) -> Result<LdapDirectory, ConfigurationError> {
        let url = Url::parse(&self.url).map_err(|_| ConfigurationError::InvalidEndpoint)?;
        if !matches!(url.scheme(), "ldap" | "ldaps")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err(ConfigurationError::InvalidEndpoint);
        }
        if self.base.trim().is_empty() || self.base.contains('\0') {
            return Err(ConfigurationError::InvalidBaseDn);
        }
        if !valid_attribute(&self.username_attribute) {
            return Err(ConfigurationError::InvalidUsernameAttribute);
        }
        if ldap3::parse_filter(&self.eligibility_filter).is_err() {
            return Err(ConfigurationError::InvalidFilter);
        }
        match &self.service {
            Some(s) if s.dn.trim().is_empty() || s.dn.contains('\0') || s.password.is_empty() => {
                return Err(ConfigurationError::InvalidServiceAccount);
            }
            None if !self.anonymous => return Err(ConfigurationError::MissingSearchIdentity),
            _ => {}
        }
        for (invalid, setting) in [
            (self.concurrency == 0 || self.concurrency > Semaphore::MAX_PERMITS, "max_concurrent_operations"),
            (self.max_entry_bytes == 0, "max_entry_bytes"),
            (self.operation_timeout.is_zero(), "operation_timeout"),
            (self.connect_timeout.is_zero(), "connect_timeout"),
        ] {
            if invalid {
                return Err(ConfigurationError::InvalidLimit { setting });
            }
        }
        let mut settings = LdapConnSettings::new().set_conn_timeout(self.connect_timeout);
        if url.scheme() == "ldaps" || !self.plaintext {
            let mut roots = RootCertStore::empty();
            if self.system_roots {
                let native = rustls_native_certs::load_native_certs();
                roots.add_parsable_certificates(native.certs);
            }
            if !self.ca_pem.is_empty() {
                let certs = CertificateDer::pem_slice_iter(&self.ca_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| ConfigurationError::InvalidCaCertificates)?;
                if certs.is_empty() {
                    return Err(ConfigurationError::InvalidCaCertificates);
                }
                for cert in certs {
                    roots.add(cert).map_err(|_| ConfigurationError::InvalidCaCertificates)?;
                }
            }
            if roots.is_empty() {
                return Err(ConfigurationError::NoTrustRoots);
            }
            // Honor an application's installed provider, including custom providers.
            // An explicit fallback also works when both Cargo provider features unify.
            let provider = crypto_provider();
            let tls = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|_| ConfigurationError::TlsProtocols)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            settings = settings.set_config(Arc::new(tls)).set_starttls(url.scheme() == "ldap");
        }
        Ok(LdapDirectory::from_builder(self, url, settings))
    }
}

pub(crate) fn valid_attribute(attribute: &str) -> bool {
    // Deliberately accept named attributes only. This excludes wildcards and
    // selectors that could retrieve unintended attributes or change a search assertion.
    let mut chars = attribute.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    if let Some(provider) = rustls::crypto::CryptoProvider::get_default() {
        return provider.clone();
    }
    #[cfg(feature = "aws_lc_rs")]
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(not(feature = "aws_lc_rs"), feature = "ring"))]
    #[allow(deprecated, reason = "Ring is an explicit compatibility option; AWS-LC remains the default")]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}
