//! Optional FTP home mapping and custom user conversion belong here rather than
//! in authentication, allowing directory identities to work with any storage policy.

use crate::{ConfigurationError, Error, LdapDirectory, LdapEntry, config::valid_attribute};
use async_trait::async_trait;
use std::{
    fmt,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use unftp_core::auth::{Principal, UserDetail, UserDetailError, UserDetailProvider};

/// Built-in user details for eligible directory users.
///
/// Eligibility is enforced by the directory filter. Consequently returned users
/// are enabled; use a custom mapper to expose a distinct disabled-account state.
#[derive(Clone)]
pub struct LdapUser {
    username: String,
    entry: LdapEntry,
    home: Option<PathBuf>,
}

impl LdapUser {
    /// The original authenticated identity supplied to the detail provider.
    pub fn username(&self) -> &str {
        &self.username
    }
    /// The directory entry, containing only explicitly requested attributes.
    pub fn entry(&self) -> &LdapEntry {
        &self.entry
    }
}

impl fmt::Debug for LdapUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapUser").finish_non_exhaustive()
    }
}
impl fmt::Display for LdapUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.username)
    }
}
impl UserDetail for LdapUser {
    fn home(&self) -> Option<&Path> {
        self.home.as_deref()
    }
}

type Mapper<U> = dyn Fn(&Principal, LdapEntry) -> Result<U, UserDetailError> + Send + Sync;

/// LDAP user lookup independent of the credential authenticator.
///
/// Custom mappers run synchronously and must not block. Network/storage lookups
/// belong in a separate asynchronous provider. No credentials or token claims
/// are passed through a shared cache between authentication and user lookup.
pub struct LdapUserDetailProvider<U = LdapUser> {
    directory: LdapDirectory,
    attributes: Vec<String>,
    mapper: Arc<Mapper<U>>,
}

impl<U> fmt::Debug for LdapUserDetailProvider<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapUserDetailProvider").finish_non_exhaustive()
    }
}

impl LdapUserDetailProvider {
    /// Return eligible users with no automatic home-directory mapping.
    pub fn new(directory: LdapDirectory) -> Self {
        Self {
            directory,
            attributes: Vec::new(),
            mapper: Arc::new(|principal, entry| {
                Ok(LdapUser {
                    username: principal.username.clone(),
                    entry,
                    home: None,
                })
            }),
        }
    }

    /// Explicitly map one required LDAP attribute to an absolute FTP home path.
    ///
    /// Missing, multivalued, relative, and parent-traversing paths fail closed.
    /// Homes must be absolute native paths: Unix paths on Unix and drive-qualified
    /// or UNC paths on Windows. Windows device/verbatim paths are rejected. Interpret this according to the storage backend's home-path contract; do not
    /// enable it merely because a directory advertises an OS home directory.
    pub fn with_home_attribute(directory: LdapDirectory, attribute: impl Into<String>) -> Result<Self, ConfigurationError> {
        let attribute = attribute.into();
        validate_attributes(std::slice::from_ref(&attribute))?;
        Ok(Self {
            directory,
            attributes: vec![attribute.clone()],
            mapper: Arc::new(move |principal, entry| {
                let home = validate_home(entry.single(&attribute).map_err(detail_error)?).map_err(detail_error)?;
                Ok(LdapUser {
                    username: principal.username.clone(),
                    entry,
                    home: Some(home),
                })
            }),
        })
    }
}

impl<U: UserDetail> LdapUserDetailProvider<U> {
    /// Map requested attributes into an application-owned user type.
    ///
    /// The mapper receives the original authenticated principal and directory entry.
    /// The directory's canonical attribute remains available through the entry. Requested
    /// attributes must be named attributes; wildcard selectors are rejected.
    /// Return an error for missing or malformed policy data rather than defaulting
    /// to more permissive settings. Mapper errors must not include credentials.
    pub fn with_mapper<F>(directory: LdapDirectory, attributes: impl IntoIterator<Item = impl Into<String>>, mapper: F) -> Result<Self, ConfigurationError>
    where
        F: Fn(&Principal, LdapEntry) -> Result<U, UserDetailError> + Send + Sync + 'static,
    {
        let attributes = attributes.into_iter().map(Into::into).collect::<Vec<_>>();
        validate_attributes(&attributes)?;
        Ok(Self {
            directory,
            attributes,
            mapper: Arc::new(mapper),
        })
    }
}

#[async_trait]
impl<U: UserDetail> UserDetailProvider for LdapUserDetailProvider<U> {
    type User = U;
    #[tracing_attributes::instrument(skip_all)]
    async fn provide_user_detail(&self, principal: &Principal) -> Result<U, UserDetailError> {
        let entry = self
            .directory
            .bounded(self.directory.lookup(&principal.username, &self.attributes))
            .await
            .map_err(|e| match e {
                Error::UserNotFound => UserDetailError::UserNotFound {
                    username: principal.username.clone(),
                },
                other => detail_error(other),
            })?;
        // Account lookup enriches an authenticated identity; it must not replace
        // the identity established by another authenticator. LDAP authentication
        // already canonicalizes its own Principal before this lookup runs.
        (self.mapper)(principal, entry)
    }
}

fn validate_attributes(attributes: &[String]) -> Result<(), ConfigurationError> {
    if attributes.iter().all(|a| valid_attribute(a)) {
        Ok(())
    } else {
        Err(ConfigurationError::InvalidAttributes)
    }
}

pub(crate) fn validate_home(home: &str) -> Result<PathBuf, Error> {
    let path = Path::new(home);
    if home.contains('\0') || !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Error::InvalidAttribute("expected an absolute native home without parent traversal"));
    }
    #[cfg(not(windows))]
    if home.contains(['\\', ':']) {
        return Err(Error::InvalidAttribute("Windows homes require a Windows host"));
    }
    #[cfg(windows)]
    {
        // Device namespaces bypass normal path interpretation. Permit ordinary
        // disk and UNC paths only, and reject alternate data stream syntax.
        let normal_prefix = matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::UNC(_, _)));
        let ambiguous_component = path.components().any(|component| match component {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                name.ends_with(['.', ' ']) || name.contains(['<', '>', '"', '|', '?', '*'])
            }
            _ => false,
        });
        if !normal_prefix || ambiguous_component || home.get(2..).is_some_and(|tail| tail.contains(':')) {
            return Err(Error::InvalidAttribute("expected a normal Windows disk or UNC home"));
        }
    }
    Ok(path.to_owned())
}

fn detail_error(error: Error) -> UserDetailError {
    UserDetailError::with_source("LDAP user lookup failed", error)
}
