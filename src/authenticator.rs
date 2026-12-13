//! Password verification uses a dedicated end-user connection so the search
//! identity cannot be changed by a concurrent login or failed rebind.

use crate::{Error, LdapDirectory, directory::check_result, error::transport_error};
use async_trait::async_trait;
use unftp_core::auth::{AuthenticationError, Authenticator, Credentials, Principal};

/// LDAP search-and-bind password authenticator.
///
/// This does not implement certificate-only authentication. Applications should
/// also require FTPS on the FTP control channel; LDAP TLS protects a separate hop.
#[derive(Debug, Clone)]
pub struct LdapAuthenticator {
    pub(crate) directory: LdapDirectory,
}

#[async_trait]
impl Authenticator for LdapAuthenticator {
    #[tracing_attributes::instrument(skip_all)]
    async fn authenticate(&self, username: &str, creds: &Credentials) -> Result<Principal, AuthenticationError> {
        let password = creds.password.as_deref().filter(|p| !p.is_empty()).ok_or(AuthenticationError::BadPassword)?;
        if username.trim().is_empty() || username.contains('\0') {
            return Err(AuthenticationError::BadUser);
        }
        // RFC 4513 §5.1.2: "Clients SHOULD disallow an empty password input".
        // Otherwise an unauthenticated bind can be mistaken for password proof.
        // https://www.rfc-editor.org/rfc/rfc4513.html#section-5.1.2
        self.directory
            .bounded(async {
                let entry = self.directory.lookup(username, &[]).await?;
                let canonical = entry.single(self.directory.username_attribute())?.to_owned();
                let mut user_connection = self.directory.connect().await?;
                let result = user_connection
                    .ldap
                    .simple_bind(entry.dn(), password)
                    .await
                    .map_err(|error| transport_error("user bind", error))?;
                check_result("user bind", result)?;
                Ok(Principal { username: canonical })
            })
            .await
            .map_err(|error| match error {
                Error::UserNotFound => AuthenticationError::BadUser,
                Error::Server {
                    operation: "user bind",
                    code: 49,
                } => AuthenticationError::BadPassword,
                other => AuthenticationError::with_source("LDAP authentication failed", other),
            })
    }

    fn name(&self) -> &str {
        "LDAP"
    }
}
