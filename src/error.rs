//! Typed failures keep directory outages distinct from rejected credentials without
//! exposing server diagnostics, which can contain account and credential data.

use thiserror::Error;

/// Invalid local configuration, detected without contacting the directory.
#[derive(Debug, Error)]
#[error("invalid LDAP configuration: {0}")]
pub struct ConfigurationError(pub(crate) &'static str);

/// An LDAP operation or user mapping failed.
///
/// Raw LDAP diagnostic text is deliberately omitted from both Display and Debug.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The deadline expired, including time spent waiting for a concurrency permit.
    #[error("LDAP operation timed out")]
    Timeout,
    /// Connection establishment, TLS negotiation, or protocol transport failed.
    #[error("LDAP transport failed")]
    Transport,
    /// The server returned a non-success LDAP result code.
    #[error("LDAP {operation} failed with result code {code}")]
    Server {
        /// The operation that failed; never server-supplied diagnostic text.
        operation: &'static str,
        /// The numeric LDAP result code.
        code: u32,
    },
    /// No eligible entry matched the identity.
    #[error("LDAP user not found or ineligible")]
    UserNotFound,
    /// Multiple entries matched; choosing one would make the identity ambiguous.
    #[error("LDAP user search was ambiguous")]
    AmbiguousUser,
    /// Referrals are rejected instead of forwarding credentials to other servers.
    #[error("LDAP referrals are not supported")]
    Referral,
    /// A required attribute was missing, ambiguous, or invalid.
    #[error("invalid LDAP user attribute: {0}")]
    InvalidAttribute(&'static str),
    /// The configured search-data limit was exceeded.
    #[error("LDAP entry exceeds the configured data limit")]
    EntryTooLarge,
}
