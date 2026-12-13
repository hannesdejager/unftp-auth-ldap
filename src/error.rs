//! Typed failures keep directory outages distinct from rejected credentials without
//! exposing server diagnostics, which can contain account and credential data.

use thiserror::Error;

/// Invalid local configuration, detected without contacting the directory.
///
/// Variants contain no configuration values so diagnostics cannot expose credentials.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigurationError {
    /// Use an LDAP(S) host URL without credentials, path, query, or fragment.
    #[error("invalid LDAP host URL")]
    InvalidEndpoint,
    /// A nonempty search base DN without NUL bytes is required.
    #[error("invalid LDAP search base DN")]
    InvalidBaseDn,
    /// Username lookup requires a named LDAP attribute.
    #[error("invalid LDAP username attribute")]
    InvalidUsernameAttribute,
    /// The eligibility filter could not be parsed.
    #[error("invalid LDAP eligibility filter")]
    InvalidFilter,
    /// A service account requires both a nonempty DN and password.
    #[error("LDAP service DN and password must be nonempty")]
    InvalidServiceAccount,
    /// A service account or explicitly anonymous search must be selected.
    #[error("configure a service account or explicitly allow anonymous LDAP search")]
    MissingSearchIdentity,
    /// A configured timeout or resource limit is outside its supported range.
    #[error("invalid LDAP limit: {setting}")]
    InvalidLimit {
        /// The setting name, never its supplied value.
        setting: &'static str,
    },
    /// The CA input was malformed, empty, or contained an invalid certificate.
    #[error("invalid LDAP CA certificate PEM")]
    InvalidCaCertificates,
    /// Neither the system store nor the supplied certificates provided a trusted root.
    #[error("no trusted LDAP certificate roots are available")]
    NoTrustRoots,
    /// The selected crypto provider supports no configured TLS protocol versions.
    #[error("invalid LDAP TLS protocol configuration")]
    TlsProtocols,
    /// Lookup attributes must be explicit attribute names, not wildcard selectors.
    #[error("requested LDAP attributes must be named attributes")]
    InvalidAttributes,
}

/// Safe transport diagnostics without raw protocol messages or credential-bearing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportFailure {
    /// Socket or name-resolution I/O failed; retains the safe operating-system category.
    Io(std::io::ErrorKind),
    /// TLS handshake, peer-certificate verification, or server-name validation failed.
    Tls,
    /// LDAP framing or communication with the connection driver failed.
    Protocol,
}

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
    #[error("LDAP {operation} transport failed: {kind:?}")]
    Transport {
        /// The operation that failed, never server-supplied text.
        operation: &'static str,
        /// A sanitized failure category suitable for matching or logging.
        kind: TransportFailure,
    },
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

/// Convert only safe classifications: ldap3 errors can include queued bind
/// requests or server-supplied diagnostics, so retaining them as sources is unsafe.
pub(crate) fn transport_error(operation: &'static str, error: ldap3::LdapError) -> Error {
    use ldap3::LdapError;
    let kind = match error {
        LdapError::Timeout { .. } => return Error::Timeout,
        LdapError::Io { source } => {
            if source.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
                TransportFailure::Tls
            } else {
                TransportFailure::Io(source.kind())
            }
        }
        LdapError::Rustls { .. } | LdapError::DNSName { .. } => TransportFailure::Tls,
        LdapError::LdapResult { result } => {
            return if result.rc == 10 || !result.refs.is_empty() {
                Error::Referral
            } else {
                Error::Server { operation, code: result.rc }
            };
        }
        _ => TransportFailure::Protocol,
    };
    Error::Transport { operation, kind }
}
