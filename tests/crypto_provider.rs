//! A separate test executable isolates Rustls's immutable process-wide provider.
use unftp_auth_ldap::{ConfigurationError, LdapDirectory};

#[test]
fn respects_application_crypto_provider() {
    #[cfg(feature = "aws_lc_rs")]
    let mut custom = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(not(feature = "aws_lc_rs"), feature = "ring"))]
    #[allow(deprecated, reason = "test the explicitly selected compatibility provider")]
    let mut custom = rustls::crypto::ring::default_provider();
    // A deliberately unusable application policy must be reported rather than
    // silently replaced by the crate's more permissive default cipher suites.
    custom.cipher_suites.clear();
    custom.install_default().unwrap();
    let error = LdapDirectory::builder("ldaps://localhost", "dc=example,dc=org")
        .anonymous_search()
        .build()
        .unwrap_err();
    assert!(matches!(error, ConfigurationError::TlsProtocols));
}
