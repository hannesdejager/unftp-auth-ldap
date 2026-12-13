//! Pure policy tests and deterministic socket failures complement real directory coverage.
use super::*;
use std::{collections::BTreeMap, time::Duration};
use unftp_core::auth::{AuthenticationError, Authenticator, Credentials};

fn builder() -> DirectoryBuilder {
    LdapDirectory::builder("ldap://127.0.0.1:1", "dc=example,dc=org")
        .anonymous_search()
        .allow_plaintext_for_testing()
}

#[test]
fn invalid_configuration_is_rejected_without_network_io() {
    for url in [
        "https://example.org",
        "ldaps://u:p@example.org",
        "ldap://example.org/dc=x",
        "ldap://example.org?x",
        "ldap://example.org#x",
    ] {
        assert!(LdapDirectory::builder(url, "dc=x").anonymous_search().build().is_err());
    }
    assert!(
        LdapDirectory::builder("ldap://localhost", "dc=x")
            .allow_plaintext_for_testing()
            .build()
            .is_err()
    );
    assert!(builder().service_account("cn=reader", "").build().is_err());
    assert!(builder().username_attribute("uid)(cn=*").build().is_err());
    assert!(builder().eligibility_filter("(broken").build().is_err());
    assert!(builder().max_concurrent_operations(0).build().is_err());
    assert!(builder().operation_timeout(Duration::ZERO).build().is_err());
    assert!(builder().max_entry_bytes(0).build().is_err());
    assert!(
        LdapDirectory::builder("ldaps://localhost", "dc=x")
            .anonymous_search()
            .system_roots(false)
            .build()
            .is_err()
    );
    assert!(
        LdapDirectory::builder("ldaps://localhost", "dc=x")
            .anonymous_search()
            .ca_certificates_pem("invalid")
            .build()
            .is_err()
    );
}

#[test]
fn filter_input_is_literal_and_debug_output_is_redacted() {
    let config = builder().service_account("cn=reader", "very-secret");
    assert!(!format!("{config:?}").contains("very-secret"));
    let directory = config.build().unwrap();
    assert_eq!(directory.filter("a*)(uid=*)\\"), r"(&(uid=a\2a\29\28uid=\2a\29\5c)(objectClass=person))");
    let provider = LdapUserDetailProvider::new(directory.clone());
    assert!(!format!("{directory:?} {provider:?}").contains("very-secret"));
    assert!(LdapUserDetailProvider::with_home_attribute(directory, "*").is_err());
}

#[test]
fn homes_require_explicit_absolute_safe_paths() {
    for path in ["relative", "../alice", "/alice/../bob", "/alice\0"] {
        assert!(user::validate_home(path).is_err(), "{path:?}");
    }
    #[cfg(not(windows))]
    {
        for path in ["/", "/alice", "/users/alice"] {
            assert!(user::validate_home(path).is_ok());
        }
        for path in [r"C:\Users\alice", "/C:/alice", r"/alice\bob"] {
            assert!(user::validate_home(path).is_err());
        }
    }
    #[cfg(windows)]
    {
        for path in [r"C:\Users\alice", "C:/Users/alice", r"\\server\share\alice"] {
            let home = user::validate_home(path).unwrap();
            assert!(home.is_absolute());
        }
        for path in ["/alice", r"C:alice", r"\\?\C:\alice", r"\\.\C:\alice", r"C:\alice\..\bob", r"C:\alice:stream"] {
            assert!(user::validate_home(path).is_err(), "{path:?}");
        }
    }
}

#[test]
fn required_attributes_are_single_text_values() {
    let mut entry = LdapEntry {
        dn: "uid=alice".into(),
        attributes: BTreeMap::new(),
        binary: BTreeMap::new(),
    };
    assert!(entry.single("uid").is_err());
    entry.attributes.insert("uid".into(), vec!["alice".into(), "alias".into()]);
    assert!(entry.single("uid").is_err());
    entry.attributes.insert("uid".into(), vec!["alice".into()]);
    assert_eq!(entry.single("UID").unwrap(), "alice");
    entry.binary.insert("uid".into(), vec![vec![255]]);
    assert!(entry.single("uid").is_err());
    assert!(!format!("{entry:?}").contains("alice"));
}

#[tokio::test(flavor = "current_thread")]
async fn missing_password_is_rejected_without_connecting() {
    let auth = builder().build().unwrap().authenticator();
    let mut credentials = Credentials::from("");
    for password in [None, Some(String::new())] {
        credentials.password = password;
        assert!(matches!(auth.authenticate("alice", &credentials).await, Err(AuthenticationError::BadPassword)));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn deadlines_cancel_drivers_and_release_concurrency_permits() {
    use tokio::{io::AsyncReadExt, net::TcpListener};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let directory = LdapDirectory::builder(url, "dc=example,dc=org")
        .anonymous_search()
        .allow_plaintext_for_testing()
        .operation_timeout(Duration::from_millis(100))
        .max_concurrent_operations(1)
        .build()
        .unwrap();
    let peer = tokio::spawn(async move {
        // Both attempts must establish and then close a connection. This checks
        // driver cleanup and that a cancelled operation releases its permit.
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert!(!bytes.is_empty());
        }
    });
    for _ in 0..2 {
        let error = directory
            .authenticator()
            .authenticate("alice", &Credentials::from("password"))
            .await
            .unwrap_err();
        assert!(matches!(
            std::error::Error::source(&error).unwrap().downcast_ref::<Error>(),
            Some(Error::Timeout)
        ));
    }
    peer.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn starttls_rejection_never_falls_back_to_password_bind() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let directory = LdapDirectory::builder(format!("ldap://{}", listener.local_addr().unwrap()), "dc=example,dc=org")
        .service_account("cn=reader", "must-not-be-sent")
        .operation_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        let n = stream.read(&mut request).await.unwrap();
        assert!(!String::from_utf8_lossy(&request[..n]).contains("must-not-be-sent"));
        // LDAP message ID 1, ExtendedResponse: unavailableCriticalExtension (12).
        stream
            .write_all(&[0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x0c, 0x04, 0x00, 0x04, 0x00])
            .await
            .unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert!(rest.is_empty(), "no LDAP bind may follow rejected StartTLS");
    });
    assert!(directory.authenticator().authenticate("alice", &Credentials::from("password")).await.is_err());
    peer.await.unwrap();
}

#[test]
fn configuration_failures_are_distinguishable() {
    assert!(matches!(
        builder().operation_timeout(Duration::ZERO).build(),
        Err(ConfigurationError::InvalidLimit { setting: "operation_timeout" })
    ));
    assert!(matches!(
        builder().eligibility_filter("(broken").build(),
        Err(ConfigurationError::InvalidFilter)
    ));
    assert!(matches!(
        builder().service_account("cn=reader", "").build(),
        Err(ConfigurationError::InvalidServiceAccount)
    ));
}

#[test]
fn transport_categories_do_not_retain_sensitive_diagnostics() {
    use error::transport_error;
    let secret = "sensitive-server-diagnostic";
    let io = transport_error(
        "connect",
        ldap3::LdapError::Io {
            source: std::io::Error::new(std::io::ErrorKind::ConnectionRefused, secret),
        },
    );
    assert!(matches!(
        io,
        Error::Transport {
            kind: TransportFailure::Io(std::io::ErrorKind::ConnectionRefused),
            ..
        }
    ));
    let tls = transport_error(
        "connect",
        ldap3::LdapError::Io {
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::General(secret.into())),
        },
    );
    assert!(matches!(
        tls,
        Error::Transport {
            kind: TransportFailure::Tls,
            ..
        }
    ));
    let protocol = transport_error("search", ldap3::LdapError::AdapterInit(secret.into()));
    assert!(matches!(
        protocol,
        Error::Transport {
            kind: TransportFailure::Protocol,
            ..
        }
    ));
    for error in [io, tls, protocol] {
        assert!(!format!("{error} {error:?}").contains(secret));
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn malformed_pem_is_a_configuration_error() {
    let result = LdapDirectory::builder("ldaps://localhost", "dc=x")
        .anonymous_search()
        .ca_certificates_pem("-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n")
        .build();
    assert!(matches!(result, Err(ConfigurationError::InvalidCaCertificates)));
}
