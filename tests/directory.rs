//! Actual OpenLDAP tests, opt-in locally and mandatory in the Linux integration CI job.
mod common;

use std::{sync::Arc, time::Duration};
use unftp_auth_ldap::{Error, LdapDirectory, LdapUserDetailProvider};
use unftp_core::auth::{AuthenticationError, Authenticator, Credentials, Principal, UserDetail, UserDetailProvider};

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn search_bind_and_canonical_identity() {
    let auth = common::directory().authenticator();
    let principal = auth.authenticate("ALICE", &Credentials::from("alice-password")).await.unwrap();
    assert_eq!(principal.username, "alice");
    assert!(matches!(
        auth.authenticate("alice", &Credentials::from("wrong")).await,
        Err(AuthenticationError::BadPassword)
    ));
    for username in ["missing", "*", "alice)(uid=*)", "alice\\00", "alice\0", ""] {
        assert!(auth.authenticate(username, &Credentials::from("alice-password")).await.is_err(), "{username:?}");
    }
    assert!(matches!(
        auth.authenticate("alice", &Credentials::from("")).await,
        Err(AuthenticationError::BadPassword)
    ));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn detail_mapping_eligibility_and_home() {
    let directory = common::builder()
        .eligibility_filter("(&(objectClass=person)(description=ftp-enabled))")
        .build()
        .unwrap();
    let details = LdapUserDetailProvider::with_home_attribute(directory.clone(), "homeDirectory").unwrap();
    let user = details.provide_user_detail(&Principal { username: "alice".into() }).await.unwrap();
    assert_eq!(user.username(), "alice");
    assert_eq!(user.home(), Some(std::path::Path::new("/alice")));
    assert_eq!(user.entry().values("HOMEDIRECTORY").unwrap(), &["/alice"]);
    assert!(user.entry().values("userPassword").is_none());
    assert!(
        directory
            .authenticator()
            .authenticate("disabled", &Credentials::from("disabled-password"))
            .await
            .is_err()
    );
    assert!(details.provide_user_detail(&Principal { username: "disabled".into() }).await.is_err());
    let details = LdapUserDetailProvider::with_home_attribute(common::directory(), "homeDirectory").unwrap();
    assert!(
        details.provide_user_detail(&Principal { username: "disabled".into() }).await.is_err(),
        "missing required home fails closed"
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn rejects_ambiguous_identity_referrals_and_oversized_entries() {
    let auth = common::directory().authenticator();
    for username in ["duplicate", "multi"] {
        assert!(auth.authenticate(username, &Credentials::from("password")).await.is_err(), "{username}");
    }
    let referral = LdapDirectory::builder(std::env::var("LDAP_TEST_URL").unwrap(), "uid=referral,dc=example,dc=org")
        .anonymous_search()
        .ca_certificates_pem(std::fs::read(std::env::var("LDAP_TEST_CA").unwrap()).unwrap())
        .system_roots(false)
        .build()
        .unwrap()
        .authenticator();
    let error = referral.authenticate("referral", &Credentials::from("password")).await.unwrap_err();
    assert!(matches!(
        std::error::Error::source(&error).unwrap().downcast_ref::<Error>(),
        Some(Error::Referral)
    ));
    let auth = common::builder().max_entry_bytes(1).build().unwrap().authenticator();
    let error = auth.authenticate("alice", &Credentials::from("alice-password")).await.unwrap_err();
    let source = std::error::Error::source(&error).unwrap();
    assert!(matches!(source.downcast_ref::<Error>(), Some(Error::EntryTooLarge)));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn ldaps_and_private_ca_verification() {
    let url = std::env::var("LDAP_TEST_LDAPS_URL").unwrap();
    let ca = std::fs::read(std::env::var("LDAP_TEST_CA").unwrap()).unwrap();
    let trusted = LdapDirectory::builder(&url, "ou=people,dc=example,dc=org")
        .anonymous_search()
        .system_roots(false)
        .ca_certificates_pem(ca)
        .build()
        .unwrap();
    trusted
        .authenticator()
        .authenticate("alice", &Credentials::from("alice-password"))
        .await
        .unwrap();
    let untrusted = LdapDirectory::builder(&url, "ou=people,dc=example,dc=org").anonymous_search().build().unwrap();
    let error = untrusted
        .authenticator()
        .authenticate("alice", &Credentials::from("alice-password"))
        .await
        .unwrap_err();
    assert!(matches!(
        std::error::Error::source(&error).unwrap().downcast_ref::<Error>(),
        Some(Error::Transport {
            kind: unftp_auth_ldap::TransportFailure::Tls,
            ..
        })
    ));

    let untrusted_starttls = LdapDirectory::builder(std::env::var("LDAP_TEST_URL").unwrap(), "ou=people,dc=example,dc=org")
        .anonymous_search()
        .build()
        .unwrap();
    assert!(
        untrusted_starttls
            .authenticator()
            .authenticate("alice", &Credentials::from("alice-password"))
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn concurrent_binds_do_not_share_identity() {
    let auth = Arc::new(
        common::builder()
            .max_concurrent_operations(4)
            .operation_timeout(Duration::from_secs(30))
            .build()
            .unwrap()
            .authenticator(),
    );
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..20 {
        let auth = auth.clone();
        tasks.spawn(async move {
            let (username, password) = if i % 2 == 0 { ("alice", "alice-password") } else { ("bob", "bob-password") };
            assert_eq!(auth.authenticate(username, &Credentials::from(password)).await.unwrap().username, username);
            assert!(matches!(
                auth.authenticate(username, &Credentials::from("wrong")).await,
                Err(AuthenticationError::BadPassword)
            ));
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn service_bind_failure_is_not_a_bad_user_password() {
    let auth = common::builder()
        .service_account("cn=reader,dc=example,dc=org", "wrong-service-password")
        .build()
        .unwrap()
        .authenticator();
    let error = auth.authenticate("alice", &Credentials::from("alice-password")).await.unwrap_err();
    assert!(matches!(
        std::error::Error::source(&error).unwrap().downcast_ref::<Error>(),
        Some(Error::Server {
            operation: "service bind",
            code: 49
        })
    ));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires isolated Docker LDAP fixture: make test-integration"]
async fn mapper_preserves_original_principal_and_propagates_application_errors() {
    let details = LdapUserDetailProvider::with_mapper(common::directory(), ["uid"], |principal, entry| {
        assert_eq!(principal.username, "ALICE");
        assert_eq!(entry.values("uid").unwrap(), &["alice"]);
        Err::<unftp_core::auth::DefaultUser, _>(unftp_core::auth::UserDetailError::new("application policy rejected account"))
    })
    .unwrap();
    let error = details.provide_user_detail(&Principal { username: "ALICE".into() }).await.unwrap_err();
    assert!(matches!(error, unftp_core::auth::UserDetailError::ImplPropagated(ref message, None)
        if message == "application policy rejected account"));
    let plain = LdapUserDetailProvider::new(common::directory());
    let user = plain.provide_user_detail(&Principal { username: "ALICE".into() }).await.unwrap();
    assert_eq!(user.username(), "ALICE");
}
