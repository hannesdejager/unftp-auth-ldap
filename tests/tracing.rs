//! Capture operation spans to guard against accidentally instrumenting credentials.
use std::{
    io,
    sync::{Arc, Mutex},
};
use tracing_subscriber::fmt::format::FmtSpan;
use unftp_auth_ldap::{LdapDirectory, LdapUserDetailProvider};
use unftp_core::auth::{Authenticator, Credentials, Principal, UserDetailProvider};

#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn spans_omit_credentials_principals_and_directory_configuration() {
    let output = Capture(Arc::default());
    let writer = output.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let directory = LdapDirectory::builder("ldap://127.0.0.1:1", "dc=sensitive-base")
        .service_account("cn=sensitive-service", "sensitive-service-password")
        .allow_plaintext_for_testing()
        .build()
        .unwrap();
    // Empty username is rejected locally even though a password is supplied.
    assert!(
        directory
            .authenticator()
            .authenticate("", &Credentials::from("sensitive-client-password"))
            .await
            .is_err()
    );
    assert!(
        LdapUserDetailProvider::new(directory)
            .provide_user_detail(&Principal {
                username: "sensitive-user\0".into(),
            })
            .await
            .is_err()
    );
    let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("authenticate"), "{text}");
    assert!(text.contains("provide_user_detail"), "{text}");
    assert!(!text.contains("sensitive"), "{text}");
}
