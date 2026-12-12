//! A loopback-only demonstration server; deploy production servers with FTPS.
use std::{io::Write, sync::Arc};
use tokio::net::TcpListener;
use unftp_auth_ldap::{LdapDirectory, LdapUserDetailProvider};
use unftp_sbe_fs::Filesystem;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = LdapDirectory::builder(std::env::var("LDAP_URL")?, std::env::var("LDAP_BASE_DN")?)
        .service_account(std::env::var("LDAP_BIND_DN")?, std::env::var("LDAP_BIND_PASSWORD")?);
    if let Ok(file) = std::env::var("LDAP_CA_FILE") {
        builder = builder.ca_certificates_pem(std::fs::read(file)?);
    }
    let directory = builder.build()?;
    let root = std::fs::canonicalize(std::env::var("FTP_ROOT")?)?;
    let authenticator = Arc::new(directory.authenticator());
    let details = Arc::new(LdapUserDetailProvider::new(directory));
    // Validate once at startup; each connection gets its own storage instance.
    Filesystem::new(root.clone())?;
    let server = libunftp::ServerBuilder::<Filesystem, unftp_core::auth::DefaultUser>::with_user_detail_provider(
        Box::new(move || Filesystem::new(root.clone()).unwrap()),
        details,
    )
    .active_passive_mode(libunftp::options::ActivePassiveMode::ActiveOnly)
    .authenticator(authenticator)
    .build()?;
    let server = Arc::new(server);
    // Port zero avoids reserving a fixed example port and lets the runtime check
    // connect after the listener has actually been bound.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    println!("ftp://{}/", listener.local_addr()?);
    std::io::stdout().flush()?;
    loop {
        let (stream, _) = listener.accept().await?;
        let server = server.clone();
        tokio::spawn(async move {
            let _ = server.service(stream).await;
        });
    }
}
