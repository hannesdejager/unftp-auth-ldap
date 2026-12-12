//! Verify configuration against a real directory without starting an FTP server.
use unftp_auth_ldap::{LdapDirectory, LdapUserDetailProvider};
use unftp_core::auth::{Authenticator, Credentials, UserDetailProvider};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut builder = LdapDirectory::builder(std::env::var("LDAP_URL")?, std::env::var("LDAP_BASE_DN")?)
        .service_account(std::env::var("LDAP_BIND_DN")?, std::env::var("LDAP_BIND_PASSWORD")?);
    if let Ok(file) = std::env::var("LDAP_CA_FILE") {
        builder = builder.ca_certificates_pem(std::fs::read(file)?);
    }
    let directory = builder.build()?;
    let username = std::env::var("LDAP_USERNAME")?;
    let credentials = Credentials::from(std::env::var("LDAP_PASSWORD")?.as_str());
    let principal = directory.authenticator().authenticate(&username, &credentials).await?;
    let user = LdapUserDetailProvider::new(directory).provide_user_detail(&principal).await?;
    println!("Authenticated {}", user.username());
    Ok(())
}
