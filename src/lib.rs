//! LDAP authentication and user-detail lookup for [libunftp](https://github.com/Cloudinvoke/libunftp).
//!
//! Keep passwords in the directory while allowing FTP account policy to be obtained
//! independently. Both components use the public `unftp-core` interfaces; applications
//! can use either one with a different authenticator or user-detail provider.
//!
//! ```no_run
//! use unftp_auth_ldap::{LdapDirectory, LdapUserDetailProvider};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let directory = LdapDirectory::builder("ldaps://ldap.example.org", "ou=people,dc=example,dc=org")
//!     .service_account("cn=ftp-reader,dc=example,dc=org", std::env::var("LDAP_BIND_PASSWORD")?)
//!     .build()?;
//! let authenticator = directory.authenticator();
//! let details = LdapUserDetailProvider::new(directory);
//! # Ok(())
//! # }
//! ```
//!
//! TLS is required by default. `ldap://` uses StartTLS and never downgrades on
//! failure; `ldaps://` uses immediate TLS. Also configure FTPS on the server:
//! LDAP transport encryption does not protect the separate FTP connection.
//!
//! See the README for eligibility filters, custom mappings, limitations, and testing.

#[doc = include_str!("../README.md")]
mod readme {}

#[cfg(not(any(feature = "aws_lc_rs", feature = "ring")))]
compile_error!("enable at least one TLS provider: aws_lc_rs or ring");

mod authenticator;
mod config;
mod directory;
mod error;
mod user;

pub use authenticator::LdapAuthenticator;
pub use config::{DirectoryBuilder, SearchScope};
pub use directory::{LdapDirectory, LdapEntry};
pub use error::{ConfigurationError, Error, TransportFailure};
pub use user::{LdapUser, LdapUserDetailProvider};

#[cfg(test)]
mod tests;
