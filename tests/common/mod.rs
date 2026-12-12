#![allow(dead_code)]

use unftp_auth_ldap::{DirectoryBuilder, LdapDirectory};

pub fn builder() -> DirectoryBuilder {
    LdapDirectory::builder(
        std::env::var("LDAP_TEST_URL").expect("run make test-integration"),
        "ou=people,dc=example,dc=org",
    )
    .service_account("cn=reader,dc=example,dc=org", "fixture-reader-password")
    .ca_certificates_pem(std::fs::read(std::env::var("LDAP_TEST_CA").unwrap()).unwrap())
    .system_roots(false)
}

pub fn directory() -> LdapDirectory {
    builder().build().unwrap()
}
