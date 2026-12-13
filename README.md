# unftp-auth-ldap

[![Crate Version](https://img.shields.io/crates/v/unftp-auth-ldap.svg)](https://crates.io/crates/unftp-auth-ldap)
[![API Docs](https://docs.rs/unftp-auth-ldap/badge.svg)](https://docs.rs/unftp-auth-ldap)
[![Build Status](https://github.com/hannesdejager/unftp-auth-ldap/actions/workflows/ci.yml/badge.svg)](https://github.com/hannesdejager/unftp-auth-ldap/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Downloads](https://img.shields.io/crates/d/unftp-auth-ldap.svg?logo=rust)](https://crates.io/crates/unftp-auth-ldap)
[![Follow on Telegram](https://img.shields.io/badge/Follow%20on-Telegram-brightgreen.svg)](https://t.me/unftp)
[![GitHub Stars](https://img.shields.io/github/stars/hannesdejager/unftp-auth-ldap?style=flat)](https://github.com/hannesdejager/unftp-auth-ldap/stargazers)
[![Ko-fi](https://img.shields.io/badge/donate-ko--fi-red)](https://ko-fi.com/hannesdejager)

LDAP authentication and independently configurable user-detail lookup for
[libunftp](https://github.com/Cloudinvoke/libunftp). Use your existing directory
passwords while keeping FTP account policy and storage mapping explicit.

## Configure a directory

Requires Rust 1.92 or newer and implements the `unftp-core` 0.1.2 interfaces.

```toml
[dependencies]
unftp-auth-ldap = "0.1.0"
unftp-core = "0.1.2"
libunftp = "0.27.1"
unftp-sbe-fs = "0.4.2"
```

```rust,no_run
use std::sync::Arc;
use unftp_auth_ldap::{LdapDirectory, LdapUserDetailProvider};
use unftp_sbe_fs::Filesystem;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = LdapDirectory::builder("ldaps://ldap.example.org", "ou=people,dc=example,dc=org")
        .service_account("cn=ftp-reader,dc=example,dc=org", std::env::var("LDAP_BIND_PASSWORD")?)
        .eligibility_filter("(&(objectClass=person)(description=ftp-enabled))")
        .build()?;
    let authenticator = Arc::new(directory.authenticator());
    let details = Arc::new(LdapUserDetailProvider::new(directory));
    let server = libunftp::ServerBuilder::<Filesystem, unftp_core::auth::DefaultUser>::with_user_detail_provider(
        Box::new(|| Filesystem::new("/srv/ftp").unwrap()),
        details,
    )
    .authenticator(authenticator)
    .build()?;
    // Configure FTPS using the libunftp builder before exposing this server.
    Ok(())
}
```

The authenticator searches as the service account, requires a single eligible
entry, and verifies the password by binding as that entry on a separate
connection. The canonical username comes from `uid` by default. Select another
attribute with `username_attribute`. It must have one nonempty text value and
should be unique and stable within the configured search base.

The detail provider performs a fresh lookup using the principal's username. It
works with other authenticators too. Conversely, the LDAP authenticator works
with REST, database, or default user-detail providers.

## Account policy and custom users

There is no universal LDAP enabled-account attribute. An eligibility filter is
applied to both authentication and detail lookup. Accounts excluded by it are
rejected; the built-in `LdapUser` is enabled because only eligible entries are
returned. For a distinct disabled-account flag, use an application mapper:

```rust,no_run
use unftp_auth_ldap::{LdapDirectory, LdapUserDetailProvider};
use unftp_core::auth::{UserDetail, UserDetailError};

#[derive(Debug)]
struct AppUser {
    enabled: bool,
}
impl std::fmt::Display for AppUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("directory user")
    }
}
impl UserDetail for AppUser {
    fn account_enabled(&self) -> bool {
        self.enabled
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = LdapDirectory::builder("ldaps://ldap.example.org", "dc=example,dc=org")
        .service_account("cn=ftp-reader,dc=example,dc=org", std::env::var("LDAP_BIND_PASSWORD")?)
        .build()?;
    let provider = LdapUserDetailProvider::with_mapper(directory, ["description"], |_principal, entry| {
        let values = entry.values("description").ok_or_else(|| UserDetailError::new("missing account policy"))?;
        Ok(AppUser {
            enabled: values.iter().any(|value| value == "ftp-enabled"),
        })
    })?;
    Ok(())
}
```

Mappers are fallible, synchronous, and must not block. They receive the original authenticated
principal plus a crate-owned `LdapEntry`, avoiding an API dependency on ldap3.
LDAP authentication canonicalizes its principal, but detail lookup never rewrites
a principal supplied by another authenticator. The directory's canonical attribute
remains available in the entry. Attribute lookup is case-insensitive; check binary values as well as text for
attributes with binary syntax. Only explicitly requested attributes and the
canonical username attribute are requested; wildcard selectors are rejected.
Do not request password attributes or include sensitive values in mapper errors.

`LdapUserDetailProvider::with_home_attribute(directory, "homeDirectory")` opts
into one required absolute native home path. Missing, multivalued, relative,
and parent-traversing paths are rejected. Unix hosts accept Unix paths; Windows
hosts accept normal drive-qualified or UNC paths and reject device namespaces. No home attribute is mapped by default.
Interpret homes according to the storage backend: `unftp-sbe-fs` requires an
absolute host path beneath its configured root. A directory's Unix home, Windows
home, and an object-storage prefix are not interchangeable. Use a custom mapper
for application-specific storage paths, permissions, or unFTP's user type.

## TLS and limits

- `ldaps://` establishes TLS immediately. `ldap://` requires StartTLS and never
  falls back to plaintext after failure.
- System roots are loaded once during `build()`. Add private CA certificates with
  `ca_certificates_pem`; `system_roots(false)` restricts trust to those CAs.
  Missing usable roots and invalid certificates produce typed configuration errors.
  Transport failures distinguish I/O categories, TLS verification/handshake failure,
  and protocol/driver failure without retaining raw sensitive diagnostics.
- `allow_plaintext_for_testing()` explicitly permits unencrypted LDAP. This
  sends passwords in cleartext and is intended only for controlled local fixtures.
- Connection establishment defaults to 5 seconds; the entire authentication or
  lookup defaults to 15 seconds, including waiting for a concurrency permit.
- The shared default concurrency limit is 32 operations. User-bind connections
  are separate from service-account search connections.
- Searches request at most two entries and reject ambiguous or partial results.
  Referrals are rejected rather than followed. Requested entry data defaults to
  a 64 KiB acceptance limit; ldap3 decodes messages before this check, so this
  is not a hard wire-frame allocation limit against a malicious LDAP server.
- Connections are fresh per operation; cancellation aborts their Tokio drivers.
  Passwords are never cached and built-in Debug output redacts entry values and
  credentials. Keep third-party LDAP wire/protocol logging disabled in production.

LDAP TLS protects only the server-to-directory connection. Configure FTPS to
protect client-to-FTP-server credentials. Certificate-only login is not enabled
by this authenticator.

The default crypto provider is `aws_lc_rs`. For Ring, use
`default-features = false, features = ["ring"]`. Enabling both is supported;
the application's installed Rustls provider takes precedence, including custom
providers. Without one, this crate chooses AWS-LC when enabled, otherwise Ring,
to avoid Rustls's ambiguous-provider panic.
When using Ring, also select Ring on your application's libunftp dependency.

## Active Directory configuration

A starting configuration for AD is:

```rust,no_run
use unftp_auth_ldap::LdapDirectory;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = LdapDirectory::builder("ldaps://dc.example.org", "dc=example,dc=org")
        .service_account("CN=FTP Reader,OU=Service Accounts,DC=example,DC=org", std::env::var("LDAP_BIND_PASSWORD")?)
        .username_attribute("sAMAccountName")
        .eligibility_filter("(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))")
        .build()?;
    Ok(())
}
```

The filter excludes the documented disabled-account bit. It does not implement
all AD policy, lockout, or expiration semantics. You can add an administrator-owned
`memberOf` filter for direct group membership; nested and primary groups are not
resolved by this crate. No SASL/Kerberos, password changes, referral chasing,
interactive MFA, or connection pooling are implemented in the initial version.
OpenLDAP tests do not establish full AD compatibility; verify deployments against
their actual directory and policies before claiming AD support.

References: [LDAP operations (RFC 4511)](https://www.rfc-editor.org/rfc/rfc4511.html),
[authentication and empty-password binds (RFC 4513)](https://www.rfc-editor.org/rfc/rfc4513.html#section-5.1.2),
[filter escaping (RFC 4515)](https://www.rfc-editor.org/rfc/rfc4515.html),
[AD account flags](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties),
[ldap3](https://docs.rs/ldap3/0.12.1/ldap3/).

## Examples

`examples/lookup.rs` verifies credentials and retrieves details without starting
an FTP server. Set `LDAP_URL`, `LDAP_BASE_DN`, `LDAP_BIND_DN`,
`LDAP_BIND_PASSWORD`, `LDAP_USERNAME`, and `LDAP_PASSWORD`; optionally set
`LDAP_CA_FILE` for a private CA. Then run `cargo run --example lookup`.

`examples/server.rs` starts a loopback-only FTP demonstration and prints its
OS-assigned URL. It uses the same directory settings plus `FTP_ROOT`, and serves
that shared directory to authenticated users. Run `cargo run --example server`,
then `curl --user alice --ftp-port 127.0.0.1 ftp://127.0.0.1:PORT/` to list files.
Curl prompts for the FTP password. This local demonstration uses plaintext FTP;
a production application must configure FTPS before accepting remote clients.

## Development and test coverage

```sh
make pr-prep
make test-integration
```

`pr-prep` checks formatting, Clippy, unit tests, doctests, examples, docs, and both
crypto providers. Ordinary `cargo test` compiles but does not execute the ignored
LDAP/FTP integration suites. `test-integration` requires Docker, Python 3, and
curl. It builds a digest-pinned multi-architecture Alpine fixture with OpenLDAP,
generates a private test CA and server certificate inside the image, seeds users,
and publishes LDAP/LDAPS on OS-assigned loopback ports. It removes the container
and temporary CA copy on completion. Fixture passwords are public test data.
The base image is pinned; Alpine packages resolve within the pinned release.

Coverage includes valid/invalid credentials, canonical identities, escaped filter
input, missing/multivalued users and homes, eligibility restrictions, referrals,
entry limits, concurrent independent user binds, LDAPS/StartTLS and untrusted CAs.
Deterministic socket tests verify timeouts, driver cleanup, and no fallback after
StartTLS rejection. FTP tests assert 230/530 replies, disabled-account mapping,
and real curl downloads/listings with separate user homes and rejection of
cross-home access. The runner also executes both examples against the fixture.
CI runs unit/build checks on Linux, macOS, and Windows for each crypto provider;
Linux additionally runs all LDAP and FTP integration tests.

The **MSRV (Minimum Supported Rust Version)** job checks that the library builds
with Rust 1.92.0, matching `package.rust-version` in Cargo.toml. It checks AWS-LC
and Ring separately with the committed lockfile, catching compiler/API or
resolved dependency changes that would break the supported minimum. This is a
library compatibility check; the other CI jobs run tests and examples on current
stable Rust. Update the declared minimum, CI compiler, and release documentation
together when intentionally raising compiler requirements.

## Releases

Follow [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md). Every crates.io release must
have a matching GitHub Release and immutable tag named
`v<version>` (for example `v0.1.0`).
Pushing a release tag runs validation and creates the GitHub Release from the
dated [changelog](CHANGELOG.md) entry. It does not publish to crates.io.

## License

[Apache License, Version 2.0](LICENSE).
