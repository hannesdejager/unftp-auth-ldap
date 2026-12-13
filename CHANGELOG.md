# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-13

Initial Version

### Features

- Authenticate FTP users against LDAP with search-and-bind password verification.
  Separate search and user-bind connections isolate concurrent logins, without
  requiring dynamically linked system LDAP or SASL libraries.
- Retrieve user details independently of credential authentication. Use the built-in
  user type or a fallible application mapper, preserving the authenticated principal.
- Require LDAPS or StartTLS by default, verify server certificates, and support
  private CA roots and application-selected Rustls providers (AWS-LC or Ring).
- Configure user searches, canonical identity attributes, and eligibility filters
  to integrate with existing directory accounts and access policy.
- Map home directories explicitly, with native absolute-path validation on Unix
  and Windows. Applications retain control of storage roots and permissions.
- Bound operation time, concurrency, search results, and accepted entry data.
  Reject ambiguous users, incomplete searches, referrals, and empty passwords.
- Provide typed configuration errors, sanitized operational diagnostics, and
  credential-free tracing. Require Rust 1.92 or newer.
- Include runnable examples, OpenLDAP/FTP integration tests, and CI coverage for
  Linux, macOS, Windows, and both TLS providers.

### Limitations

- OpenLDAP is integration-tested. Active Directory configuration is documented,
  but full AD account policy, expiration, and lockout behavior are not verified.
- There is no universal enabled-account mapping; configure directory-specific
  eligibility filters or implement application policy in the user-detail mapper.
- Nested and AD primary groups are not resolved automatically. SASL/Kerberos,
  password changes, interactive MFA, and certificate-only login are not implemented.
- Connections are created per operation; connection pooling and authentication
  caching are not implemented.
- The entry-data limit is checked after ldap3 decodes a message. It is not a hard
  wire-frame allocation bound against a malicious LDAP server.
- User mappers are synchronous and must not block. Directory OS homes and storage
  namespaces are not interchangeable; storage mapping must be chosen explicitly.
- LDAP TLS protects only the directory connection. Applications must configure
  FTPS separately to protect FTP credentials and transferred data.
