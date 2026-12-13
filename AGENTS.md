# AGENTS.md

## Repository overview

The repository is https://github.com/hannesdejager/unftp-auth-ldap.
This standalone Rust crate implements LDAP authentication and user-detail lookup
for libunftp through the public `unftp-core` interfaces. Keep production code
independent of libunftp server internals and application-specific user types.

## Coding and documentation conventions

The following conventions are copied from libunftp and adapted for a standalone crate.

### Rust and formatting

- This crate uses Rust edition 2024.
- Follow `rustfmt.toml`.
- Use four-space indentation.
- The configured maximum line width is 160.
- Let rustfmt reorder imports.
- Prefer field-init shorthand and `?` shorthand where applicable.
- Do not introduce unsafe code. This crate denies `unsafe_code`.

Run rustfmt rather than manually approximating its output.

### Lints and documentation

This crate denies:

- Missing documentation on public APIs
- All Clippy lints configured by the `all` lint group

Every new public type, trait, method, field, enum variant, and relevant module must have useful rustdoc.

Public examples should compile as doctests unless they are explicitly marked otherwise. Update examples and documentation when changing a public API.

Before a release, build all workspace examples with `cargo build --examples --workspace`.
Run each example whose prerequisites are available and check the behavior it demonstrates through
an FTP client or its documented interface. Examples that need external services, credentials, or
platform capabilities must be checked with those prerequisites where available; report each
example you could not run and the missing prerequisite. Compilation alone is not a runtime check.

### Intent and rationale

- Always document **why** a change exists, not only what the code does. Capture the
  problem being solved, the intended outcome, and the constraints that explain the
  chosen approach in nearby code comments or rustdoc.
- When introducing a module, explain why it needs to exist, the responsibility it
  owns, and why that responsibility belongs there. A module description that only
  restates its name or implementation is insufficient.
- When adding or replacing a dependency, record the motivation and relevant
  alternatives or compatibility constraints. Explain why a straightforward upgrade
  or the previous dependency could not meet the intent when that drove the choice.
- Keep the rationale close to the decision so future maintainers can preserve it
  during refactoring. Explain non-obvious behavior and policy; do not substitute
  line-by-line narration for intent.
- Apply the same standard to changelogs and release notes: explain why each change
  matters and the behavior or benefit it is intended to deliver. A crate/version
  bump or a list of changed files alone is not an adequate release explanation.

### Async code

- The runtime is Tokio.
- Async extension traits commonly use `async_trait`.
- Trait objects and values crossing spawned tasks generally require `Send`, `Sync`, and `'static` bounds.
- Use Tokio synchronization and channels in async paths.
- Avoid blocking operations in async server code.

### Errors

- Use typed errors and `thiserror` for public or structured error types.
- Propagate recoverable configuration, I/O, authentication, and storage failures as `Result`.
- Reserve panics and `expect` for internal invariants that indicate programmer errors.
- Builder configuration errors should be reported by the configuration builder rather than panicking.
- Map storage errors to the appropriate FTP reply codes in the control-channel layer.

### Logging and instrumentation

Use structured diagnostics without exposing directory credentials.

- Preserve the session logger when spawning related work so trace ID, source, and username context remain available.
- Use the existing logging level conventions: debug for detailed protocol state, info for lifecycle and successful operations, warn for recoverable failures, and error for failures that should not occur.
- Follow nearby `#[tracing_attributes::instrument]` usage for async handlers and backend operations.
- Do not log passwords or credential contents.


## LDAP policy

- Use RFC 4511, RFC 4513, and RFC 4515 as protocol sources of truth. Link relevant
  sections near non-obvious bind, TLS, filter, and result-handling decisions.
- Escape user input as filter literals. Never interpolate raw usernames into filters.
- Reject empty passwords before binding. Require TLS unless plaintext is explicitly enabled.
- Do not rebind a shared directory connection as an end user.
- Fail closed on duplicate matches, referrals, partial searches, and malformed required attributes.
- Do not cache passwords or bypass authentication using a username-keyed cache.
- Never log passwords, raw credential structures, or raw LDAP diagnostic messages.
- Preserve cancellation cleanup: dropping an operation must terminate its connection driver.

## Testing and changes

Inspect the worktree first and preserve unrelated changes. Use `rg` for searches.
Run narrow tests first, then `make pr-prep`. Run `make test-integration` when Docker
and curl are available; report missing prerequisites and each skipped suite.
Use ephemeral ports and isolated fixtures. Never treat OpenLDAP fixture coverage
as proof of full Active Directory compatibility.
Build and run examples with their prerequisites before releases. Verify client-visible
behavior with real FTP connections and curl, asserting replies or transferred bytes.
Do not publish crates, create tags, or bump existing versions unless explicitly requested.
Do not introduce blocking filesystem or network operations in async request paths.
The builder may load certificate roots synchronously during application startup.

## Releases

Follow [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md) for every release. Publication
is complete only when the version is available on crates.io, docs.rs builds,
and the matching GitHub Release is published. Tags are immutable and use
`v<version>` (for example `v0.1.0`).
Release commits name the crate and version. The tag must identify the validated
release commit on master and agree with Cargo.toml and a dated changelog entry.

Before final release validation, apply compatible dependency requirement updates
with `cargo upgrade`, review the diff, then inspect `cargo upgrade --dry-run`.
Record concrete reasons for intentional pins or deferred updates. Recheck the
Rust 1.92 MSRV and both TLS providers against the updated dependency set. Do not
raise the MSRV silently. Document why changes matter and link verified merged
PRs in changelog/release notes. The first version's changelog starts with
`Initial Version` and summarizes features and shortcomings; subsequent releases
track individual changes. Start GitHub notes with `Changes in this release:`
rather than a duplicate title. No crate publication, tag, or GitHub Release may
be created without explicit user authorization. A request to edit release
instructions is not authorization to perform a release.

## Git Commit messages

- No conventional commits please
- Separate subject from body with a blank line
- Limit the subject line to roughly 50 characters
- Capitalize the subject line
- Do not end the subject line with a period
- Use the imperative mood in the subject line
- Wrap the body at 72 characters
- Use the body to explain what and why and context vs. how
- Write for the next person reading git log: A good commit title should let you scan history quickly without needing to run git show for every minor bump
