# Release checklist

Every crates.io version must also have a published GitHub Release. A crates.io
upload alone is not a completed release. This checklist applies to the first
release (`0.1.0`) and every subsequent release.

## Version, commit, and tag conventions

- Release from a clean, updated `master`. Every release change must be committed
  and the exact commit must pass CI before tagging or publication.
- `Cargo.toml` supplies the version. Use `0.1.0` for the initial release. For later
  pre-1.0 versions `0.y.z` with `y > 0`, increment `z` for compatible fixes or
  additions and `y` for breaking changes, following Cargo compatibility.
- Release commits name the component and version: `Release unftp-auth-ldap 0.1.0`.
- Annotated tags use **`v<version>`**.
  Example: `v0.1.0`. Prereleases use the same pattern, for example
  `v0.2.0-rc.1`.
- The tag, manifest, dated changelog heading, crates.io version, and GitHub Release
  must agree. Tags are immutable: never force-push, move, or reuse a published tag.
- GitHub Release titles use `unftp-auth-ldap <version>`. Notes start with
  `Changes in this release:`; do not repeat the title as a Markdown heading.

## Prepare

- [ ] Obtain explicit authorization for publication and tag/GitHub Release creation.
      Editing these instructions or preparing a PR does not authorize a release.
- [ ] Fetch and update `master` with a fast-forward. Review changes since the previous
      release (or all history for the first release), including public APIs,
      authentication policy, dependencies, platforms, and supported compiler.
- [ ] Apply compatible updates with `cargo upgrade` (cargo-edit), review manifests
      and lockfile, and rerun `cargo upgrade --dry-run`. Record any intentional pin
      or deferred update with a concrete reason; inspect breaking upgrades separately.
- [ ] Run `cargo audit`. Resolve known vulnerabilities and review maintenance
      advisories; document any justified deferral. Do not hide findings with ignores.
- [ ] Set the version and update README dependency examples and old version strings.
      Avoid an unnecessary bump when preparing the still-unpublished initial `0.1.0`.
- [ ] Move release changes out of `Unreleased` into `## [<version>] - YYYY-MM-DD`
      with the actual date. Leave a fresh `Unreleased` section. Explain why changes
      matter and link verified merged PRs where available; never invent associations.
      The first entry starts with `Initial Version` and summarizes the available
      features and limitations. Track individual changes only in later releases.
- [ ] Check that public APIs have rustdoc and that examples match the API. Keep
      Active Directory limitations and home-path interpretation explicit.
- [ ] If an MSRV change is needed, discuss it explicitly, update `rust-version` and
      the CI MSRV job together, and document the compatibility impact.

## Validate the release candidate

- [ ] Run `make pr-prep` (formatting, Clippy, tests/doctests, example builds, docs,
      release-tool tests, and both TLS providers).
- [ ] Run the MSRV library checks with Rust 1.92.0, for both providers:

      ```sh
      cargo +1.92.0 check --locked --lib --no-default-features --features aws_lc_rs
      cargo +1.92.0 check --locked --lib --no-default-features --features ring
      ```

- [ ] Run `make test-integration` with Docker and curl. Verify authentication and
      rejection paths, account lookup, TLS, and actual FTP replies/transferred bytes.
      It also executes both `lookup` and `server` examples against the LDAP fixture.
      Record each runtime example result, or its missing prerequisite; compilation
      alone is not a runtime check. Resolve unavailable prerequisites before releasing,
      or have an explicit, documented exception for the affected check.
- [ ] Inspect `cargo package --list`: no credentials beyond documented public fixture
      data, generated certificates, or accidental local files may be included.
- [ ] Run `cargo publish --dry-run --locked` to compile the packaged source and
      validate dependency resolution. No path dependency may be required by consumers.
- [ ] Commit release preparation, merge it to `master`, and verify that CI passes
      for the exact commit: Linux/macOS/Windows, both providers, MSRV, and integration.
- [ ] Repeat the dry run on the clean release commit. Ensure the planned tag does
      not already exist remotely. Do not bypass failed checks for an admin push.

## Publish and create the GitHub Release

Only execute these commands after explicit authorization. Replace the example
version with the chosen manifest version.

- [ ] Publish from the clean validated commit: `cargo publish --locked`.
- [ ] Verify the exact version is available on crates.io. Check docs.rs builds and
      both the README and API documentation links. Crates.io uploads are immutable.
- [ ] Create and push the annotated tag pointing to that same commit:

      ```sh
      git tag -a v0.1.0 -m 'Release unftp-auth-ldap 0.1.0'
      git push origin refs/tags/v0.1.0
      ```

- [ ] Wait for `.github/workflows/release.yml` to succeed. It verifies tag/version/
      dated notes, checks that the tagged commit is on `master`, reruns validation,
      and publishes the GitHub Release. It never uploads a crate automatically.
- [ ] Verify that the GitHub Release is published (not a draft), references the
      exact tag, has the correct notes, and links to its crates.io version. Prerelease
      versions must be marked prerelease on GitHub.
- [ ] If the GitHub workflow fails after a successful crate upload, fix the cause
      and rerun the workflow or create the matching GitHub Release manually from
      `scripts/release_notes.py` output. Do not republish, retag, or declare success
      while the matching GitHub Release is missing.

## Handoff and consumers

- [ ] Report version, commit, tag, crates.io and GitHub Release URLs, all checks,
      runtime example results, and any documented dependency or platform exceptions.
- [ ] Switch unFTP's development path dependency to the published version in a
      separate consumer change, refresh its lockfile and docs, and rerun its LDAP/lftp
      test. Its fixture runner currently uses the sibling LDAP checkout, so either
      retain/document that test prerequisite or make its fixture independent.
- [ ] For subsequent development, keep `Unreleased` current. Do not bump versions
      or create further tags/releases as an unrequested side effect.
