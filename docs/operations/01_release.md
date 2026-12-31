# Release process

## Publish a release

1. Update the version in `Cargo.toml` and `Cargo.lock`.
2. Write release notes at `docs/releases/v<version>.md` (the release workflow
   verifies this file exists and uses it as the GitHub release body).
3. Run `just check-all` on Linux and land the changes on `main`.
4. Tag the release commit and push the tag (for example `v0.3.1`):

```sh
git tag -a v0.3.1 -m "v0.3.1"
git push origin v0.3.1
```

The `.github/workflows/release.yml` workflow builds on `ubuntu-22.04` (glibc
compatibility), runs `cargo test --release --locked`, exercises the release
binary with `python3 tests/linux_smoke.py target/release/p2p-cli`, generates
`SHA256SUMS`, and publishes `p2p-cli-linux-x86_64` and `SHA256SUMS` to the
GitHub release.

## Existing releases

- [v0.3 release notes](../releases/v0.3.md): compatibility and known issues.
  The published binary clips long diagnostics; `main` includes the display fix.
