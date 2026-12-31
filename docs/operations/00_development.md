# Development

## Prerequisites

- Linux with a C compiler (for bundled SQLite)
- Rustup (reads `rust-toolchain.toml`, which installs `rustfmt` and `clippy`)
- `just`
- `iproute2` (`ip` command for local interface enumeration)
- Python 3 (stdlib only, for `tests/linux_smoke.py`)

## First checkout

```sh
just setup
just dev
```

`just setup` fetches locked Cargo dependencies. `just dev` runs local address
diagnostics (`--diagnose`) offline and exits cleanly.

## Local checks and CI parity

Run the fast local gate while iterating:

```sh
just check-changed
```

Run the full CI-equivalent gate before opening a pull request:

```sh
just check-all
```

`just check-all` runs the Markdown link check, `cargo fmt --check`,
`cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`,
`cargo build --locked`, `python3 tests/linux_smoke.py`, and
`cargo build --release --locked`.

Run `just docs-check` after moving or renaming documentation. It checks local
Markdown and HTML links and heading anchors without making network requests.

Maintainers can also run `cargo audit --deny warnings` with `cargo-audit`
installed to check `Cargo.lock` against RustSec advisories.

## Isolated local testing

`p2p-cli` never loads `.env` from the current working directory. To run two
isolated peers on the same machine without touching your default XDG profile,
override `XDG_CONFIG_HOME` and `XDG_DATA_HOME` in your shell (see
[.env.example](../../.env.example)):

```sh
XDG_CONFIG_HOME=/tmp/p2p-a/config XDG_DATA_HOME=/tmp/p2p-a/data cargo run --locked -- -p 8081
XDG_CONFIG_HOME=/tmp/p2p-b/config XDG_DATA_HOME=/tmp/p2p-b/data cargo run --locked -- -p 8082
```

For real-network reachability checks, see
[Linux networking](../user/01_linux_networking.md).
