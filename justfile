setup:
    cargo fetch --locked

dev:
    cargo run --locked -- --diagnose

check-changed: docs-check lint test

check-all: check-changed build smoke build-release

test:
    cargo test --locked

smoke: build
    python3 tests/linux_smoke.py

docs-check:
    python3 scripts/check_markdown_links.py

lint:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings

fmt:
    cargo fmt

build:
    cargo build --locked

build-release:
    cargo build --release --locked

clean:
    cargo clean
