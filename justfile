setup:
    cargo fetch --locked

dev:
    cargo run --locked -- --diagnose

check-changed: lint test

check-all: check-changed build smoke build-release

test:
    cargo test --locked

smoke: build
    python3 tests/linux_smoke.py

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
