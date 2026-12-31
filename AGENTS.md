# P2P CLI

Direct, authenticated two-party Linux terminal messenger over one persistent
bidirectional TCP stream per conversation. Preserve zero third-party runtime
dependencies: never add relays, hosted signaling, public STUN/TURN, or IP
lookup APIs.

Ed25519 proofs must stay bound to the Noise XX handshake hash, protocol domain,
and sender role; validate signed envelopes before routing. Compatibility
intentionally stops at the old per-message transport. `just dev` runs local
address diagnostics offline. Run `just check-all` before opening a PR.

See [architecture](docs/internals/01_architecture.md) and
[development](docs/operations/00_development.md).
