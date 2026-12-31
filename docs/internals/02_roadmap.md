# Roadmap and implementation status

P2P CLI stays a direct, authenticated, two-party terminal messenger. The current implementation covers the secure one-connection workflow. Planned work is limited to convenience and reachability that do not introduce relays or hosted services.

## Current implementation

- Noise XX transport with Ed25519 proofs bound to the handshake transcript, protocol domain, and sender role. Application envelopes are signed and checked for identity, conversation state, timestamp, and replay.
- One persistent bidirectional TCP stream per conversation, with bounded frames and queues, ping and timeout handling, orderly shutdown, and explicit reconnection.
- Versioned invitations containing the listener identity and ordered candidate addresses. Fallback preserves the pinned identity and rejects endpoints with a different key.
- Local interface discovery, `--diagnose`, and private bounded metadata logs. Address discovery uses local system tools and never calls a public IP lookup API.
- Encrypted persistent history, explicit incoming-connection approval, and `quick`, `tofu`, `secure`, and `max` policies.
- Loopback TCP, cryptographic, storage, terminal rendering, and Linux PTY smoke coverage.

The [architecture note](01_architecture.md) owns the durable module boundaries and compatibility decision. This page records what exists and what remains.

## Remaining work

1. **Real-network acceptance.** Loopback and PTY tests do not prove reachability across the internet. Record remote-server and local-machine results in [issue #1](https://github.com/KyleDerZweite/p2p-cli/issues/1).
2. **Patch release.** Wrapped diagnostics and row-based scrolling are fixed on `main`, while the published v0.3 binary and release notes still describe clipped long lines. Follow the [release runbook](../operations/01_release.md) for the next patch release.
3. **Optional LAN discovery.** Add opt-in mDNS only after explicit user action. It may advertise reachability metadata, but must not broadcast messages, silently accept identities, or replace invitation verification.
4. **Optional router mapping.** Add consent-based PCP or UPnP leases with bounded lifetime, renewal, cleanup, and malformed-response tests. Direct IPv6 and manual port forwarding remain the supported paths until that work lands.
5. **Dependency maintenance.** Keep grouped Dependabot updates verified with `just check-all`, and keep major dependency upgrades separate from protocol or repository-migration changes.

## Boundaries

No relays, hosted signaling, public STUN/TURN, IP-lookup APIs, accounts, or self-hosted relay modes are planned. Arbitrary network pairs can remain unreachable.

Compatibility ends at the old per-message transport because its routing and channel-authentication defects cannot be safely negotiated. Existing identity and storage keys remain readable. Older history indexed by random session identifiers is retained but is not automatically assigned to an identity without trustworthy migration evidence.

Run `just check-all` from the repository root before opening or updating a pull request. See [development](../operations/00_development.md) for prerequisites and the local verification gate.
