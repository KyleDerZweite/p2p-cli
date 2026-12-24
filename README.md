<h1 align="center">P2P CLI</h1>

<p align="center">Direct, authenticated two-party Linux terminal messenger with zero third-party runtime services.</p>

<p align="center">
  <a href="docs/user/00_usage.md"><strong>Get started</strong></a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="https://discord.gg/hAU3UdtyWr">Discord</a>
</p>

**P2P CLI** is an open-source (MIT) Linux terminal chat client written in Rust
(`tokio`, `ratatui`, `snow` Noise XX, `ed25519-dalek`, `aes-gcm`, bundled
SQLite) for two people who want direct, authenticated messaging over one
persistent bidirectional TCP stream without relays, accounts, STUN/TURN, or
IP-lookup APIs. Only one peer needs a reachable TCP port.

## What you get

- **Authenticated Noise XX transport.** Both peers sign the completed Noise
  handshake transcript with Ed25519 before sending chat messages, and every
  application envelope is signed with replay and state checks.
- **Single persistent stream.** One bidirectional TCP connection carries the
  whole conversation; only the listener needs a reachable port on a LAN, direct
  IPv6, or router-forwarded IPv4.
- **Identity-pinned invitations.** Share a versioned `p2p-cli:v1:...` string
  containing candidate addresses and the listener's public key. Fallback tries
  addresses in order while keeping the expected identity pinned.
- **Explicit approval and local trust policies.** Choose `tofu` (default),
  `quick`, `secure`, or `max` (memory-only history and trust). Persistent
  history is encrypted at rest with AES-256-GCM.
- **Actionable network diagnostics.** Run `--diagnose` to inspect local
  addresses and test TCP reachability, or `--log FILE` for private, bounded
  network metadata logs without chat text or keys.

## Install

Download the x86-64 Linux binary and `SHA256SUMS` from
[v0.3](https://github.com/KyleDerZweite/p2p-cli/releases/tag/v0.3), or build
from source with Rust and a C compiler:

```sh
cargo install --path . --locked
```

Install `iproute2` for local address discovery. See
[usage and installation](docs/user/00_usage.md) for binary verification and
running without installing.

## Quickstart

The listener generates an invitation, shares it through a channel where the
other person can verify the sender, then starts chat with the same profile and
port:

```sh
p2p-cli --invite -p 8080
p2p-cli -p 8080
```

The other person connects using that invitation:

```sh
p2p-cli --connect 'p2p-cli:v1:...'
```

The listener presses `a` to accept and remember the identity, `o` to accept
once, or `d` to decline. Type a message and press Enter. `Ctrl+C` quits;
`/help` lists controls.

For internet connections, follow the
[Linux networking guide](docs/user/01_linux_networking.md). Generating an
invitation does not configure your router or prove reachability.

## Documentation

- [Usage and controls](docs/user/00_usage.md): installation, shortcuts, and delivery limits.
- [Linux networking](docs/user/01_linux_networking.md): diagnostics, logs, NAT, IPv6, and WireGuard.
- [Security policy](SECURITY.md): authentication, trust policies, storage, and threat model.
- [Architecture](docs/internals/01_architecture.md), [glossary](docs/internals/00_glossary.md), and [roadmap](docs/internals/02_roadmap.md).
- [Development](docs/operations/00_development.md) and [release](docs/operations/01_release.md) runbooks.
- [All docs](docs/README.md)

## Contributing

Run `just check-all` on Linux and follow the
[contribution guide](CONTRIBUTING.md). Report vulnerabilities
[privately](SECURITY.md) or join [Discord](https://discord.gg/hAU3UdtyWr) for
usage questions.

## License

[MIT](LICENSE).
