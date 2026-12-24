# Contributing

Start with the [README](README.md) and follow the [Code of Conduct](CODE_OF_CONDUCT.md).
For a security concern, use the [private reporting instructions](SECURITY.md).

## Scope

P2P CLI is a direct, authenticated two-party Linux terminal messenger with zero
third-party runtime dependencies. Changes that introduce relays, hosted
signaling, public STUN/TURN, IP lookup APIs, or accounts are out of scope.

## Propose a change

Search existing issues first. For a bug, include a minimal reproduction,
the version or commit you tested, and `--diagnose` or sanitized `--log` output.
For a feature, describe who needs it and give an example of success. Discuss
wire-protocol or public CLI changes before implementing them.

## Submit a pull request

1. Create a branch from the default branch in your checkout or fork.
2. Keep one problem per PR. Update docs when behavior changes and add a
   regression test when fixing a bug.
3. Run `just check-all` on Linux. For documentation changes, verify that all
   changed links resolve.
4. Link the issue, describe the result, and list the commands you ran.
   Identify any checks you skipped and explain why.

Remove private keys, invitations, and personal data from logs and screenshots.
Review all generated changes before submitting them. You are responsible for
the complete diff.
