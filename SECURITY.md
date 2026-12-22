# Security Policy

## No Bug Bounty Program

Nighthawk Apps does **not** operate a bug bounty program and does not offer financial rewards or bounties for vulnerability reports. All reports are handled on a coordinated, responsible-disclosure basis directly with Nighthawk maintainers.

## Reporting a Vulnerability

**Do not open public GitHub issues, pull requests, or discussions for undisclosed security vulnerabilities.**

Report suspected vulnerabilities privately to Nighthawk only, by encrypted email:

- `nighthawkwallet@protonmail.com`
- PGP fingerprint: `8c07e1261c5d9330287f4ec35aff0fd018b01972`

[GitHub Private Vulnerability Reporting](https://github.com/nighthawk-apps/moonshine/security/advisories/new) is a second channel once it is enabled on this repository. Until then that link does not work, so use email.

Please include:

- Affected version, commit SHA, or branch (`master`)
- Clear reproduction steps or a minimal proof of concept
- Affected surface (wallet DB / `MSK2` wrapping, Tor/TLS transport, sync/reorg, UnifOMR/PIR, transaction construction)
- Impact assessment and any suggested mitigation

## Supported Versions

Security fixes are maintained on the current release series (`3.3.x` / `master`). Older releases are unsupported.

## Scope

In scope:

- Moonshine CLI wallet binary and local storage (`SQLCipher`, `MSK2` secret wrapping, `user_version` fail-closed guards)
- Transport security (embedded Arti Tor routing, isolated circuits, leaf SHA-256 TLS pinning, `X25519MLKEM768` handshake, clearnet refusal)
- Sync integrity and privacy (padded range enforcement, reorg detection, checkpoint authentication, Merkle rebuild verification, UnifOMR v3 strict mode and fixed-shape Batch PIR)
- Transaction building, clue attachment, and broadcast verification

For architecture details, trust boundaries, and explicit non-goals, see [`docs/security-threat-model.md`](docs/security-threat-model.md).

## Disclosure Process

1. Nighthawk maintainers acknowledge private reports and triage severity.
2. We investigate, develop a fix with targeted regression tests, and coordinate across lockstep repositories (`blackhawk`, `darkfi-lightwalletd`, Nighthawk clients) when protocol or cryptographic boundaries are affected.
3. Please keep findings confidential until a patched release is published and users have had reasonable time to upgrade.
