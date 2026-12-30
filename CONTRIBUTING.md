# Contributing to Moonshine

Thank you for helping improve Moonshine, the DarkFi light wallet CLI maintained by Nighthawk Apps.

## Local Workspace Layout

Moonshine links sibling path dependencies from the parent directory. Clone them side by side so `Cargo.toml` resolves locally:

```text
<workspace>/
├── darkfi-nighthawk-testnet/   # nighthawk24/darkfi pinned to DARKFI_PIN (see docs/darkfi-pin.md)
├── darkfi-lightwalletd/        # nighthawk-apps/darkfi-lightwalletd (LIGHTWALLETD_PIN)
├── blackhawk/                  # nighthawk-apps/blackhawk (BLACKHAWK_PIN)
└── moonshine/                  # this repository (branch: master)
```

Exact CI commit pins live in `.github/workflows/ci.yml` (`DARKFI_PIN`, `LIGHTWALLETD_PIN`, `BLACKHAWK_PIN`).

### Prerequisites

- **Rust 1.97+** (edition 2024) with `rustfmt` and `clippy`
- **`protoc`** (`brew install protobuf` on macOS, `apt install protobuf-compiler` on Debian/Ubuntu)
- **`cargo-deny`** (`cargo install cargo-deny`) for local advisory and source audits

## Required Checks Before Opening a PR

Run the full CI gate locally (one Cargo job at a time against `~/.cargo`):

```bash
cargo fmt --check
cargo clippy --locked --all-targets --no-deps -- -D warnings
cargo test --locked --all-targets
cargo deny check advisories sources
python3 scripts/check-docs.py
```

Do not weaken `[lints.rust] warnings = "deny"`, clippy limits, or `deny.toml` ignores to silence failures.

## Security & Privacy Invariants

Every change must preserve Moonshine's core invariants:

- **No secrets in logs or errors:** never log mnemonics, `MOONSHINE_WALLET_PASS`, spend keys, wrap keys, detection keys, or UnifOMR v4 session handles. Redact URLs, `.onion` addresses, IPs, and `host:port` with `sync::redact_sync_error`.
- **No silent clearnet or Tor downgrade:** remote non-loopback endpoints require `https://` + a leaf SHA-256 `tls_pin_sha256`. When `use_tor = true`, Tor bootstrap or dial failures must fail closed — never fall back to direct TCP.
- **Fail-closed storage and parsing:** never mint a fresh `wrap_key` over existing rows, never ignore `user_version` mismatches, and bound untrusted gRPC/PIR/directory sizes before allocation.
- **UnifOMR v4 privacy:** UnifOMR v4 mode must not fall back to `GetCompactOutputBodies` or unpadded `GetBlock`. Range queries on the wire must pass `require_padded_range`.
- **Lockstep protocol changes:** if `proto/lightwallet.proto` changes, coordinate lockstep updates across `darkfi-lightwalletd` and `blackhawk` before merging.

## Pull Request Expectations

- Target the `master` branch with focused, reviewable commits.
- Include targeted regression tests that fail on the unfixed behavior and exercise the real parsing/validation boundary.
- Do not open public issues or pull requests for undisclosed security vulnerabilities — report them privately as described in [`SECURITY.md`](SECURITY.md).
