# Moonshine Wallet CLI

Lightweight, privacy-preserving CLI light wallet for the **DarkFi** network — transfers, custom tokens, DAO governance, and WASM contract deployment over `darkfi-lightwalletd`.

**3.4.1** · `darkfi-lightwalletd` `0.3.27` (proto `3.0.0`) · [`blackhawk-unifomr`](https://github.com/nighthawk-apps/blackhawk) `0.4.13` · `blackhawk-scan` `0.4.13` · `blackhawk-pq` `0.1.1` · DarkFi pin `5d4ee050f` (Arti 0.49) · Aligns with Nighthawk Android `3.4.01`, iOS `3.4.01`, and Desktop `3.4.1`. Default server: `https://testnet.lightwalletd.com`.

**Current status (2026-12-29):** GitHub release [`v3.4.1`](https://github.com/nighthawk-apps/moonshine/releases/tag/v3.4.1) is the current CLI. Use it with lightwalletd `0.3.27`. DarkFi is still testnet.

## Highlights

- **Shielded-only DarkFi transactions:** Transfers, custom token mint/freeze/send, DAOs from creation to proposal, vote and execution, and WASM contract deploys, all inside Halo2 ZK proofs.
- **Tor on by default:** Routes remote gRPC traffic through embedded Arti (`use_tor = true`) with fail-closed leaf TLS pinning and refusal of remote cleartext HTTP. The lightwalletd TLS handshake offers post-quantum `X25519MLKEM768` first ([`blackhawk-pq`](https://github.com/nighthawk-apps/blackhawk)).
- **Trial decryption default:** Padded compact-block sync (`omit_omr_clues = true`) finds payments from `drk`, Nighthawk, and Moonshine automatically. Notes are opened with `blackhawk-scan` from [`blackhawk`](https://github.com/nighthawk-apps/blackhawk#faster-trial-decryption), which includes Zakura's [`zakura-pasta-curves`](https://crates.io/crates/zakura-pasta-curves) curve library for batched trial decryption, with a self-checked fallback to upstream `pasta_curves`. Experimental **UnifOMR v3** is opt-in (`--unifomr`).
- **Hardened pruned wallet:** SQLCipher DB keyed by `MOONSHINE_WALLET_PASS`, spend secrets additionally wrapped with `XChaCha20-Poly1305` under an Argon2id key and zeroized in memory, and mempool-verified broadcasts (`GetTransaction`).

## Prerequisites & build

Requires **Rust 1.97+** (edition 2024), **`protoc`** (`brew install protobuf` / `apt install protobuf-compiler`), and sibling directories `../darkfi-nighthawk-testnet` (pin `5d4ee050f`), `../darkfi-lightwalletd`, and `../blackhawk`.

```bash
cargo build --release
# Binary: ./target/release/moonshine

cargo test --locked --all-targets
cargo clippy --locked --all-targets --no-deps -- -D warnings
cargo deny check advisories sources
python3 scripts/check-docs.py
```

## Quick start

Default testnet config (`~/.config/moonshine/config.toml`) targets `https://testnet.lightwalletd.com` over Tor with pinned leaf SHA-256 `929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2`:

```bash
export MOONSHINE_WALLET_PASS='your-strong-passphrase'

moonshine wallet create main
moonshine address default
moonshine sync
moonshine balance
moonshine tx list
moonshine tx send --to <address> --amount 1.5 --token DRK
moonshine wallet delete --yes   # prompts for the wallet name without --yes

# Local lightwalletd override (Tor auto-skipped on loopback):
moonshine --server http://127.0.0.1:9067 sync
```

## Documentation

- [Extended README](docs/readme-extended.md) — workspace setup, remote TLS pinning, full CLI command tree, sync/OMR/encryption matrices, and known issues
- [Create a token & deploy a DAO](docs/deploy-a-dao.md)
- [Threat model](docs/security-threat-model.md) · [DarkFi pin](docs/darkfi-pin.md) · [Contributing](CONTRIBUTING.md) · [Reporting a vulnerability](SECURITY.md)
- [UnifOMR: parameters, limits and guarantees](https://github.com/nighthawk-apps/darkfi-lightwalletd/blob/main/docs/unifomr_mvp_limits.md), in the lightwalletd repository

## Related projects

[`blackhawk`](https://github.com/nighthawk-apps/blackhawk) · [`darkfi-lightwalletd`](https://github.com/nighthawk-apps/darkfi-lightwalletd) · [`nighthawk-desktop`](https://github.com/nighthawk-apps/nighthawk-desktop) · [`nighthawk-android-wallet`](https://github.com/nighthawk-apps/nighthawk-android-wallet) · [`nighthawk-ios-wallet`](https://github.com/nighthawk-apps/nighthawk-ios-wallet)

## License

**AGPL-3.0-only** (see source headers).
