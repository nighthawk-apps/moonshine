# Moonshine Wallet CLI

Lightweight, privacy-preserving CLI light wallet for the **DarkFi** network — transfers, custom tokens, DAO governance, and WASM contract deployment over `darkfi-lightwalletd`.

**3.2.10** · `darkfi-lightwalletd` `0.3.21` (proto `2.2.0`) · [`blackhawk-unifomr`](https://github.com/nighthawk-apps/blackhawk) `0.4.4` · `blackhawk-scan` `0.4.5` · `blackhawk-pq` `0.1.0` · DarkFi pin `8d2a24c48` (Arti 0.49) · Aligns with Nighthawk Android `3.2.10`, iOS `3.2.10`, and Desktop `3.2.10`. Default server: `https://testnet.lightwalletd.com`.

## Highlights

- **Shielded-only DarkFi transactions:** Transfers, custom token mint/freeze/send, DAO creation/treasury/proposals, and Deployooor contract deploys inside Halo2 ZK proofs.
- **Tor on by default:** Routes remote gRPC traffic through embedded Arti (`use_tor = true`) with fail-closed leaf TLS pinning and refusal of remote cleartext HTTP. The lightwalletd TLS handshake offers post-quantum `X25519MLKEM768` first ([`blackhawk-pq`](https://github.com/nighthawk-apps/blackhawk)).
- **Trial decryption default:** Padded compact-block sync (`omit_omr_clues = true`) finds payments from `drk`, Nighthawk, and Moonshine automatically. Notes are opened with `blackhawk-scan` from [`blackhawk`](https://github.com/nighthawk-apps/blackhawk#faster-trial-decryption), which includes Zakura's [`zakura-pasta-curves`](https://crates.io/crates/zakura-pasta-curves) curve library for batched trial decryption, with a self-checked fallback to upstream `pasta_curves`. Experimental **UnifOMR v2 + streaming Batch PIR** is opt-in (`--unifomr`).
- **Hardened pruned wallet:** SQLCipher DB keyed by `MOONSHINE_WALLET_PASS`, spend secrets additionally wrapped with `XChaCha20-Poly1305` under an Argon2id key and zeroized in memory, and mempool-verified broadcasts (`GetTransaction`).

## Prerequisites & build

Requires **Rust 1.97+** (edition 2024), **`protoc`** (`brew install protobuf` / `apt install protobuf-compiler`), and sibling directories `../darkfi-nighthawk-testnet` (pin `8d2a24c48`), `../darkfi-lightwalletd`, and `../blackhawk`.

```bash
cargo build --release
# Binary: ./target/release/moonshine

cargo test
cargo clippy --all-targets --no-deps -- -D warnings
cargo deny check advisories sources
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
- [Instant sync checkpoints](docs/instant-sync-strategy.md) · [UnifOMR limits](docs/unifomr_mvp_limits.md) · [Verification checklist](docs/verification-checklist.md)

## Related projects

[`blackhawk`](../blackhawk) · [`darkfi-lightwalletd`](../darkfi-lightwalletd) · [`nighthawk-desktop`](../nighthawk-desktop) · [`nighthawk-android-wallet`](../nighthawk-android-wallet) · [`nighthawk-ios-wallet`](../nighthawk-ios-wallet)

## License

**AGPL-3.0-only** (see source headers).
