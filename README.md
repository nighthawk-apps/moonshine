# Moonshine Wallet CLI

Lightweight, privacy-preserving CLI light wallet for the **DarkFi** network — transfers, custom tokens, DAO governance, and WASM contract deployment over `darkfi-lightwalletd`.

**3.5.2** · `darkfi-lightwalletd` `0.3.29` (proto `4.0.0`) · [`blackhawk-unifomr`](https://github.com/nighthawk-apps/blackhawk) `0.4.16` · `blackhawk-scan` `0.4.16` · `blackhawk-chat-frames` `0.1.0` · `blackhawk-pq` `0.1.1` · DarkFi pin `5d4ee050f` (Arti 0.49) · Aligns with Nighthawk Android `3.5.02`, iOS `3.5.02`, and Desktop `3.5.2`. Default server: `https://testnet.lightwalletd.com`.

**Current status (2027-01-02):** GitHub release [`v3.5.2`](https://github.com/nighthawk-apps/moonshine/releases/tag/v3.5.2) is the current CLI. Use it with lightwalletd `0.3.29`. DarkFi is still testnet.

**Security review (2026-12-29):** a local review checked git-history secrets, `cargo deny` advisories, and TLS pin / cleartext refusal. This is not an OWASP certification.

## Highlights

- **Shielded-only DarkFi transactions:** Transfers, custom token mint/freeze/send, DAOs from creation to proposal, vote and execution, and WASM contract deploys, all inside Halo2 ZK proofs.
- **Tor on by default:** Routes remote gRPC traffic through embedded Arti (`use_tor = true`) with fail-closed leaf TLS pinning and refusal of remote cleartext HTTP. The lightwalletd TLS handshake offers post-quantum `X25519MLKEM768` first ([`blackhawk-pq`](https://github.com/nighthawk-apps/blackhawk)).
- **Trial decryption default:** Padded compact-block sync (`omit_omr_clues = true`) finds payments from `drk`, Nighthawk, and Moonshine automatically. Notes are opened with `blackhawk-scan` from [`blackhawk`](https://github.com/nighthawk-apps/blackhawk#faster-trial-decryption), which includes Zakura's [`zakura-pasta-curves`](https://crates.io/crates/zakura-pasta-curves) curve library for batched trial decryption, with a self-checked fallback to upstream `pasta_curves`.
- **Opt-in UnifOMR v4 (`--unifomr-v4`):** Uses shared `blackhawk-unifomr` selection and wire encodings (`unifomr-v4`, scheme `0x06`, proto `4.0.0`) for **busy chains**. Session keys cost ~31.1 MiB/day (reused across windows; quiet chains cost more total traffic than trial decryption). Each window carries a 20-match cap and halts visibly on overflow (recover with `moonshine sync --force-trial`). The temporary clue-key directory holds up to 512 entries; offline `clue-key` and `notice` commands exchange `NHCLUE1:`/`NHPAY1:` frames without server RPCs. DarkFi payments are **not** post-quantum (only the lightwalletd TLS handshake offers `X25519MLKEM768`).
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

Default testnet config (`~/.config/moonshine/config.toml`) targets `https://testnet.lightwalletd.com` over Tor with pinned leaf SHA-256 `83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1` plus the backup pin `929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2` (the retired leaf, kept so a rollback still connects):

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
- [UnifOMR v4: parameters, limits and guarantees](https://github.com/nighthawk-apps/darkfi-lightwalletd/blob/main/docs/unifomr-v4.md), in the lightwalletd repository

## Related projects

[`blackhawk`](https://github.com/nighthawk-apps/blackhawk) · [`darkfi-lightwalletd`](https://github.com/nighthawk-apps/darkfi-lightwalletd) · [`nighthawk-desktop`](https://github.com/nighthawk-apps/nighthawk-desktop) · [`nighthawk-android-wallet`](https://github.com/nighthawk-apps/nighthawk-android-wallet) · [`nighthawk-ios-wallet`](https://github.com/nighthawk-apps/nighthawk-ios-wallet)

## License

**AGPL-3.0-only** (see source headers).
