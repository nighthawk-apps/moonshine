# DarkFi revision pin (Moonshine)

Moonshine path-depends on sibling `../darkfi-nighthawk-testnet` (directory name is
literal) and `../darkfi-lightwalletd` (which path-depends on `../blackhawk/crates/blackhawk-unifomr` when `unifomr` is enabled). A checkout named `darkfi` on master will not
resolve. Reuse the Android pin:

```bash
ln -sfn nighthawk-android-wallet/third_party/darkfi darkfi-nighthawk-testnet
```

Do not build against [git.dark.fi/darkrenaissance/darkfi](https://git.dark.fi/darkrenaissance/darkfi) master directly: it is still on Arti 0.42 and lacks the Nighthawk patches below. CI checks this pin out from `nighthawk24/darkfi` (`nighthawk-testnet`). That branch is git.dark.fi master `fd66f5c96` plus the Nighthawk commits: Arti 0.49, blake3 1.8.3 for Nym, the mirror URLs below, mobile and iOS build fixes, the drk, event-graph and SOCKS5 changes the clients call, and GLV for `sapling_ka_agree` (proposed upstream). An earlier batched Sapling key agreement patch was added and then reverted there; `blackhawk-scan` batches trial decryption instead. The pin includes tx-local fees: a fee call spends a change output in the same transaction when that output covers the fee.

Cargo git deps inside the pin (mirrors at the revisions upstream locks; F-Droid matches these URLs):

| Crate | Fetch |
|-------|--------|
| `kvdb-overlay` `accd2689f42e17d8db05294fbe9c3dac1ef307f4` | `https://gitlab.com/nighthawk24/kvdb-overlay` |
| RandomX `0e31d5a` | `https://codeberg.org/darkrenaissance/RandomX` |
| `rust-url` branch `v258` | `https://github.com/darkrenaissance/rust-url` |

Current pin: `4567ceb9b858e7d80847a20154c71b76038806ea` (`nighthawk-testnet`, "deps: serde 1.0.230 (1.0.229 is yanked)"). It moves only DarkFi's own `Cargo.lock` off the yanked `serde` 1.0.229; builds that path-depend on DarkFi use their own lockfile, so their code is the same as at `679d20f54`. `679d20f54` is the earlier pin `8d2a24c48` (Arti 0.49) with upstream git.dark.fi `master` `0cd5c5d66` merged in, plus `zstd-safe` 7.4.2: Arti 0.49 needs `zstd-sys` 2.2, which `zstd-safe` 7.2.4 (turso via `drk`) does not build against. Moonshine passes the recipient memo into the transfer builder, so plain git.dark.fi master fails with `E0061` (13 arguments, 14 supplied). The crates path-depend on `../darkfi-nighthawk-testnet`, so this is the checkout those builds use, not a git `rev`. CI pins the same commit (`DARKFI_PIN` in `.github/workflows/ci.yml`).

## Wallet crypto note

| Client | Wallet DB |
|--------|-----------|
| Moonshine | Own SQLCipher pruned SQLite (`rusqlite` + `PRAGMA key`) |
| Android / iOS / desktop UniFFI | Upstream `bin/drk` turso + experimental aegis256 |

Moonshine does **not** vendor or overlay `bin/drk`.
