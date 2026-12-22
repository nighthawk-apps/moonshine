# DarkFi revision pin (Moonshine)

Moonshine path-depends on sibling `../darkfi-nighthawk-testnet` (directory name is
literal) and `../darkfi-lightwalletd` (which path-depends on `../blackhawk/crates/blackhawk-unifomr` when `unifomr` is enabled). A checkout named `darkfi` on master will not
resolve. Reuse the Android pin:

```bash
ln -sfn nighthawk-android-wallet/third_party/darkfi darkfi-nighthawk-testnet
```

Do not build against [git.dark.fi/darkrenaissance/darkfi](https://git.dark.fi/darkrenaissance/darkfi) master directly: it lacks the Nighthawk patches below. CI checks this pin out from `nighthawk24/darkfi` (`nighthawk-testnet`). That branch is git.dark.fi master `28d5dfe67` plus the Nighthawk commits: blake3 1.8.3 for Nym, the mirror URLs below, mobile and iOS build fixes, and the drk, event-graph and SOCKS5 changes the clients call. Arti comes from upstream, which pins a git revision after 0.49.0; `Cargo.toml` uses the same one. `sapling_ka_agree` is upstream's again; `blackhawk-scan` batches trial decryption instead. The pin includes tx-local fees: a fee call spends a change output in the same transaction when that output covers the fee.

Cargo git deps inside the pin (mirrors at the revisions upstream locks; F-Droid matches these URLs):

| Crate | Fetch |
|-------|--------|
| `kvdb-overlay` `accd2689f42e17d8db05294fbe9c3dac1ef307f4` | `https://gitlab.com/nighthawk24/kvdb-overlay` |
| RandomX `0e31d5a` | `https://codeberg.org/darkrenaissance/RandomX` |
| `rust-url` branch `v258` | `https://github.com/darkrenaissance/rust-url` |

Current pin: `5d4ee050f62d6f4c36c4e0c87b09f7371fe04abd` (`nighthawk-testnet`). It is the earlier pin `4567ceb9b` with git.dark.fi `master` `28d5dfe67` merged in and the GLV change to `sapling_ka_agree` removed. Upstream now carries Arti 0.49 itself, so the fork no longer has its own Arti and zstd commits. `drk` moves from turso 0.7.2 to 0.8.4. Moonshine passes the recipient memo into the transfer builder, so plain git.dark.fi master fails with `E0061` (13 arguments, 14 supplied). The crates path-depend on `../darkfi-nighthawk-testnet`, so this is the checkout those builds use, not a git `rev`. CI pins the same commit (`DARKFI_PIN` in `.github/workflows/ci.yml`).

## Wallet crypto note

| Client | Wallet DB |
|--------|-----------|
| Moonshine | Own SQLCipher pruned SQLite (`rusqlite` + `PRAGMA key`) |
| Android / iOS / desktop UniFFI | Upstream `bin/drk` turso + experimental aegis256 |

Moonshine does **not** vendor or overlay `bin/drk`.
