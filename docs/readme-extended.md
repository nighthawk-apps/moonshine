# Moonshine Wallet CLI — Extended Documentation

Workspace layout, configuration, command tree, feature matrices, sync and known issues behind [`README.md`](../README.md).

## Privacy architecture

- **Shielded-only ZK base layer (DarkFi Halo2):** Every transfer, custom token mint/send, and DAO governance action is shielded inside Halo2 zero-knowledge proofs against the global Merkle tree. Unlike Zcash, there are no transparent `t-addr` pools, no multi-pool value splits, and no TEX-style forced deshielding; unlike Monero (pre-FCMP++), anonymity sets are not limited to finite decoy ring signatures; unlike Namada/Penumbra/Pirate Chain, full-stack privacy spans CLI, mobile, desktop, and integrated P2P chat.
- **Network privacy:** Defaults to embedded Arti 0.49 **Tor** with fail-closed leaf TLS pinning (`PinnedVerifier`) and refusal of non-loopback cleartext HTTP. The TLS handshake to lightwalletd offers the post-quantum hybrid `X25519MLKEM768` first (via `blackhawk-pq`, pure Rust on `*ring*`) and falls back to X25519.
- **Private light-client sync:** Padded trial decryption runs by default over Tor. Opt-in **UnifOMR v4** (`--unifomr-v4`, `unifomr-v4`, scheme `0x06`, proto `4.0.0`, Param2, ePrint 2026/910) is designed for **busy chains**. It uses server-published range counts, shared `blackhawk-unifomr` window planning, a full-snapshot clue-key directory (temporary 512-entry cap), and fixed-shape compact PIR: one Round-2 request of the same size whether or not anything matched. Reusable session keys cost ~31.1 MiB/day (on quiet chains UnifOMR v4 costs more total traffic than padded trial decryption). Each window has a 20-match cap; overflow halts visibly until `moonshine sync --force-trial` recovers that range. UnifOMR v4 session handles and overflow markers are `MSK2`-wrapped in the wallet DB (`SCHEMA_VERSION = 2`).
- **Offline chat frames (`blackhawk-chat-frames` `0.1.0`):** `clue-key` and `notice` export/import `NHCLUE1:` (2,702 B, 9 frames) and `NHPAY1:` (142 B, 1 frame) offline with zero RPCs. Note that sharing `NHCLUE1:` links the sender's chat identity to that payment address, and DarkFi payments are **not** post-quantum (only the lightwalletd TLS handshake offers `X25519MLKEM768`).
- **Pruned SQLCipher wallet:** Unlike `darkfid` or upstream `drk`, Moonshine keeps a compact SQLCipher wallet with Argon2id passphrase stretching with a per-wallet salt, an OS-CSPRNG wrap key stored inside the encrypted DB, `XChaCha20-Poly1305` secret wrapping (`MSK2`), and zeroized in-memory secrets.

## Workspace layout & prerequisites

Clone path dependencies as **sibling directories** (names are literal in `Cargo.toml` / `build.rs`):

```text
parent/
  darkfi-nighthawk-testnet/   # pin 5d4ee050f (nighthawk24/darkfi nighthawk-testnet: git.dark.fi master + Nighthawk patches, Arti 0.49)
  darkfi-lightwalletd/        # gRPC server + shared UnifOMR re-export
  blackhawk/                  # blackhawk-scan (Zakura batch trial decrypt), blackhawk-pq (PQ TLS), blackhawk-unifomr, blackhawk-chat-frames
  moonshine/                  # this repo
```

```bash
brew install protobuf   # or: sudo apt install protobuf-compiler

# Reuse blackhawk's pinned DarkFi submodule instead of a second clone:
ln -sfn blackhawk/third_party/darkfi darkfi-nighthawk-testnet

# Or pin via darkfi-lightwalletd:
(cd ../darkfi-lightwalletd && FORCE_DARKFI_PIN=1 ./scripts/fetch-darkfi.sh)
```

`Cargo.lock` is committed for reproducible builds.

## Configuration & TLS pinning

`~/.config/moonshine/config.toml` (created on first run):

```toml
server_url = "https://testnet.lightwalletd.com"
network = "testnet"
tls_pin_sha256 = "83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2"
use_tor = true
```

- `MOONSHINE_WALLET_PASS` is required to create or open a wallet. A wrong passphrase fails with "cannot unlock wallet database". It is never written to disk.
- `network` must match lightwalletd (`mainnet` / `testnet` / `localnet`). Localnet addresses use the mainnet `D…` prefix (same as `drk`).
- Remote cleartext (`http://` to non-loopback) is refused. Remote `https://` servers require `tls_pin_sha256` (64-hex SHA-256 of the leaf certificate DER). Loopback (`127.0.0.1` / `::1` / `localhost`) allows cleartext without a pin and auto-skips Tor. See [TLS certificate pinning](https://github.com/nighthawk-apps/darkfi-lightwalletd/blob/main/docs/TLS_PINNING.md).

## CLI command tree

```text
moonshine
├── wallet create [--birthday <H>] | import [--stdin] [--birthday <H>] | delete [--yes] | list | info
├── address list | new | default | receive | invoice | validate
├── clue-key export [--address <ADDR>] [--out <PATH>] | import [--file <PATH>] | list
├── notice export <TX_HASH> [--out <PATH>] | import [<FRAME>] [--file <PATH>] | list
├── balance
├── coins list
├── tx send --to <ADDR> --amount <VAL> [--token <TOK>] [--memo <TEXT>] [--fee <ATOMIC>] [--half-split] [--no-broadcast] [--spend-hook <HOOK>] [--user-data <DATA>] | list | show | broadcast | inspect [--verify]
├── sync [--force-trial] [--unifomr-v4] [--rebuild-merkle]
├── rescan
├── status
├── config [--server-url <URL>] [--network <NET>] [--use-tor <BOOL>] [--tls-pin <HEX>] [--unifomr-v4 <BOOL>]
├── doctor
├── prune
├── token generate-mint | import | list | mint | freeze
├── dao create | import | list | spend-hook | balance | calls | view | proposals | mint | propose | vote | exec
├── contract generate-deploy | list | events | deploy | lock
└── version   (also `moonshine --version`)
```

Token / DAO / contract quick commands (full walkthrough in [`docs/deploy-a-dao.md`](deploy-a-dao.md)):

```bash
moonshine token generate-mint --alias ANON
moonshine token mint ANON 100 "$(moonshine address list | awk '/★/{print $1; exit}')"
moonshine dao create GuideDAO 20 10 10 0.67 ANON
moonshine dao mint GuideDAO
moonshine dao spend-hook
moonshine dao balance GuideDAO
moonshine dao propose GuideDAO <RECIPIENT> 4 --token ANON
moonshine dao vote GuideDAO <PROPOSAL_BULLA> --yes
moonshine dao exec GuideDAO <PROPOSAL_BULLA>
moonshine contract generate-deploy
moonshine contract deploy <CONTRACT_ID> ./my_contract.wasm
```

## Feature matrix

### Sync, transfers & OMR

| Feature | Status | Notes |
|---|---|---|
| Trial decrypt (default) | ✅ | Padded compact outputs (`omit_omr_clues = true`), nullifiers, token mints, compact DAO calls |
| Token mint / freeze / send | ✅ | Money contract + native DRK fee; custom token transfers with spend-hooks & user-data |
| DAO create / mint / treasury | ✅ | Automatic DAO treasury trial decryption on sync |
| DAO propose / vote / execute | ✅ | Treasury transfer proposals, yes/no votes, normal and early execution |
| Contract deploy / lock | ✅ | Deployooor authority + WASM `deploy` / `lock` through lightwalletd |
| Multi-input send | ✅ | Spends fewest unhooked coins covering amount + fee, shuffles outputs (max 8 inputs) |
| Mempool-verified broadcast | ✅ | Reports **Broadcasted** only after `GetTransaction` confirms mempool inclusion |
| Payment memo on wire | ✅ | `--memo` (≤255 UTF-8 bytes) in `MoneyNote::memo`; encrypted `omr_metadata_enc` when UnifOMR v4 active (binds clue hash) |
| Checkpoint start | ✅ | A new or restored wallet starts from the Money tree at its birthday (`GetCheckpointSnapshot`) and compares the root with the server |
| Proto version lockstep | ✅ | Proto `4.0.0`; major-version mismatch fails closed |
| Tip regression rewind | ✅ | Rewinds sync cursor and reports exact SQLite deleted rowcounts |
| `chain_name` network guard | ✅ | Refuses servers whose `chain_name` disagrees with config `network` |
| UnifOMR v4 (`--unifomr-v4`) | optional | Off by default; `unifomr-v4` (`0x06`), busy chains only (~31.1 MiB/day session keys; quiet chains cost more total traffic), 20-match cap, observable overflow halt (`--force-trial`), fixed-shape `FetchCompactPir`; requires `--features unifomr` server |
| Clue-key directory | ✅ | Full-snapshot download (`GetClueDirectorySnapshot`, 512-entry temporary limit) with payment-key ownership proof verification; fails closed on unknown mode/corrupted snapshot for uncached recipients; offline `NHCLUE1:` import avoids directory RPCs |
| Payment notices (`notice`) | ✅ | Offline `NHPAY1:` frames matched against the note-commitment stream (zero targeted RPCs); verified status derived from `notes` |
| OMR error fail-closed | ✅ | Never silently advances tip or falls back to `GetCompactOutputBodies` on v4 error or overflow |

### Encryption & failsafes

| Feature | Status | Notes |
|---|---|---|
| SQLCipher DB | ✅ | `PRAGMA key` from `MOONSHINE_WALLET_PASS` + WAL + `secure_delete` |
| Secret wrap | ✅ | `MSK2` (XChaCha20-Poly1305); wrap key stored inside the encrypted DB under an Argon2id key; reads fail closed |
| Post-quantum TLS | ✅ | `X25519MLKEM768` offered to lightwalletd via `blackhawk-pq`; X25519 fallback |
| Batched trial decrypt | ✅ | `blackhawk-scan` with Zakura batch-affine scalar multiplication; `moonshine version` shows the active backend |
| 22-word DarkFi mnemonic | ✅ | Identical derivation to Nighthawk Android, iOS, and Desktop |
| Log / error redaction | ✅ | Endpoints stripped from sync errors |
| Capabilities probe | ✅ | Fails closed when server advertises OMR disabled or non-`unifomr-v4` |

## Known issues

1. **Change is spendable after the next sync.** Change from a prior send appears once the confirming block is scanned by default trial decrypt.
2. **UnifOMR v4 can miss clue-less funds and halts on >20 matches/window.** `--unifomr-v4` only detects transfers whose clue was registered on the same lightwalletd and uses ~31.1 MiB/day in reusable session keys (more total traffic on quiet chains). Exceeding 20 matches in a window records an overflow height and halts until `sync --force-trial` recovers it.
3. **Temporary 512-entry clue-key directory.** `RegisterCluePublicKey` returns `DirectoryFull` once 512 addresses fill the directory; exchange keys offline via `moonshine clue-key export` / `import`.
4. **Payments are not post-quantum.** Only the TLS handshake to lightwalletd offers `X25519MLKEM768`; DarkFi on-chain payments, clue ownership proofs, and Halo2 commitments remain classical.
5. **git.dark.fi does not publish pin `5d4ee050f`.** Use `nighthawk24/darkfi` `nighthawk-testnet` (or symlink blackhawk's `third_party/darkfi`). `kvdb-overlay`, RandomX, and `rust-url` are fetched from GitLab, Codeberg, and GitHub mirrors.
