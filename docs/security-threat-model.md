# Moonshine Security Threat Model

Moonshine is a Rust CLI light wallet for the DarkFi network. It manages shielded keys and local transaction state while syncing compact chain data from `darkfi-lightwalletd` (gRPC proto `3.0.0`).

## Assets

| Asset | Storage | Protection |
|-------|---------|------------|
| Wallet mnemonic / `derivation_seed` | `wallet_meta` in SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping |
| Spend secret keys (`addresses.secret_key`, `notes.owner_secret`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping + `zeroize` in memory |
| Mint, deploy & DAO secrets (`token_mints`, `deploy_auths`, `dao_records.params_toml`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping |
| UnifOMR detection keys & pool handles (`omr_pool_handle:*`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping; never logged |
| Sync cursors, block anchors, Money Merkle tree, note/tx history | SQLCipher DB | SQLCipher full-DB encryption (`secure_delete = ON`, WAL mode) |
| Wallet passphrase | `MOONSHINE_WALLET_PASS` env var | Never persisted to disk |

## Trust Boundaries

1. **Local filesystem & process memory:** Moonshine assumes an uncompromised local OS user account. Wallet directories are created mode `0700` and database/secret files mode `0600`.
2. **Network & Tor relays:** Traffic between the CLI and remote `darkfi-lightwalletd` crosses untrusted networks and Tor exit relays.
3. **`darkfi-lightwalletd` server (untrusted / honest-but-curious to actively malicious):** The server can observe network metadata if Tor is disabled, withhold or reorder blocks/commitments, serve forged directory entries, or return malformed gRPC streams. As a light client, Moonshine does not independently validate full PoW consensus like `darkfid`, so it relies on integrity checks, root/hash cross-checks, and fail-closed parsers against server misbehavior.

## Security Controls

### At-Rest Storage (`src/db/`, `src/secret_wrap.rs`)

- **Full-DB encryption:** `rusqlite` 0.42 (`bundled-sqlcipher-vendored-openssl`, SQLCipher 4.20 / SQLite 3.54.1) encrypts the database with `MOONSHINE_WALLET_PASS` and enables `PRAGMA secure_delete = ON`.
- **Defense-in-depth `MSK2` wrapping:** Sensitive columns and `wallet_meta` keys are individually wrapped with `XChaCha20-Poly1305` (`MSK2 || 24-byte random nonce || ciphertext+tag`, binding `MSK2` as AAD) under a random 32-byte `wrap_key`. The `wrap_key` itself is `MSK2`-wrapped under an Argon2id key (64 MiB, 3 iterations, 1 lane) derived from `MOONSHINE_WALLET_PASS` and a per-wallet 16-byte random `pass_salt`. Reads fail closed with no plaintext fallback.
- **Fail-closed schema (`user_version`) and wrap-key guards:** Every database created by Moonshine is stamped with `SCHEMA_VERSION` (`PRAGMA user_version = 1`). Opening a database with a mismatched `user_version` or sensitive rows (`addresses`, `notes`, `token_mints`, `dao_records`, `deploy_auths`, `derivation_seed`, `omr_pool_handle:*`) without an unwrappable `wrap_key` fails closed instead of minting a new key and hiding funds as a zero balance.

### Transport & Network Privacy (`src/client.rs`, `src/tor.rs`)

- **Embedded Arti 0.49 Tor routing (`use_tor = true` by default):** Remote lightwalletd connections dial through an in-process `arti-client` 0.49 client with `.onion` enabled and `0700` persistent state/cache dirs. Each dial uses `TorClient::isolated_client()`, separating exit circuits across sync, `GetClueKeyBucket`, sub-address clue registrations (shuffled with 150–600 ms random delays), and `SendTransaction`. Arti bootstraps prior to tonic's connect timeout (90 s Tor dial budget) and fails closed — never downgrading to direct TCP.
- **Loopback enforcement:** Direct cleartext connections are allowed only for exact RFC 3986 loopback hosts (`127.0.0.1`, `localhost`, `[::1]`, rejecting userinfo/query/subdomain tricks).
- **Fail-closed TLS pinning with post-quantum KEX:** Remote endpoints require `https://` and an explicit 64-hex-char leaf certificate SHA-256 pin (`PinnedVerifier`). Handshakes use `blackhawk-pq`'s `rustls` provider offering `X25519MLKEM768` first with `X25519` fallback.
- **Error redaction:** User-facing sync and broadcast errors pass through `sync::redact_sync_error`, stripping URLs, `.onion` hostnames, IPv4/IPv6 addresses, and `host:port` tokens.

### Sync Integrity, Reorg Handling & UnifOMR v3 Strict Mode (`src/sync/`, `src/send.rs`)

- **Default trial-decrypt sync:** Requests `GetCompactOutputBodies` (`omit_omr_clues = true`), `GetNoteCommitments`, and `GetNullifiers` exclusively over power-of-2 bucket-padded windows (`require_padded_range`, minimum 1024 blocks) with jittered polling. Notes are opened via `blackhawk-scan` and verified against on-chain 32-byte `output.coin` commitments.
- **Experimental UnifOMR v3 strict mode (`--unifomr`, proto `3.0.0`):**
  - Round 1 uses pooled detection keys (`RegisterDetectionKey` + `GetUnifOmrDigestFromPool`) and requires a 32-byte `window_end_hash` whenever messages exist in the window.
  - Round 2 issues fixed-shape Batch PIR (`FetchPirMessages`) carrying Round 1's `window_end_hash` as `expected_end_hash`, enforcing bounded stripe counts, limb order, ciphertext caps, `MAX_PIR_OUTPUT_INDEX`, and duplicate/conflicting-hash rejection.
  - Strict mode never falls back to `GetCompactOutputBodies` or unpadded `GetBlock`.
  - Directory lookups fetch buckets (`GetClueKeyBucket`) with hard bounds on entry count, key lengths, bucket membership, uniqueness, `ownership_proof` length (<= 4096 bytes), and Schnorr ownership verification (`verify_clue_pk_ownership`) bound to network and `key_version`.
  - Shuffled and `--half-split` sends attach fresh clue ciphertexts to every non-self recipient output and every self change/fee output, and report `clue_accepted == false` as an error on all broadcast paths, after saving local state. The server sets that flag from the primary clue, so a rejected extra clue (a second `--half-split` output, or change) goes unreported.
- **Reorg detection & Merkle integrity:** Reorg checks verify tip and anchor continuity using `GetTreeState` or cached padded `GetBlockRange` (never unpadded `GetBlock`), failing closed when no hashes can be compared. Output bodies reject non-32-byte hashes, hash/prev_hash conflicts, and duplicate `(height, tx_hash, coin)` tuples. Commitments enforce monotonic heights (`nc.height >= prev`), reject malformed and duplicate commitments, and use checked `u32::try_from` leaf positions. `merkle_from_genesis = true` is saved only after the root matched `GetTreeState` at a checkpoint, a 1024-block snapshot, or the tip; every sync that reaches the tip compares the root again, and a mismatch resets the tree. If the server serves neither height, the tree is saved without the flag. Leaf positions are saved in the same transaction as the tree.

## Non-Goals & Residual Risks

- **Compromised host:** Root malware, keyloggers, memory dumpers, or local observers able to read process memory or `MOONSHINE_WALLET_PASS` from the user's environment are out of scope.
- **Light-client consensus trust:** Moonshine does not verify PoW headers or full block validity; a colluding or dishonest `darkfi-lightwalletd` can withhold transactions or present a consistent false chain until the user switches servers.
- **Global passive network adversaries:** Tor resists local eavesdroppers and hides client IP from the lightwalletd operator, but does not defeat an adversary capable of end-to-end traffic correlation across Tor guards and exits.
- **Explicit user overrides:** Disabling Tor (`use_tor = false`) or pointing at an unauthenticated local node removes the corresponding transport guarantees by user choice.

## Vulnerability Disclosure

Nighthawk Apps does **not** operate a bug bounty program. To report a security issue privately to Nighthawk maintainers, follow [`SECURITY.md`](../SECURITY.md).
