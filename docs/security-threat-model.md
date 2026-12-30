# Moonshine Security Threat Model

Moonshine is a Rust CLI light wallet for the DarkFi network. It manages shielded keys and local transaction state while syncing compact chain data from `darkfi-lightwalletd` (gRPC proto `4.0.0`).

## Assets

| Asset | Storage | Protection |
|-------|---------|------------|
| Wallet mnemonic / `derivation_seed` | `wallet_meta` in SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping |
| Spend secret keys (`addresses.secret_key`, `notes.owner_secret`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping + `zeroize` in memory |
| Mint, deploy & DAO secrets (`token_mints`, `deploy_auths`, `dao_records.params_toml`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping |
| UnifOMR v4 session handles & overflow markers (`unifomr_v4_session:*`, `unifomr_v4_overflow:*`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping; zeroized in memory; never logged |
| Imported/cached clue keys (`clue_keys`) | SQLCipher DB | SQLCipher full-DB encryption; ownership proof verified against network and `key_version` |
| Payment notices (`payment_notices`, `sent_notices`) | SQLCipher DB | SQLCipher + `MSK2` AEAD wrapping; zero targeted RPCs |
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
- **Fail-closed schema (`user_version = 2`) and wrap-key guards:** Every database created by Moonshine is stamped with `SCHEMA_VERSION = 2` (`PRAGMA user_version = 2`). Upgrading a v1 database to v2 validates the `wrap_key`/`pass_salt` before any DDL/DML, atomically purges legacy OMR v3 state (`detection_keys`, `omr_pool_handle:*`, `clue_reg_v3:*`), and creates `clue_keys`, `payment_notices`, and `sent_notices`. Opening a database with an unsupported `user_version` or sensitive rows (`addresses`, `notes`, `token_mints`, `dao_records`, `deploy_auths`, `payment_notices`, `sent_notices`, `derivation_seed`, `unifomr_v4_session:*`, `unifomr_v4_overflow:*`, `omr_pool_handle:*`) without an unwrappable `wrap_key` fails closed instead of minting a new key and hiding funds as a zero balance.

### Transport & Network Privacy (`src/client.rs`, `src/tor.rs`)

- **Embedded Arti 0.49 Tor routing (`use_tor = true` by default):** Remote lightwalletd connections dial through an in-process `arti-client` 0.49 client with `.onion` enabled and `0700` persistent state/cache dirs. Each dial uses `TorClient::isolated_client()`, separating exit circuits across sync, `GetClueDirectorySnapshot`, sub-address clue registrations (shuffled with 150–600 ms random delays), and `SendTransaction`. Arti bootstraps prior to tonic's connect timeout (90 s Tor dial budget) and fails closed — never downgrading to direct TCP.
- **Loopback enforcement:** Direct cleartext connections are allowed only for exact RFC 3986 loopback hosts (`127.0.0.1`, `localhost`, `[::1]`, rejecting userinfo/query/subdomain tricks).
- **Fail-closed TLS pinning with post-quantum KEX:** Remote endpoints require `https://` and an explicit 64-hex-char leaf certificate SHA-256 pin (`PinnedVerifier`). Handshakes use `blackhawk-pq`'s `rustls` provider offering `X25519MLKEM768` first with `X25519` fallback.
- **Error redaction:** User-facing sync and broadcast errors pass through `sync::redact_sync_error`, stripping URLs, `.onion` hostnames, IPv4/IPv6 addresses, and `host:port` tokens.

### Sync Integrity, Reorg Handling & UnifOMR v4 (`src/sync/`, `src/send.rs`, `src/clue_keys.rs`, `src/chat_interop.rs`)

- **Default trial-decrypt sync:** Requests `GetCompactOutputBodies` (`omit_omr_clues = true`), `GetNoteCommitments`, and `GetNullifiers` exclusively over power-of-2 bucket-padded windows (`require_padded_range`, minimum 1024 blocks) with jittered polling. Notes are opened via `blackhawk-scan` and verified against on-chain 32-byte `output.coin` commitments.
- **Opt-in UnifOMR v4 (`--unifomr-v4`, `unifomr-v4`, scheme `0x06`, proto `4.0.0`):**
  - Uses shared `blackhawk-unifomr` window planning over closed range counts (`GetOmrRangeCounts`, capped at 512 ranges per cycle) and lazily registers reusable session keys (`RegisterOmrSession`, ~31.1 MiB/day; quiet chains cost more total traffic than trial decryption) only when a `Retrieval::Unifomr` window exists.
  - Round 1 (`GetOmrDigest`) validates `slot_heights` and binds `window_end_hash`. Round 2 (`FetchCompactPir`) always issues one fixed-shape query even on zero matches or overflow (20-match cap per window).
  - Overflow records `unifomr_v4_overflow:*` (including block 0, checking `apply_end` with `checked_sub(1)`) and halts subsequent v4 syncs visibly before any RPC until the user runs `sync --force-trial` or changes servers.
  - Retrieved outputs must match committed coins in `GetNoteCommitments` (`check_outputs_are_committed`), and v4 never falls back to `GetCompactOutputBodies` or unpadded `GetBlock` on error or overflow.
  - Directory lookups download the full snapshot (`GetClueDirectorySnapshot`, temporary 512-entry cap), validate ownership proofs bound to network and `key_version`, cache per network, and fail closed on unknown `mode` or corrupted snapshots for uncached recipients.
  - Token/DAO sends use uniform v4 clue placement (`build_v4_ops_clues`: empty primary `omr_clue`, `omr_clue_output_index = 0`, directory lookup before own-output check, all outputs in ascending `extra_omr_clues`, random nobody-clue fallback). Regular sends bind `blake3(omr_clue)` inside `omr_metadata_enc`.
  - Offline chat frames (`blackhawk-chat-frames` `0.1.0`): `NHCLUE1:` frames exchange clue keys offline with zero directory RPCs, disclosing the link between the sender's chat identity and that payment address. `NHPAY1:` payment notices are unverified sender claims imported offline with zero targeted RPCs; `Verified(height)` is derived strictly from local `notes` confirmed via the commitment stream (with `MaybeMissed` / `Pending` / `Expired` states).
- **Reorg detection & Merkle integrity:** Reorg checks verify tip and anchor continuity using `GetTreeState` or cached padded `GetBlockRange` (never unpadded `GetBlock`), failing closed when no hashes can be compared. Output bodies reject non-32-byte hashes, hash/prev_hash conflicts, and duplicate `(height, tx_hash, coin)` tuples. Commitments enforce monotonic heights (`nc.height >= prev`), reject malformed and duplicate commitments, and use checked `u32::try_from` leaf positions. `merkle_from_genesis = true` is saved only after the root matched `GetTreeState` at a checkpoint, a 1024-block snapshot, or the tip; every sync that reaches the tip compares the root again, and a mismatch resets the tree. If the server serves neither height, the tree is saved without the flag. Leaf positions are saved in the same transaction as the tree.

## Non-Goals & Residual Risks

- **Payments are not post-quantum:** Only the TLS handshake to lightwalletd offers `X25519MLKEM768`. DarkFi on-chain notes, spend proofs, clue ownership proofs, and transaction signatures are not post-quantum.
- **Compromised host:** Root malware, keyloggers, memory dumpers, or local observers able to read process memory or `MOONSHINE_WALLET_PASS` from the user's environment are out of scope.
- **Light-client consensus trust:** Moonshine does not verify PoW headers or full block validity; a colluding or dishonest `darkfi-lightwalletd` can withhold transactions or present a consistent false chain until the user switches servers.
- **Global passive network adversaries:** Tor resists local eavesdroppers and hides client IP from the lightwalletd operator, but does not defeat an adversary capable of end-to-end traffic correlation across Tor guards and exits.
- **Explicit user overrides:** Disabling Tor (`use_tor = false`) or pointing at an unauthenticated local node removes the corresponding transport guarantees by user choice.

## Vulnerability Disclosure

Nighthawk Apps does **not** operate a bug bounty program. To report a security issue privately to Nighthawk maintainers, follow [`SECURITY.md`](../SECURITY.md).
