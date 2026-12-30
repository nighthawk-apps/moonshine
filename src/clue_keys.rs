/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! UnifOMR v4 clue keys: directory lookup, offline-imported keys, daily
//! registration, anti-rollback pinning, and nobody-clues.
//!
//! All keys from either the server directory or offline `NHCLUE1:` import pass
//! through [`accept_clue_key`], which verifies the recipient's Schnorr
//! ownership proof and enforces monotonic `key_version` pinning.

use std::sync::{Arc, Mutex};

use blackhawk_unifomr::{
    CLUE_KEY_VERSION, DirectoryEntry, DirectoryMode, KeyUpdate, KeyUpdateError, RlwePublicKey,
    check_key_update, clue_keypair_for_address, deserialize_public_key, find_directory_entry,
    serialize_public_key, validate_directory_snapshot,
};
use darkfi_sdk::crypto::{PublicKey, SecretKey};
use zeroize::Zeroizing;

use crate::client::{ClueDirectory, LightwalletClient, OmrErrorKind, OmrRpcError};
use crate::db::WalletDb;
use crate::sync::{redact_sync_error, unix_now};
use crate::wallet::{self, Wallet};

/// Addresses published per wallet (default first). Matches the server's
/// default per-source daily registration cap.
pub(crate) const MAX_REGISTERED_ADDRESSES: usize = 16;

/// Server drops entries that are not refreshed for 7 days.
const REFRESH_SECS: u64 = 24 * 60 * 60;
/// Wait after a non-transient refusal (e.g. full directory).
const REFUSED_WAIT_SECS: u64 = 6 * 60 * 60;
/// Wait after a busy or unreachable server.
const BUSY_WAIT_SECS: u64 = 10 * 60;

/// Status of publishing this wallet's clue keys to the server directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClueKeyStatus {
    #[default]
    Unknown,
    Registered,
    /// Directory is at its temporary 512-entry limit. Keys can still be shared
    /// offline via `moonshine clue-key export/import`.
    DirectoryFull,
    Failed,
}

/// Where a remembered clue key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySource {
    Directory,
    Imported,
}

impl KeySource {
    fn as_db(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Imported => "imported",
        }
    }
}

fn merge_source(existing: Option<&str>, incoming: KeySource) -> &'static str {
    match (existing, incoming) {
        (Some("imported"), KeySource::Directory)
        | (Some("directory"), KeySource::Imported)
        | (Some("both"), _) => "both",
        (_, incoming) => incoming.as_db(),
    }
}

fn is_imported_source(raw: &str) -> bool {
    matches!(raw, "imported" | "both")
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ClueKeyError {
    #[error("the clue key is not signed by the recipient: {0}")]
    Unverified(String),
    #[error(transparent)]
    Update(#[from] KeyUpdateError),
    #[error("{0}")]
    Store(String),
}

/// Verify and persist a clue key from the directory or offline `NHCLUE1:` import.
///
/// An error leaves the previously remembered key untouched.
pub(crate) fn accept_clue_key(
    db: &WalletDb,
    network: u8,
    entry: &DirectoryEntry,
    source: KeySource,
) -> Result<KeyUpdate, ClueKeyError> {
    wallet::verify_clue_pk_ownership(
        network,
        entry.key_version,
        &entry.payment_pubkey,
        &entry.clue_public_key,
        &entry.ownership_proof,
    )
    .map_err(ClueKeyError::Unverified)?;
    deserialize_public_key(&entry.clue_public_key)
        .map_err(|e| ClueKeyError::Unverified(e.to_string()))?;

    let known = db
        .get_known_clue_key(network, &entry.payment_pubkey)
        .map_err(|e| ClueKeyError::Store(e.to_string()))?;
    let update = check_key_update(
        known
            .as_ref()
            .map(|(k, _)| (k.key_version, k.clue_public_key.as_slice())),
        entry.key_version,
        &entry.clue_public_key,
    )?;
    let next_source = merge_source(known.as_ref().map(|(_, s)| s.as_str()), source);
    let unchanged_source = known
        .as_ref()
        .is_some_and(|(_, current)| current == next_source);
    if update != KeyUpdate::Unchanged || !unchanged_source {
        db.upsert_known_clue_key(network, entry, next_source, unix_now())
            .map_err(|e| ClueKeyError::Store(e.to_string()))?;
    }
    Ok(update)
}

/// Process-wide directory cache, tagged by network byte. Content is public and
/// keyed by its content-hash `epoch_id`.
static DIRECTORY: Mutex<Option<(u8, Arc<ClueDirectory>)>> = Mutex::new(None);

#[cfg(test)]
pub(crate) fn clear_directory_cache() {
    *DIRECTORY.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Download and validate the full clue-key directory snapshot, reusing the
/// cached snapshot when `(network, epoch_id)` matches.
pub(crate) async fn read_directory(
    client: &mut LightwalletClient,
    network: u8,
) -> Result<Arc<ClueDirectory>, OmrRpcError> {
    let info = client.get_clue_directory_info().await?;
    let DirectoryMode::Snapshot = DirectoryMode::from_wire(info.mode)? else {
        return Err(OmrRpcError::new(
            OmrErrorKind::Failed,
            "unsupported clue-key directory mode",
        ));
    };
    let cached = DIRECTORY.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some((_, cached)) = cached
        .filter(|(cached_net, cached)| *cached_net == network && cached.epoch_id == info.epoch_id)
    {
        return Ok(cached);
    }
    let snapshot = client.get_clue_directory_snapshot().await?;
    validate_directory_snapshot(network, &snapshot.epoch_id, &snapshot.entries)?;
    let snapshot = Arc::new(snapshot);
    *DIRECTORY.lock().unwrap_or_else(|e| e.into_inner()) = Some((network, Arc::clone(&snapshot)));
    Ok(snapshot)
}

/// Resolve the clue public key to pay `recipient`.
///
/// - An imported key (`NHCLUE1:`) is returned immediately with zero server RPCs.
/// - For an uncached recipient, unknown directory modes or invalid snapshots
///   fail closed with `Err`, while transient `Unavailable` outages return `Ok(None)`.
/// - A remembered directory key survives directory outages, unknown modes, or
///   invalid/rollback entries.
pub(crate) async fn resolve_clue_key(
    db: Option<&WalletDb>,
    network: u8,
    recipient: &[u8; 32],
    client: &mut LightwalletClient,
) -> Result<Option<RlwePublicKey>, String> {
    let known = match db {
        Some(db) => match db.get_known_clue_key(network, recipient) {
            Ok(Some((entry, source))) if is_imported_source(&source) => {
                return deserialize_public_key(&entry.clue_public_key)
                    .map(Some)
                    .map_err(|e| e.to_string());
            }
            Ok(Some((entry, _))) => Some(entry),
            Ok(None) => None,
            Err(e) => return Err(format!("read known clue key: {e}")),
        },
        None => None,
    };

    let listed = match read_directory(client, network).await {
        Ok(directory) => find_directory_entry(&directory.entries, recipient).cloned(),
        Err(e) if known.is_none() && e.kind != OmrErrorKind::Unavailable => {
            return Err(format!("clue-key directory refused: {e}"));
        }
        Err(e) => {
            tracing::warn!(
                "clue-key directory not read: {}",
                redact_sync_error(&e.message)
            );
            None
        }
    };

    let entry = match listed {
        None => known,
        Some(listed) => {
            let accepted = match db {
                Some(db) => accept_clue_key(db, network, &listed, KeySource::Directory)
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
                None => wallet::verify_clue_pk_ownership(
                    network,
                    listed.key_version,
                    &listed.payment_pubkey,
                    &listed.clue_public_key,
                    &listed.ownership_proof,
                )
                .and_then(|()| {
                    deserialize_public_key(&listed.clue_public_key)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                }),
            };
            match (accepted, known) {
                (Ok(()), _) => Some(listed),
                (Err(e), Some(known)) => {
                    tracing::warn!("directory entry refused, using remembered clue key: {e}");
                    Some(known)
                }
                (Err(e), None) => {
                    return Err(format!("clue key from the directory refused: {e}"));
                }
            }
        }
    };

    entry
        .map(|entry| deserialize_public_key(&entry.clue_public_key).map_err(|e| e.to_string()))
        .transpose()
}

/// Derive and sign this wallet's clue-key directory entry for `payment_secret`.
pub(crate) fn own_clue_key(
    db: &WalletDb,
    network: u8,
    detection_secret: &[u8; 32],
    payment_secret: &SecretKey,
) -> Result<DirectoryEntry, String> {
    let payment_pubkey = PublicKey::from_secret(*payment_secret).to_bytes();
    let (_, clue_pk) = clue_keypair_for_address(detection_secret, network, &payment_pubkey)
        .map_err(|e| e.to_string())?;
    let clue_public_key = serialize_public_key(&clue_pk);
    let key_version = match db
        .get_known_clue_key(network, &payment_pubkey)
        .map_err(|e| e.to_string())?
    {
        Some((known, _)) => version_for(&known, &clue_public_key)?,
        None => CLUE_KEY_VERSION,
    };
    let ownership_proof = wallet::sign_clue_pk_ownership(
        payment_secret,
        network,
        key_version,
        &payment_pubkey,
        &clue_public_key,
    );
    Ok(DirectoryEntry {
        payment_pubkey,
        key_version,
        clue_public_key,
        ownership_proof,
    })
}

fn version_for(known: &DirectoryEntry, clue_public_key: &[u8]) -> Result<u64, String> {
    if known.clue_public_key == clue_public_key {
        return Ok(known.key_version);
    }
    known
        .key_version
        .checked_add(1)
        .ok_or_else(|| String::from("clue key versions are used up"))
}

fn clue_reg_meta_key(server_url: &str, network: u8, pay_pk: &[u8; 32], clue_pk: &[u8]) -> String {
    let mut h = blake3::Hasher::new_derive_key("moonshine clue-reg v4");
    let url = server_url.trim().trim_end_matches('/');
    h.update(&(url.len() as u64).to_le_bytes());
    h.update(url.as_bytes());
    h.update(&[network]);
    h.update(pay_pk);
    h.update(clue_pk);
    format!("clue_reg_v4:{}", hex::encode(h.finalize().as_bytes()))
}

fn attempt_byte(status: ClueKeyStatus) -> u8 {
    match status {
        ClueKeyStatus::Unknown => 0,
        ClueKeyStatus::Registered => 1,
        ClueKeyStatus::DirectoryFull => 2,
        ClueKeyStatus::Failed => 3,
    }
}

fn parse_attempt(raw: &[u8]) -> Option<(ClueKeyStatus, u64)> {
    let (&byte, rest) = raw.split_first()?;
    let status = match byte {
        1 => ClueKeyStatus::Registered,
        2 => ClueKeyStatus::DirectoryFull,
        3 => ClueKeyStatus::Failed,
        _ => return None,
    };
    Some((status, u64::from_le_bytes(rest.try_into().ok()?)))
}

fn clue_registration_gap_ms(rng: &mut impl rand::Rng) -> u64 {
    if cfg!(test) {
        0
    } else {
        use rand::RngExt;
        rng.random_range(150..=600)
    }
}

fn shuffle_secrets(keys: &mut [SecretKey], rng: &mut impl rand::Rng) {
    use rand::seq::SliceRandom;
    keys.shuffle(rng);
}

/// Publish the clue keys of up to [`MAX_REGISTERED_ADDRESSES`] wallet addresses
/// (default first, shuffled order, isolated Tor circuits, paced gaps).
/// Never aborts sync: returns `DirectoryFull` or `Failed` so the caller can
/// report a non-blocking notice.
pub(crate) async fn register_own_clue_keys(
    db: &WalletDb,
    detection_secret: &[u8; 32],
    server_url: &str,
    tls_pin: Option<String>,
    use_tor: bool,
    network: u8,
) -> ClueKeyStatus {
    let addr_keys = match db.get_all_address_keys() {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("clue keys not registered: {e}");
            return ClueKeyStatus::Failed;
        }
    };
    let mut default_secret: Option<SecretKey> = None;
    let mut others: Vec<SecretKey> = Vec::new();
    for (_addr, raw, is_default) in addr_keys {
        let Ok(arr): Result<[u8; 32], _> = raw.get(..32).unwrap_or(&[]).try_into() else {
            continue;
        };
        let Ok(sk) = SecretKey::from_bytes(arr) else {
            continue;
        };
        if is_default {
            default_secret = Some(sk);
        } else if !others.contains(&sk) {
            others.push(sk);
        }
    }
    let mut payment = Vec::new();
    if let Some(sk) = default_secret {
        payment.push(sk);
    }
    for sk in others {
        if !payment.contains(&sk) {
            payment.push(sk);
        }
    }
    if payment.is_empty() {
        return ClueKeyStatus::Failed;
    }
    if payment.len() > MAX_REGISTERED_ADDRESSES {
        tracing::warn!(
            "wallet has {} addresses; publishing clue keys for the first {MAX_REGISTERED_ADDRESSES}",
            payment.len()
        );
        payment.truncate(MAX_REGISTERED_ADDRESSES);
    }
    shuffle_secrets(&mut payment, &mut rand::rng());

    let mut overall = ClueKeyStatus::Registered;
    let mut paced = false;
    for secret in &payment {
        let gap = if paced {
            clue_registration_gap_ms(&mut rand::rng())
        } else {
            0
        };
        let (status, hit_wire) = match register_if_due(
            db,
            detection_secret,
            server_url,
            tls_pin.clone(),
            use_tor,
            network,
            secret,
            gap,
        )
        .await
        {
            Ok(res) => res,
            Err(e) => {
                tracing::warn!("clue key not registered: {}", redact_sync_error(&e));
                (ClueKeyStatus::Failed, false)
            }
        };
        if hit_wire {
            paced = true;
        }
        if status != ClueKeyStatus::Registered && overall != ClueKeyStatus::DirectoryFull {
            overall = status;
        }
    }
    overall
}

#[allow(clippy::too_many_arguments)]
async fn register_if_due(
    db: &WalletDb,
    detection_secret: &[u8; 32],
    server_url: &str,
    tls_pin: Option<String>,
    use_tor: bool,
    network: u8,
    payment_secret: &SecretKey,
    gap_ms: u64,
) -> Result<(ClueKeyStatus, bool), String> {
    let entry = own_clue_key(db, network, detection_secret, payment_secret)?;
    let meta_key = clue_reg_meta_key(
        server_url,
        network,
        &entry.payment_pubkey,
        &entry.clue_public_key,
    );
    let now = unix_now();
    if let Some(raw) = db.get_meta(&meta_key).map_err(|e| e.to_string())?
        && let Some((status, next_attempt)) = parse_attempt(&raw)
        && now < next_attempt
        && next_attempt <= now.saturating_add(REFRESH_SECS)
    {
        return Ok((status, false));
    }
    if gap_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(gap_ms)).await;
    }
    // Fresh client per address so Tor isolates exit circuits between addresses.
    let mut client = LightwalletClient::new(server_url, tls_pin).with_tor(use_tor);
    let (status, wait) = match register_one(db, &mut client, network, payment_secret, entry).await {
        Ok(()) => (ClueKeyStatus::Registered, REFRESH_SECS),
        Err(e) => {
            tracing::warn!("clue key not registered: {}", redact_sync_error(&e.message));
            match e.kind {
                OmrErrorKind::Refused => (ClueKeyStatus::DirectoryFull, REFUSED_WAIT_SECS),
                OmrErrorKind::Unavailable => (ClueKeyStatus::Failed, BUSY_WAIT_SECS),
                _ => (ClueKeyStatus::Failed, REFUSED_WAIT_SECS),
            }
        }
    };
    let mut raw = Vec::with_capacity(9);
    raw.push(attempt_byte(status));
    raw.extend_from_slice(&now.saturating_add(wait).to_le_bytes());
    db.set_meta(&meta_key, &raw).map_err(|e| e.to_string())?;
    Ok((status, true))
}

async fn register_one(
    db: &WalletDb,
    client: &mut LightwalletClient,
    network: u8,
    payment_secret: &SecretKey,
    mut entry: DirectoryEntry,
) -> Result<(), OmrRpcError> {
    match client.register_clue_public_key(&entry).await {
        Err(e) if e.kind == OmrErrorKind::KeyConflict => {
            let directory = read_directory(client, network).await?;
            let listed =
                find_directory_entry(&directory.entries, &entry.payment_pubkey).ok_or(e)?;
            // Only the payment key can sign a legitimate existing version.
            wallet::verify_clue_pk_ownership(
                network,
                listed.key_version,
                &listed.payment_pubkey,
                &listed.clue_public_key,
                &listed.ownership_proof,
            )?;
            entry.key_version = version_for(listed, &entry.clue_public_key)?;
            entry.ownership_proof = wallet::sign_clue_pk_ownership(
                payment_secret,
                network,
                entry.key_version,
                &entry.payment_pubkey,
                &entry.clue_public_key,
            );
            client.register_clue_public_key(&entry).await?;
        }
        result => result?,
    }
    accept_clue_key(db, network, &entry, KeySource::Directory).map_err(|e| e.to_string())?;
    Ok(())
}

/// Build a v4 clue ciphertext for `key`, or a random nobody-clue when `None`
/// so the server cannot tell listed from unlisted recipients.
pub(crate) fn clue_for(key: Option<&RlwePublicKey>) -> Result<Vec<u8>, String> {
    if let Some(key) = key {
        return Ok(blackhawk_unifomr::build_omr_clue_from_pk(key));
    }
    let mut seed = Zeroizing::new([0u8; 64]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed[..]);
    let (secret, address) = seed.split_at(32);
    let address = address.try_into().map_err(|_| "random clue seed")?;
    let (_, nobody) = clue_keypair_for_address(secret, 0, address).map_err(|e| e.to_string())?;
    Ok(blackhawk_unifomr::build_omr_clue_from_pk(&nobody))
}

/// Helper to load the wallet's single detection secret (first/default address).
pub(crate) fn wallet_detection_secret(w: &Wallet) -> Result<Zeroizing<[u8; 32]>, String> {
    w.wallet_secret_bytes().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn merge_source_preserves_imported_pinning() {
        assert_eq!(merge_source(None, KeySource::Directory), "directory");
        assert_eq!(merge_source(None, KeySource::Imported), "imported");
        assert_eq!(merge_source(Some("imported"), KeySource::Directory), "both");
        assert_eq!(merge_source(Some("directory"), KeySource::Imported), "both");
        assert_eq!(merge_source(Some("both"), KeySource::Directory), "both");
        assert_eq!(merge_source(Some("both"), KeySource::Imported), "both");
    }

    #[test]
    fn registration_gap_is_zero_in_tests_and_shuffle_preserves_keys() {
        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(clue_registration_gap_ms(&mut rng), 0);
        let original: Vec<SecretKey> = (0..8)
            .map(|_| SecretKey::random(&mut rand_core::OsRng))
            .collect();
        let mut shuffled = original.clone();
        shuffle_secrets(&mut shuffled, &mut rng);
        assert_eq!(shuffled.len(), original.len());
        for sk in &original {
            assert!(shuffled.contains(sk));
        }
        assert_ne!(shuffled, original);
    }
}
