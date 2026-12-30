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

//! Offline interoperability with Nighthawk encrypted-chat wallet frames:
//! - `NHCLUE1:` (2,702-byte Schnorr-signed UnifOMR v4 clue-key bundle, 9 frames)
//! - `NHPAY1:` (142-byte payment notice, 197-byte single frame)
//!
//! No DarkIRC networking is embedded in Moonshine. Frames are exported/imported
//! offline and verified locally using Moonshine's own DarkFi keys and normal
//! padded `GetNoteCommitments` + `GetNullifiers` sync stream (zero targeted
//! RPCs). `tx_hash` and `hint_height` in `NHPAY1:` are unverified sender claims.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::str::FromStr;

use blackhawk_chat_frames::{ClueKeyAssembler, ClueKeyBundle, ClueKeyFrame, PaymentNotice};
use blackhawk_unifomr::KeyUpdate;
use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID, TokenId};
use darkfi_sdk::crypto::keypair::{Address, StandardAddress};
use darkfi_sdk::crypto::pasta_prelude::{Field, PrimeField};
use darkfi_sdk::crypto::{Blind, FuncId, PublicKey, SecretKey};
use darkfi_sdk::pasta::pallas;

use crate::clue_keys::{self, KeySource};
use crate::db::{Secret, WalletDb};
use crate::sync::unix_now;
use crate::wallet::Wallet;

/// Maximum unconfirmed incoming notices held at once.
pub(crate) const MAX_PENDING_NOTICES: usize = 256;
/// How long an unconfirmed notice is retained for commitment matching (7 days).
pub(crate) const PENDING_NOTICE_SECS: u64 = 7 * 24 * 60 * 60;
/// History identifier prefix for coins discovered only via `NHPAY1:`.
/// Never display as a verified DarkFi transaction hash or pass to an explorer.
pub(crate) const NOTICE_HISTORY_PREFIX: &str = "notice:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoticeStatus {
    Pending,
    MaybeMissed,
    Verified(u32),
    Expired,
}

impl NoticeStatus {
    pub(crate) fn label(self) -> String {
        match self {
            Self::Pending => "pending (not in balance)".into(),
            Self::MaybeMissed => "maybe-missed (run `moonshine sync --force-trial`)".into(),
            Self::Verified(h) => format!("verified (block {h})"),
            Self::Expired => "expired (not found within 7 days)".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportedNoticeSummary {
    pub coin_hex: String,
    pub recipient_address: String,
    pub value_atomic: u64,
    pub token_id_hex: String,
    pub is_drk: bool,
    /// Unverified sender claim.
    pub claimed_tx_hash: String,
    /// Unverified sender claim.
    pub hint_height: u32,
    pub status: NoticeStatus,
    pub duplicate: bool,
}

/// Export one of this wallet's addresses' signed UnifOMR v4 clue keys as nine
/// `NHCLUE1:` frames. Sharing links that payment address to the recipient's
/// chat identity.
pub(crate) fn export_clue_key_frames(
    w: &Wallet,
    network_str: &str,
    address: Option<&str>,
) -> Result<(String, u64, Vec<String>), Box<dyn Error>> {
    let net = Wallet::network_byte(network_str);
    let detection_secret = clue_keys::wallet_detection_secret(w)?;
    let rows = w.db.get_all_address_keys()?;
    let (addr_str, raw_sk) = match address {
        Some(target) => rows
            .into_iter()
            .find(|(addr, _, _)| addr == target)
            .map(|(addr, sk, _)| (addr, sk))
            .ok_or_else(|| format!("address '{target}' does not belong to this wallet"))?,
        None => rows
            .iter()
            .find(|(_, _, is_default)| *is_default)
            .or_else(|| rows.first())
            .map(|(addr, sk, _)| (addr.clone(), sk.clone()))
            .ok_or("wallet has no payment addresses")?,
    };
    let sk_arr: [u8; 32] = raw_sk
        .get(..32)
        .ok_or("wallet address secret is too short")?
        .try_into()?;
    let payment_secret =
        SecretKey::from_bytes(sk_arr).map_err(|e| format!("invalid payment secret: {e:?}"))?;
    let entry = clue_keys::own_clue_key(&w.db, net, &detection_secret, &payment_secret)?;
    let key_version = entry.key_version;
    let frames = ClueKeyBundle {
        network: net,
        entry,
    }
    .to_frames()?;
    Ok((addr_str, key_version, frames))
}

/// Parse, reassemble (in any order), verify Schnorr ownership + anti-rollback,
/// and store an imported 9-frame `NHCLUE1:` bundle.
pub(crate) fn import_clue_key_frames(
    w: &Wallet,
    network_str: &str,
    input: &str,
) -> Result<(String, u64, KeyUpdate), Box<dyn Error>> {
    let net = Wallet::network_byte(network_str);
    let now = unix_now();
    let peer = [0u8; 32];
    let mut assembler: ClueKeyAssembler<usize> = ClueKeyAssembler::default();
    let mut completed = None;
    let mut frame_count = 0usize;

    for (line_idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let frame = ClueKeyFrame::parse(line)
            .map_err(|e| format!("line {}: invalid NHCLUE1 frame: {e}", line_idx + 1))?;
        frame_count += 1;
        if let Some(done) = assembler.add(&peer, &frame, line_idx, now) {
            if completed.is_some() {
                return Err("input contains more than one NHCLUE1 bundle".into());
            }
            completed = Some(done.bundle);
        }
    }

    if frame_count == 0 {
        return Err("no NHCLUE1 frames found in input".into());
    }
    if !assembler.is_empty() {
        return Err("incomplete NHCLUE1 bundle: expected all 9 frames".into());
    }
    let bundle = completed
        .ok_or("incomplete NHCLUE1 bundle: expected all 9 frames")?
        .map_err(|e| format!("NHCLUE1 bundle failed to assemble: {e}"))?;
    if bundle.network != net {
        return Err(format!(
            "NHCLUE1 bundle is for network byte 0x{:02x}, expected 0x{net:02x}",
            bundle.network
        )
        .into());
    }
    let update = clue_keys::accept_clue_key(&w.db, net, &bundle.entry, KeySource::Imported)?;
    let pk = PublicKey::from_bytes(bundle.entry.payment_pubkey)
        .map_err(|e| format!("invalid payment public key: {e}"))?;
    let addr = Address::Standard(StandardAddress::from_public(
        Wallet::sdk_network(network_str),
        pk,
    ))
    .to_string();
    Ok((addr, bundle.entry.key_version, update))
}

/// Compute the DarkFi coin attributes described by a payment notice: plain
/// outputs with no spend hook and zero user data.
pub(crate) fn coin_of(notice: &PaymentNotice) -> Result<CoinAttributes, &'static str> {
    if notice.value == 0 {
        return Err("value must be greater than 0");
    }
    let blind = Option::<pallas::Base>::from(pallas::Base::from_repr(notice.coin_blind));
    Ok(CoinAttributes {
        public_key: PublicKey::from_bytes(notice.recipient).map_err(|_| "invalid recipient")?,
        value: notice.value,
        token_id: TokenId::from_bytes(notice.token_id).map_err(|_| "invalid token")?,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        blind: Blind(blind.ok_or("invalid blind")?),
    })
}

/// Describe a plain spendable output for a future `NHPAY1:` notice export.
/// Returns `None` for zero-value, hooked, or non-zero-user-data outputs.
pub(crate) fn describe_output(network: u8, coin: &CoinAttributes) -> Option<PaymentNotice> {
    let plain = coin.spend_hook == FuncId::none() && coin.user_data == pallas::Base::ZERO;
    (plain && coin.value > 0).then(|| PaymentNotice {
        network,
        tx_hash: [0; 32],
        hint_height: 0,
        recipient: coin.public_key.to_bytes(),
        value: coin.value,
        token_id: coin.token_id.to_bytes(),
        coin_blind: coin.blind.inner().to_repr(),
    })
}

/// Export stored `NHPAY1:` payment notice frame(s) for an outgoing `tx_hash`.
pub(crate) fn export_sent_notice_frames(
    db: &WalletDb,
    tx_hash: &str,
) -> Result<Vec<String>, Box<dyn Error>> {
    let rows = db.get_sent_notices(tx_hash)?;
    if rows.is_empty() {
        return Err(format!("no stored payment notice for transaction '{tx_hash}'").into());
    }
    let mut frames = Vec::with_capacity(rows.len());
    for (_, raw) in rows {
        let notice = PaymentNotice::from_bytes(&raw)?;
        frames.push(notice.to_frame());
    }
    Ok(frames)
}

fn secret_map(db: &WalletDb) -> Result<HashMap<[u8; 32], Secret>, Box<dyn Error>> {
    let mut map = HashMap::new();
    for (_addr, raw, _default) in db.get_all_address_keys()? {
        if raw.len() < 32 {
            continue;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw[..32]);
        let Ok(sk) = SecretKey::from_bytes(arr) else {
            continue;
        };
        let pk = PublicKey::from_secret(sk).to_bytes();
        map.entry(pk).or_insert(raw);
    }
    Ok(map)
}

pub(crate) type ExpectedNoticeMap = HashMap<[u8; 32], (PaymentNotice, Secret)>;

struct NoticeMeta {
    received_at: u64,
    scanned_at_import: u32,
    confirmed: bool,
    now: u64,
    duplicate: bool,
}

fn summary_for(
    db: &WalletDb,
    network_str: &str,
    coin: &[u8; 32],
    notice: &PaymentNotice,
    meta: NoticeMeta,
) -> Result<ImportedNoticeSummary, Box<dyn Error>> {
    let status = notice_status(
        db,
        coin,
        notice,
        meta.received_at,
        meta.scanned_at_import,
        meta.confirmed,
        meta.now,
    )?;
    let pk = PublicKey::from_bytes(notice.recipient)
        .map_err(|e| format!("invalid recipient public key: {e}"))?;
    let recipient_address = Address::Standard(StandardAddress::from_public(
        Wallet::sdk_network(network_str),
        pk,
    ))
    .to_string();
    let token_id_hex = hex::encode(notice.token_id);
    let is_drk = notice.token_id == DARK_TOKEN_ID.to_bytes();
    let claimed_tx_hash = hex::encode(notice.tx_hash);
    Ok(ImportedNoticeSummary {
        coin_hex: hex::encode(coin),
        recipient_address,
        value_atomic: notice.value,
        token_id_hex,
        is_drk,
        claimed_tx_hash,
        hint_height: notice.hint_height,
        status,
        duplicate: meta.duplicate,
    })
}

/// Import an `NHPAY1:` payment notice strictly offline (zero RPCs).
///
/// Recomputes the coin locally, verifies the recipient address belongs to this
/// wallet, deduplicates by coin commitment, prunes expired unconfirmed notices,
/// and enforces [`MAX_PENDING_NOTICES`]. Never credits spendable balance.
pub(crate) fn import_payment_notice(
    w: &Wallet,
    network_str: &str,
    frame: &str,
    now: u64,
) -> Result<ImportedNoticeSummary, Box<dyn Error>> {
    let net = Wallet::network_byte(network_str);
    let notice = PaymentNotice::parse(frame).map_err(|e| format!("invalid NHPAY1 frame: {e}"))?;
    if notice.network != net {
        return Err(format!(
            "NHPAY1 notice is for network byte 0x{:02x}, expected 0x{net:02x}",
            notice.network
        )
        .into());
    }
    let attributes = coin_of(&notice).map_err(|e| format!("invalid NHPAY1 notice: {e}"))?;
    let own_secrets = secret_map(&w.db)?;
    if !own_secrets.contains_key(&attributes.public_key.to_bytes()) {
        return Err("NHPAY1 notice recipient does not belong to this wallet".into());
    }
    let coin = attributes.to_coin().to_bytes();
    let existing_height = w.db.note_height_by_commitment(&coin)?;
    let confirmed = existing_height.is_some();

    // Prune expired unconfirmed rows and count active pending ones.
    let mut pending = 0usize;
    for (row_coin, _raw, received_at, _scanned, row_confirmed) in w.db.list_payment_notices()? {
        if !row_confirmed && now.saturating_sub(received_at) >= PENDING_NOTICE_SECS {
            w.db.delete_payment_notice(&row_coin)?;
        } else if !row_confirmed {
            pending += 1;
        }
    }

    if let Some((_raw, received_at, scanned_at_import, row_confirmed)) =
        w.db.get_payment_notice(&coin)?
    {
        if confirmed && !row_confirmed {
            w.db.mark_payment_notice_confirmed(&coin)?;
        }
        return summary_for(
            &w.db,
            network_str,
            &coin,
            &notice,
            NoticeMeta {
                received_at,
                scanned_at_import,
                confirmed: row_confirmed || confirmed,
                now,
                duplicate: true,
            },
        );
    }

    if !confirmed && pending >= MAX_PENDING_NOTICES {
        return Err(format!(
            "pending payment notice limit reached ({MAX_PENDING_NOTICES}); sync or wait for expiry"
        )
        .into());
    }
    let (scanned_at_import, _) = w.db.get_sync_state()?;
    w.db.save_payment_notice(&coin, &notice.to_bytes(), now, scanned_at_import, confirmed)?;
    summary_for(
        &w.db,
        network_str,
        &coin,
        &notice,
        NoticeMeta {
            received_at: now,
            scanned_at_import,
            confirmed,
            now,
            duplicate: false,
        },
    )
}

/// Active payment-notice coins to watch for during normal `GetNoteCommitments`
/// sync. Confirmed notices stay eligible across rescans/reorgs.
pub(crate) fn expected_notice_coins(
    db: &WalletDb,
    known_commitments: &HashSet<[u8; 32]>,
    now: u64,
) -> Result<ExpectedNoticeMap, Box<dyn Error>> {
    let rows = db.list_payment_notices()?;
    if rows.is_empty() {
        return Ok(HashMap::new());
    }
    let own_secrets = secret_map(db)?;
    let mut expected = HashMap::new();
    for (coin, raw, received_at, _scanned, confirmed) in rows {
        if known_commitments.contains(&coin) {
            continue;
        }
        if !confirmed && now.saturating_sub(received_at) >= PENDING_NOTICE_SECS {
            continue;
        }
        let Ok(notice) = PaymentNotice::from_bytes(&raw) else {
            tracing::warn!("skipping malformed stored payment notice");
            continue;
        };
        let Ok(attributes) = coin_of(&notice) else {
            tracing::warn!("skipping invalid stored payment notice");
            continue;
        };
        if attributes.to_coin().to_bytes() != coin {
            tracing::warn!("skipping payment notice whose attributes mismatch its coin key");
            continue;
        }
        let Some(secret) = own_secrets.get(&attributes.public_key.to_bytes()) else {
            continue;
        };
        expected.insert(coin, (notice, secret.clone()));
    }
    Ok(expected)
}

/// Derive the current status of a stored notice directly from the wallet's
/// `notes` table so reorgs and rescans immediately revert confirmation.
pub(crate) fn notice_status(
    db: &WalletDb,
    coin: &[u8; 32],
    notice: &PaymentNotice,
    received_at: u64,
    scanned_at_import: u32,
    confirmed: bool,
    now: u64,
) -> Result<NoticeStatus, Box<dyn Error>> {
    if let Some(height) = db.note_height_by_commitment(coin)? {
        return Ok(NoticeStatus::Verified(height));
    }
    if !confirmed && now.saturating_sub(received_at) >= PENDING_NOTICE_SECS {
        return Ok(NoticeStatus::Expired);
    }
    let (current_scanned, _) = db.get_sync_state()?;
    let trial_cursor = db
        .get_meta("trial_synced_height")?
        .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
        .map(u32::from_le_bytes);
    let passed_unseen = notice.hint_height < scanned_at_import
        && scanned_at_import <= current_scanned
        && trial_cursor.is_none_or(|tried| tried < scanned_at_import);
    Ok(if passed_unseen {
        NoticeStatus::MaybeMissed
    } else {
        NoticeStatus::Pending
    })
}

pub(crate) fn list_notice_summaries(
    w: &Wallet,
    network_str: &str,
    now: u64,
) -> Result<Vec<ImportedNoticeSummary>, Box<dyn Error>> {
    let mut out = Vec::new();
    for (coin, raw, received_at, scanned_at_import, confirmed) in w.db.list_payment_notices()? {
        let Ok(notice) = PaymentNotice::from_bytes(&raw) else {
            continue;
        };
        out.push(summary_for(
            &w.db,
            network_str,
            &coin,
            &notice,
            NoticeMeta {
                received_at,
                scanned_at_import,
                confirmed,
                now,
                duplicate: false,
            },
        )?);
    }
    Ok(out)
}

/// Validate a 32-byte hex tx hash for `notice export` or parse helper.
pub(crate) fn parse_tx_hash_hex(tx_hash: &str) -> Result<String, String> {
    let trimmed = tx_hash.trim();
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid tx_hash hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "tx_hash must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        ));
    }
    Ok(hex::encode(bytes))
}

/// Validate an optional payment address belongs to the configured network.
pub(crate) fn validate_address_network(address: &str, network_str: &str) -> Result<String, String> {
    let addr = Address::from_str(address).map_err(|e| format!("invalid DarkFi address: {e}"))?;
    let expected = Wallet::sdk_network(network_str);
    if addr.network() != expected {
        return Err(format!(
            "address network ({:?}) does not match configured network '{network_str}' ({expected:?})",
            addr.network()
        ));
    }
    Ok(addr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi_sdk::crypto::Keypair;

    fn wallet_with_keypair(kp: &Keypair) -> Wallet {
        let db = WalletDb::in_memory().unwrap();
        let addr = Address::Standard(StandardAddress::from_public(
            Wallet::sdk_network("testnet"),
            kp.public,
        ))
        .to_string();
        db.insert_address(&addr, &kp.secret.inner().to_repr())
            .unwrap();
        db.set_default_address(&addr).unwrap();
        Wallet {
            name: "test".into(),
            db,
        }
    }

    #[test]
    fn offline_clue_key_export_import_roundtrip_and_anti_rollback() {
        let alice_kp = Keypair::random(&mut rand_core::OsRng);
        let alice = wallet_with_keypair(&alice_kp);
        let bob_kp = Keypair::random(&mut rand_core::OsRng);
        let bob = wallet_with_keypair(&bob_kp);

        let (alice_addr, ver, mut frames) =
            export_clue_key_frames(&alice, "testnet", None).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(frames.len(), 9);
        assert!(frames.iter().all(|f| f.len() <= 430));

        // Reverse order import works identically.
        frames.reverse();
        let (got_addr, got_ver, update) =
            import_clue_key_frames(&bob, "testnet", &frames.join("\n")).unwrap();
        assert_eq!(got_addr, alice_addr);
        assert_eq!(got_ver, 1);
        assert_eq!(update, KeyUpdate::New);

        // Wrong network rejected.
        let err = import_clue_key_frames(&bob, "mainnet", &frames.join("\n")).unwrap_err();
        assert!(err.to_string().contains("network byte"), "{err}");

        // Incomplete bundle rejected.
        let err = import_clue_key_frames(&bob, "testnet", &frames[..8].join("\n")).unwrap_err();
        assert!(err.to_string().contains("incomplete"), "{err}");

        // Forged signature rejected.
        let mut entry = clue_keys::own_clue_key(
            &alice.db,
            0x01,
            &clue_keys::wallet_detection_secret(&alice).unwrap(),
            &alice_kp.secret,
        )
        .unwrap();
        entry.ownership_proof[0] ^= 0xFF;
        let forged_frames = ClueKeyBundle {
            network: 0x01,
            entry,
        }
        .to_frames()
        .unwrap();
        let err = import_clue_key_frames(&bob, "testnet", &forged_frames.join("\n")).unwrap_err();
        assert!(err.to_string().contains("not signed"), "{err}");

        // Different key at same version rejected (anti-rollback).
        let (_, other_pk) = blackhawk_unifomr::clue_keypair_for_address(
            &[0x99; 32],
            0x01,
            &alice_kp.public.to_bytes(),
        )
        .unwrap();
        let other_wire = blackhawk_unifomr::serialize_public_key(&other_pk);
        let conflict_proof = crate::wallet::sign_clue_pk_ownership(
            &alice_kp.secret,
            0x01,
            1,
            &alice_kp.public.to_bytes(),
            &other_wire,
        );
        let conflict_frames = ClueKeyBundle {
            network: 0x01,
            entry: blackhawk_unifomr::DirectoryEntry {
                payment_pubkey: alice_kp.public.to_bytes(),
                key_version: 1,
                clue_public_key: other_wire,
                ownership_proof: conflict_proof,
            },
        }
        .to_frames()
        .unwrap();
        let err = import_clue_key_frames(&bob, "testnet", &conflict_frames.join("\n")).unwrap_err();
        assert!(err.to_string().contains("different"), "{err}");
    }

    #[test]
    fn offline_payment_notice_roundtrip_and_rejection() {
        let kp = Keypair::random(&mut rand_core::OsRng);
        let w = wallet_with_keypair(&kp);
        let blind = pallas::Base::from(77u64);
        let notice = PaymentNotice {
            network: 0x01,
            tx_hash: [0x42; 32],
            hint_height: 10,
            recipient: kp.public.to_bytes(),
            value: 5_000,
            token_id: DARK_TOKEN_ID.to_bytes(),
            coin_blind: blind.to_repr(),
        };
        let frame = notice.to_frame();
        assert_eq!(frame.len(), 197);

        let now = 1_800_000_000u64;
        let summary = import_payment_notice(&w, "testnet", &frame, now).unwrap();
        assert_eq!(summary.value_atomic, 5_000);
        assert_eq!(summary.status, NoticeStatus::Pending);
        assert!(!summary.duplicate);
        assert_eq!(w.db.confirmed_balance("DRK").unwrap(), 0);

        // Duplicate import is idempotent.
        let dup = import_payment_notice(&w, "testnet", &frame, now).unwrap();
        assert!(dup.duplicate);
        assert_eq!(dup.coin_hex, summary.coin_hex);

        // Wrong network rejected.
        assert!(import_payment_notice(&w, "mainnet", &frame, now).is_err());

        // Another wallet's notice rejected.
        let stranger = wallet_with_keypair(&Keypair::random(&mut rand_core::OsRng));
        let err = import_payment_notice(&stranger, "testnet", &frame, now).unwrap_err();
        assert!(err.to_string().contains("does not belong"), "{err}");

        // Mutated value derives a different coin and is not confused with original.
        let mut mutated = notice.clone();
        mutated.value = 5_001;
        let mut_summary = import_payment_notice(&w, "testnet", &mutated.to_frame(), now).unwrap();
        assert_ne!(mut_summary.coin_hex, summary.coin_hex);

        // Pending cap enforced at MAX_PENDING_NOTICES.
        let cap_wallet = wallet_with_keypair(&kp);
        for i in 1..=(MAX_PENDING_NOTICES as u64) {
            let n = PaymentNotice {
                coin_blind: pallas::Base::from(i).to_repr(),
                ..notice.clone()
            };
            import_payment_notice(&cap_wallet, "testnet", &n.to_frame(), now).unwrap();
        }
        let overflow = PaymentNotice {
            coin_blind: pallas::Base::from(MAX_PENDING_NOTICES as u64 + 1).to_repr(),
            ..notice
        };
        let err =
            import_payment_notice(&cap_wallet, "testnet", &overflow.to_frame(), now).unwrap_err();
        assert!(err.to_string().contains("limit reached"), "{err}");
    }
}
