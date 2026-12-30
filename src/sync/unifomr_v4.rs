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

//! UnifOMR v4 sync engine.
//!
//! Public message counts from `GetOmrRangeCounts` alone decide which ranges use
//! UnifOMR v4 and which download in full (`blackhawk_unifomr::plan_sync`).
//! Nothing else does: not matches, not errors, and not overflow. Each v4
//! window issues one Round-1 digest and exactly one fixed-shape Round-2
//! `FetchCompactPir` request regardless of match count or overflow.
//!
//! On overflow (> 20 matches in a window or Cuckoo placement failure), blocks
//! strictly before `overflow_height` are credited and `overflow_height` is
//! persisted (`MSK2`-wrapped, bound to `(owner, last_synced)`). If overflow
//! hits `from` (including height `0`), nothing in that segment is applied.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::ops::RangeInclusive;

use blackhawk_unifomr::{
    BucketLayout, CompactPirClient, MAX_PIR_OUTPUT_INDEX, PirMessage, RANGE_BLOCKS, RangeCount,
    Retrieval, Schedule, Segment, SlotHeights, UNIFOMR_SCHEME_NAME, UnifOmrClient,
    closed_range_count, group_first_range, plan_sync, window::GROUP_RANGES,
};
use rand_core::RngCore;

use super::engine::ClientRebuildProbe;
use super::*;
use crate::client::{
    LightwalletClient, OmrErrorKind, OmrRpcError, OmrServerCapabilities, OmrSessionHandle, proto,
};
use crate::clue_keys::{self, ClueKeyStatus};

/// Most closed ranges fetched in one sync cycle (512 ranges = 128 groups = 524,288 blocks).
const MAX_RANGES_PER_CYCLE: u32 = crate::client::MAX_RANGE_COUNTS as u32;
const _: () = assert!(
    MAX_RANGES_PER_CYCLE >= GROUP_RANGES && MAX_RANGES_PER_CYCLE.is_multiple_of(GROUP_RANGES)
);

/// Maximum Round-1/Round-2 attempts when a window's blocks change mid-read.
const WINDOW_ATTEMPTS: u32 = 2;
/// Longest client reuse of a registered session handle (24 hours).
const MAX_SESSION_SECS: u64 = 24 * 60 * 60;
/// Do not start another window when a session is within 10 minutes of expiry.
const SESSION_MARGIN_SECS: u64 = 10 * 60;

/// Observable halt error when more than 20 payments land in one UnifOMR v4 window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmrOverflowError {
    pub height: u32,
}

impl std::fmt::Display for OmrOverflowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "UnifOMR v4 stopped before block {}: more than 20 payments arrived in one window. \
             Run `moonshine sync --force-trial` to read on via padded trial decryption \
             (the server can observe the pause and recovery download).",
            self.height
        )
    }
}

impl Error for OmrOverflowError {}

/// Bind stored session and overflow state to `(endpoint, network, wallet_secret)`.
pub(crate) fn state_owner(endpoint: &str, network: u8, wallet_secret: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("moonshine unifomr-v4 state owner v1");
    h.update(&[network]);
    h.update(wallet_secret);
    h.update(endpoint.trim().trim_end_matches('/').as_bytes());
    *h.finalize().as_bytes()
}

/// Last height to apply in a segment, or `None` when overflow occurred at or
/// before `from` (including height `0`, avoiding `0u32.saturating_sub(1)`).
pub(crate) fn apply_end(from: u32, end: u32, overflow: Option<u32>) -> Option<u32> {
    let last = match overflow {
        None => end,
        Some(height) => height.checked_sub(1)?,
    };
    (from <= last).then_some(last)
}

/// Require the server to advertise UnifOMR v4 (`unifomr-v4`) explicitly.
pub(crate) fn validate_omr_capabilities(caps: &OmrServerCapabilities) -> Result<(), String> {
    if !caps.enabled {
        return Err("this server does not offer UnifOMR".into());
    }
    if caps.scheme != UNIFOMR_SCHEME_NAME {
        return Err(format!(
            "this server offers UnifOMR scheme {:?}, but the wallet needs {UNIFOMR_SCHEME_NAME}",
            caps.scheme
        ));
    }
    Ok(())
}

/// Fetch closed range counts from `from`'s group, capped to
/// [`MAX_RANGES_PER_CYCLE`] aligned ranges per cycle. Returns
/// `(plan_tip, counts, more)` where `more` is `true` when the chain tip lies
/// beyond this batch cap.
pub(crate) async fn closed_range_counts(
    client: &mut LightwalletClient,
    from: u32,
    tip: u32,
) -> Result<(u32, Vec<RangeCount>, bool), OmrRpcError> {
    let first = group_first_range(from);
    let max_tip = u64::from(first)
        .saturating_add(u64::from(MAX_RANGES_PER_CYCLE))
        .saturating_mul(u64::from(RANGE_BLOCKS))
        .saturating_sub(1)
        .min(u64::from(u32::MAX)) as u32;
    let mut more = tip > max_tip;
    let mut tip = tip.min(max_tip);
    let mut counts: Vec<RangeCount> = Vec::new();
    loop {
        let next = first + counts.len() as u32;
        if next >= closed_range_count(tip) {
            break;
        }
        let (server_tip, answer) = client.get_omr_range_counts(next).await?;
        if server_tip <= max_tip {
            more = false;
        }
        tip = tip.min(server_tip);
        let missing = closed_range_count(tip).saturating_sub(next) as usize;
        if missing > 0 && answer.is_empty() {
            return Err(format!("the server has no message count for range {next}").into());
        }
        counts.extend(answer.into_iter().take(missing));
    }
    let closed = closed_range_count(tip).saturating_sub(first) as usize;
    counts.truncate(closed);
    Ok((tip, counts, more))
}

/// Every output in `blocks` within `range` must appear among `commitments` at
/// its height. For `Retrieval::Full`, every commitment in `range` must also
/// appear in `blocks` so an omitted output can never be skipped.
pub(crate) fn check_outputs_are_committed(
    blocks: &[proto::CompactBlock],
    commitments: &[proto::NoteCommitmentUpdate],
    range: RangeInclusive<u32>,
    retrieval: Retrieval,
) -> Result<(), String> {
    let mut committed: HashMap<u32, HashSet<&[u8]>> = HashMap::new();
    for update in commitments {
        if range.contains(&update.height) {
            committed
                .entry(update.height)
                .or_default()
                .extend(update.coins.iter().map(Vec::as_slice));
        }
    }
    for block in blocks {
        if !range.contains(&block.height) {
            continue;
        }
        for tx in &block.txs {
            for output in &tx.outputs {
                let known = committed
                    .get_mut(&block.height)
                    .is_some_and(|coins| coins.remove(output.coin.as_slice()));
                if !known {
                    return Err(format!(
                        "the server returned an output at height {} that is not a note commitment of that block",
                        block.height
                    ));
                }
            }
        }
    }
    if retrieval == Retrieval::Full
        && let Some((height, coins)) = committed.iter().find(|(_, coins)| !coins.is_empty())
    {
        return Err(format!(
            "the server left out {} output(s) of block {height}",
            coins.len()
        ));
    }
    Ok(())
}

/// Convert decoded Round-2 `PirMessage`s into partial compact blocks.
///
/// Fails closed on `output_index > MAX_PIR_OUTPUT_INDEX`, `window_end_hash`
/// mismatch, duplicate `(height, tx_hash, output_index)`, duplicate coin, or
/// conflicting block/prev hashes at the same height. Never allocates densely.
pub(crate) fn blocks_from_v4_messages<'m>(
    messages: impl Iterator<Item = &'m PirMessage>,
    window_end: (u32, [u8; 32]),
) -> Result<Vec<proto::CompactBlock>, String> {
    let mut blocks: BTreeMap<u32, proto::CompactBlock> = BTreeMap::new();
    let mut outputs_seen: HashSet<(u32, [u8; 32], u32)> = HashSet::new();
    let mut coins_seen: HashSet<[u8; 32]> = HashSet::new();
    for message in messages {
        if message.output_index > MAX_PIR_OUTPUT_INDEX {
            return Err(format!(
                "UnifOMR message at height {} has output_index {} (max {MAX_PIR_OUTPUT_INDEX})",
                message.height, message.output_index
            ));
        }
        if message.height == window_end.0 && message.block_hash != window_end.1 {
            return Err(format!(
                "a UnifOMR message at height {} is not on the Round-1 chain",
                message.height
            ));
        }
        if !outputs_seen.insert((message.height, message.tx_hash, message.output_index)) {
            return Err(format!(
                "UnifOMR returned output {} of one transaction twice at height {}",
                message.output_index, message.height
            ));
        }
        if !coins_seen.insert(message.coin) {
            return Err(format!(
                "UnifOMR returned one coin twice at height {}",
                message.height
            ));
        }
        let block = blocks
            .entry(message.height)
            .or_insert_with(|| proto::CompactBlock {
                height: message.height,
                hash: message.block_hash.to_vec(),
                prev_hash: message.prev_hash.to_vec(),
                timestamp: 0,
                txs: Vec::new(),
            });
        if block.hash != message.block_hash || block.prev_hash != message.prev_hash {
            return Err(format!(
                "UnifOMR messages disagree on the block at height {}",
                message.height
            ));
        }
        let output = proto::CompactOutput {
            coin: message.coin.to_vec(),
            encrypted_note: message.encrypted_note.clone(),
            value_commit: Vec::new(),
            token_commit: Vec::new(),
            omr_clue: Vec::new(),
            omr_metadata_enc: message.omr_metadata_enc.clone(),
            func_code: u32::from(message.func_code),
        };
        match block
            .txs
            .iter_mut()
            .find(|tx| tx.tx_hash == message.tx_hash)
        {
            Some(tx) => tx.outputs.push(output),
            None => block.txs.push(proto::CompactTx {
                tx_hash: message.tx_hash.to_vec(),
                outputs: vec![output],
                nullifiers: Vec::new(),
                fee: 0,
            }),
        }
    }
    Ok(blocks.into_values().collect())
}

/// Merge `extra` token-mint compact blocks into `blocks`, checking block hash,
/// parent hash, and identical payloads on overlapping coins.
fn merge_compact_blocks(
    blocks: &mut Vec<proto::CompactBlock>,
    extra: Vec<proto::CompactBlock>,
    window_end: (u32, [u8; 32]),
) -> Result<(), String> {
    #[derive(PartialEq, Eq)]
    struct SeenOutput {
        tx_hash: Vec<u8>,
        encrypted_note: Vec<u8>,
        func_code: u32,
    }
    for block in blocks.iter().chain(extra.iter()) {
        if block.height == window_end.0 && block.hash != window_end.1 {
            return Err(format!(
                "Compact block at window end height {} hash does not match Round-1 window_end_hash",
                window_end.0
            ));
        }
    }
    let mut index: HashMap<u32, usize> = HashMap::new();
    let mut pir_seen_by_h: HashMap<u32, HashMap<Vec<u8>, SeenOutput>> = HashMap::new();
    for (i, block) in blocks.iter().enumerate() {
        index.insert(block.height, i);
        let seen = pir_seen_by_h.entry(block.height).or_default();
        for tx in &block.txs {
            for output in &tx.outputs {
                if seen
                    .insert(
                        output.coin.clone(),
                        SeenOutput {
                            tx_hash: tx.tx_hash.clone(),
                            encrypted_note: output.encrypted_note.clone(),
                            func_code: output.func_code,
                        },
                    )
                    .is_some()
                {
                    return Err(format!(
                        "Duplicate coin in compact block at height {}",
                        block.height
                    ));
                }
            }
        }
    }
    let mut extra_seen_by_h: HashMap<u32, HashSet<Vec<u8>>> = HashMap::new();
    for block in extra {
        let extra_seen = extra_seen_by_h.entry(block.height).or_default();
        if let Some(&slot) = index.get(&block.height) {
            let dest = &mut blocks[slot];
            if dest.hash != block.hash || dest.prev_hash != block.prev_hash {
                return Err(format!(
                    "Conflicting block hash while merging compact block at height {}",
                    block.height
                ));
            }
            if dest.timestamp == 0 {
                dest.timestamp = block.timestamp;
            }
            let pir_seen = pir_seen_by_h.get(&block.height);
            for mut tx in block.txs {
                let mut kept = Vec::with_capacity(tx.outputs.len());
                for output in tx.outputs {
                    if !extra_seen.insert(output.coin.clone()) {
                        return Err(format!(
                            "Duplicate coin in extra compact block at height {}",
                            block.height
                        ));
                    }
                    let current = SeenOutput {
                        tx_hash: tx.tx_hash.clone(),
                        encrypted_note: output.encrypted_note.clone(),
                        func_code: output.func_code,
                    };
                    if let Some(pir_copy) = pir_seen.and_then(|m| m.get(&output.coin)) {
                        if *pir_copy == current {
                            continue;
                        }
                        return Err(format!(
                            "Duplicate coin with conflicting payload while merging compact block at height {}",
                            block.height
                        ));
                    }
                    kept.push(output);
                }
                if kept.is_empty() {
                    continue;
                }
                tx.outputs = kept;
                if let Some(existing) = dest.txs.iter_mut().find(|row| row.tx_hash == tx.tx_hash) {
                    existing.outputs.extend(tx.outputs);
                } else {
                    dest.txs.push(tx);
                }
            }
        } else {
            for tx in &block.txs {
                for output in &tx.outputs {
                    if !extra_seen.insert(output.coin.clone()) {
                        return Err(format!(
                            "Duplicate coin in extra compact block at height {}",
                            block.height
                        ));
                    }
                }
            }
            index.insert(block.height, blocks.len());
            blocks.push(block);
        }
    }
    blocks.sort_by_key(|b| b.height);
    Ok(())
}

fn hashes_named_by(rows: &[proto::CompactOutputBody]) -> BTreeMap<u32, [u8; 32]> {
    let mut named = BTreeMap::new();
    for row in rows {
        if let Ok(h) = <[u8; 32]>::try_from(row.hash.as_slice()) {
            named.insert(row.height, h);
        }
        if let Some(prev_h) = row.height.checked_sub(1)
            && let Ok(ph) = <[u8; 32]>::try_from(row.prev_hash.as_slice())
        {
            named.insert(prev_h, ph);
        }
    }
    named
}

fn chain_was_replaced(
    anchors: &[(u32, [u8; 32])],
    named: &BTreeMap<u32, [u8; 32]>,
    from: u32,
) -> bool {
    anchors
        .iter()
        .filter(|(h, _)| *h <= from)
        .any(|(h, expected)| named.get(h).is_some_and(|got| got != expected))
}

struct OpenSession {
    handle: OmrSessionHandle,
    detector: UnifOmrClient,
    pir: CompactPirClient,
}

#[derive(Default)]
struct SessionSlot {
    open: Option<OpenSession>,
    renewed: bool,
}

struct WindowMessages {
    blocks: Vec<proto::CompactBlock>,
    end_hash: [u8; 32],
    overflow: Option<u32>,
}

impl SyncEngine {
    pub(super) async fn sync_unifomr_v4(
        &self,
        client: &mut LightwalletClient,
        tip: &proto::ChainTip,
        scan_start: u32,
        birthday: u32,
        tip_stale: bool,
    ) -> Result<SyncResult, Box<dyn Error>> {
        let wallet_secret: [u8; 32] = self
            .secret_keys
            .first()
            .and_then(|s| s.get(..32))
            .and_then(|s| s.try_into().ok())
            .ok_or("No wallet secret available for UnifOMR v4")?;
        let owner = state_owner(&self.server_url, self.network_byte, &wallet_secret);
        let (mut current_last_synced, _) = self.db.get_sync_state()?;
        if let Some(height) = self.db.load_v4_overflow(&owner, current_last_synced)? {
            return Err(Box::new(OmrOverflowError { height }));
        }

        let caps = client.get_omr_capabilities().await?;
        validate_omr_capabilities(&caps)?;

        match clue_keys::register_own_clue_keys(
            &self.db,
            &wallet_secret,
            &self.server_url,
            self.tls_pin_sha256.clone(),
            self.use_tor,
            self.network_byte,
        )
        .await
        {
            ClueKeyStatus::Registered | ClueKeyStatus::Unknown => {}
            ClueKeyStatus::DirectoryFull => {
                eprintln!(
                    "Notice: clue-key directory is full (512 entries, temporary limit). \
                     Sync keeps working; share clue keys offline via `moonshine clue-key export/import`."
                );
            }
            ClueKeyStatus::Failed => {
                eprintln!(
                    "Notice: clue-key registration did not complete; Moonshine will retry automatically."
                );
            }
        }

        let (plan_tip, counts, _more) = closed_range_counts(client, scan_start, tip.height).await?;
        let plan = plan_sync(scan_start, plan_tip, &counts)
            .map_err(|e| format!("published UnifOMR message counts: {e}"))?;

        let mut session = SessionSlot::default();
        let mut total_blocks = 0u32;
        let mut total_found = 0u32;
        let mut total_spent = 0u32;

        for segment in &plan {
            let from = segment.start_height.max(scan_start);
            let (start, end) = (segment.start_height, segment.end_height);
            let eff_tip = tip.height.max(end);
            let (padded_start, padded_end) = require_padded_range(start, end, eff_tip)?;

            let mut named = BTreeMap::new();
            let (blocks, window_end_hash, overflow) = match segment.retrieval {
                Retrieval::Full => {
                    // Request the exact published full segment (not re-padded) so
                    // short full segments inside split ranges work on lightwalletd.
                    let stream = client.get_compact_output_bodies(start, end).await?;
                    let rows = collect_bounded(stream, "GetCompactOutputBodies").await?;
                    named = hashes_named_by(&rows);
                    let blocks = compact_blocks_from_output_bodies(rows)?;
                    (blocks, None, None)
                }
                Retrieval::Unifomr => {
                    let messages = self
                        .read_v4_window(client, &mut session, &owner, &wallet_secret, segment, from)
                        .await?;
                    let mints = self
                        .fetch_token_mints_checked(client, padded_start, padded_end, segment)
                        .await?;
                    let mut blocks = messages.blocks;
                    merge_compact_blocks(&mut blocks, mints, (end, messages.end_hash))?;
                    (blocks, Some(messages.end_hash), messages.overflow)
                }
            };

            let anchors = self.db.get_synced_block_anchors()?;
            if chain_was_replaced(&anchors, &named, from) {
                tracing::warn!("the chain below the scanned height was replaced");
                let rewind_to = anchors
                    .iter()
                    .rev()
                    .find(|(h, expected)| {
                        *h < from && named.get(h).is_some_and(|got| got == expected)
                    })
                    .map_or(0, |(h, _)| *h);
                self.perform_reorg_rewind(rewind_to)?;
                return Ok(SyncResult {
                    blocks_scanned: total_blocks,
                    notes_found: total_found,
                    notes_spent: total_spent,
                    tip_height: tip.height,
                    tip_stale,
                    rewound: true,
                });
            }

            // Fetch commitments, nullifiers, and contract records unconditionally
            // before inspecting `apply_end` so traffic never reveals matches or overflow.
            let commitments = {
                let stream = client
                    .get_note_commitments(padded_start, padded_end)
                    .await?;
                collect_bounded(stream, "GetNoteCommitments").await?
            };
            let nullifiers = {
                let stream = client.get_nullifiers(padded_start, padded_end).await?;
                collect_bounded(stream, "GetNullifiers").await?
            };
            let contract_records = self
                .collect_contract_records(client, padded_start, padded_end)
                .await?;

            check_outputs_are_committed(&blocks, &commitments, start..=end, segment.retrieval)?;

            if let Some(scan_end) = apply_end(from, end, overflow) {
                let in_window: Vec<_> = blocks
                    .iter()
                    .filter(|b| height_in_scan_window(b.height, from, scan_end))
                    .cloned()
                    .collect();
                let notes_found = self.trial_decrypt_blocks(&in_window)?;
                total_found += notes_found;

                if notes_found > 0
                    && self
                        .tree_applied_recorded()
                        .is_some_and(|applied| applied >= from)
                {
                    self.reset_money_tree()?;
                }
                if self.db.merkle_from_genesis()
                    && self.db.get_meta("tree_state")?.is_some()
                    && self.tree_applied_recorded().is_none()
                    && current_last_synced > 0
                {
                    self.set_tree_applied_height(current_last_synced)?;
                }

                {
                    let mut probe = ClientRebuildProbe {
                        client,
                        scanned: None,
                    };
                    self.ensure_genesis_merkle(&mut probe, from, eff_tip)
                        .await?;
                    let filtered_commitments: Vec<_> = commitments
                        .iter()
                        .filter(|u| height_in_scan_window(u.height, from, scan_end))
                        .cloned()
                        .collect();
                    self.apply_note_commitments_from_updates(
                        &mut probe,
                        from,
                        scan_end,
                        tip,
                        Some(filtered_commitments),
                    )
                    .await?;
                }

                let _ = self.db.recompute_owned_nullifiers()?;
                let mut notes_spent = 0u32;
                for nf in &nullifiers {
                    if !height_in_scan_window(nf.height, from, scan_end) {
                        continue;
                    }
                    for nullifier in &nf.nullifiers {
                        let marked = self.db.mark_note_spent_at(nullifier, Some(nf.height))?;
                        if marked > 0 {
                            notes_spent += marked as u32;
                        }
                    }
                }
                total_spent += notes_spent;
                let _ = self.db.release_stale_reservations(
                    scan_end,
                    crate::db::WalletDb::RESERVATION_GRACE_BLOCKS,
                );

                self.apply_contract_records(&contract_records, from, scan_end)?;

                if scan_end > current_last_synced {
                    self.db.set_sync_height(scan_end)?;
                    match segment.retrieval {
                        Retrieval::Full => {
                            let mut block_anchors: Vec<(u32, [u8; 32])> = in_window
                                .iter()
                                .filter_map(|b| {
                                    Some((b.height, <[u8; 32]>::try_from(b.hash.as_slice()).ok()?))
                                })
                                .collect();
                            block_anchors.sort_unstable();
                            for (h, bh) in block_anchors.iter().rev().take(16).rev() {
                                let _ = self.db.record_synced_block_hash(*h, bh);
                            }
                            let tried = self
                                .trial_cursor()
                                .unwrap_or(0)
                                .max(birthday.saturating_sub(1));
                            if tried.saturating_add(1) >= from {
                                self.set_trial_cursor(scan_end.max(tried))?;
                            }
                        }
                        Retrieval::Unifomr => {
                            // Never anchor individual payment-block heights.
                            if scan_end == end
                                && let Some(end_hash) = window_end_hash
                            {
                                let _ = self.db.record_synced_block_hash(end, &end_hash);
                            }
                            let interval = crate::db::MERKLE_SNAPSHOT_INTERVAL;
                            if interval > 0 && scan_end >= interval {
                                let snap_h = scan_end - scan_end % interval;
                                if snap_h >= from
                                    && snap_h > current_last_synced
                                    && let Ok(super::engine::ServedBlockHash::Hash(bh)) =
                                        super::engine::tree_state_block_hash(client, snap_h).await
                                {
                                    let _ = self.db.record_synced_block_hash(snap_h, &bh);
                                }
                            }
                        }
                    }
                    if scan_end == tip.height {
                        if tip.height > 0 && tip.prev_hash.len() == 32 {
                            let _ = self
                                .db
                                .record_synced_block_hash(tip.height - 1, &tip.prev_hash);
                        }
                        if tip.hash.len() == 32 {
                            let _ = self.db.record_synced_block_hash(tip.height, &tip.hash);
                        }
                    }
                    current_last_synced = scan_end;
                }
                total_blocks = total_blocks.saturating_add(scan_end - from + 1);
            }

            if let Some(height) = overflow {
                self.db
                    .save_v4_overflow(&owner, current_last_synced, height)?;
                return Err(Box::new(OmrOverflowError { height }));
            }
        }

        Ok(SyncResult {
            blocks_scanned: total_blocks,
            notes_found: total_found,
            notes_spent: total_spent,
            tip_height: tip.height,
            tip_stale,
            rewound: false,
        })
    }

    async fn fetch_token_mints_checked(
        &self,
        client: &mut LightwalletClient,
        padded_start: u32,
        padded_end: u32,
        segment: &Segment,
    ) -> Result<Vec<proto::CompactBlock>, String> {
        let stream = client
            .get_compact_outputs_by_func(padded_start, padded_end, MONEY_FUNC_TOKEN_MINT)
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = collect_bounded(stream, "GetCompactOutputsByFunc")
            .await
            .map_err(|e| e.to_string())?;
        if let Some(other) = rows.iter().find(|r| r.func_code != MONEY_FUNC_TOKEN_MINT) {
            return Err(format!(
                "GetCompactOutputsByFunc returned function {} at height {} (expected {MONEY_FUNC_TOKEN_MINT})",
                other.func_code, other.height
            ));
        }
        rows.retain(|r| segment.contains(r.height));
        compact_blocks_from_output_bodies(rows)
    }

    async fn read_v4_window(
        &self,
        client: &mut LightwalletClient,
        slot: &mut SessionSlot,
        owner: &[u8; 32],
        wallet_secret: &[u8; 32],
        window: &Segment,
        from: u32,
    ) -> Result<WindowMessages, OmrRpcError> {
        let mut attempt = 1;
        loop {
            if slot.open.is_none() {
                slot.open = Some(self.open_v4_session(client, owner, wallet_secret).await?);
            }
            let Some(session) = &slot.open else {
                return Err(String::from("no UnifOMR v4 session").into());
            };
            let error = match self.v4_window_rounds(client, session, window, from).await {
                Ok(messages) => return Ok(messages),
                Err(error) => error,
            };
            match error.kind {
                OmrErrorKind::SessionLost => {
                    slot.open = None;
                    let _ = self.db.clear_v4_session(owner);
                    if std::mem::replace(&mut slot.renewed, true) {
                        return Err(error);
                    }
                    tracing::info!("the server dropped the UnifOMR v4 session; registering again");
                }
                OmrErrorKind::WindowChanged if attempt < WINDOW_ATTEMPTS => attempt += 1,
                _ => return Err(error),
            }
        }
    }

    async fn v4_window_rounds(
        &self,
        client: &mut LightwalletClient,
        session: &OpenSession,
        window: &Segment,
        from: u32,
    ) -> Result<WindowMessages, OmrRpcError> {
        let handle = &session.handle.handle;
        let digest = client.get_omr_digest(handle, window).await?;
        let heights =
            SlotHeights::from_bytes(&digest.slot_heights, window.start_height, window.end_height)?;
        let count = heights.message_count();
        if window.messages != Some(count as u32) {
            return Err(format!(
                "UnifOMR window at height {} has {count} messages, but {:?} were published",
                window.start_height, window.messages
            )
            .into());
        }
        let mut wanted = session
            .detector
            .decrypt_matching_slots(&digest.encrypted_digest, count)?;
        wanted.retain(|&slot| heights.height(slot).is_some_and(|height| height >= from));

        let layout = BucketLayout::new(count, &digest.window_end_hash)?;
        let schedule = Schedule::new(&layout, &heights, &wanted)?;
        let request = session.pir.build_request(&layout, &schedule)?;
        let response = client
            .fetch_compact_pir(handle, window, &digest.window_end_hash, &request)
            .await?;
        let messages = session
            .pir
            .decode_response(&layout, &heights, &request, &response)?;
        Ok(WindowMessages {
            blocks: blocks_from_v4_messages(
                messages.iter().map(|(_, m)| m),
                (window.end_height, digest.window_end_hash),
            )?,
            end_hash: digest.window_end_hash,
            overflow: schedule.overflow_height(),
        })
    }

    async fn open_v4_session(
        &self,
        client: &mut LightwalletClient,
        owner: &[u8; 32],
        wallet_secret: &[u8; 32],
    ) -> Result<OpenSession, OmrRpcError> {
        let detector = UnifOmrClient::from_wallet(&wallet_secret[..], self.network_byte)?;
        let now = unix_now();
        match self.db.load_v4_session(owner) {
            Ok(Some((handle, salt, expires_unix)))
                if expires_unix > now.saturating_add(SESSION_MARGIN_SECS) =>
            {
                return Ok(OpenSession {
                    pir: CompactPirClient::from_wallet(
                        &wallet_secret[..],
                        self.network_byte,
                        &salt,
                    )?,
                    handle: OmrSessionHandle {
                        handle,
                        expires_unix,
                    },
                    detector,
                });
            }
            Ok(_) => {}
            Err(e) => {
                return Err(crate::client::OmrRpcError::new(
                    crate::client::OmrErrorKind::Failed,
                    format!("saved UnifOMR v4 session is unreadable: {e}"),
                ));
            }
        }
        let mut salt = zeroize::Zeroizing::new([0u8; 32]);
        rand_core::OsRng.fill_bytes(&mut *salt);
        let pir = CompactPirClient::from_wallet(&wallet_secret[..], self.network_byte, &salt)?;
        let mut keys = detector.build_detection_key(self.network_byte)?;
        keys.extend_from_slice(&pir.build_eval_key(self.network_byte)?);
        let mut session = client.register_omr_session(keys).await?;
        let latest = now.saturating_add(MAX_SESSION_SECS);
        session.expires_unix = session.expires_unix.min(latest);
        self.db
            .save_v4_session(owner, &session.handle, &salt, session.expires_unix)
            .map_err(|e| format!("save UnifOMR v4 session: {e}"))?;
        Ok(OpenSession {
            handle: session,
            detector,
            pir,
        })
    }
}
