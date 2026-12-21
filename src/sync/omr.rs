use super::*;

/// One window's UnifOMR detection result.
pub struct OmrDetection {
    /// Heights of the matched messages (sorted, de-duplicated).
    pub heights: Vec<u32>,
    /// Matched digest slots: the Round-2 PIR selection.
    pub slots: Vec<usize>,
    /// Messages in the window (the PIR database size).
    pub message_count: usize,
    /// `Some(h)` when the server truncated the digest and covered only up to `h`.
    pub covered_end: Option<u32>,
    /// Digest slot → block height. `slots[k]` names the slot of decoded message `k`.
    pub slot_heights: Vec<u32>,
    /// Round-1 hash of the block at the digest window's end height.
    pub window_end_hash: Option<[u8; 32]>,
}

/// A 32-byte block hash, or `None` when the field was left empty.
pub(super) fn optional_block_hash(bytes: &[u8]) -> Result<Option<[u8; 32]>, String> {
    if bytes.is_empty() {
        return Ok(None);
    }
    <[u8; 32]>::try_from(bytes)
        .map(Some)
        .map_err(|_| format!("block hash is {} bytes (expected 32)", bytes.len()))
}

/// Round-1 `window_end_hash` for a digest.
///
/// An empty window may omit the hash: Round 2 has no messages to bind.
/// A window with messages (`slot_heights` non-empty) must carry exactly 32
/// bytes. An empty or short hash is a stripped Round-2 binding, not a downgrade
/// the client can ignore.
pub(super) fn require_window_end_hash(
    bytes: &[u8],
    slot_heights: &[u32],
) -> Result<Option<[u8; 32]>, String> {
    if slot_heights.is_empty() {
        return optional_block_hash(bytes);
    }
    let hash: [u8; 32] = bytes.try_into().map_err(|_| {
        format!(
            "UnifOMR digest lists {} messages but window_end_hash is {} bytes (expected 32); refusing an unbound Round 2",
            slot_heights.len(),
            bytes.len()
        )
    })?;
    Ok(Some(hash))
}

/// Scan cursor after a truncated UnifOMR digest.
///
/// `covered_end < scan_start` means the server did not cover the block the
/// wallet still has to scan. Clamping the cursor up to `scan_start` would
/// mark that block synced. That is an error.
pub(super) fn scan_end_after_digest(
    scan_start: u32,
    scan_end: u32,
    covered_end: Option<u32>,
) -> Result<u32, String> {
    match covered_end {
        Some(covered) if covered < scan_start => Err(format!(
            "UnifOMR digest covered only through height {covered}, before scan start {scan_start}; refusing to skip the uncovered block"
        )),
        Some(covered) if covered < scan_end => Ok(covered),
        _ => Ok(scan_end),
    }
}

/// Decrypt UnifOMR Round-1 digest(s) and collect the matching message slots.
///
/// Slot `i` matches iff its clue is pertinent; `slot_heights[i]` is its height.
/// Single-key responses are unframed; multi-key responses are length-prefixed
/// frames (one digest per detection key), matching lightwalletd.
pub(super) fn decrypt_unif_omr_slots(
    clients: &[darkfi_lightwalletd::unifomr::UnifOmrClient],
    encrypted_digest: &[u8],
    message_count: usize,
) -> Result<Vec<usize>, Box<dyn std::error::Error>> {
    use std::collections::BTreeSet;

    if clients.is_empty() {
        return Err("No UnifOMR clients for digest decrypt".into());
    }
    if clients.len() == 1 {
        return Ok(clients[0]
            .decrypt_matching_slots(encrypted_digest, message_count)
            .map_err(|e| format!("UnifOMR digest decrypt failed: {e}"))?);
    }
    let mut slots = BTreeSet::new();
    let mut off = 0usize;
    for (i, client_crypto) in clients.iter().enumerate() {
        let len_bytes = encrypted_digest
            .get(off..off + 4)
            .ok_or_else(|| format!("truncated multi-key UnifOMR digest at key[{i}]"))?;
        let len = u32::from_le_bytes(len_bytes.try_into().expect("4 bytes")) as usize;
        off += 4;
        let frame = encrypted_digest
            .get(off..off + len)
            .ok_or_else(|| format!("truncated UnifOMR digest frame for key[{i}]"))?;
        off += len;
        slots.extend(
            client_crypto
                .decrypt_matching_slots(frame, message_count)
                .map_err(|e| format!("UnifOMR digest decrypt failed for key[{i}]: {e}"))?,
        );
    }
    Ok(slots.into_iter().collect())
}

/// Partial compact blocks holding only the PIR-retrieved outputs.
///
/// `messages[k]` is the entry for digest slot `slots[k]`, and its height must
/// be `slot_heights[slots[k]]`. A transaction lists only the outputs that were
/// actually retrieved, in slot order. There is no placeholder for a missing
/// output: a dense `resize` to `output_index` would allocate `u32::MAX` slots.
/// Blocks and transactions keep first-seen order.
///
/// Fails closed on a repeated `(height, tx_hash, output_index)` or coin, on
/// two different block or parent hashes for one height, on an `output_index`
/// past [`darkfi_lightwalletd::unifomr::MAX_PIR_OUTPUT_INDEX`], and, when
/// `window_end` is `Some((height, hash))`, on an entry at that height whose
/// block hash is not the Round-1 hash.
pub(super) fn blocks_from_pir_messages(
    messages: &[darkfi_lightwalletd::unifomr::PirMessage],
    slots: &[usize],
    slot_heights: &[u32],
    window_end: Option<(u32, [u8; 32])>,
) -> Result<Vec<crate::client::proto::CompactBlock>, String> {
    use std::collections::{HashMap, HashSet};

    use crate::client::proto::{CompactBlock, CompactOutput, CompactTx};

    if messages.len() != slots.len() {
        return Err(format!(
            "PIR returned {} messages for {} selected slots",
            messages.len(),
            slots.len()
        ));
    }
    let mut blocks: Vec<CompactBlock> = Vec::new();
    let mut block_at: HashMap<u32, usize> = HashMap::new();
    let mut tx_at: HashMap<(u32, [u8; 32]), usize> = HashMap::new();
    let mut outputs_seen: HashSet<(u32, [u8; 32], u32)> = HashSet::new();
    let mut coins_seen: HashSet<[u8; 32]> = HashSet::new();
    for (m, &slot) in messages.iter().zip(slots) {
        let expected = *slot_heights.get(slot).ok_or_else(|| {
            format!(
                "PIR slot {slot} is outside the {}-message window",
                slot_heights.len()
            )
        })?;
        if m.height != expected {
            return Err(format!(
                "PIR message for slot {slot} is at height {} (digest says {expected})",
                m.height
            ));
        }
        if m.output_index > darkfi_lightwalletd::unifomr::MAX_PIR_OUTPUT_INDEX {
            return Err(format!(
                "PIR message at height {} has output_index {} (max {})",
                m.height,
                m.output_index,
                darkfi_lightwalletd::unifomr::MAX_PIR_OUTPUT_INDEX
            ));
        }
        if let Some((end_height, end_hash)) = window_end
            && m.height == end_height
            && m.block_hash != end_hash
        {
            return Err(format!(
                "PIR message at height {end_height} is not on the Round-1 chain"
            ));
        }
        if !outputs_seen.insert((m.height, m.tx_hash, m.output_index)) {
            return Err(format!(
                "PIR returned output {} of one transaction twice at height {}",
                m.output_index, m.height
            ));
        }
        if !coins_seen.insert(m.coin) {
            return Err(format!("PIR returned one coin twice (height {})", m.height));
        }
        let block_idx = match block_at.get(&m.height) {
            Some(&i) => {
                let block = &blocks[i];
                if block.hash.as_slice() != m.block_hash.as_slice()
                    || block.prev_hash.as_slice() != m.prev_hash.as_slice()
                {
                    return Err(format!(
                        "PIR messages disagree on the block at height {}",
                        m.height
                    ));
                }
                i
            }
            None => {
                blocks.push(CompactBlock {
                    height: m.height,
                    hash: m.block_hash.to_vec(),
                    prev_hash: m.prev_hash.to_vec(),
                    ..Default::default()
                });
                block_at.insert(m.height, blocks.len() - 1);
                blocks.len() - 1
            }
        };
        let block = &mut blocks[block_idx];
        let tx_idx = *tx_at.entry((m.height, m.tx_hash)).or_insert_with(|| {
            block.txs.push(CompactTx {
                tx_hash: m.tx_hash.to_vec(),
                ..Default::default()
            });
            block.txs.len() - 1
        });
        block.txs[tx_idx].outputs.push(CompactOutput {
            coin: m.coin.to_vec(),
            encrypted_note: m.encrypted_note.clone(),
            omr_metadata_enc: m.omr_metadata_enc.clone(),
            func_code: u32::from(m.func_code),
            ..Default::default()
        });
    }
    Ok(blocks)
}

/// True when `height` is inside the inclusive scan window.
pub fn height_in_scan_window(height: u32, start: u32, end: u32) -> bool {
    height >= start && height <= end
}

/// Pad a block range to a power-of-2 bucket boundary (P6 — mobile parity).
///
/// Rounds the range to the next power-of-2 bucket size (minimum 1024 blocks)
/// and aligns the start to a bucket boundary. End is clamped to `tip`.
///
/// ```text
/// pad_block_range(42000, 42500, tip) → (~41984, min(43007, tip))
/// pad_block_range(100, 100, tip)     → (0, min(1023, tip))
/// ```
pub fn pad_block_range(start: u32, end: u32, tip: u32) -> (u32, u32) {
    let range_size = end.saturating_sub(start).saturating_add(1);
    let bucket = range_size.max(MIN_BUCKET_SIZE).next_power_of_two();

    let aligned_start = (start / bucket) * bucket;
    let mut aligned_end = aligned_start.saturating_add(bucket).saturating_sub(1);

    while aligned_end < end {
        aligned_end = aligned_end.saturating_add(bucket);
    }

    (aligned_start, aligned_end.min(tip))
}

/// A wire range lightwalletd accepts for commitments, nullifiers, and compact
/// output bodies, i.e. any shape [`pad_block_range`] emits, with a span of at
/// most [`MAX_RANGE_PER_REQUEST`]. `start` sits on a multiple of
/// `max(next_pow2(span) / 2, MIN_BUCKET_SIZE)`, and the span is either a power
/// of two of at least [`MIN_BUCKET_SIZE`] or a bucket cut short at `tip`. The
/// server also takes unaligned power-of-two spans; refusing them here keeps a
/// raw chunk start off the wire.
pub fn padded_range_accepted(start: u32, end: u32, tip: u32) -> bool {
    if start > end || end > tip {
        return false;
    }
    let span = u64::from(end - start) + 1;
    if span > u64::from(MAX_RANGE_PER_REQUEST) {
        return false;
    }
    let full = span.max(u64::from(MIN_BUCKET_SIZE)).next_power_of_two();
    let align = (full / 2).max(u64::from(MIN_BUCKET_SIZE));
    if u64::from(start) % align != 0 {
        return false;
    }
    span == full || end == tip
}

/// Pad `[start, end]` and refuse to return a range the server would reject.
pub fn require_padded_range(start: u32, end: u32, tip: u32) -> Result<(u32, u32), String> {
    if start > end {
        return Err(format!("invalid block range {start}..={end}"));
    }
    if start > tip {
        return Err(format!(
            "block range {start}..={end} starts above tip {tip}"
        ));
    }
    let end = end.min(tip);
    // Re-padding a two-bucket window can widen it, so keep one already padded.
    if padded_range_accepted(start, end, tip) {
        return Ok((start, end));
    }
    let (padded_start, padded_end) = pad_block_range(start, end, tip);
    if !padded_range_accepted(padded_start, padded_end, tip) {
        return Err(format!(
            "refusing unpadded or oversized range {padded_start}..={padded_end} (tip {tip})"
        ));
    }
    Ok((padded_start, padded_end))
}

/// Where note discovery starts.
///
/// `--force-trial` follows `trial_synced_height` (missing means "start at the
/// birthday") so clue-less payments hidden by an earlier strict scan are
/// decrypted. The Money tree cursor is intentionally not part of that start:
/// commitments already applied are skipped in `apply_note_commitments`.
pub fn note_scan_start(
    force_trial: bool,
    trial_cursor: Option<u32>,
    last_synced: u32,
    birthday: u32,
    merkle_from_genesis: bool,
    tree_applied: u32,
) -> u32 {
    if force_trial {
        return match trial_cursor {
            Some(covered) => covered.saturating_add(1).max(birthday),
            None => birthday,
        };
    }
    scan_start_for_sync(last_synced, birthday, merkle_from_genesis, tree_applied)
}

/// First height to scan after optional checkpoint state.
///
/// Note discovery scans every block from birthday to tip (default trial decrypt).
/// A Money-tree checkpoint snapshot (`tree_applied`) only skips commitment replay
/// in `apply_note_commitments`, never trial decryption.
pub fn scan_start_for_sync(
    last_synced: u32,
    birthday: u32,
    _merkle_from_genesis: bool,
    _tree_applied: u32,
) -> u32 {
    if last_synced == 0 {
        birthday
    } else {
        last_synced.saturating_add(1).max(birthday)
    }
}

/// `birthday == 0` asks for the latest snapshot. Any other birthday is the
/// preferred height (greatest snapshot `<=` birthday).
pub fn preferred_checkpoint_height(birthday: u32) -> u32 {
    birthday
}

/// Accept the greatest snapshot at or below the birthday. A birthday of 0
/// means "latest", so any returned height is acceptable.
pub fn checkpoint_snapshot_accepted(snapshot_height: u32, birthday: u32) -> bool {
    birthday == 0 || snapshot_height <= birthday
}

/// `expires_unix == 0` means the server did not set an expiry.
pub fn pool_handle_usable(expires_unix: u64, now_unix: u64) -> bool {
    expires_unix == 0 || now_unix < expires_unix
}

pub(super) fn grpc_code_is(err: &(dyn std::error::Error + 'static), code: tonic::Code) -> bool {
    err.downcast_ref::<tonic::Status>()
        .is_some_and(|status| status.code() == code)
}

pub(super) fn checkpoint_status_falls_back(err: &(dyn std::error::Error + 'static)) -> bool {
    grpc_code_is(err, tonic::Code::NotFound) || grpc_code_is(err, tonic::Code::FailedPrecondition)
}

pub(super) fn rebuild_detection_keys(
    clients: &[darkfi_lightwalletd::unifomr::UnifOmrClient],
    network: u8,
) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let mut keys = Vec::with_capacity(clients.len());
    for client in clients {
        keys.push(client.build_detection_key(network)?);
    }
    if keys.is_empty() {
        return Err("no detection key to re-register".into());
    }
    Ok(keys)
}

/// The live detection-key pool handle for this server and network, from the
/// wallet DB, or `None` when absent or expired.
pub(super) fn detection_pool_handle(
    db: &WalletDb,
    server: &str,
    network: u8,
) -> Option<crate::db::Secret> {
    let (handle, expires_unix) = db
        .omr_pool_handle(server, network)
        .inspect_err(|e| tracing::warn!("stored detection pool handle is unreadable: {e}"))
        .ok()
        .flatten()?;
    if pool_handle_usable(expires_unix, unix_now()) {
        Some(handle)
    } else {
        clear_detection_pool(db, server, network);
        None
    }
}

pub(super) fn store_detection_pool(
    db: &WalletDb,
    server: &str,
    network: u8,
    handle: &[u8],
    expires_unix: u64,
) {
    if let Err(e) = db.set_omr_pool_handle(server, network, handle, expires_unix) {
        tracing::debug!("detection pool handle not stored: {e}");
    }
}

pub(super) fn clear_detection_pool(db: &WalletDb, server: &str, network: u8) {
    let _ = db.clear_omr_pool_handle(server, network);
}

pub(super) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
