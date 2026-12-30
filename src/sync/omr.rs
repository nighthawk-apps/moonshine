use super::*;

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

/// A wire range lightwalletd accepts for commitments, nullifiers, and padded
/// output bodies, i.e. any shape [`pad_block_range`] emits, with a span of at
/// most [`MAX_RANGE_PER_REQUEST`].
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
/// birthday") so clue-less payments hidden by an earlier UnifOMR v4 scan are
/// decrypted. The Money tree cursor is intentionally not part of that start.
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

pub(super) fn grpc_code_is(err: &(dyn std::error::Error + 'static), code: tonic::Code) -> bool {
    err.downcast_ref::<tonic::Status>()
        .is_some_and(|status| status.code() == code)
}

pub(super) fn checkpoint_status_falls_back(err: &(dyn std::error::Error + 'static)) -> bool {
    grpc_code_is(err, tonic::Code::NotFound) || grpc_code_is(err, tonic::Code::FailedPrecondition)
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
