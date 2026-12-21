use super::*;

/// Sync engine state.
pub struct SyncEngine {
    pub db: WalletDb,
    pub server_url: String,
    pub secret_keys: Vec<crate::db::Secret>,
    /// Hex SHA-256 of leaf cert DER (from config).
    pub tls_pin_sha256: Option<String>,
    /// OMR network byte: mainnet=0x00, else 0x01.
    pub network_byte: u8,
    /// S18: skip OMR and trial-decrypt the full scan window.
    pub force_trial: bool,
    /// When true, never supplemental-trial-decrypt empty OMR / inter-match gaps.
    pub strict_omr: bool,
    /// Local compact-block cache (beside wallet DB). Optional for tests.
    /// Route remote lightwalletd traffic through embedded Tor (config `use_tor`).
    pub use_tor: bool,
    /// Configured network name (`mainnet` / `testnet` / `localnet`) when known.
    pub network_name: Option<String>,
}

impl Drop for SyncEngine {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for sk in &mut self.secret_keys {
            sk.zeroize();
        }
    }
}

impl SyncEngine {
    /// Create a new sync engine.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: WalletDb,
        server_url: &str,
        secret_keys: Vec<crate::db::Secret>,
        tls_pin_sha256: Option<String>,
        network_byte: u8,
        force_trial: bool,
        strict_omr: bool,
        use_tor: bool,
    ) -> Self {
        Self {
            db,
            server_url: server_url.to_string(),
            secret_keys,
            tls_pin_sha256,
            network_byte,
            force_trial,
            strict_omr,
            use_tor,
            network_name: None,
        }
    }

    /// Attach full config network name so `localnet` vs `testnet` is strictly checked.
    pub fn with_network(mut self, network: &str) -> Self {
        self.network_name = Some(network.to_string());
        self
    }

    /// Run a single sparse OMR sync cycle (or force-trial full decrypt).
    pub async fn sync_once(&self) -> Result<SyncResult, Box<dyn std::error::Error>> {
        let mut client = LightwalletClient::new(&self.server_url, self.tls_pin_sha256.clone())
            .with_tor(self.use_tor);

        let info = client.get_light_info().await?;
        let tip_stale = tip_poll_is_stale(info.tip_fetched_unix);
        if let Some(ref net) = self.network_name {
            ensure_chain_matches_network_name(&info.chain_name, net)?;
        } else {
            ensure_chain_matches_network(&info.chain_name, self.network_byte)?;
        }

        let tip = client.get_chain_tip().await?;
        let tip_height = tip.height;
        let _ = self.db.note_seen_tip(tip_height);

        let (last_synced, birthday) = self.db.get_sync_state()?;

        // Reorg / tip regression: invalidate notes + txs above fork point, then rewind.
        // Never clamp above `tip_height` (avoids an infinite loop when `tip_height < birthday`).
        if tip_height < last_synced {
            let rewind_to = reorg_rewind_height(tip_height);
            tracing::warn!(
                "Chain tip {} is below last synced {} — rewinding sync height to {}",
                tip_height,
                last_synced,
                rewind_to
            );
            self.perform_reorg_rewind(rewind_to)?;
            return Ok(SyncResult {
                blocks_scanned: 0,
                notes_found: 0,
                notes_spent: 0,
                tip_height,
                tip_stale,
                rewound: true,
            });
        }

        // Same-height and longer-chain reorg detection: verify hash continuity at `last_synced`.
        if last_synced > 0
            && let Some(ancestor) = self
                .detect_hash_reorg_ancestor(&mut client, last_synced, &tip)
                .await?
        {
            tracing::warn!(
                "Chain reorg detected at synced height {} — rewinding to common ancestor {}",
                last_synced,
                ancestor
            );
            self.perform_reorg_rewind(ancestor)?;
            return Ok(SyncResult {
                blocks_scanned: 0,
                notes_found: 0,
                notes_spent: 0,
                tip_height,
                tip_stale,
                rewound: true,
            });
        }

        // Fresh/birthday/rescanned wallet with no owned notes and no tree yet:
        // install the greatest snapshot <= birthday, or the latest snapshot when
        // the wallet has no birthday. NOT_FOUND and a tip-only server fall through
        // to commitment replay.
        //
        // The snapshot only seeds the Money Merkle tree. Do **not** advance the
        // note cursor to the tip — trial decrypt (the default) still has to walk
        // birthday..=tip or a tip snapshot would hide every prior payment until
        // `--force-trial`.
        let no_owned_notes = self.db.list_owned_commitments()?.is_empty();
        if !self.db.merkle_from_genesis()
            && self.tree_applied_recorded().is_none()
            && no_owned_notes
            && tip_height > 0
        {
            let _ = self.try_install_checkpoint(&mut client, birthday).await?;
        }
        let (last_synced, birthday) = self.db.get_sync_state()?;
        // `--force-trial` keeps its own cursor. A strict sync records heights
        // as scanned without decrypting clue-less payments, and a later
        // `--force-trial` must walk those heights again. The Money tree cursor
        // stays where it is so the replay does not append the same leaves twice.
        let trial_cursor = self.trial_cursor();
        let force_backfill =
            self.force_trial && trial_cursor.unwrap_or(birthday.saturating_sub(1)) < tip_height;

        if last_synced >= tip_height && !force_backfill {
            if !self.db.merkle_from_genesis()
                || self.db.get_meta("tree_state")?.is_none()
                || self.tree_applied_height() < last_synced
            {
                eprintln!(
                    "Money Merkle tree is missing pre-birthday / height-0 leaves; \
                     rebuilding from genesis so spend roots match the chain..."
                );
                self.rebuild_money_tree_from_genesis().await?;
            }
            if last_synced == tip_height && tip.hash.len() == 32 {
                let _ = self.db.record_synced_block_hash(tip_height, &tip.hash);
            }
            return Ok(SyncResult {
                blocks_scanned: 0,
                notes_found: 0,
                notes_spent: 0,
                tip_height,
                tip_stale,
                rewound: false,
            });
        }

        // last_synced == 0 means never synced (or rescan-to-genesis), not
        // "already applied height 0", unless a snapshot already installed the tree.
        let scan_start = note_scan_start(
            self.force_trial,
            trial_cursor,
            last_synced,
            birthday,
            self.db.merkle_from_genesis(),
            self.tree_applied_height(),
        );
        if scan_start > tip_height {
            self.db.set_sync_height(tip_height)?;
            if tip.hash.len() == 32 {
                let _ = self.db.record_synced_block_hash(tip_height, &tip.hash);
            }
            return Ok(SyncResult {
                blocks_scanned: 0,
                notes_found: 0,
                notes_spent: 0,
                tip_height,
                tip_stale,
                rewound: false,
            });
        }
        // May be clamped down below if the server truncates the OMR digest at its
        // DoS cap; the dropped tail is then re-scanned on the next cycle.
        let mut scan_end = tip_height.min(scan_start + MAX_BLOCKS_PER_REQUEST - 1);

        let (padded_start, padded_end) = pad_block_range(scan_start, scan_end, tip_height);

        jittered_sleep(POLL_BASE_SECS).await;

        // Matching heights for sparse UnifOMR only. Default sync never dials
        // UnifOMR (server builds ship without `unifomr`); go straight to
        // padded GetCompactOutputBodies trial decrypt.
        let mut detection: Option<OmrDetection> = None;
        let matching_heights: Vec<u32> = if !self.strict_omr || self.force_trial {
            if self.force_trial {
                tracing::warn!("--force-trial: skipping OMR; full-range trial decrypt");
            }
            (scan_start..=scan_end).collect()
        } else {
            match self
                .try_omr_detect(&mut client, padded_start, padded_end)
                .await
            {
                Ok(found) => {
                    let heights = found.heights.clone();
                    let covered_end = found.covered_end;
                    detection = Some(found);
                    // Server truncated at its DoS cap: clamp the scan cursor to the
                    // covered end so the dropped tail is re-requested next cycle.
                    // A covered end before `scan_start` did not include the block
                    // we would otherwise mark synced. Fail closed.
                    scan_end = scan_end_after_digest(scan_start, scan_end, covered_end)?;
                    let filtered: Vec<u32> = heights
                        .into_iter()
                        .filter(|h| *h >= scan_start && *h <= scan_end)
                        .collect();
                    tracing::debug!(
                        "OMR detection returned {} matching blocks in range [{}, {}]",
                        filtered.len(),
                        scan_start,
                        scan_end
                    );
                    filtered
                }
                Err(e) => {
                    let redacted = redact_sync_error(&e.to_string());
                    return Err(format!(
                        "OMR detection failed ({}); strict UnifOMR refuses trial-decrypt \
                         fallback (tip not advanced).",
                        redacted
                    )
                    .into());
                }
            }
        };

        // 1) Compact blocks for trial decrypt — run BEFORE Merkle tree construction
        //    so that discovered coins are in the DB when the tree is built (allowing
        //    inline marking of owned positions).
        let mut notes_found = 0u32;
        let mut window_anchors: Vec<(u32, [u8; 32])> = Vec::new();
        let collect_anchors = |blocks: &[crate::client::proto::CompactBlock],
                               out: &mut Vec<(u32, [u8; 32])>| {
            for b in blocks {
                if b.hash.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&b.hash);
                    out.push((b.height, arr));
                }
            }
        };
        // Default and `--force-trial` trial-decrypt the full padded window so
        // clue-less payments (`drk`, other lightwalletds) are received.
        let use_full_window_trial = self.force_trial || !self.strict_omr;
        let heights_to_fetch: Vec<u32> = if use_full_window_trial {
            (scan_start..=scan_end).collect()
        } else {
            matching_heights.clone()
        };
        if matching_heights.is_empty() && self.strict_omr && !self.force_trial {
            tracing::info!(
                "OMR returned 0 matches in [{scan_start}, {scan_end}] — \
                 skipping trial decrypt (--strict-omr)"
            );
        }

        if use_full_window_trial {
            tracing::info!(
                "Trial-decrypting compact blocks [{scan_start}, {scan_end}] \
                 via lightwalletd GetCompactOutputBodies"
            );
            let blocks = self
                .fetch_padded_window_blocks(&mut client, scan_start, scan_end, tip_height)
                .await?;
            let in_window: Vec<_> = blocks
                .iter()
                .filter(|block| height_in_scan_window(block.height, scan_start, scan_end))
                .cloned()
                .collect();
            collect_anchors(&in_window, &mut window_anchors);
            notes_found += self.trial_decrypt_blocks(&in_window)?;
            self.store_contract_records(&mut client, padded_start, padded_end)
                .await?;
        } else {
            // Strict UnifOMR: one fixed-shape PIR round per window, whether or
            // not anything matched, so the traffic does not reveal the result.
            let detection = detection
                .as_ref()
                .ok_or("strict UnifOMR sync has no detection result")?;
            let blocks = self
                .fetch_omr_messages(&mut client, padded_start, padded_end, detection)
                .await?;
            let got: std::collections::HashSet<u32> = blocks.iter().map(|b| b.height).collect();
            if let Some(h) = heights_to_fetch.iter().find(|h| !got.contains(h)) {
                return Err(
                    format!("Missing PIR entry for matching height {h}; tip not advanced").into(),
                );
            }
            let mut in_window: Vec<_> = blocks
                .into_iter()
                .filter(|block| height_in_scan_window(block.height, scan_start, scan_end))
                .collect();
            let extra: Vec<_> = self
                .fetch_outputs_by_func(&mut client, padded_start, padded_end, MONEY_FUNC_TOKEN_MINT)
                .await?
                .into_iter()
                .filter(|block| height_in_scan_window(block.height, scan_start, scan_end))
                .collect();
            let extra = dedup_extra_blocks_against_window(&in_window, extra);
            in_window.extend(extra);
            collect_anchors(&in_window, &mut window_anchors);
            self.store_contract_records(&mut client, padded_start, padded_end)
                .await?;
            notes_found += self.trial_decrypt_blocks(&in_window)?;
        }

        // 2) Note commitments → Merkle tree.
        //    Trial decrypt has already inserted owned coins so they can be marked.
        //    Pre-birthday heights are backfilled first; never append birthday..tip
        //    onto a dummy-only tree (that is Money Custom(5) on spend).
        // A snapshot installed above skips 0..=snapshot. The suffix up to the
        // birthday is the only pre-scan replay.
        // Wallets synced before `tree_applied_height` existed already hold a
        // tree through `last_synced`. Stamp that cursor so a backfill does not
        // append those leaves a second time.
        // If notes were newly discovered in a range where the Merkle tree was
        // already stamped ahead (e.g. from a checkpoint snapshot or an earlier
        // clue-less scan), the snapshot tree never marked our owned leaf positions.
        // Reset the tree to genesis so ensure_genesis_merkle + apply_note_commitments
        // rebuild and mark every owned coin at its exact leaf position.
        if notes_found > 0
            && self
                .tree_applied_recorded()
                .is_some_and(|applied| applied >= scan_start)
        {
            tracing::info!(
                "Rebuilding Merkle tree from genesis: {} note(s) discovered at or below tree_applied_height ({:?})",
                notes_found,
                self.tree_applied_recorded()
            );
            let mut out = Vec::new();
            darkfi_serial::Encodable::encode(&genesis_money_tree(), &mut out)
                .map_err(|e| format!("encode genesis tree: {e}"))?;
            self.db.save_money_tree_state(&out, 0, false)?;
            self.db.delete_meta("tree_applied_height")?;
        }

        if self.db.merkle_from_genesis()
            && self.db.get_meta("tree_state")?.is_some()
            && self.tree_applied_recorded().is_none()
            && last_synced > 0
        {
            self.set_tree_applied_height(last_synced)?;
        }
        self.ensure_genesis_merkle(&mut client, scan_start, tip_height)
            .await?;
        let merkle_complete = scan_start == 0 || self.db.merkle_from_genesis();
        self.apply_note_commitments(
            &mut client,
            scan_start,
            scan_end,
            tip_height,
            merkle_complete,
        )
        .await?;

        // 3) Nullifiers → mark spent (full scan range, padded on the wire)
        let notes_spent = self
            .apply_nullifiers_range(&mut client, scan_start, scan_end, tip_height)
            .await?;
        // Judge reservations against what was scanned, not the chain tip: on a
        // multi-batch catch-up the spend may sit in a block past `scan_end`, and
        // releasing it here would show a spent note as spendable if sync stops.
        match self
            .db
            .release_stale_reservations(scan_end, crate::db::WalletDb::RESERVATION_GRACE_BLOCKS)
        {
            Ok(n) if n > 0 => eprintln!(
                "  released {n} unconfirmed reservation(s); those txs did not land within {} blocks",
                crate::db::WalletDb::RESERVATION_GRACE_BLOCKS
            ),
            Ok(_) => {}
            Err(e) => eprintln!("  warning: release stale reservations failed: {e}"),
        }

        // Tip advance: commitments + nullifiers done; sparse fetches succeeded.
        // A force-trial backfill must not rewind a cursor that is already at the tip.
        if scan_end > last_synced {
            self.db.set_sync_height(scan_end)?;
            // Record hashes solely from the tip RPC or the already-fetched padded window
            // so we never leak the exact sync cursor via unpadded GetBlock(height).
            for (h, bh) in window_anchors.iter().rev().take(16).rev() {
                let _ = self.db.record_synced_block_hash(*h, bh);
            }
            if scan_end == tip_height {
                if tip_height > 0 && tip.prev_hash.len() == 32 {
                    let _ = self
                        .db
                        .record_synced_block_hash(tip_height - 1, &tip.prev_hash);
                }
                if tip.hash.len() == 32 {
                    let _ = self.db.record_synced_block_hash(tip_height, &tip.hash);
                }
            }
            // Strict UnifOMR can only check a hash at a snapshot boundary later
            // (GetTreeState serves no other height below the tip). Anchor the
            // boundary this window just scanned; one scanned by an earlier
            // window may already be on another chain, so it is not recorded now.
            if self.strict_omr {
                let interval = snapshot_interval();
                if interval > 0 && scan_end >= interval {
                    let snap_h = scan_end - scan_end % interval;
                    let already_anchored = snap_h <= last_synced
                        || self
                            .db
                            .get_synced_block_anchors()
                            .ok()
                            .is_some_and(|a| a.iter().any(|(h, _)| *h == snap_h));
                    if !already_anchored
                        && let Ok(ServedBlockHash::Hash(bh)) =
                            tree_state_block_hash(&mut client, snap_h).await
                    {
                        let _ = self.db.record_synced_block_hash(snap_h, &bh);
                    }
                }
            }
        }
        if self.force_trial {
            self.set_trial_cursor(scan_end)?;
        }

        Ok(SyncResult {
            blocks_scanned: scan_end - scan_start + 1,
            notes_found,
            notes_spent,
            tip_height,
            tip_stale,
            rewound: false,
        })
    }

    pub(super) fn perform_reorg_rewind(
        &self,
        rewind_to: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match self.db.invalidate_above_height(rewind_to) {
            Ok((notes, txs)) => {
                if notes > 0 || txs > 0 {
                    tracing::warn!(
                        "Reorg recovery: invalidated {} notes, {} transactions above height {}",
                        notes,
                        txs,
                        rewind_to
                    );
                }
            }
            Err(e) => {
                tracing::error!(
                    "Failed to invalidate above {}: {e} — falling back to full rescan",
                    rewind_to
                );
                if let Err(reset_err) = self.db.reset_for_rescan(rewind_to) {
                    tracing::error!(
                        "reset_for_rescan also failed: {reset_err} — setting sync height only"
                    );
                    self.db.set_sync_height(rewind_to)?;
                }
            }
        }
        Ok(())
    }

    /// Verify block hash continuity at `last_synced`. Returns `Some(common_ancestor)`
    /// when a same-height or longer-chain reorg is detected.
    pub(super) async fn detect_hash_reorg_ancestor(
        &self,
        client: &mut LightwalletClient,
        last_synced: u32,
        tip: &crate::client::proto::ChainTip,
    ) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let anchors = self.db.get_synced_block_anchors()?;
        let stored_at_last = anchors
            .iter()
            .rev()
            .find(|(h, _)| *h == last_synced)
            .map(|(_, bh)| *bh)
            .or_else(|| {
                self.db
                    .get_last_synced_hash()
                    .ok()
                    .flatten()
                    .filter(|(h, _)| *h == last_synced)
                    .map(|(_, bh)| bh)
            });
        let Some(expected_hash) = stored_at_last else {
            return Ok(None);
        };

        let chain_matches = if tip.height == last_synced && tip.hash.len() == 32 {
            tip.hash.as_slice() == expected_hash.as_slice()
        } else if tip.height == last_synced.saturating_add(1) && tip.prev_hash.len() == 32 {
            tip.prev_hash.as_slice() == expected_hash.as_slice()
        } else if self.strict_omr {
            // `window_end_hash` only binds Round 1 to Round 2 inside the new
            // window. It says nothing about the hash stored at `last_synced`.
            // GetCompactOutputBodies and GetBlock would reveal outputs or the
            // exact cursor. GetTreeState carries the public tree and block hash.
            return self
                .strict_tree_state_reorg(client, last_synced, expected_hash, &anchors)
                .await;
        } else {
            // Check continuity using a padded window fetch rather than an unpadded
            // GetBlock(last_synced), which would reveal the wallet's exact cursor.
            match self
                .fetch_padded_window_blocks(client, last_synced, last_synced, tip.height)
                .await
            {
                Ok(blocks) => match blocks.into_iter().find(|b| b.height == last_synced) {
                    Some(blk) if blk.hash.len() == 32 => {
                        blk.hash.as_slice() == expected_hash.as_slice()
                    }
                    _ => true,
                },
                Err(e) if grpc_code_is(e.as_ref(), tonic::Code::Unimplemented) => {
                    tracing::debug!("GetCompactOutputBodies unimplemented; skipping hash check");
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        };

        if chain_matches {
            return Ok(None);
        }

        // Walk stored anchors descending to find the highest common ancestor.
        for &(anchor_h, anchor_hash) in anchors.iter().rev() {
            if anchor_h >= last_synced {
                continue;
            }
            match client.get_block(anchor_h).await {
                Ok(blk)
                    if blk.hash.len() == 32 && blk.hash.as_slice() == anchor_hash.as_slice() =>
                {
                    return Ok(Some(anchor_h));
                }
                Ok(_) => continue,
                Err(e) if grpc_code_is(e.as_ref(), tonic::Code::NotFound) => continue,
                Err(e) => return Err(e),
            }
        }
        // If no stored anchor matches, the fork is deeper than all recorded anchors;
        // trigger a clean rewind to 0 so orphaned notes/spends are cleared completely.
        Ok(Some(0))
    }

    /// Strict-UnifOMR continuity when the tip is more than one block ahead.
    ///
    /// `darkfi-lightwalletd`'s `get_tree_state` (`src/server/rpc.rs`) fills
    /// `TreeState.block_hash` from the compact-block cache only when `height`
    /// is the chain tip or a retained snapshot (every
    /// [`darkfi_lightwalletd::cache::MERKLE_SNAPSHOT_INTERVAL`] blocks, including
    /// 0). Any other height returns `FAILED_PRECONDITION`.
    ///
    /// The check uses only snapshot anchors this wallet stored itself. A
    /// served hash is never recorded here: during a reorg it may be the fork's.
    /// When `last_synced` is not a snapshot (an ordinary advance, or a
    /// truncated digest), the highest stored snapshot anchor at or below it
    /// decides: a match is continuity, so the Money tree is not wiped; a
    /// mismatch walks older snapshot anchors and rewinds to the highest that
    /// still matches, or to 0. Blocks between that anchor and `last_synced`
    /// cannot be checked without revealing the cursor.
    async fn strict_tree_state_reorg(
        &self,
        client: &mut LightwalletClient,
        last_synced: u32,
        expected_hash: [u8; 32],
        anchors: &[(u32, [u8; 32])],
    ) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let mut known = Vec::new();
        let cap = anchors.len() + 3;
        let ancestor = loop {
            if known.len() > cap {
                return Err(
                    "strict UnifOMR reorg check requested more GetTreeState heights than it has anchors"
                        .into(),
                );
            }
            match strict_reorg_step(last_synced, expected_hash, anchors, &known)? {
                StrictReorgStep::Done(found) => break found,
                StrictReorgStep::Need(height) => {
                    if known.iter().any(|(h, _)| *h == height) {
                        return Err(format!(
                            "strict UnifOMR reorg check repeated GetTreeState({height})"
                        )
                        .into());
                    }
                    known.push((height, tree_state_block_hash(client, height).await?));
                }
            }
        };
        let Some(rewind_to) = ancestor else {
            return Ok(None);
        };
        tracing::warn!(
            "strict UnifOMR: stored snapshot anchor mismatch detected for synced height \
             {last_synced}; rewinding to confirmed ancestor {rewind_to}"
        );
        Ok(Some(rewind_to))
    }
}

/// `GetTreeState` answer used by [`strict_reorg_step`].
///
/// `NotServed` is `FAILED_PRECONDITION` or `NOT_FOUND`: this server only
/// fills `block_hash` for the tip and for snapshot heights. `Unbound` is a
/// successful response whose `block_hash` is not 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServedBlockHash {
    Hash([u8; 32]),
    Unbound(usize),
    NotServed,
}

/// Next `GetTreeState` to issue, or the rewind decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StrictReorgStep {
    Need(u32),
    /// `None` means the stored cursor hash is still on the served chain.
    Done(Option<u32>),
}

/// The output of `tx` that holds a stored note: when a 32-byte commitment is
/// stored, match strictly by that coin (returning `None` if absent rather than
/// falling back to a synthetic index that could point at another owned output).
pub(super) fn output_of_note<'a>(
    tx: &'a crate::client::proto::CompactTx,
    index: u32,
    commitment: Option<&[u8]>,
) -> Option<&'a crate::client::proto::CompactOutput> {
    if let Some(c) = commitment.filter(|c| c.len() == 32) {
        return tx.outputs.iter().find(|o| o.coin == c);
    }
    tx.outputs.get(index as usize)
}

/// Classify a successful `GetTreeState` body. A height mismatch is not a hash.
pub(super) fn classify_tree_state_hash(
    requested: u32,
    state_height: u32,
    block_hash: &[u8],
) -> Result<ServedBlockHash, String> {
    if state_height != requested {
        return Err(format!(
            "strict UnifOMR: GetTreeState({requested}) returned height {state_height}; refusing to skip reorg detection"
        ));
    }
    if block_hash.len() == 32 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(block_hash);
        return Ok(ServedBlockHash::Hash(hash));
    }
    Ok(ServedBlockHash::Unbound(block_hash.len()))
}

async fn tree_state_block_hash(
    client: &mut LightwalletClient,
    height: u32,
) -> Result<ServedBlockHash, Box<dyn std::error::Error>> {
    match client.get_tree_state(height).await {
        Ok(state) => {
            classify_tree_state_hash(height, state.height, &state.block_hash).map_err(Into::into)
        }
        Err(e)
            if grpc_code_is(e.as_ref(), tonic::Code::FailedPrecondition)
                || grpc_code_is(e.as_ref(), tonic::Code::NotFound) =>
        {
            Ok(ServedBlockHash::NotServed)
        }
        Err(e) => Err(e),
    }
}

fn served_at(known: &[(u32, ServedBlockHash)], height: u32) -> Option<ServedBlockHash> {
    known
        .iter()
        .find(|(h, _)| *h == height)
        .map(|(_, served)| *served)
}

fn snapshot_interval() -> u32 {
    darkfi_lightwalletd::cache::MERKLE_SNAPSHOT_INTERVAL
}

/// True when lightwalletd will answer `GetTreeState` for `height` without
/// it being the chain tip. Anchors below a cursor that is already behind
/// the tip are not the tip, so only snapshot boundaries can confirm them.
fn anchor_tree_state_servable(height: u32) -> bool {
    height.is_multiple_of(snapshot_interval())
}

fn unbound_tree_state(height: u32, len: usize) -> String {
    format!(
        "strict UnifOMR: GetTreeState({height}) returned a {len}-byte block_hash; refusing to skip reorg detection"
    )
}

/// One step of strict reorg detection. `known` holds `GetTreeState` results
/// already fetched.
///
/// A snapshot cursor is checked directly; a mismatch walks older snapshot
/// anchors. Any other cursor is checked at the highest stored snapshot anchor
/// at or below it (see `SyncEngine::strict_tree_state_reorg`).
pub(super) fn strict_reorg_step(
    last_synced: u32,
    expected_hash: [u8; 32],
    anchors: &[(u32, [u8; 32])],
    known: &[(u32, ServedBlockHash)],
) -> Result<StrictReorgStep, String> {
    if anchor_tree_state_servable(last_synced) {
        let Some(at_cursor) = served_at(known, last_synced) else {
            return Ok(StrictReorgStep::Need(last_synced));
        };
        return match at_cursor {
            ServedBlockHash::Hash(got) if got == expected_hash => Ok(StrictReorgStep::Done(None)),
            ServedBlockHash::Hash(_) | ServedBlockHash::NotServed => {
                walk_snapshot_anchors(last_synced, anchors, known)
            }
            ServedBlockHash::Unbound(n) => Err(unbound_tree_state(last_synced, n)),
        };
    }

    // Not a snapshot: only stored snapshot anchors at or below it are checkable.
    let mut checked = false;
    let mut mismatched = false;
    for &(height, stored) in anchors.iter().rev() {
        if height > last_synced || !anchor_tree_state_servable(height) {
            continue;
        }
        let Some(served) = served_at(known, height) else {
            return Ok(StrictReorgStep::Need(height));
        };
        checked = true;
        match served {
            ServedBlockHash::Hash(got) if got == stored => {
                return Ok(StrictReorgStep::Done(mismatched.then_some(height)));
            }
            ServedBlockHash::Hash(_) => mismatched = true,
            ServedBlockHash::NotServed => {}
            ServedBlockHash::Unbound(n) => return Err(unbound_tree_state(height, n)),
        }
    }
    // No stored snapshot anchor: nothing to check against, and the floor's
    // served hash proves nothing. Anchors that exist and all fail: rewind to 0.
    Ok(StrictReorgStep::Done(checked.then_some(0)))
}

/// Highest snapshot anchor strictly below `below` whose served hash matches
/// the stored one. Non-snapshot anchors are not requested. None confirmed
/// means the fork is deeper than every checkable anchor: rewind to 0.
fn walk_snapshot_anchors(
    below: u32,
    anchors: &[(u32, [u8; 32])],
    known: &[(u32, ServedBlockHash)],
) -> Result<StrictReorgStep, String> {
    for &(height, stored) in anchors.iter().rev() {
        if height >= below || !anchor_tree_state_servable(height) {
            continue;
        }
        let Some(served) = served_at(known, height) else {
            return Ok(StrictReorgStep::Need(height));
        };
        match served {
            ServedBlockHash::Hash(got) if got == stored => {
                return Ok(StrictReorgStep::Done(Some(height)));
            }
            ServedBlockHash::Hash(_) | ServedBlockHash::NotServed => continue,
            ServedBlockHash::Unbound(n) => return Err(unbound_tree_state(height, n)),
        }
    }
    Ok(StrictReorgStep::Done(Some(0)))
}

impl SyncEngine {
    pub(super) async fn apply_note_commitments(
        &self,
        client: &mut LightwalletClient,
        scan_start: u32,
        scan_end: u32,
        tip: u32,
        merkle_from_genesis: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let owned = self.owned_commitment_set()?;
        let stored_tree = self.db.get_meta("tree_state")?;
        // A crash after a mid-window flush left the tree ahead of the note
        // cursor. Resume at the next unapplied height instead of appending
        // the same coins again (only when tree_state is actually present).
        let start = if stored_tree.is_some() {
            match self.tree_applied_recorded() {
                Some(applied) if applied >= scan_start => applied.saturating_add(1),
                _ => scan_start,
            }
        } else {
            scan_start
        };
        if start > scan_end {
            if merkle_from_genesis && !self.db.merkle_from_genesis() {
                self.db.set_merkle_from_genesis(true)?;
            }
            return Ok(());
        }
        let tree_bytes = stored_tree.unwrap_or_else(|| {
            let mut out = Vec::new();
            darkfi_serial::Encodable::encode(&genesis_money_tree(), &mut out).unwrap_or(0);
            out
        });

        let mut tree: MerkleTree =
            darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(&tree_bytes))
                .map_err(|e| format!("Failed to decode MerkleTree: {}", e))?;

        let total_marked = self
            .append_note_commitments_range(client, &mut tree, &owned, start, scan_end, tip)
            .await?;

        if total_marked > 0 {
            eprintln!(
                "[DEBUG] Marked {} owned positions in Merkle tree",
                total_marked
            );
        }

        self.save_money_tree(&tree, scan_end, merkle_from_genesis)?;
        Ok(())
    }

    pub(super) fn owned_commitment_set(
        &self,
    ) -> Result<std::collections::HashSet<[u8; 32]>, Box<dyn std::error::Error>> {
        Ok(self
            .db
            .list_owned_commitments()
            .unwrap_or_default()
            .iter()
            .filter_map(|c| {
                if c.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(c);
                    Some(arr)
                } else {
                    None
                }
            })
            .collect())
    }

    /// Stream padded `GetNoteCommitments` and append coins inside `[start, end]`.
    ///
    /// Heights outside the scan window are dropped so a power-of-two bucket
    /// does not append leaves the previous cycle already applied.
    pub(super) async fn append_note_commitments_range(
        &self,
        client: &mut LightwalletClient,
        tree: &mut MerkleTree,
        owned_commitments: &std::collections::HashSet<[u8; 32]>,
        start: u32,
        end: u32,
        tip: u32,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if start > end {
            return Ok(0);
        }
        let (pad_start, pad_end) = require_padded_range(start, end, tip)?;
        let mut nc_stream = client.get_note_commitments(pad_start, pad_end).await?;
        let mut total_marked = 0u64;
        let mut heights_in_batch = 0u32;
        let mut prev_height: Option<u32> = None;
        while let Some(nc_result) = nc_stream.next().await {
            let nc = nc_result?;
            if !height_in_scan_window(nc.height, start, end) {
                continue;
            }
            if prev_height.is_some() && prev_height != Some(nc.height) {
                heights_in_batch += 1;
                if heights_in_batch >= 256 {
                    if let Some(done) = prev_height {
                        self.save_money_tree(tree, done, self.db.merkle_from_genesis())?;
                    }
                    heights_in_batch = 0;
                }
            }
            prev_height = Some(nc.height);
            for coin in nc.coins {
                if coin.len() != 32 {
                    continue;
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&coin);
                let Some(node) = MerkleNode::from_bytes(arr) else {
                    continue;
                };
                tree.append(node);
                if owned_commitments.contains(&arr)
                    && let Some(pos) = tree.mark()
                {
                    let pos_u64: u64 = pos.into();
                    self.db.update_leaf_position(&arr, pos_u64 as u32).ok();
                    total_marked += 1;
                }
            }
        }
        Ok(total_marked)
    }

    /// If the Money tree is not known to include height 0, replay 0..=scan_start-1
    /// onto a fresh dummy leaf. Never append a birthday window onto a dummy-only tree.
    pub(super) async fn ensure_genesis_merkle(
        &self,
        client: &mut LightwalletClient,
        scan_start: u32,
        tip: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if scan_start == 0 {
            return Ok(());
        }
        let has_tree_state = self.db.get_meta("tree_state")?.is_some();
        let applied = self.tree_applied_height();
        if has_tree_state
            && self.db.merkle_from_genesis()
            && applied.saturating_add(1) >= scan_start
        {
            return Ok(());
        }
        let end = scan_start - 1;
        let start_from = if has_tree_state && self.db.merkle_from_genesis() {
            applied.saturating_add(1)
        } else {
            0
        };
        if start_from > end {
            return Ok(());
        }
        eprintln!(
            "Backfilling Money Merkle tree for heights {start_from}..={end} \
             (note scan starts at {scan_start}; pre-history must still be in the tree)..."
        );
        let owned = self.owned_commitment_set()?;
        let mut tree = if has_tree_state && self.db.merkle_from_genesis() {
            self.load_money_tree()?
        } else {
            genesis_money_tree()
        };
        let mut start = start_from;
        let mut marked = 0u64;
        while start <= end {
            let chunk_end = start.saturating_add(MAX_BLOCKS_PER_REQUEST - 1).min(end);
            marked += self
                .append_note_commitments_range(client, &mut tree, &owned, start, chunk_end, tip)
                .await?;
            eprintln!("  merkle backfill {chunk_end}/{end}");
            start = chunk_end.saturating_add(1);
            if start == 0 {
                break;
            }
        }
        if marked > 0 {
            eprintln!("[DEBUG] Marked {marked} owned positions during genesis backfill");
        }
        self.save_money_tree(&tree, end, true)?;
        Ok(())
    }

    pub(super) fn trial_cursor(&self) -> Option<u32> {
        match self.db.get_meta("trial_synced_height") {
            Ok(Some(bytes)) if bytes.len() == 4 => Some(u32::from_le_bytes(
                bytes.as_slice().try_into().unwrap_or([0; 4]),
            )),
            _ => None,
        }
    }

    pub(super) fn set_trial_cursor(&self, height: u32) -> Result<(), Box<dyn std::error::Error>> {
        self.db
            .set_meta("trial_synced_height", &height.to_le_bytes())
            .map_err(|e| format!("set trial_synced_height: {e}").into())
    }

    pub(super) fn tree_applied_recorded(&self) -> Option<u32> {
        match self.db.get_meta("tree_applied_height") {
            Ok(Some(bytes)) if bytes.len() == 4 => Some(u32::from_le_bytes(
                bytes.as_slice().try_into().unwrap_or([0; 4]),
            )),
            _ => None,
        }
    }

    pub(super) fn tree_applied_height(&self) -> u32 {
        self.tree_applied_recorded().unwrap_or(0)
    }

    pub(super) fn save_money_tree(
        &self,
        tree: &MerkleTree,
        applied_height: u32,
        merkle_from_genesis: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        darkfi_serial::Encodable::encode(tree, &mut out).map_err(
            |e| -> Box<dyn std::error::Error> {
                format!("Failed to encode MerkleTree: {e}").into()
            },
        )?;
        self.db
            .save_money_tree_state(&out, applied_height, merkle_from_genesis)?;
        Ok(())
    }

    pub(super) fn set_tree_applied_height(
        &self,
        height: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.db
            .set_meta("tree_applied_height", &height.to_le_bytes())
            .map_err(|e| format!("set tree_applied_height: {e}").into())
    }

    pub(super) fn load_money_tree(&self) -> Result<MerkleTree, Box<dyn std::error::Error>> {
        let bytes = self
            .db
            .get_meta("tree_state")?
            .ok_or("money tree missing after checkpoint")?;
        darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(bytes))
            .map_err(|e| format!("decode money tree: {e}").into())
    }

    /// Install a server Money-tree snapshot.
    ///
    /// `birthday > 0` requests that height and accepts only a snapshot `<=` it.
    /// `birthday == 0` requests the latest snapshot. `Ok(None)` means replay
    /// commitments (NOT_FOUND, a tip-only server, or a snapshot the client will
    /// not install). The tree is written only after the hash and decode succeed.
    pub(super) async fn try_install_checkpoint(
        &self,
        client: &mut LightwalletClient,
        birthday: u32,
    ) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let preferred = preferred_checkpoint_height(birthday);
        let chunks = match client.get_checkpoint_snapshot(preferred).await {
            Ok(chunks) => chunks,
            Err(e) if checkpoint_status_falls_back(e.as_ref()) => {
                tracing::warn!(
                    "checkpoint unavailable ({}); replaying commitments",
                    redact_sync_error(&e.to_string())
                );
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let Some(first) = chunks.first() else {
            tracing::warn!("empty checkpoint snapshot; replaying commitments");
            return Ok(None);
        };
        let height = first.height;
        if chunks.iter().any(|chunk| chunk.height != height) {
            tracing::warn!("checkpoint chunks disagree on height; replaying commitments");
            return Ok(None);
        }
        if !checkpoint_snapshot_accepted(height, birthday) {
            tracing::warn!(
                "checkpoint height {height} is above birthday {birthday}; replaying commitments"
            );
            return Ok(None);
        }
        let mut tree_data = Vec::new();
        let mut total_bytes = first.nullifier_index.len();
        for chunk in &chunks {
            total_bytes = total_bytes.saturating_add(chunk.tree_data.len());
            if total_bytes > crate::client::MAX_CHECKPOINT_SNAPSHOT_BYTES {
                tracing::warn!(
                    "checkpoint snapshot at {height} exceeds max byte cap ({}); replaying commitments",
                    crate::client::MAX_CHECKPOINT_SNAPSHOT_BYTES
                );
                return Ok(None);
            }
            tree_data.extend_from_slice(&chunk.tree_data);
        }
        let digest = snapshot_integrity_hash(height, &tree_data, &first.nullifier_index);
        if digest.as_slice() != first.snapshot_hash.as_slice() {
            tracing::warn!("checkpoint integrity check failed at {height}; replaying commitments");
            return Ok(None);
        }
        let tree: MerkleTree =
            match darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(&tree_data)) {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(
                        "checkpoint tree decode failed at {height} ({e}); replaying commitments"
                    );
                    return Ok(None);
                }
            };
        let Some(snap_root) = tree.root(0) else {
            tracing::warn!("checkpoint tree at {height} has no root; replaying commitments");
            return Ok(None);
        };
        // Authenticate the snapshot root against GetTreeState(height) when the server
        // can serve that height (e.g. tip or checkpoint-capable server). Historical
        // heights return FAILED_PRECONDITION/NOT_FOUND on tip-only servers; in that
        // case also cross-check block_hash against GetBlock(height) if available.
        match client.get_tree_state(height).await {
            Ok(ts) => {
                if first.block_hash.len() == 32
                    && ts.block_hash.len() == 32
                    && first.block_hash != ts.block_hash
                {
                    tracing::warn!(
                        "checkpoint block_hash mismatch vs GetTreeState at {height}; replaying commitments"
                    );
                    return Ok(None);
                }
                match darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(&ts.tree_data)) {
                    Ok(expected_tree) => {
                        let expected_tree: MerkleTree = expected_tree;
                        if expected_tree.root(0) != Some(snap_root) {
                            tracing::warn!(
                                "checkpoint root mismatch vs GetTreeState at {height}; replaying commitments"
                            );
                            return Ok(None);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "GetTreeState decode failed while authenticating checkpoint at {height} ({e}); replaying commitments"
                        );
                        return Ok(None);
                    }
                }
            }
            Err(e) if checkpoint_status_falls_back(e.as_ref()) => {
                if first.block_hash.len() == 32
                    && let Ok(blk) = client.get_block(height).await
                    && blk.hash.len() == 32
                    && blk.hash != first.block_hash
                {
                    tracing::warn!(
                        "checkpoint block_hash mismatch vs GetBlock({height}); replaying commitments"
                    );
                    return Ok(None);
                }
            }
            Err(e) => {
                tracing::warn!(
                    "GetTreeState check failed for checkpoint at {height} ({}); replaying commitments",
                    redact_sync_error(&e.to_string())
                );
                return Ok(None);
            }
        }
        self.save_money_tree(&tree, height, true)?;
        if anchor_tree_state_servable(height) && first.block_hash.len() == 32 {
            let _ = self.db.record_synced_block_hash(height, &first.block_hash);
        }
        eprintln!(
            "Installed Money tree snapshot at height {height} (birthday {birthday}); \
             commitments at or below the snapshot are not replayed"
        );
        Ok(Some(height))
    }

    /// Rewrite unspent note commitments from compact-block `output.coin`.
    ///
    /// Local `CoinAttributes::to_coin()` can diverge from the on-chain coin
    /// (truncated spend_hook, overwritten commitments). Spends and Merkle
    /// marks require the exact leaf bytes in `GetNoteCommitments`.
    pub(super) async fn restore_commitments_from_compact(
        &self,
        client: &mut LightwalletClient,
    ) -> Result<(u32, u32), Box<dyn std::error::Error>> {
        let locs = self.db.list_unspent_note_locs()?;
        let n = locs.len() as u32;
        if locs.is_empty() {
            return Ok((0, 0));
        }
        let min_h = locs.iter().map(|l| l.2).min().unwrap_or(0);
        let max_h = locs.iter().map(|l| l.2).max().unwrap_or(0);
        // Pad each <= MAX_BLOCKS_PER_REQUEST chunk so the server does not learn
        // exact note heights and wide historical gaps still fit within server limits.
        let tip = client.get_chain_tip().await?.height.max(max_h);
        let mut by_h: std::collections::HashMap<u32, crate::client::proto::CompactBlock> =
            std::collections::HashMap::new();
        let mut chunk_start = min_h.min(tip);
        let end_h = max_h.min(tip);
        while chunk_start <= end_h {
            let chunk_end = chunk_start
                .saturating_add(MAX_BLOCKS_PER_REQUEST - 1)
                .min(end_h);
            let (pad_start, pad_end) = require_padded_range(chunk_start, chunk_end, tip)?;
            eprintln!(
                "  fetching compact blocks {pad_start}..={pad_end} to restore coin commitments..."
            );
            let blocks = self.fetch_window_range(client, pad_start, pad_end).await?;
            for b in blocks {
                by_h.entry(b.height).or_insert(b);
            }
            chunk_start = chunk_end.saturating_add(1);
            if chunk_start == 0 {
                break;
            }
        }
        let mut updated = 0u32;
        let mut missing_block = 0u32;
        let mut missing_tx = 0u32;
        let mut decrypted = 0u32;
        let mut any_decrypt = 0u32;
        // First pass: try every compact output in the window (output_index in
        // the DB can lag the decrypting output).
        for block in by_h.values() {
            for tx in &block.txs {
                for output in &tx.outputs {
                    if output.encrypted_note.len() < 48 {
                        continue;
                    }
                    for sk in &self.secret_keys {
                        if trial_decrypt_note(&output.encrypted_note, sk).is_some() {
                            any_decrypt += 1;
                            break;
                        }
                    }
                }
            }
        }
        if any_decrypt == 0 {
            let sample = by_h.values().find_map(|b| {
                b.txs.iter().find_map(|t| {
                    t.outputs
                        .iter()
                        .find(|o| o.encrypted_note.len() >= 48)
                        .map(|o| o.encrypted_note.len())
                })
            });
            eprintln!(
                "  no compact outputs in {min_h}..={max_h} decrypted (sample enc_len={sample:?}, keys={})",
                self.secret_keys.len()
            );
        } else {
            eprintln!("  compact outputs decryptable in window: {any_decrypt}");
        }
        for (tx_hash, idx, height, commitment) in &locs {
            let Some(block) = by_h.get(height) else {
                missing_block += 1;
                continue;
            };
            let tx = block
                .txs
                .iter()
                .find(|t| hex::encode(&t.tx_hash) == *tx_hash);
            let Some(tx) = tx else {
                missing_tx += 1;
                continue;
            };
            let Some(output) = output_of_note(tx, *idx, commitment.as_deref()) else {
                missing_tx += 1;
                continue;
            };
            if output.coin.len() != 32 {
                continue;
            }
            let mut refreshed = false;
            for sk in &self.secret_keys {
                if let Some(note) = trial_decrypt_note(&output.encrypted_note, sk) {
                    let derived = derived_coin_from_note(&note, sk);
                    let matches_chain = derived.as_deref() == Some(output.coin.as_slice());
                    if !matches_chain {
                        if decrypted == 0 && !refreshed {
                            eprintln!(
                                "  decrypt coin mismatch at {}:{} derived={} chain={} (skipping overwrite)",
                                tx_hash,
                                idx,
                                derived
                                    .as_ref()
                                    .map(hex::encode)
                                    .unwrap_or_else(|| "-".into()),
                                hex::encode(&output.coin)
                            );
                        }
                        continue;
                    }
                    decrypted += 1;
                    let Ok(value_i64) = i64::try_from(note.value) else {
                        tracing::error!(
                            "Skipping note {}:{} with value {} exceeding i64::MAX",
                            tx_hash,
                            idx,
                            note.value
                        );
                        continue;
                    };
                    self.db.update_note_spend_fields(
                        tx_hash,
                        *idx,
                        value_i64,
                        &hex::encode(&note.token_id),
                        &note.coin_blind,
                        &note.value_blind,
                        &note.token_blind,
                        &note.spend_hook,
                        &note.user_data,
                        &output.coin,
                        sk,
                    )?;
                    updated += 1;
                    refreshed = true;
                    break;
                }
            }
            // When the refresh fails, keep the stored commitment. Legacy compact AEAD
            // often fails (enc_len=300); writing `output.coin` here desyncs blinds from
            // the leaf and makes later spends prove a coin the wallet cannot open.
            if !refreshed && updated < 3 {
                eprintln!(
                    "  trial_decrypt failed {}:{} enc_len={} reason={} keys={} \
                     (keeping stored commitment — do not overwrite from compact coin)",
                    tx_hash,
                    idx,
                    output.encrypted_note.len(),
                    trial_decrypt_fail_reason(
                        &output.encrypted_note,
                        self.secret_keys
                            .first()
                            .map(|s| s.as_slice())
                            .unwrap_or(&[])
                    ),
                    self.secret_keys.len()
                );
            }
        }
        if missing_block > 0 || missing_tx > 0 {
            eprintln!(
                "  restore gaps: missing_block={missing_block} missing_tx_or_output={missing_tx}"
            );
        }
        eprintln!(
            "  re-decrypted MoneyNote fields matching on-chain coin for {decrypted}/{n} notes"
        );
        Ok((n, updated))
    }

    /// Rebuild the Money Merkle tree from height 0 through the LWD tip.
    ///
    /// Birthday-skipped wallets only append post-birthday commitments, so spend
    /// proofs use a root that does not match the chain (`-32110` simulate fail).
    /// This walks `GetNoteCommitments` in height order, matching LWD's tip tree
    /// (dummy ZERO leaf, then every coin).
    pub async fn rebuild_money_tree_from_genesis(
        &self,
    ) -> Result<(u64, u32, u32), Box<dyn std::error::Error>> {
        let mut client = LightwalletClient::new(&self.server_url, self.tls_pin_sha256.clone())
            .with_tor(self.use_tor);

        let info = client.get_light_info().await?;
        if let Some(ref net) = self.network_name {
            ensure_chain_matches_network_name(&info.chain_name, net)?;
        } else {
            ensure_chain_matches_network(&info.chain_name, self.network_byte)?;
        }

        let tip = client.get_chain_tip().await?.height;
        match self.restore_commitments_from_compact(&mut client).await {
            Ok((n, u)) => {
                eprintln!("  restored on-chain coin commitments: {u}/{n} unspent notes");
            }
            Err(e) => {
                eprintln!(
                    "  warning: could not restore commitments from compact blocks: {}",
                    redact_sync_error(&e.to_string())
                );
            }
        }
        let owned_list = self
            .db
            .list_owned_commitments()
            .map_err(|e| format!("list_owned_commitments: {e}"))?;
        eprintln!(
            "  owned note commitments: {} (example {})",
            owned_list.len(),
            owned_list
                .first()
                .map(hex::encode)
                .unwrap_or_else(|| "<none>".into())
        );
        let owned_commitments: std::collections::HashSet<[u8; 32]> = owned_list
            .iter()
            .filter_map(|c| {
                if c.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(c);
                    Some(arr)
                } else {
                    eprintln!("  skip owned commitment with len {} (want 32)", c.len());
                    None
                }
            })
            .collect();

        // Server checkpoints authenticate the tree *root* but do not contain
        // this wallet's marked leaf positions. `BridgeTree::mark()` only marks
        // the most recently appended leaf, so spend witnesses require a genesis
        // replay (dummy ZERO leaf, then every coin, mark on owned). Skipping
        // that replay after a tip checkpoint leaves `leaf_position` unset and
        // `make_transfer_call` fails with "Missing inputs in transfer call".
        let mut tree = genesis_money_tree();
        let mut start = 0u32;

        let mut appended = 0u64;
        let mut marked = 0u32;
        let mut seen: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        const CHUNK: u32 = 4096;
        while start <= tip {
            let end = start.saturating_add(CHUNK - 1).min(tip);
            let (pad_start, pad_end) = require_padded_range(start, end, tip)?;
            let mut stream = client.get_note_commitments(pad_start, pad_end).await?;
            let mut by_h: std::collections::BTreeMap<u32, Vec<Vec<u8>>> =
                std::collections::BTreeMap::new();
            while let Some(nc_result) = stream.next().await {
                let nc = nc_result?;
                if !height_in_scan_window(nc.height, start, end) {
                    continue;
                }
                by_h.entry(nc.height).or_default().extend(nc.coins);
            }
            for (_h, coins) in by_h {
                for coin in coins {
                    if coin.len() != 32 {
                        continue;
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&coin);
                    let Some(node) = MerkleNode::from_bytes(arr) else {
                        continue;
                    };
                    tree.append(node);
                    appended += 1;
                    seen.insert(arr);
                    if owned_commitments.contains(&arr) {
                        let pos = tree
                            .mark()
                            .ok_or_else(|| "merkle mark failed for owned coin".to_string())?;
                        let pos_u64: u64 = pos.into();
                        self.db.update_leaf_position(&arr, pos_u64 as u32)?;
                        marked += 1;
                    }
                }
            }
            eprintln!("  merkle rebuild {end}/{tip} (appended {appended}, marked {marked})");
            start = end.saturating_add(1);
            if start == 0 {
                break;
            }
        }

        let hits = owned_commitments
            .iter()
            .filter(|c| seen.contains(*c))
            .count();
        eprintln!(
            "  owned coins found in chain stream: {hits}/{}",
            owned_commitments.len()
        );
        if hits == 0 {
            if let Some(c) = owned_commitments.iter().next() {
                eprintln!("  wallet coin example: {}", hex::encode(c));
            }
            if let Some(ex) = seen.iter().next() {
                eprintln!("  chain coin example:  {}", hex::encode(ex));
            }
        }

        match client.get_tree_state(tip).await {
            Ok(st) => {
                let server_tree: MerkleTree =
                    darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(st.tree_data))
                        .map_err(|e| format!("Failed to decode LWD GetTreeState: {e}"))?;
                let local_root = tree.root(0);
                let server_root = server_tree.root(0);
                eprintln!(
                    "  merkle roots tip={tip} local={} lwd={} darkfid_hint=compare-last_coins_root",
                    local_root
                        .map(|r| hex::encode(r.to_bytes()))
                        .unwrap_or_else(|| "-".into()),
                    server_root
                        .map(|r| hex::encode(r.to_bytes()))
                        .unwrap_or_else(|| "-".into()),
                );
                if local_root != server_root {
                    return Err(format!(
                        "rebuilt Merkle root does not match LWD GetTreeState at tip {tip}"
                    )
                    .into());
                }
                // Match `drk`: checkpoint the tip so rewind/witness depth > 0 stay valid.
                let _ = tree.checkpoint(tip as usize);
            }
            Err(e) => {
                // Tip can advance during the rebuild; retry against current tip.
                match client.get_chain_tip().await {
                    Ok(now) if now.height == tip => {
                        eprintln!(
                            "  warning: could not verify against GetTreeState: {}",
                            redact_sync_error(&e.to_string())
                        );
                    }
                    Ok(now) => {
                        eprintln!(
                            "  warning: tip moved {tip} → {} during rebuild; skip GetTreeState check ({})",
                            now.height,
                            redact_sync_error(&e.to_string())
                        );
                    }
                    Err(_) => {
                        eprintln!(
                            "  warning: could not verify against GetTreeState: {}",
                            redact_sync_error(&e.to_string())
                        );
                    }
                }
            }
        }

        self.save_money_tree(&tree, tip, true)?;

        let now = client.get_chain_tip().await?.height;
        if now > tip {
            eprintln!(
                "  catching up Merkle {}..={now} (blocks mined during rebuild)",
                tip + 1
            );
            self.apply_note_commitments(&mut client, tip + 1, now, now, true)
                .await?;
        }
        let final_tip = now.max(tip);
        match self.db.recompute_owned_nullifiers() {
            Ok(n) => eprintln!("  recomputed nullifiers for {n} unspent notes"),
            Err(e) => eprintln!("  warning: recompute nullifiers failed: {e}"),
        }
        match self
            .apply_nullifiers_range(&mut client, 0, final_tip, final_tip)
            .await
        {
            Ok(spent) => {
                if spent > 0 {
                    eprintln!("  marked {spent} notes spent from chain nullifiers");
                }
            }
            Err(e) => eprintln!(
                "  warning: nullifier rescan failed: {}",
                redact_sync_error(&e.to_string())
            ),
        }
        Ok((appended, marked, final_tip))
    }

    /// Mark wallet notes spent when their nullifiers appear in `[start, end]`.
    ///
    /// Recomputes `poseidon(secret, coin)` first so rows inserted before that
    /// column was populated still match the LWD stream. Chunks stay inside a
    /// 4096-block window so padding cannot exceed the server range cap.
    pub(super) async fn apply_nullifiers_range(
        &self,
        client: &mut LightwalletClient,
        start: u32,
        end: u32,
        tip: u32,
    ) -> Result<u32, Box<dyn std::error::Error>> {
        let _ = self.db.recompute_owned_nullifiers()?;
        let mut notes_spent = 0u32;
        let mut s = start;
        while s <= end {
            let e = s.saturating_add(MAX_BLOCKS_PER_REQUEST - 1).min(end);
            let (pad_start, pad_end) = require_padded_range(s, e, tip)?;
            let mut nf_stream = client.get_nullifiers(pad_start, pad_end).await?;
            while let Some(nf_result) = nf_stream.next().await {
                let nf = nf_result?;
                if !height_in_scan_window(nf.height, s, e) {
                    continue;
                }
                for nullifier in nf.nullifiers {
                    let marked = self.db.mark_note_spent_at(&nullifier, Some(nf.height))?;
                    if marked > 0 {
                        notes_spent += marked as u32;
                    }
                }
            }
            s = e.saturating_add(1);
            if s == 0 {
                break;
            }
        }
        Ok(notes_spent)
    }

    /// Stream every compact block in `[window_start, window_end]` (the padded
    /// digest window). Reveals only the window — never the OMR match set.
    pub(super) async fn fetch_window_range(
        &self,
        client: &mut LightwalletClient,
        window_start: u32,
        window_end: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        use futures::StreamExt;
        let mut stream = client.get_block_range(window_start, window_end).await?;
        let mut blocks = Vec::new();
        while let Some(block) = stream.next().await {
            blocks.push(block?);
        }
        Ok(blocks)
    }

    /// UnifOMR Round 2: fetch the matched messages with fixed-shape PIR.
    /// Always one request of `PIR_MESSAGE_LIMBS` limbs (an all-zero
    /// selection when nothing matched), returned as partial compact blocks
    /// holding only the selected outputs. A window with no clue-carrying
    /// outputs (public) skips the round.
    pub(super) async fn fetch_omr_messages(
        &self,
        client: &mut LightwalletClient,
        window_start: u32,
        window_end: u32,
        detection: &OmrDetection,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        if detection.message_count == 0 {
            return Ok(Vec::new());
        }
        let secret: [u8; 32] = self
            .secret_keys
            .first()
            .and_then(|s| s.get(..32))
            .and_then(|s| s.try_into().ok())
            .ok_or("No wallet secret available for PIR")?;
        let pir =
            darkfi_lightwalletd::unifomr::BatchPirClient::from_wallet(&secret, self.network_byte)?;
        let queries = pir.message_queries(&detection.slots, detection.message_count)?;
        let responses = client
            .fetch_pir_messages(queries, window_start, window_end, detection.window_end_hash)
            .await?;
        let messages = pir
            .decode_messages(&responses, &detection.slots, detection.message_count)
            .map_err(|e| format!("UnifOMR Round 2: {e}; run `moonshine sync --force-trial`"))?;
        tracing::debug!(
            "UnifOMR Round 2: {} pertinent outputs via fixed-shape PIR",
            messages.len()
        );
        blocks_from_pir_messages(
            &messages,
            &detection.slots,
            &detection.slot_heights,
            detection.window_end_hash.map(|hash| (window_end, hash)),
        )
        .map_err(Into::into)
    }

    pub(super) async fn fetch_outputs_by_func(
        &self,
        client: &mut LightwalletClient,
        start: u32,
        end: u32,
        func_code: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        use futures::StreamExt;
        let mut stream = client
            .get_compact_outputs_by_func(start, end, func_code)
            .await?;
        let mut bodies = Vec::new();
        while let Some(body) = stream.next().await {
            bodies.push(body?);
        }
        Ok(compact_blocks_from_output_bodies(bodies)
            .into_iter()
            .filter(|block| {
                block.txs.iter().any(|tx| {
                    tx.outputs
                        .iter()
                        .any(|output| !output.encrypted_note.is_empty())
                })
            })
            .collect())
    }

    pub(super) async fn store_contract_records(
        &self,
        client: &mut LightwalletClient,
        start: u32,
        end: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use futures::StreamExt;
        let mut dao = client.get_compact_dao_calls(start, end).await?;
        while let Some(call) = dao.next().await {
            let call = call?;
            self.db.insert_dao_call(
                call.height,
                &call.tx_hash,
                call.kind,
                &call.bulla,
                &call.payload,
            )?;
            if self.db.changed() {
                crate::tx_status::emit(
                    crate::tx_status::dao_kind(call.kind),
                    "sync",
                    "success",
                    "confirmed",
                    &hex::encode(&call.tx_hash),
                    Some(call.height),
                    "",
                    None,
                    crate::tx_status::dao_detail(call.kind),
                    "",
                );
            }
        }
        for code in [MONEY_FUNC_AUTH_TOKEN_MINT, MONEY_FUNC_AUTH_TOKEN_FREEZE] {
            let Ok(mut stream) = client.get_compact_outputs_by_func(start, end, code).await else {
                continue;
            };
            while let Some(body) = stream.next().await {
                let body = body?;
                if body.encrypted_note.is_empty() {
                    self.db
                        .insert_func_event(body.height, &body.tx_hash, body.func_code)?;
                    if self.db.changed() {
                        crate::tx_status::emit(
                            crate::tx_status::money_event_kind(body.func_code),
                            "sync",
                            "success",
                            "confirmed",
                            &hex::encode(&body.tx_hash),
                            Some(body.height),
                            "",
                            None,
                            crate::tx_status::money_event_detail(body.func_code),
                            "",
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn trial_decrypt_blocks(
        &self,
        blocks: &[crate::client::proto::CompactBlock],
    ) -> Result<u32, Box<dyn std::error::Error>> {
        let hits = batch_open_blocks(&self.secret_keys, blocks);
        let mut notes_found = 0u32;
        for (block_pos, block) in blocks.iter().enumerate() {
            notes_found += self.trial_decrypt_block(block_pos, block, &hits)?;
        }
        Ok(notes_found)
    }

    pub(super) fn trial_decrypt_block(
        &self,
        block_pos: usize,
        block: &crate::client::proto::CompactBlock,
        hits: &TrialHits,
    ) -> Result<u32, Box<dyn std::error::Error>> {
        let mut notes_found = 0u32;
        for (tx_pos, tx) in block.txs.iter().enumerate() {
            let tx_hash_hex = hex::encode(&tx.tx_hash);
            if self
                .db
                .confirm_transaction(&tx_hash_hex, block.height)
                .unwrap_or(0)
                > 0
                && let Ok(Some(row)) = self.db.get_transaction(&tx_hash_hex)
            {
                let kind = if row.kind.is_empty() || row.kind == "transfer" {
                    if row.direction == "incoming" {
                        "receive"
                    } else {
                        "send"
                    }
                } else {
                    row.kind.as_str()
                };
                crate::tx_status::emit(
                    kind,
                    "sync",
                    "success",
                    "confirmed",
                    &row.hash,
                    Some(row.block_height),
                    &row.token_id,
                    Some(row.value_raw as u64),
                    "",
                    "",
                );
            }
            for (idx, output) in tx.outputs.iter().enumerate() {
                if tx.tx_hash.len() != 32 {
                    continue;
                }
                let Some((note, secret_key)) = hits.get(&(block_pos, tx_pos, idx)) else {
                    continue;
                };
                {
                    let tx_hash_hex = hex::encode(&tx.tx_hash);
                    // S5: commitment is output.coin from the compact block
                    let commitment = if output.coin.len() == 32 {
                        Some(output.coin.as_slice())
                    } else {
                        None
                    };
                    // Skip if this exact on-chain coin commitment is already recorded for this tx
                    // (e.g. a TOKEN_MINT output appearing in both a full block and an extra block).
                    if let Some(c) = commitment
                        && self.db.note_exists_by_commitment(&tx_hash_hex, c)?
                    {
                        continue;
                    }
                    // Nullifier = poseidon(secret, coin) — must match LWD nullifier stream.
                    let nullifier_bytes = {
                        use darkfi_money_contract::model::Coin;
                        use darkfi_sdk::crypto::pasta_prelude::PrimeField;
                        use darkfi_sdk::crypto::{SecretKey, poseidon_hash};
                        let mut sk_arr = [0u8; 32];
                        if secret_key.len() < 32 {
                            continue;
                        }
                        sk_arr.copy_from_slice(&secret_key[..32]);
                        let Ok(sk) = SecretKey::from_bytes(sk_arr) else {
                            continue;
                        };
                        let mut coin_arr = [0u8; 32];
                        if output.coin.len() != 32 {
                            continue;
                        }
                        coin_arr.copy_from_slice(&output.coin);
                        let Ok(coin) = Coin::from_bytes(coin_arr) else {
                            continue;
                        };
                        let nf = poseidon_hash([sk.inner(), coin.inner()]);
                        Some(nf.to_repr().to_vec())
                    };
                    let Ok(value_i64) = i64::try_from(note.value) else {
                        tracing::error!(
                            "Skipping decrypted note {}:{} with value {} exceeding i64::MAX",
                            tx_hash_hex,
                            idx,
                            note.value
                        );
                        continue;
                    };
                    // Avoid synthetic `idx = 0` collisions when extra TOKEN_MINT blocks
                    // share a tx_hash with another output already stored at output_index 0.
                    let db_output_index =
                        self.db
                            .resolve_note_output_index(&tx_hash_hex, idx as u32, commitment)?;
                    let token_hex = hex::encode(&note.token_id);
                    let _rowid = self.db.insert_note(
                        &tx_hash_hex,
                        db_output_index,
                        value_i64,
                        &token_hex,
                        &note.serial,
                        block.height,
                        note.memo.as_deref(),
                        Some(&note.coin_blind),
                        Some(&note.value_blind),
                        Some(&note.token_blind),
                        Some(&note.spend_hook),
                        Some(&note.user_data),
                        None,
                        commitment,
                        nullifier_bytes.as_deref(),
                        Some(secret_key.as_slice()),
                    )?;
                    let fresh_note = self.db.changed();
                    // Multi-output incoming tx accounting: sum all notes in this tx
                    // for `token_hex` instead of collapsing to output 0.
                    self.db.upsert_incoming_transaction(
                        &tx_hash_hex,
                        block.height,
                        value_i64,
                        &token_hex,
                        note.memo.as_deref(),
                    )?;
                    if fresh_note {
                        let (kind, detail) = match self.db.get_transaction(&tx_hash_hex) {
                            Ok(Some(row)) if row.direction == "outgoing" => {
                                let kind = if row.kind.is_empty() || row.kind == "transfer" {
                                    "send".to_string()
                                } else {
                                    row.kind
                                };
                                (kind, format!("own-output-{db_output_index}"))
                            }
                            _ => ("receive".to_string(), format!("output-{db_output_index}")),
                        };
                        crate::tx_status::emit(
                            &kind,
                            "sync",
                            "success",
                            "confirmed",
                            &tx_hash_hex,
                            Some(block.height),
                            &token_hex,
                            Some(note.value),
                            &detail,
                            "",
                        );
                        notes_found += 1;
                    }
                }
            }
        }
        Ok(notes_found)
    }

    /// Attempt UnifOMR detection via the server (scheme 0x05 only).
    ///
    /// `covered_end` is `Some(h)` when the server truncated the digest at its
    /// DoS cap (`complete == false`) and only covered heights up to `h`.
    /// The caller clamps its scan window to `h`, and refuses the window when
    /// `h` is before the block it still has to scan. `window_end_hash` is the
    /// chain Round 2 must read.
    pub(super) async fn try_omr_detect(
        &self,
        client: &mut LightwalletClient,
        start: u32,
        end: u32,
    ) -> Result<OmrDetection, Box<dyn std::error::Error>> {
        let caps = client.get_omr_capabilities().await?;
        if !caps.enabled {
            return Err(format!(
                "server OMR disabled (scheme={}, fpr={})",
                caps.scheme, caps.false_positive_rate
            )
            .into());
        }
        tracing::debug!(
            "server OMR enabled: scheme={}, fpr={}, max_range={}",
            caps.scheme,
            caps.false_positive_rate,
            caps.max_range_per_request
        );

        if caps.scheme != darkfi_lightwalletd::unifomr::UNIFOMR_SCHEME_NAME {
            return Err(format!(
                "server does not advertise {} (scheme={})",
                darkfi_lightwalletd::unifomr::UNIFOMR_SCHEME_NAME,
                caps.scheme
            )
            .into());
        }

        let max_range = if caps.max_range_per_request == 0 {
            10_000
        } else {
            caps.max_range_per_request
        };
        if end.saturating_sub(start).saturating_add(1) > max_range {
            return Err(format!(
                "UnifOMR window [{start}, {end}] exceeds server max_range_per_request ({max_range})"
            )
            .into());
        }

        // The registered clue key is derived from the first wallet secret
        // (`Wallet::wallet_secret_bytes`); other sub-address secrets never
        // match it, so one detection key covers the wallet.
        let secret: [u8; 32] = self
            .secret_keys
            .first()
            .and_then(|s| s.get(..32))
            .and_then(|s| s.try_into().ok())
            .ok_or("No wallet secret available for OMR digest decode")?;
        let clients = vec![darkfi_lightwalletd::unifomr::UnifOmrClient::from_wallet(
            &secret,
            self.network_byte,
        )?];

        let digest = self
            .pooled_unif_omr_digest(client, &clients, start, end)
            .await?;
        let slot_heights = darkfi_lightwalletd::unifomr::unpack_slot_heights(&digest.slot_heights)?;
        // A window that contains messages must bind Round 2 to this hash.
        // An empty or short field would let the server strip that check.
        let window_end_hash = require_window_end_hash(&digest.window_end_hash, &slot_heights)?;
        // Truncated at a whole-height boundary: the covered end is the highest
        // mapped height.
        let covered_end = if digest.complete {
            None
        } else {
            let end_h = slot_heights.iter().max().copied().ok_or(
                "UnifOMR digest truncated with empty slot_heights; refusing to skip the uncovered tail",
            )?;
            tracing::warn!(
                "UnifOMR digest truncated at DoS cap: covered up to height {end_h} \
                 (requested [{start}, {end}]); scan window will be clamped"
            );
            Some(end_h)
        };
        let slots = decrypt_unif_omr_slots(&clients, &digest.encrypted_digest, slot_heights.len())?;
        let mut heights: Vec<u32> = slots.iter().map(|&i| slot_heights[i]).collect();
        heights.sort_unstable();
        heights.dedup();
        tracing::debug!(
            "UnifOMR Round 1: {} matching heights in [{start}, {end}]",
            heights.len()
        );
        Ok(OmrDetection {
            heights,
            slots,
            message_count: slot_heights.len(),
            covered_end,
            slot_heights,
            window_end_hash,
        })
    }

    /// Detection keys for `clients`, cached in the wallet DB: a key is ~30 MiB
    /// and slow to build, and any previously built key stays valid (its
    /// randomness is per build; the decryption key comes from the wallet
    /// secret). Only needed when the server has no live handle for us.
    fn detection_keys(
        &self,
        clients: &[darkfi_lightwalletd::unifomr::UnifOmrClient],
    ) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
        let net = self.network_byte;
        let mut keys = Vec::with_capacity(clients.len());
        for (client_crypto, secret) in clients.iter().zip(&self.secret_keys) {
            let cache_id = {
                let mut h = blake3::Hasher::new_derive_key("moonshine detkey-cache v2 param2");
                h.update(secret.get(..32).ok_or("wallet secret too short")?);
                h.update(&[net]);
                h.finalize().as_bytes().to_vec()
            };
            let key = match self.db.get_detection_key(&cache_id)? {
                Some(k) => k.as_slice().to_vec(),
                None => {
                    let k = client_crypto.build_detection_key(net)?;
                    if let Err(e) = self.db.put_detection_key(&cache_id, &k) {
                        tracing::debug!("detection key cache write failed: {e}");
                    }
                    k
                }
            };
            keys.push(key);
        }
        Ok(keys)
    }

    /// Trial-decrypt download for one padded window.
    pub(super) async fn fetch_padded_window_blocks(
        &self,
        client: &mut LightwalletClient,
        window_start: u32,
        window_end: u32,
        tip: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        let (pad_start, pad_end) = require_padded_range(window_start, window_end, tip)?;
        let mut stream = client.get_compact_output_bodies(pad_start, pad_end).await?;
        let mut bodies = Vec::new();
        while let Some(body) = stream.next().await {
            bodies.push(body?);
        }
        Ok(compact_blocks_from_output_bodies(bodies))
    }

    /// Digest from the server's detection-key pool. The handle is kept in the
    /// wallet DB, so a later `moonshine sync` reuses it instead of uploading a
    /// ~30 MiB key again. A missing or expired handle registers the key (built
    /// or loaded only then); `NOT_FOUND` drops the stored handle and registers
    /// a freshly built key once. The handle is never logged.
    pub(super) async fn pooled_unif_omr_digest(
        &self,
        client: &mut LightwalletClient,
        omr_clients: &[darkfi_lightwalletd::unifomr::UnifOmrClient],
        start: u32,
        end: u32,
    ) -> Result<crate::client::proto::OmrDigestResponse, Box<dyn std::error::Error>> {
        let server = self.server_url.as_str();
        let net = self.network_byte;
        if let Some(handle) = detection_pool_handle(&self.db, server, net) {
            match client
                .get_unif_omr_digest_from_pool(&handle, start, end)
                .await
            {
                Ok(digest) => return Ok(digest),
                Err(e) if grpc_code_is(e.as_ref(), tonic::Code::NotFound) => {
                    clear_detection_pool(&self.db, server, net);
                }
                Err(e) => return Err(e),
            }
        }
        let keys = match self
            .register_and_digest(client, self.detection_keys(omr_clients)?, start, end)
            .await
        {
            Err(e) if grpc_code_is(e.as_ref(), tonic::Code::NotFound) => {
                rebuild_detection_keys(omr_clients, net)?
            }
            other => return other,
        };
        self.register_and_digest(client, keys, start, end).await
    }

    async fn register_and_digest(
        &self,
        client: &mut LightwalletClient,
        detection_keys: Vec<Vec<u8>>,
        start: u32,
        end: u32,
    ) -> Result<crate::client::proto::OmrDigestResponse, Box<dyn std::error::Error>> {
        let server = self.server_url.as_str();
        let net = self.network_byte;
        let registered = client.register_detection_key(detection_keys).await?;
        if registered.handle.is_empty() {
            return Err("RegisterDetectionKey returned an empty handle".into());
        }
        store_detection_pool(
            &self.db,
            server,
            net,
            &registered.handle,
            registered.expires_unix,
        );
        match client
            .get_unif_omr_digest_from_pool(&registered.handle, start, end)
            .await
        {
            Err(e) if grpc_code_is(e.as_ref(), tonic::Code::NotFound) => {
                clear_detection_pool(&self.db, server, net);
                Err(e)
            }
            other => other,
        }
    }
}
