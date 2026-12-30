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
    /// S18: skip UnifOMR v4 and trial-decrypt the full scan window.
    pub force_trial: bool,
    /// When true, sync with UnifOMR v4 (never falls back to trial decryption on errors or overflow).
    pub unifomr_v4: bool,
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
        unifomr_v4: bool,
        use_tor: bool,
    ) -> Self {
        Self {
            db,
            server_url: server_url.to_string(),
            secret_keys,
            tls_pin_sha256,
            network_byte,
            force_trial,
            unifomr_v4,
            use_tor,
            network_name: None,
        }
    }

    /// Attach full config network name so `localnet` vs `testnet` is strictly checked.
    pub fn with_network(mut self, network: &str) -> Self {
        self.network_name = Some(network.to_string());
        self
    }

    /// Run a single sync cycle (UnifOMR v4 or padded trial decryption).
    pub async fn sync_once(&self) -> Result<SyncResult, Box<dyn std::error::Error>> {
        // An overflow halt is checked before any RPC so repeated v4 syncs stay
        // visibly paused until the user runs `--force-trial` or switches servers.
        if self.unifomr_v4
            && !self.force_trial
            && let Some(wallet_secret) = self.secret_keys.first().and_then(|s| s.get(..32))
            && let Ok(secret32) = <[u8; 32]>::try_from(wallet_secret)
        {
            let owner =
                super::unifomr_v4::state_owner(&self.server_url, self.network_byte, &secret32);
            let (last_synced, _) = self.db.get_sync_state()?;
            if let Some(height) = self.db.load_v4_overflow(&owner, last_synced)? {
                return Err(Box::new(OmrOverflowError { height }));
            }
        }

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
        // Holds keep their height when the tip drops: one answer from a lagging
        // server must not free the coins of a transaction on its way.
        self.db.note_seen_tip(tip_height)?;

        let (last_synced, birthday) = self.db.get_sync_state()?;

        // Never seed a snapshot hash from the live server before reorg
        // verification. A forked server could otherwise record its own
        // replacement snapshot and then authenticate that chain. An upgraded
        // UnifOMR v4 wallet that already passed a snapshot boundary with no
        // stored snapshot anchor must rescan instead.
        if self.unifomr_v4 && last_synced >= snapshot_interval() {
            self.refuse_unifomr_v4_without_snapshot_anchor(last_synced)?;
        }

        // Reorg / tip regression: invalidate notes + txs above fork point, then rewind.
        // Never clamp above `tip_height` (avoids an infinite loop when `tip_height < birthday`).
        if tip_height < last_synced {
            let mut rewind_to = reorg_rewind_height(tip_height);
            match self.ancestor_below(&mut client, &tip).await? {
                TipBelow::SameChain => {
                    tracing::warn!(
                        "Server is at {tip_height}, behind last synced {last_synced}; \
                         keeping what the wallet scanned"
                    );
                    return Ok(SyncResult {
                        blocks_scanned: 0,
                        notes_found: 0,
                        notes_spent: 0,
                        tip_height,
                        tip_stale: true,
                        rewound: false,
                    });
                }
                TipBelow::Replaced(ancestor) => rewind_to = rewind_to.min(ancestor),
                TipBelow::Unknown => {}
            }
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

        // UnifOMR v4 dispatches to the shared `plan_sync` engine once reorg
        // checks and optional checkpoint installation have finished.
        if self.unifomr_v4 && !self.force_trial {
            if last_synced >= tip_height {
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
            let scan_start = note_scan_start(
                false,
                trial_cursor,
                last_synced,
                birthday,
                self.db.merkle_from_genesis(),
                self.tree_applied_height(),
            );
            if scan_start > tip_height {
                self.db.set_sync_height(tip_height)?;
                self.record_window_end_anchors(
                    &mut client,
                    WindowEndAnchorParams {
                        scan_end: tip_height,
                        tip: &tip,
                        window_anchors: &[],
                    },
                )
                .await;
                return Ok(SyncResult {
                    blocks_scanned: 0,
                    notes_found: 0,
                    notes_spent: 0,
                    tip_height,
                    tip_stale,
                    rewound: false,
                });
            }
            jittered_sleep(POLL_BASE_SECS).await;
            return self
                .sync_unifomr_v4(&mut client, &tip, scan_start, birthday, tip_stale)
                .await;
        }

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
            let mut probe = ClientReorgProbe {
                engine: self,
                client: &mut client,
            };
            self.record_window_end_anchors_with(
                &mut probe,
                WindowEndAnchorParams {
                    scan_end: tip_height,
                    tip: &tip,
                    window_anchors: &[],
                },
            )
            .await;
            return Ok(SyncResult {
                blocks_scanned: 0,
                notes_found: 0,
                notes_spent: 0,
                tip_height,
                tip_stale,
                rewound: false,
            });
        }
        // May be clamped down below for chunked trial decryption.
        let scan_end = tip_height.min(scan_start + MAX_BLOCKS_PER_REQUEST - 1);

        let (padded_start, padded_end) = pad_block_range(scan_start, scan_end, tip_height);

        jittered_sleep(POLL_BASE_SECS).await;

        if self.force_trial {
            tracing::warn!("--force-trial: full-range padded trial decrypt");
        }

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
        let scanned = Some(ScannedOutputs::new(scan_start..=scan_end, &in_window));
        let contract_records = self
            .collect_contract_records(&mut client, padded_start, padded_end)
            .await?;
        self.apply_contract_records(&contract_records, scan_start, scan_end)?;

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
            self.reset_money_tree()?;
        }

        if self.db.merkle_from_genesis()
            && self.db.get_meta("tree_state")?.is_some()
            && self.tree_applied_recorded().is_none()
            && last_synced > 0
        {
            self.set_tree_applied_height(last_synced)?;
        }
        let mut probe = ClientRebuildProbe {
            client: &mut client,
            scanned,
        };
        self.ensure_genesis_merkle(&mut probe, scan_start, tip_height)
            .await?;
        self.apply_note_commitments(&mut probe, scan_start, scan_end, &tip)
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
            let mut probe = ClientReorgProbe {
                engine: self,
                client: &mut client,
            };
            self.record_window_end_anchors_with(
                &mut probe,
                WindowEndAnchorParams {
                    scan_end,
                    tip: &tip,
                    window_anchors: &window_anchors,
                },
            )
            .await;
        }
        // Trial decryption covered scan_start..=scan_end, so advance the trial
        // cursor and clear any UnifOMR v4 overflow halt at or below scan_end.
        let prior_trial = self.trial_cursor();
        if self.force_trial || prior_trial.is_none_or(|t| t.saturating_add(1) >= scan_start) {
            self.set_trial_cursor(scan_end.max(prior_trial.unwrap_or(0)))?;
        }
        if let Ok(overflows) = self.db.list_v4_overflows()
            && !overflows.is_empty()
            && overflows.iter().all(|&h| h <= scan_end)
        {
            let _ = self.db.clear_all_v4_overflows();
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
                // This deletes every note, so the scan has to start over.
                if let Err(reset_err) = self.db.reset_for_rescan(0) {
                    tracing::error!(
                        "reset_for_rescan also failed: {reset_err} — setting sync height only"
                    );
                    self.db.set_sync_height(rewind_to)?;
                }
            }
        }
        Ok(())
    }

    /// Whether a tip below the wallet's cursor is on the chain the wallet scanned.
    ///
    /// Compares the highest block at or below the tip whose hash is stored. If the
    /// chain forked above that block, the hash check at the cursor finds it once
    /// the server is past the cursor.
    async fn ancestor_below(
        &self,
        client: &mut LightwalletClient,
        tip: &crate::client::proto::ChainTip,
    ) -> Result<TipBelow, Box<dyn std::error::Error>> {
        let anchors = self.db.get_synced_block_anchors()?;
        let Some(&(height, _)) = anchors.iter().rev().find(|(h, _)| *h <= tip.height) else {
            return Ok(TipBelow::Unknown);
        };
        Ok(
            match self.detect_hash_reorg_ancestor(client, height, tip).await? {
                None => TipBelow::SameChain,
                Some(ancestor) => TipBelow::Replaced(ancestor),
            },
        )
    }

    /// Verify block hash continuity at `last_synced`. Returns `Some(common_ancestor)`
    /// when a same-height or longer-chain reorg is detected.
    pub(super) async fn detect_hash_reorg_ancestor(
        &self,
        client: &mut LightwalletClient,
        last_synced: u32,
        tip: &crate::client::proto::ChainTip,
    ) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let mut probe = ClientReorgProbe {
            engine: self,
            client,
        };
        self.detect_hash_reorg_ancestor_with(&mut probe, last_synced, tip)
            .await
    }

    /// Probe-backed hash-continuity check used by tests and [`Self::detect_hash_reorg_ancestor`].
    pub(super) async fn detect_hash_reorg_ancestor_with(
        &self,
        probe: &mut impl ReorgProbe,
        last_synced: u32,
        tip: &crate::client::proto::ChainTip,
    ) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let anchors = self.db.get_synced_block_anchors()?;
        let last_hash = self.db.get_last_synced_hash().ok().flatten();
        let stored = anchors
            .iter()
            .rev()
            .find(|(h, _)| *h == last_synced)
            .copied()
            .or_else(|| last_hash.filter(|(h, _)| *h == last_synced))
            .or_else(|| {
                anchors
                    .iter()
                    .rev()
                    .find(|(h, _)| *h <= last_synced)
                    .copied()
            })
            .or_else(|| last_hash.filter(|(h, _)| *h <= last_synced));
        let Some((check_height, expected_hash)) = stored else {
            if self.unifomr_v4 {
                return Err(format!(
                    "strict UnifOMR: no stored block anchor <= {last_synced}; \
                     refusing to skip reorg detection"
                )
                .into());
            }
            return Ok(None);
        };

        let mut padded_cache: std::collections::HashMap<
            (u32, u32),
            Vec<crate::client::proto::CompactBlock>,
        > = std::collections::HashMap::new();

        let chain_matches = if tip.height == check_height && tip.hash.len() == 32 {
            tip.hash.as_slice() == expected_hash.as_slice()
        } else if tip.height == check_height.saturating_add(1) && tip.prev_hash.len() == 32 {
            tip.prev_hash.as_slice() == expected_hash.as_slice()
        } else if self.unifomr_v4 {
            // `window_end_hash` only binds Round 1 to Round 2 inside the new
            // window. It says nothing about the hash stored at `check_height`.
            // GetCompactOutputBodies and GetBlock would reveal outputs or the
            // exact cursor. GetTreeState carries the public tree and block hash.
            return self
                .strict_tree_state_reorg_with(probe, check_height, expected_hash, &anchors)
                .await;
        } else {
            // Check continuity using a padded window fetch rather than an unpadded
            // GetBlock(check_height), which would reveal the wallet's exact cursor.
            // If `check_height` had no Money outputs (missing from GetCompactOutputBodies)
            // or carried no 32-byte hash, never silently return true — verify via
            // padded GetBlockRange. GetTreeState(check_height) would name the cursor too.
            match probe
                .output_bodies_window(check_height, check_height, tip.height)
                .await
            {
                Ok(blocks) => match blocks.into_iter().find(|b| b.height == check_height) {
                    Some(blk) if blk.hash.len() == 32 => {
                        blk.hash.as_slice() == expected_hash.as_slice()
                    }
                    _ => {
                        let got =
                            padded_block_hash(probe, &mut padded_cache, check_height, tip.height)
                                .await?;
                        got == expected_hash
                    }
                },
                Err(e) if grpc_code_is(e.as_ref(), tonic::Code::Unimplemented) => {
                    let got = padded_block_hash(probe, &mut padded_cache, check_height, tip.height)
                        .await?;
                    got == expected_hash
                }
                Err(e) => return Err(e),
            }
        };

        if chain_matches {
            return Ok(None);
        }

        // A same-height reorg usually replaced only the last block. The tip already
        // names its parent, so check that against the stored anchor before asking
        // for anything else. In strict mode the next choice is a snapshot anchor,
        // up to 1024 blocks back, or genesis.
        if tip.height == check_height
            && let Some(parent) = check_height.checked_sub(1)
            && anchors
                .iter()
                .any(|(h, bh)| *h == parent && bh.as_slice() == tip.prev_hash.as_slice())
        {
            return Ok(Some(parent));
        }

        // UnifOMR v4 detected a mismatch against `tip`: never dial GetBlock or
        // GetBlockRange — walk only stored snapshot anchors via GetTreeState.
        if self.unifomr_v4 {
            let mut known = Vec::new();
            let cap = anchors.len() + 3;
            loop {
                if known.len() > cap {
                    return Err("UnifOMR v4 anchor walk exceeded stored snapshot count".into());
                }
                match walk_snapshot_anchors(check_height, &anchors, &known, true)? {
                    StrictReorgStep::Done(found) => return Ok(found),
                    StrictReorgStep::Need(height) => {
                        if known.iter().any(|(h, _)| *h == height) {
                            return Err(format!(
                                "UnifOMR v4 anchor walk repeated GetTreeState({height})"
                            )
                            .into());
                        }
                        known.push((height, probe.tree_state_hash(height).await?));
                    }
                }
            }
        }

        // Walk stored anchors descending using GetTreeState (for snapshot anchors)
        // or cached padded GetBlockRange — never an unpadded GetBlock(anchor_h).
        for &(anchor_h, anchor_hash) in anchors.iter().rev() {
            if anchor_h >= check_height {
                continue;
            }
            let got = anchor_block_hash(probe, &mut padded_cache, anchor_h, tip.height).await?;
            if got == anchor_hash {
                return Ok(Some(anchor_h));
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
    async fn strict_tree_state_reorg_with(
        &self,
        probe: &mut impl ReorgProbe,
        last_synced: u32,
        expected_hash: [u8; 32],
        anchors: &[(u32, [u8; 32])],
    ) -> Result<Option<u32>, Box<dyn std::error::Error>> {
        let mut known = Vec::new();
        let cap = anchors.len() + 3;
        let ancestor = loop {
            if known.len() > cap {
                return Err(
                    "UnifOMR v4 reorg check requested more GetTreeState heights than it has anchors"
                        .into(),
                );
            }
            match strict_reorg_step(last_synced, expected_hash, anchors, &known)? {
                StrictReorgStep::Done(found) => break found,
                StrictReorgStep::Need(height) => {
                    if known.iter().any(|(h, _)| *h == height) {
                        return Err(format!(
                            "UnifOMR v4 reorg check repeated GetTreeState({height})"
                        )
                        .into());
                    }
                    known.push((height, probe.tree_state_hash(height).await?));
                }
            }
        };
        let Some(rewind_to) = ancestor else {
            return Ok(None);
        };
        tracing::warn!(
            "UnifOMR v4: stored snapshot anchor mismatch detected for synced height \
             {last_synced}; rewinding to confirmed ancestor {rewind_to}"
        );
        Ok(Some(rewind_to))
    }

    /// Fail closed when a UnifOMR v4 wallet has synced to or past the first
    /// snapshot boundary and has not stored the latest snapshot-aligned hash
    /// at or below `last_synced`.
    ///
    /// An earlier snapshot such as genesis `0` is not enough once `last_synced`
    /// has reached the next interval. `GetTreeState(snap_h)` from the live
    /// server is not a substitute: that hash was never checked against a chain
    /// this wallet scanned. The user must rescan so later windows can record
    /// snapshot anchors after continuity is verified.
    fn refuse_unifomr_v4_without_snapshot_anchor(
        &self,
        last_synced: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let required = snapshot_at_or_below(last_synced);
        let anchors = self.db.get_synced_block_anchors()?;
        if anchors.iter().any(|(h, _)| *h == required) {
            return Ok(());
        }
        Err(format!(
            "strict UnifOMR: no stored snapshot anchor <= {last_synced}; \
             refusing to skip reorg detection; rescan the wallet"
        )
        .into())
    }

    /// Record window-end and snapshot anchors using the live lightwalletd client.
    pub(super) async fn record_window_end_anchors(
        &self,
        client: &mut LightwalletClient,
        params: WindowEndAnchorParams<'_>,
    ) {
        let mut probe = ClientReorgProbe {
            engine: self,
            client,
        };
        self.record_window_end_anchors_with(&mut probe, params)
            .await;
    }

    /// Record block-hash anchors at the end of a scanned window without issuing
    /// unpadded `GetBlock(height)` queries.
    ///
    /// In UnifOMR v4 mode, also anchors the snapshot boundary covered by
    /// `scan_end` (including snapshot `0` for sub-interval chains) so future
    /// strict reorg checks always have a checkable snapshot anchor.
    ///
    /// Callers run this only after reorg verification. A snapshot hash that
    /// is missing from the DB is recorded then, including when that boundary
    /// is at or below `last_synced`.
    pub(super) async fn record_window_end_anchors_with(
        &self,
        probe: &mut impl ReorgProbe,
        params: WindowEndAnchorParams<'_>,
    ) {
        let WindowEndAnchorParams {
            scan_end,
            tip,
            window_anchors,
        } = params;
        let tip_height = tip.height;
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
        // (GetTreeState serves no other height below the tip). After reorg
        // verification, record the snapshot at or below `scan_end` when the
        // DB does not already hold it — including genesis snapshot 0 and a
        // boundary at or below `last_synced`.
        if self.unifomr_v4 && snapshot_interval() > 0 {
            let snap_h = snapshot_at_or_below(scan_end);
            let already_anchored = self
                .db
                .get_synced_block_anchors()
                .ok()
                .is_some_and(|a| a.iter().any(|(h, _)| *h == snap_h));
            if !already_anchored
                && let Ok(ServedBlockHash::Hash(bh)) = probe.tree_state_hash(snap_h).await
            {
                let _ = self.db.record_synced_block_hash(snap_h, &bh);
            }
        }
    }
}

/// What a tip below the wallet's cursor means. See [`SyncEngine::ancestor_below`].
enum TipBelow {
    SameChain,
    Replaced(u32),
    /// No hash is stored for that height or any before it.
    Unknown,
}

/// Window-bound inputs for [`SyncEngine::record_window_end_anchors_with`].
pub(super) struct WindowEndAnchorParams<'a> {
    pub(super) scan_end: u32,
    pub(super) tip: &'a crate::client::proto::ChainTip,
    pub(super) window_anchors: &'a [(u32, [u8; 32])],
}

/// RPC abstraction for [`SyncEngine::detect_hash_reorg_ancestor_with`].
/// Intentionally exposes no unpadded single-block `GetBlock` method.
pub(super) trait ReorgProbe {
    async fn output_bodies_window(
        &mut self,
        start: u32,
        end: u32,
        tip: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>>;
    async fn tree_state_hash(
        &mut self,
        height: u32,
    ) -> Result<ServedBlockHash, Box<dyn std::error::Error>>;
    async fn block_range_window(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>>;
}

struct ClientReorgProbe<'a> {
    engine: &'a SyncEngine,
    client: &'a mut LightwalletClient,
}

impl ReorgProbe for ClientReorgProbe<'_> {
    async fn output_bodies_window(
        &mut self,
        start: u32,
        end: u32,
        tip: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        self.engine
            .fetch_padded_window_blocks(self.client, start, end, tip)
            .await
    }

    async fn tree_state_hash(
        &mut self,
        height: u32,
    ) -> Result<ServedBlockHash, Box<dyn std::error::Error>> {
        tree_state_block_hash(self.client, height).await
    }

    async fn block_range_window(
        &mut self,
        start: u32,
        end: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        self.engine
            .fetch_window_range(self.client, start, end)
            .await
    }
}

/// Resolve the 32-byte block hash of a stored anchor below the cursor.
///
/// Snapshot heights are the same for every wallet, so those try
/// `GetTreeState(height)` first. Other heights, and `NotServed` responses, use
/// [`padded_block_hash`].
async fn anchor_block_hash(
    probe: &mut impl ReorgProbe,
    padded_cache: &mut std::collections::HashMap<
        (u32, u32),
        Vec<crate::client::proto::CompactBlock>,
    >,
    height: u32,
    tip_height: u32,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if anchor_tree_state_servable(height) {
        match probe.tree_state_hash(height).await? {
            ServedBlockHash::Hash(h) => return Ok(h),
            ServedBlockHash::Unbound(n) => return Err(unbound_tree_state(height, n).into()),
            ServedBlockHash::NotServed => {}
        }
    }
    padded_block_hash(probe, padded_cache, height, tip_height).await
}

/// Resolve the 32-byte block hash at `height` without naming `height` to the
/// server.
///
/// Fetches a power-of-2 padded `GetBlockRange` window and caches it so nearby
/// checks reuse the same bucket. Fails closed if the server omits `height` or
/// returns a non-32-byte or conflicting hash.
async fn padded_block_hash(
    probe: &mut impl ReorgProbe,
    padded_cache: &mut std::collections::HashMap<
        (u32, u32),
        Vec<crate::client::proto::CompactBlock>,
    >,
    height: u32,
    tip_height: u32,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let (pad_start, pad_end) = require_padded_range(height, height, tip_height)?;
    let blocks = match padded_cache.entry((pad_start, pad_end)) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let blocks = probe.block_range_window(pad_start, pad_end).await?;
            e.insert(blocks)
        }
    };
    let mut found: Option<[u8; 32]> = None;
    for blk in blocks.iter().filter(|b| b.height == height) {
        let hash: [u8; 32] = blk.hash.as_slice().try_into().map_err(|_| {
            format!(
                "GetBlockRange({pad_start}..={pad_end}) returned a {}-byte hash at height {height} (expected 32)",
                blk.hash.len()
            )
        })?;
        if let Some(prev) = found
            && prev != hash
        {
            return Err(format!(
                "GetBlockRange({pad_start}..={pad_end}) returned conflicting hashes at height {height}"
            )
            .into());
        }
        found = Some(hash);
    }
    found.ok_or_else(|| {
        format!(
            "GetBlockRange({pad_start}..={pad_end}) omitted block at height {height}; refusing to skip reorg check"
        )
        .into()
    })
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
            "UnifOMR v4: GetTreeState({requested}) returned height {state_height}; refusing to skip reorg detection"
        ));
    }
    if block_hash.len() == 32 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(block_hash);
        return Ok(ServedBlockHash::Hash(hash));
    }
    Ok(ServedBlockHash::Unbound(block_hash.len()))
}

pub(super) async fn tree_state_block_hash(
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
    crate::db::MERKLE_SNAPSHOT_INTERVAL
}

/// Highest snapshot boundary at or below `height`, including genesis `0`.
fn snapshot_at_or_below(height: u32) -> u32 {
    let interval = snapshot_interval();
    if interval == 0 {
        return 0;
    }
    height - height % interval
}

/// True when lightwalletd will answer `GetTreeState` for `height` without
/// it being the chain tip. Anchors below a cursor that is already behind
/// the tip are not the tip, so only snapshot boundaries can confirm them.
fn anchor_tree_state_servable(height: u32) -> bool {
    height.is_multiple_of(snapshot_interval())
}

fn unbound_tree_state(height: u32, len: usize) -> String {
    format!(
        "UnifOMR v4: GetTreeState({height}) returned a {len}-byte block_hash; refusing to skip reorg detection"
    )
}

/// One step of strict reorg detection. `known` holds `GetTreeState` results
/// already fetched.
///
/// A snapshot cursor is checked directly; a mismatch walks older snapshot
/// anchors. Any other cursor is checked at the highest stored snapshot anchor
/// at or below it (see `SyncEngine::strict_tree_state_reorg_with`).
///
/// Fails closed with `Err` if stored snapshot anchors were queried and every
/// one returned `NotServed` (zero hashes compared), rather than silently
/// rewinding to genesis or skipping reorg detection.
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
            ServedBlockHash::Hash(_) => walk_snapshot_anchors(last_synced, anchors, known, true),
            ServedBlockHash::NotServed => walk_snapshot_anchors(last_synced, anchors, known, false),
            ServedBlockHash::Unbound(n) => Err(unbound_tree_state(last_synced, n)),
        };
    }

    // Not a snapshot: only stored snapshot anchors at or below it are checkable.
    let mut hash_checked = false;
    let mut not_served = false;
    let mut mismatched = false;
    for &(height, stored) in anchors.iter().rev() {
        if height > last_synced || !anchor_tree_state_servable(height) {
            continue;
        }
        let Some(served) = served_at(known, height) else {
            return Ok(StrictReorgStep::Need(height));
        };
        match served {
            ServedBlockHash::Hash(got) if got == stored => {
                return Ok(StrictReorgStep::Done(mismatched.then_some(height)));
            }
            ServedBlockHash::Hash(_) => {
                hash_checked = true;
                mismatched = true;
            }
            ServedBlockHash::NotServed => {
                not_served = true;
            }
            ServedBlockHash::Unbound(n) => return Err(unbound_tree_state(height, n)),
        }
    }
    if hash_checked {
        // At least one stored snapshot hash was compared and mismatched, and no
        // older stored snapshot matched: rewind to genesis.
        Ok(StrictReorgStep::Done(Some(0)))
    } else if not_served {
        // Stored snapshot anchors exist, but the server returned NotServed for
        // every one of them — zero hashes were actually compared. Fail closed.
        Err(format!(
            "UnifOMR v4: GetTreeState returned NotServed for every stored snapshot anchor <= {last_synced}; \
             refusing to rewind to genesis or skip reorg detection"
        ))
    } else {
        // No stored snapshot anchor <= cursor exists yet — zero hashes were
        // compared. Fail closed rather than silently skipping reorg detection.
        Err(format!(
            "strict UnifOMR: no stored snapshot anchor <= {last_synced}; \
             refusing to skip reorg detection; rescan the wallet"
        ))
    }
}

/// Highest snapshot anchor strictly below `below` whose served hash matches
/// the stored one. Non-snapshot anchors are not requested.
///
/// Rewinds to `0` only if at least one hash was actually compared and mismatched;
/// if zero hashes were compared (`!hash_checked`), fails closed with `Err`.
fn walk_snapshot_anchors(
    below: u32,
    anchors: &[(u32, [u8; 32])],
    known: &[(u32, ServedBlockHash)],
    mut hash_checked: bool,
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
            ServedBlockHash::Hash(_) => {
                hash_checked = true;
            }
            ServedBlockHash::NotServed => continue,
            ServedBlockHash::Unbound(n) => return Err(unbound_tree_state(height, n)),
        }
    }
    if hash_checked {
        Ok(StrictReorgStep::Done(Some(0)))
    } else {
        Err(format!(
            "UnifOMR v4: GetTreeState returned NotServed for cursor {below} and every stored snapshot anchor; \
             refusing to rewind to genesis or skip reorg detection"
        ))
    }
}

impl SyncEngine {
    /// Append `[scan_start, scan_end]` to the stored Money tree, also
    /// checking incoming `NHPAY1:` payment notices against the normal padded
    /// `GetNoteCommitments` stream (zero targeted RPCs).
    ///
    /// The tree is saved only after its root was compared with `GetTreeState` at
    /// the tip or at a snapshot in the window. A match sets `merkle_from_genesis`,
    /// a mismatch resets the tree, and if neither root check confirms an appended
    /// tail a previously `Confirmed` tree is downgraded to `TreeOrigin::Replayed`.
    pub(super) async fn apply_note_commitments(
        &self,
        probe: &mut impl RebuildProbe,
        scan_start: u32,
        scan_end: u32,
        tip: &crate::client::proto::ChainTip,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.apply_note_commitments_from_updates(probe, scan_start, scan_end, tip, None)
            .await
    }

    pub(super) async fn apply_note_commitments_from_updates(
        &self,
        probe: &mut impl RebuildProbe,
        scan_start: u32,
        scan_end: u32,
        tip: &crate::client::proto::ChainTip,
        prefetched: Option<Vec<crate::client::proto::NoteCommitmentUpdate>>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut owned = self.owned_commitment_set()?;
        let mut expected_notices =
            crate::chat_interop::expected_notice_coins(&self.db, &owned, unix_now())?;
        let mut stored_tree = self.db.get_meta("tree_state")?;
        let mut prefetched = prefetched;
        // A crash after the tree was saved but before the note cursor moved
        // leaves the tree ahead. Resume at the next unapplied height instead of
        // appending the same coins again (only when tree_state is present).
        let mut start = if stored_tree.is_some() {
            match self.tree_applied_recorded() {
                Some(applied) if applied >= scan_start => applied.saturating_add(1),
                _ => scan_start,
            }
        } else {
            scan_start
        };
        if start > scan_end {
            // Even when the tree snapshot is already ahead of this scan window,
            // still fetch padded commitments so omitted-output checks and
            // `NHPAY1:` notice matching run against the chain stream.
            if probe.has_scanned() || !expected_notices.is_empty() {
                let updates = match prefetched {
                    Some(u) => u,
                    None => {
                        let (pad_start, pad_end) =
                            require_padded_range(scan_start, scan_end, tip.height)?;
                        probe.fetch_commitments_window(pad_start, pad_end).await?
                    }
                };
                let mut matched_any = false;
                for nc in &updates {
                    if !height_in_scan_window(nc.height, scan_start, scan_end) {
                        continue;
                    }
                    for coin in &nc.coins {
                        let Ok(arr) = <[u8; 32]>::try_from(coin.as_slice()) else {
                            continue;
                        };
                        if let Some((notice, secret)) = expected_notices.remove(&arr) {
                            self.record_verified_notice_coin(nc.height, &arr, &notice, &secret)?;
                            matched_any = true;
                        }
                    }
                }
                if matched_any {
                    // Rebuild from genesis and fall through to replay `scan_start..=scan_end`
                    // so newly matched notice coins receive exact leaf positions and `confirm_root` runs.
                    self.reset_money_tree()?;
                    self.ensure_genesis_merkle(probe, scan_start, tip.height)
                        .await?;
                    owned = self.owned_commitment_set()?;
                    stored_tree = self.db.get_meta("tree_state")?;
                    start = scan_start;
                    prefetched = Some(updates);
                } else {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }
        let replayed_all =
            start == 0 && (stored_tree.is_none() || self.tree_applied_recorded().is_none());
        let mut tree = match stored_tree {
            Some(bytes) => darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(&bytes))
                .map_err(|e| format!("Failed to decode MerkleTree: {e}"))?,
            None => genesis_money_tree(),
        };

        let mut boundary = SnapshotRoot::within(start, scan_end);
        let mut seen = std::collections::HashSet::new();
        let mut prev_height = None;
        let mut positions = Vec::new();
        let updates = match prefetched {
            Some(u) => u,
            None => {
                let (pad_start, pad_end) = require_padded_range(start, scan_end, tip.height)?;
                probe.fetch_commitments_window(pad_start, pad_end).await?
            }
        };
        for nc in updates {
            if !height_in_scan_window(nc.height, start, scan_end) {
                continue;
            }
            if let Some(s) = boundary.as_mut()
                && nc.height > s.height
            {
                s.record(&tree);
            }
            if !expected_notices.is_empty() {
                for coin in &nc.coins {
                    if let Ok(arr) = <[u8; 32]>::try_from(coin.as_slice())
                        && let Some((notice, secret)) = expected_notices.remove(&arr)
                    {
                        self.record_verified_notice_coin(nc.height, &arr, &notice, &secret)?;
                        owned.insert(arr);
                    }
                }
            }
            let mut state = CommitmentApplyState {
                tree: &mut tree,
                owned_commitments: &owned,
                seen: &mut seen,
                prev_height: &mut prev_height,
                leaf_positions: &mut positions,
            };
            self.apply_commitment_update(nc, &mut state)?;
        }
        if let Some(s) = boundary.as_mut()
            && scan_end >= s.height
        {
            s.record(&tree);
        }

        let at_tip = scan_end == tip.height
            && self
                .confirm_root(probe, scan_end, tree.root(0), Some(&tip.hash))
                .await?;
        let snapshot_verified = if at_tip {
            false
        } else {
            self.confirm_snapshot(probe, boundary).await?
        };
        let verified = at_tip || (scan_end < tip.height && snapshot_verified);
        if !positions.is_empty() {
            eprintln!(
                "[DEBUG] Marked {} owned positions in Merkle tree",
                positions.len()
            );
        }
        let origin = if verified {
            TreeOrigin::Confirmed
        } else if replayed_all || self.db.tree_origin() == TreeOrigin::Confirmed {
            TreeOrigin::Replayed
        } else {
            self.db.tree_origin()
        };
        self.save_money_tree(&tree, scan_end, origin, &positions)
    }

    fn record_verified_notice_coin(
        &self,
        height: u32,
        coin_bytes: &[u8; 32],
        notice: &blackhawk_chat_frames::PaymentNotice,
        owner_secret: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        use darkfi_money_contract::model::Coin;
        use darkfi_sdk::crypto::pasta_prelude::PrimeField;
        use darkfi_sdk::crypto::{SecretKey, poseidon_hash};

        if self.db.note_exists_by_any_commitment(coin_bytes)? {
            self.db.mark_payment_notice_confirmed(coin_bytes)?;
            return Ok(());
        }
        let sk_arr: [u8; 32] = owner_secret
            .get(..32)
            .ok_or("notice owner secret too short")?
            .try_into()?;
        let sk = SecretKey::from_bytes(sk_arr)
            .map_err(|e| format!("invalid notice owner secret: {e:?}"))?;
        let coin = Coin::from_bytes(*coin_bytes)
            .map_err(|e| format!("invalid notice coin commitment: {e:?}"))?;
        let nf = poseidon_hash([sk.inner(), coin.inner()]).to_repr();
        let value_i64 = i64::try_from(notice.value)
            .map_err(|_| format!("notice value {} exceeds i64::MAX", notice.value))?;
        let tx_hash = format!(
            "{}{}",
            crate::chat_interop::NOTICE_HISTORY_PREFIX,
            hex::encode(coin_bytes)
        );
        let token_hex = hex::encode(notice.token_id);
        let zeros = [0u8; 32];
        self.db.insert_note(
            &tx_hash,
            0,
            value_i64,
            &token_hex,
            &notice.coin_blind,
            height,
            None,
            Some(&notice.coin_blind),
            Some(&zeros),
            Some(&zeros),
            Some(&zeros),
            Some(&zeros),
            None,
            Some(coin_bytes),
            Some(&nf),
            Some(owner_secret),
        )?;
        self.db.insert_typed(
            &tx_hash, height, "incoming", "notice", value_i64, &token_hex, None, None,
        )?;
        self.db.mark_payment_notice_confirmed(coin_bytes)?;
        Ok(())
    }

    /// Compare a replayed root with the chain's root at `height`.
    ///
    /// `Ok(true)` is a match. `Ok(false)` means the server cannot say: it does not
    /// serve that height, or its block there is not `block_hash`, so the tip was
    /// replaced between two requests and the next cycle handles the reorg. On a
    /// mismatch the stored tree is reset, so the next sync replays it from height
    /// 0, and this returns an error.
    async fn confirm_root(
        &self,
        probe: &mut impl RebuildProbe,
        height: u32,
        root: Option<MerkleNode>,
        block_hash: Option<&[u8]>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let state = match probe.get_tree_state(height).await {
            Ok(state) => state,
            Err(e) if checkpoint_status_falls_back(e.as_ref()) => return Ok(false),
            Err(e) => return Err(e),
        };
        if block_hash.is_some_and(|hash| hash.len() == 32 && hash != state.block_hash.as_slice()) {
            return Ok(false);
        }
        let chain_root = tree_state_root(height, &state)?;
        if root.is_some() && root == chain_root {
            return Ok(true);
        }
        self.reset_money_tree()?;
        Err(format!(
            "Money Merkle root at height {height} does not match GetTreeState; \
             the next sync replays the tree from height 0"
        )
        .into())
    }

    /// [`Self::confirm_root`] for the snapshot height a replay passed, if any.
    async fn confirm_snapshot(
        &self,
        probe: &mut impl RebuildProbe,
        snapshot: Option<SnapshotRoot>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        match snapshot {
            Some(s) => self.confirm_root(probe, s.height, s.root, None).await,
            None => Ok(false),
        }
    }

    /// Forget the stored Money tree. The next sync replays it from height 0.
    pub(super) fn reset_money_tree(&self) -> Result<(), Box<dyn std::error::Error>> {
        self.save_money_tree(&genesis_money_tree(), 0, TreeOrigin::Unknown, &[])?;
        self.db.delete_meta("tree_applied_height")?;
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

    /// Fetch padded `GetNoteCommitments` and append coins inside `[start, end]`.
    ///
    /// Heights outside the scan window are dropped so a power-of-two bucket
    /// does not append leaves the previous cycle already applied. Records the
    /// root at `snapshot` on the way past it. Nothing is written to the DB: the
    /// caller saves the tree and leaf positions together after checking a root.
    /// Returns the number of coins appended.
    pub(super) async fn append_note_commitments_range(
        &self,
        probe: &mut impl RebuildProbe,
        state: &mut CommitmentApplyState<'_>,
        mut snapshot: Option<&mut SnapshotRoot>,
        start: u32,
        end: u32,
        tip: u32,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        if start > end {
            return Ok(0);
        }
        let (pad_start, pad_end) = require_padded_range(start, end, tip)?;
        let mut appended = 0u64;
        for nc in probe.fetch_commitments_window(pad_start, pad_end).await? {
            if !height_in_scan_window(nc.height, start, end) {
                continue;
            }
            if let Some(s) = snapshot.as_deref_mut()
                && nc.height > s.height
            {
                s.record(state.tree);
            }
            appended += self.apply_commitment_update(nc, state)?.0;
        }
        if let Some(s) = snapshot
            && end >= s.height
        {
            s.record(state.tree);
        }
        Ok(appended)
    }

    /// Apply one `NoteCommitmentUpdate` message to the Merkle tree.
    ///
    /// Enforces monotonic heights (`nc.height >= prev`), rejects malformed and
    /// duplicate commitments, and converts marked leaf positions via
    /// `u32::try_from`. Skipping a bad coin would shift every later leaf.
    pub(super) fn apply_commitment_update(
        &self,
        nc: crate::client::proto::NoteCommitmentUpdate,
        state: &mut CommitmentApplyState<'_>,
    ) -> Result<(u64, u64), Box<dyn std::error::Error>> {
        if let Some(prev) = *state.prev_height
            && nc.height < prev
        {
            return Err(format!(
                "GetNoteCommitments out of order: height {} < previous height {prev}",
                nc.height
            )
            .into());
        }
        *state.prev_height = Some(nc.height);
        let mut appended = 0u64;
        let mut marked = 0u64;
        for coin in nc.coins {
            let arr: [u8; 32] = coin.as_slice().try_into().map_err(|_| {
                format!(
                    "malformed note commitment at height {}: {} bytes (expected 32)",
                    nc.height,
                    coin.len()
                )
            })?;
            if !state.seen.insert(arr) {
                return Err(format!(
                    "duplicate note commitment {} at height {}",
                    hex::encode(arr),
                    nc.height
                )
                .into());
            }
            let node = MerkleNode::from_bytes(arr).ok_or_else(|| {
                format!(
                    "malformed note commitment {} at height {}: not a field element",
                    hex::encode(arr),
                    nc.height
                )
            })?;
            state.tree.append(node);
            appended += 1;
            if state.owned_commitments.contains(&arr) {
                let pos = state
                    .tree
                    .mark()
                    .ok_or_else(|| "merkle mark failed for owned coin".to_string())?;
                let pos_u32 = leaf_position_to_u32(u64::from(pos))?;
                state.leaf_positions.push((arr, pos_u32));
                marked += 1;
            }
        }
        Ok((appended, marked))
    }

    /// If the Money tree is not known to include height 0, replay 0..=scan_start-1
    /// onto a fresh dummy leaf. Never append a birthday window onto a dummy-only tree.
    ///
    /// The replayed root is checked at the highest snapshot it passes. Without that
    /// check the tree is saved as [`TreeOrigin::Replayed`].
    pub(super) async fn ensure_genesis_merkle(
        &self,
        probe: &mut impl RebuildProbe,
        scan_start: u32,
        tip: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if scan_start == 0 {
            return Ok(());
        }
        let origin = match self.db.get_meta("tree_state")? {
            Some(_) => self.db.tree_origin(),
            None => TreeOrigin::Unknown,
        };
        // An unconfirmed replay is continued, not repeated: a later root covers
        // all of it, and a mismatch resets the tree.
        let resume = origin != TreeOrigin::Unknown;
        let start_from = if resume {
            self.tree_applied_height().saturating_add(1)
        } else {
            0
        };
        let end = scan_start - 1;
        if start_from > end {
            return Ok(());
        }
        eprintln!(
            "Backfilling Money Merkle tree for heights {start_from}..={end} \
             (note scan starts at {scan_start}; pre-history must still be in the tree)..."
        );
        let owned = self.owned_commitment_set()?;
        let mut tree = if resume {
            self.load_money_tree()?
        } else {
            genesis_money_tree()
        };
        let mut snapshot = SnapshotRoot::within(start_from, end);
        let mut positions = Vec::new();
        let mut state = CommitmentApplyState {
            tree: &mut tree,
            owned_commitments: &owned,
            seen: &mut std::collections::HashSet::new(),
            prev_height: &mut None,
            leaf_positions: &mut positions,
        };
        let mut start = start_from;
        while start <= end {
            let chunk_end = start.saturating_add(MAX_BLOCKS_PER_REQUEST - 1).min(end);
            self.append_note_commitments_range(
                probe,
                &mut state,
                snapshot.as_mut(),
                start,
                chunk_end,
                tip,
            )
            .await?;
            eprintln!("  merkle backfill {chunk_end}/{end}");
            start = chunk_end.saturating_add(1);
            if start == 0 {
                break;
            }
        }
        if !positions.is_empty() {
            eprintln!(
                "[DEBUG] Marked {} owned positions during genesis backfill",
                positions.len()
            );
        }
        let confirmed = self.confirm_snapshot(probe, snapshot).await?;
        let origin = if confirmed {
            TreeOrigin::Confirmed
        } else {
            TreeOrigin::Replayed
        };
        self.save_money_tree(&tree, end, origin, &positions)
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
        origin: TreeOrigin,
        leaf_positions: &[([u8; 32], u32)],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        darkfi_serial::Encodable::encode(tree, &mut out).map_err(
            |e| -> Box<dyn std::error::Error> {
                format!("Failed to encode MerkleTree: {e}").into()
            },
        )?;
        self.db
            .save_money_tree_state(&out, applied_height, origin, leaf_positions)?;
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
        if first.block_hash.len() != 32 {
            tracing::warn!(
                "checkpoint at {height} has {}-byte block_hash (expected 32); replaying commitments",
                first.block_hash.len()
            );
            return Ok(None);
        }
        // Authenticate the snapshot root and 32-byte block_hash against
        // GetTreeState(height). GetBlock(height) could only confirm the hash, not
        // the root, so a server without GetTreeState(height) gets a full replay.
        let verified_hash = match client.get_tree_state(height).await {
            Ok(ts) => authenticate_checkpoint_snapshot(height, &first.block_hash, snap_root, &ts),
            Err(e) => Err(format!(
                "GetTreeState check failed for checkpoint at {height} ({})",
                redact_sync_error(&e.to_string())
            )),
        };
        let verified_hash = match verified_hash {
            Ok(h) => h,
            Err(reason) => {
                tracing::warn!("{reason}; replaying commitments");
                return Ok(None);
            }
        };
        self.save_money_tree(&tree, height, TreeOrigin::Confirmed, &[])?;
        if anchor_tree_state_servable(height) {
            let _ = self.db.record_synced_block_hash(height, &verified_hash);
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
        if self.unifomr_v4 {
            return Err(
                "strict UnifOMR refuses GetBlockRange commitment restore around unspent notes"
                    .into(),
            );
        }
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
    ///
    /// Automatic rebuilds skip `restore_commitments_from_compact` so they never
    /// issue `GetBlockRange` around unspent notes.
    pub async fn rebuild_money_tree_from_genesis(
        &self,
    ) -> Result<(u64, u32, u32), Box<dyn std::error::Error>> {
        self.rebuild_money_tree_from_genesis_inner(false).await
    }

    /// Explicit user-requested rebuild (`--rebuild-merkle`). In non-strict mode
    /// it also refreshes legacy unspent note commitments from compact blocks; in
    /// UnifOMR v4 mode it skips `GetBlockRange` just like automatic rebuilds.
    pub async fn rebuild_money_tree_from_genesis_and_restore(
        &self,
    ) -> Result<(u64, u32, u32), Box<dyn std::error::Error>> {
        self.rebuild_money_tree_from_genesis_inner(!self.unifomr_v4)
            .await
    }

    /// Rebuild the Money tree from genesis, optionally restoring compact
    /// commitments for unspent notes when `restore_from_compact` is set.
    async fn rebuild_money_tree_from_genesis_inner(
        &self,
        restore_from_compact: bool,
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
        if restore_from_compact && !self.unifomr_v4 {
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
        let mut seen: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        let mut prev_height: Option<u32> = None;
        let mut leaf_positions = Vec::new();
        let mut state = CommitmentApplyState {
            tree: &mut tree,
            owned_commitments: &owned_commitments,
            seen: &mut seen,
            prev_height: &mut prev_height,
            leaf_positions: &mut leaf_positions,
        };
        let mut probe = ClientRebuildProbe {
            client: &mut client,
            scanned: None,
        };
        while start <= tip {
            let end = start.saturating_add(MAX_BLOCKS_PER_REQUEST - 1).min(tip);
            appended += self
                .append_note_commitments_range(&mut probe, &mut state, None, start, end, tip)
                .await?;
            eprintln!(
                "  merkle rebuild {end}/{tip} (appended {appended}, marked {})",
                state.leaf_positions.len()
            );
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

        let (extra_appended, verified_tip) = {
            let mut probe = ClientRebuildProbe {
                client: &mut client,
                scanned: None,
            };
            let mut state = CommitmentApplyState {
                tree: &mut tree,
                owned_commitments: &owned_commitments,
                seen: &mut seen,
                prev_height: &mut prev_height,
                leaf_positions: &mut leaf_positions,
            };
            self.verify_and_finalize_rebuilt_tree(&mut probe, &mut state, tip)
                .await?
        };
        appended += extra_appended;
        let marked = leaf_positions.len() as u32;

        let now_tip = client.get_chain_tip().await?;
        let now = now_tip.height;
        if now > verified_tip {
            eprintln!(
                "  catching up Merkle {}..={now} (blocks mined after verification)",
                verified_tip + 1
            );
            let mut probe = ClientRebuildProbe {
                client: &mut client,
                scanned: None,
            };
            self.apply_note_commitments(&mut probe, verified_tip + 1, now, &now_tip)
                .await?;
        }
        let final_tip = now.max(verified_tip);
        match self.db.recompute_owned_nullifiers() {
            Ok(n) => eprintln!("  recomputed nullifiers for {n} unspent notes"),
            Err(e) => eprintln!("  warning: recompute nullifiers failed: {e}"),
        }
        let spent = self
            .apply_nullifiers_range(&mut client, 0, final_tip, final_tip)
            .await
            .map_err(|e| {
                format!(
                    "nullifier rescan failed: {}",
                    redact_sync_error(&e.to_string())
                )
            })?;
        if spent > 0 {
            eprintln!("  marked {spent} notes spent from chain nullifiers");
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
        let stream = client.get_block_range(window_start, window_end).await?;
        collect_bounded(stream, "GetBlockRange").await
    }

    /// Collect compact DAO calls and auth-token events with bounded streams.
    pub(super) async fn collect_contract_records(
        &self,
        client: &mut LightwalletClient,
        start: u32,
        end: u32,
    ) -> Result<ContractRecords, Box<dyn std::error::Error>> {
        let dao_stream = client.get_compact_dao_calls(start, end).await?;
        let dao_calls = collect_bounded(dao_stream, "GetCompactDaoCalls").await?;
        let mut func_events = Vec::new();
        for code in [MONEY_FUNC_AUTH_TOKEN_MINT, MONEY_FUNC_AUTH_TOKEN_FREEZE] {
            let Some(stream) = classify_optional_func_stream(
                client.get_compact_outputs_by_func(start, end, code).await,
            )?
            else {
                continue;
            };
            let rows = collect_bounded(stream, "GetCompactOutputsByFunc").await?;
            func_events.extend(rows.into_iter().filter(|b| b.encrypted_note.is_empty()));
        }
        Ok(ContractRecords {
            dao_calls,
            func_events,
        })
    }

    pub(super) fn apply_contract_records(
        &self,
        records: &ContractRecords,
        from: u32,
        scan_end: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for call in &records.dao_calls {
            if !height_in_scan_window(call.height, from, scan_end) {
                continue;
            }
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
        for body in &records.func_events {
            if !height_in_scan_window(body.height, from, scan_end) {
                continue;
            }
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
            {
                self.db
                    .set_transaction_time(&tx_hash_hex, block.timestamp)?;
                if let Ok(Some(row)) = self.db.get_transaction(&tx_hash_hex) {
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
                    // Skip if this exact on-chain coin commitment is already recorded
                    // (including via an earlier `NHPAY1:` payment notice).
                    if let Some(c) = commitment {
                        if let Ok(arr) = <[u8; 32]>::try_from(c) {
                            let _ = self.db.mark_payment_notice_confirmed(&arr);
                        }
                        if self.db.note_exists_by_any_commitment(c)? {
                            continue;
                        }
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
                    self.db
                        .set_transaction_time(&tx_hash_hex, block.timestamp)?;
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

    /// Trial-decrypt download for one padded window.
    pub(super) async fn fetch_padded_window_blocks(
        &self,
        client: &mut LightwalletClient,
        window_start: u32,
        window_end: u32,
        tip: u32,
    ) -> Result<Vec<crate::client::proto::CompactBlock>, Box<dyn std::error::Error>> {
        let (pad_start, pad_end) = require_padded_range(window_start, window_end, tip)?;
        let stream = client.get_compact_output_bodies(pad_start, pad_end).await?;
        let bodies = collect_bounded(stream, "GetCompactOutputBodies").await?;
        compact_blocks_from_output_bodies(bodies).map_err(Into::into)
    }

    /// Verify a freshly rebuilt Merkle tree against `GetTreeState` before
    /// persisting `merkle_from_genesis = true`.
    ///
    /// Fails closed if `GetTreeState(tip)` fails while the chain tip stayed at
    /// `tip`, if `GetChainTip` fails, or if the tip regressed. If the tip
    /// advanced during rebuild, catches up the missing heights in-memory and
    /// verifies `GetTreeState(now)` before saving `merkle_from_genesis = true`.
    pub(super) async fn verify_and_finalize_rebuilt_tree(
        &self,
        probe: &mut impl RebuildProbe,
        state: &mut CommitmentApplyState<'_>,
        initial_tip: u32,
    ) -> Result<(u64, u32), Box<dyn std::error::Error>> {
        const MAX_CATCHUP_RETRIES: usize = 3;
        let mut current_tip = initial_tip;
        let mut extra_appended = 0u64;

        for attempt in 0..=MAX_CATCHUP_RETRIES {
            match probe.get_tree_state(current_tip).await {
                Ok(st) => {
                    verify_rebuilt_tree_state(state.tree, current_tip, &st)?;
                    // Match `drk`: checkpoint the tip so rewind/witness depth > 0 stay valid.
                    let _ = state.tree.checkpoint(current_tip as usize);
                    self.save_money_tree(
                        state.tree,
                        current_tip,
                        TreeOrigin::Confirmed,
                        state.leaf_positions,
                    )?;
                    return Ok((extra_appended, current_tip));
                }
                Err(ts_err) => {
                    let now = probe.get_chain_tip_height().await.map_err(|tip_err| {
                        format!(
                            "GetTreeState({current_tip}) failed ({}) and GetChainTip failed ({})",
                            redact_sync_error(&ts_err.to_string()),
                            redact_sync_error(&tip_err.to_string())
                        )
                    })?;
                    if now == current_tip {
                        return Err(format!(
                            "GetTreeState({current_tip}) failed while tip remained at {current_tip}: {}",
                            redact_sync_error(&ts_err.to_string())
                        )
                        .into());
                    }
                    if now < current_tip {
                        return Err(format!(
                            "chain tip regressed from {current_tip} to {now} during Merkle rebuild"
                        )
                        .into());
                    }
                    if attempt == MAX_CATCHUP_RETRIES {
                        return Err(format!(
                            "tip kept advancing ({current_tip} -> {now}) during Merkle rebuild; \
                             could not verify GetTreeState before saving merkle_from_genesis"
                        )
                        .into());
                    }
                    eprintln!(
                        "  tip moved {current_tip} -> {now} during rebuild; \
                         catching up before GetTreeState verification..."
                    );
                    let mut chunk_start = current_tip.saturating_add(1);
                    while chunk_start <= now {
                        let chunk_end = chunk_start
                            .saturating_add(MAX_BLOCKS_PER_REQUEST - 1)
                            .min(now);
                        extra_appended += self
                            .append_note_commitments_range(
                                probe,
                                state,
                                None,
                                chunk_start,
                                chunk_end,
                                now,
                            )
                            .await?;
                        chunk_start = chunk_end.saturating_add(1);
                        if chunk_start == 0 {
                            break;
                        }
                    }
                    current_tip = now;
                }
            }
        }
        unreachable!("loop terminates on attempt == MAX_CATCHUP_RETRIES")
    }
}

/// Root of a replayed Money tree at a snapshot height.
///
/// lightwalletd serves `GetTreeState` at the tip and at every snapshot boundary,
/// so the root recorded at a boundary can still be checked once the replay is
/// past it. The boundary is the same for every wallet in that bucket.
pub(super) struct SnapshotRoot {
    height: u32,
    root: Option<MerkleNode>,
}

impl SnapshotRoot {
    /// The highest snapshot height in `[start, end]`.
    fn within(start: u32, end: u32) -> Option<Self> {
        let height = end - end % snapshot_interval();
        (height >= start).then_some(Self { height, root: None })
    }

    /// Keep the root of `tree` the first time the replay reaches the boundary.
    fn record(&mut self, tree: &MerkleTree) {
        if self.root.is_none() {
            self.root = tree.root(0);
        }
    }
}

/// Mutable cursor shared across `GetNoteCommitments` validation and marking.
pub(super) struct CommitmentApplyState<'a> {
    pub tree: &'a mut MerkleTree,
    pub owned_commitments: &'a std::collections::HashSet<[u8; 32]>,
    pub seen: &'a mut std::collections::HashSet<[u8; 32]>,
    pub prev_height: &'a mut Option<u32>,
    /// `(commitment, leaf position)` of every owned coin appended so far.
    pub leaf_positions: &'a mut Vec<([u8; 32], u32)>,
}

/// Checked conversion of a `BridgeTree` leaf position (`u64`) to `u32`.
pub(super) fn leaf_position_to_u32(pos_u64: u64) -> Result<u32, String> {
    u32::try_from(pos_u64).map_err(|_| format!("Merkle leaf position {pos_u64} exceeds u32::MAX"))
}

/// Authenticate a checkpoint snapshot's 32-byte `block_hash` and Merkle root.
///
/// Fails closed if `snap_block_hash` is not 32 bytes, or if `GetTreeState(height)`
/// omits or mismatches the 32-byte `block_hash`, height, or root.
pub(super) fn authenticate_checkpoint_snapshot(
    height: u32,
    snap_block_hash: &[u8],
    snap_root: MerkleNode,
    ts: &crate::client::proto::TreeState,
) -> Result<[u8; 32], String> {
    let expected_hash: [u8; 32] = snap_block_hash.try_into().map_err(|_| {
        format!(
            "checkpoint at {height} has {}-byte block_hash (expected 32)",
            snap_block_hash.len()
        )
    })?;
    if ts.height != height {
        return Err(format!(
            "GetTreeState({height}) returned height {}",
            ts.height
        ));
    }
    if ts.block_hash.len() != 32 {
        return Err(format!(
            "GetTreeState({height}) has {}-byte block_hash (expected 32)",
            ts.block_hash.len()
        ));
    }
    if ts.block_hash.as_slice() != expected_hash.as_slice() {
        return Err(format!(
            "checkpoint block_hash mismatch vs GetTreeState at {height}"
        ));
    }
    let expected_tree: MerkleTree = darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(
        &ts.tree_data,
    ))
    .map_err(|e| {
        format!("GetTreeState decode failed while authenticating checkpoint at {height}: {e}")
    })?;
    if expected_tree.root(0) != Some(snap_root) {
        return Err(format!(
            "checkpoint root mismatch vs GetTreeState at {height}"
        ));
    }
    Ok(expected_hash)
}

pub(super) struct ContractRecords {
    dao_calls: Vec<crate::client::proto::CompactDaoCall>,
    func_events: Vec<crate::client::proto::CompactOutputBody>,
}

/// RPC abstraction for [`SyncEngine::verify_and_finalize_rebuilt_tree`].
pub(super) trait RebuildProbe {
    fn has_scanned(&self) -> bool {
        false
    }
    async fn get_tree_state(
        &mut self,
        height: u32,
    ) -> Result<crate::client::proto::TreeState, Box<dyn std::error::Error>>;
    async fn get_chain_tip_height(&mut self) -> Result<u32, Box<dyn std::error::Error>>;
    async fn fetch_commitments_window(
        &mut self,
        pad_start: u32,
        pad_end: u32,
    ) -> Result<Vec<crate::client::proto::NoteCommitmentUpdate>, Box<dyn std::error::Error>>;
}

pub(super) struct ClientRebuildProbe<'a> {
    pub(super) client: &'a mut LightwalletClient,
    /// The outputs this sync tried to decrypt, when it downloaded all of them.
    pub(super) scanned: Option<ScannedOutputs>,
}

impl RebuildProbe for ClientRebuildProbe<'_> {
    fn has_scanned(&self) -> bool {
        self.scanned.is_some()
    }

    async fn get_tree_state(
        &mut self,
        height: u32,
    ) -> Result<crate::client::proto::TreeState, Box<dyn std::error::Error>> {
        self.client.get_tree_state(height).await
    }

    async fn get_chain_tip_height(&mut self) -> Result<u32, Box<dyn std::error::Error>> {
        Ok(self.client.get_chain_tip().await?.height)
    }

    async fn fetch_commitments_window(
        &mut self,
        pad_start: u32,
        pad_end: u32,
    ) -> Result<Vec<crate::client::proto::NoteCommitmentUpdate>, Box<dyn std::error::Error>> {
        let stream = self.client.get_note_commitments(pad_start, pad_end).await?;
        let updates = collect_bounded(stream, "GetNoteCommitments").await?;
        if let Some(scanned) = &self.scanned {
            scanned.require_all(&updates)?;
        }
        Ok(updates)
    }
}

/// Money tree root in a `GetTreeState(expected_height)` answer.
fn tree_state_root(
    expected_height: u32,
    st: &crate::client::proto::TreeState,
) -> Result<Option<MerkleNode>, String> {
    if st.height != expected_height {
        return Err(format!(
            "LWD GetTreeState({expected_height}) returned height {}",
            st.height
        ));
    }
    let server_tree: MerkleTree =
        darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(&st.tree_data))
            .map_err(|e| format!("Failed to decode LWD GetTreeState: {e}"))?;
    Ok(server_tree.root(0))
}

/// Verify a locally rebuilt Merkle tree against `GetTreeState(expected_height)`.
pub(super) fn verify_rebuilt_tree_state(
    tree: &MerkleTree,
    expected_height: u32,
    st: &crate::client::proto::TreeState,
) -> Result<(), String> {
    let server_root = tree_state_root(expected_height, st)?;
    let local_root = tree.root(0);
    eprintln!(
        "  merkle roots tip={expected_height} local={} lwd={} darkfid_hint=compare-last_coins_root",
        local_root
            .map(|r| hex::encode(r.to_bytes()))
            .unwrap_or_else(|| "-".into()),
        server_root
            .map(|r| hex::encode(r.to_bytes()))
            .unwrap_or_else(|| "-".into()),
    );
    if local_root.is_none() || local_root != server_root {
        return Err(format!(
            "rebuilt Merkle root does not match LWD GetTreeState at tip {expected_height}"
        ));
    }
    Ok(())
}

/// Optional `GetCompactOutputsByFunc` contract-event stream classification:
/// ignore only `tonic::Code::Unimplemented` (older servers), and propagate all
/// other transport/RPC errors.
pub(super) fn classify_optional_func_stream<T>(
    res: Result<T, Box<dyn std::error::Error>>,
) -> Result<Option<T>, Box<dyn std::error::Error>> {
    match res {
        Ok(v) => Ok(Some(v)),
        Err(e) if grpc_code_is(e.as_ref(), tonic::Code::Unimplemented) => Ok(None),
        Err(e) => Err(e),
    }
}
