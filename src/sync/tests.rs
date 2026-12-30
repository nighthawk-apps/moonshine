#[allow(unused_imports)]
use super::*;

#[test]
fn unknown_tip_poll_time_is_not_stale() {
    assert!(!tip_poll_is_stale(0));
    assert!(tip_poll_is_stale(1));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(!tip_poll_is_stale(now));
}

/// Private retrieval returns only our outputs, so a note at output 5 can be
/// stored as output 0. The spend-field refresh must still find output 5.
#[test]
fn a_note_is_found_by_its_coin_before_its_index() {
    use super::engine::output_of_note;
    use crate::client::proto::{CompactOutput, CompactTx};
    let outputs = (0u8..6)
        .map(|n| CompactOutput {
            coin: vec![n; 32],
            ..Default::default()
        })
        .collect();
    let tx = CompactTx {
        outputs,
        ..Default::default()
    };
    let coin = |index, commitment: Option<&[u8]>| {
        output_of_note(&tx, index, commitment).map(|o| o.coin[0])
    };
    assert_eq!(coin(0, Some(&[5u8; 32])), Some(5));
    // M11: a 32-byte commitment that is not found must return None (no synthetic index fallback).
    assert_eq!(coin(2, Some(&[9u8; 32])), None);
    assert_eq!(coin(2, None), Some(2));
    assert_eq!(coin(6, None), None);
}

#[test]
fn raw_cursor_range_is_rejected() {
    assert!(!padded_range_accepted(42000, 42100, 50_000));
    assert!(!padded_range_accepted(100, 100, 50_000));
    assert!(!padded_range_accepted(0, 9999, 50_000));
    assert!(require_padded_range(100, 100, 50_000).unwrap() != (100, 100));
}

#[test]
fn padded_power_of_two_bucket_is_accepted() {
    let (start, end) = require_padded_range(42000, 42100, 50_000).unwrap();
    assert!(padded_range_accepted(start, end, 50_000));
    assert!(start <= 42000 && end >= 42100);
    let span = end - start + 1;
    assert!(span >= 1024);
    assert!(span.is_power_of_two());
    assert!(span <= 10_000);
    assert_eq!(
        require_padded_range(start, end, 50_000).unwrap(),
        (start, end)
    );
}

#[test]
fn tip_clamped_bucket_is_accepted_and_oversized_bucket_is_rejected() {
    let (start, end) = require_padded_range(49900, 50000, 50_000).unwrap();
    assert!(padded_range_accepted(start, end, 50_000));
    assert_eq!(end, 50_000);
    assert!(start <= 49900);
    assert!(!padded_range_accepted(0, 16_383, 100_000));
    assert!(require_padded_range(0, 9999, 100_000).is_err());
}

#[test]
fn two_bucket_windows_are_accepted_and_not_widened() {
    // 1500..=2500 crosses the 2048 boundary: two 1024 buckets.
    let (start, end) = require_padded_range(1500, 2500, 50_000).unwrap();
    assert_eq!((start, end), (1024, 3071));
    assert!(padded_range_accepted(start, end, 50_000));
    assert_eq!(require_padded_range(start, end, end).unwrap(), (start, end));
    // The same window cut at the tip.
    let (start, end) = require_padded_range(1500, 2500, 2600).unwrap();
    assert_eq!((start, end), (1024, 2600));
    assert_eq!(
        require_padded_range(start, end, 2600).unwrap(),
        (start, end)
    );
    // A raw power-of-two chunk off the bucket grid is still padded.
    assert!(!padded_range_accepted(1500, 5595, 50_000));
    // A chain shorter than one bucket is served whole from genesis.
    assert_eq!(require_padded_range(0, 10, 10).unwrap(), (0, 10));
    assert!(!padded_range_accepted(5, 10, 10));
}

#[test]
fn checkpoint_accepts_snapshot_at_or_below_birthday() {
    assert_eq!(preferred_checkpoint_height(0), 0);
    assert_eq!(preferred_checkpoint_height(5000), 5000);
    assert!(checkpoint_snapshot_accepted(4096, 5000));
    assert!(checkpoint_snapshot_accepted(5000, 5000));
    assert!(!checkpoint_snapshot_accepted(5001, 5000));
    assert!(checkpoint_snapshot_accepted(80_000, 0));
}

#[test]
fn scan_start_skips_snapshot_prefix() {
    assert_eq!(scan_start_for_sync(0, 5000, false, 0), 5000);
    assert_eq!(scan_start_for_sync(0, 5000, true, 4096), 5000);
    // Fresh wallet: birthday is the note cursor even if the tree snapshot
    // sits at the birthday height (commitments are skipped separately).
    assert_eq!(scan_start_for_sync(0, 5000, true, 5000), 5000);
    assert_eq!(scan_start_for_sync(5000, 0, true, 5000), 5001);
    // Multi-window scan: last_synced progresses sequentially without skipping to tree_applied
    assert_eq!(scan_start_for_sync(100, 0, true, 5000), 101);
    assert_eq!(scan_start_for_sync(0, 0, false, 0), 0);
    assert_eq!(scan_start_for_sync(0, 0, true, 117), 0);
}

#[test]
fn force_trial_ignores_a_strict_cursor_already_at_the_tip() {
    // Strict sync left last_synced and the Money tree at the tip.
    // force-trial with no trial cursor starts at the birthday.
    assert_eq!(note_scan_start(true, None, 6000, 0, true, 6000), 0);
    // A recorded trial cursor continues after that height, not after the tree.
    assert_eq!(note_scan_start(true, Some(100), 6000, 0, true, 6000), 101);
    // Strict sync still starts after the tree.
    assert_eq!(note_scan_start(false, None, 6000, 0, true, 6000), 6001);
}

#[test]
fn padded_commitment_window_drops_heights_outside_scan() {
    let (pad_start, pad_end) = pad_block_range(42000, 42100, 50_000);
    assert!(pad_start < 42000);
    assert!(pad_end > 42100);
    let returned = [pad_start, 41999, 42000, 42100, pad_end];
    let kept: Vec<u32> = returned
        .into_iter()
        .filter(|h| height_in_scan_window(*h, 42000, 42100))
        .collect();
    assert_eq!(kept, vec![42000, 42100]);
}

#[test]
fn test_pre_birthday_commitment_range() {
    assert_eq!(pre_birthday_commitment_range(0), None);
    assert_eq!(pre_birthday_commitment_range(1), Some((0, 0)));
    assert_eq!(pre_birthday_commitment_range(53000), Some((0, 52999)));
}

#[test]
fn test_chain_matches_testnet() {
    ensure_chain_matches_network("darkfi-testnet", 0x01).unwrap();
    ensure_chain_matches_network("darkfi-localnet", 0x01).unwrap();
    assert!(ensure_chain_matches_network("darkfi-mainnet", 0x01).is_err());

    ensure_chain_matches_network_name("darkfi-testnet", "testnet").unwrap();
    ensure_chain_matches_network_name("darkfi-localnet", "localnet").unwrap();
    assert!(ensure_chain_matches_network_name("darkfi-localnet", "testnet").is_err());
    assert!(ensure_chain_matches_network_name("darkfi-testnet", "localnet").is_err());
}

#[test]
fn test_chain_matches_mainnet() {
    ensure_chain_matches_network("darkfi-mainnet", 0x00).unwrap();
    assert!(ensure_chain_matches_network("darkfi-testnet", 0x00).is_err());
}

#[test]
fn test_pad_block_range_min_bucket() {
    let (ps, pe) = pad_block_range(100, 100, 50000);
    assert_eq!(ps, 0);
    assert_eq!(pe, 1023);
}

#[test]
fn test_pad_block_range_small() {
    let (ps, pe) = pad_block_range(42000, 42100, 50000);
    assert_eq!(pe - ps + 1, 1024);
    assert_eq!(ps % 1024, 0);
    assert!(ps <= 42000);
    assert!(pe >= 42100);
}

#[test]
fn test_pad_block_range_medium() {
    let (ps, pe) = pad_block_range(10000, 12000, 50000);
    assert_eq!(ps % 2048, 0);
    assert!(ps <= 10000);
    assert!(pe >= 12000);
}

#[test]
fn test_pad_block_range_near_tip() {
    let (ps, pe) = pad_block_range(49900, 50000, 50000);
    assert_eq!(pe, 50000);
    assert!(ps <= 49900);
}

#[test]
fn test_pad_block_range_deterministic() {
    let a = pad_block_range(42000, 42500, 100_000);
    let b = pad_block_range(42000, 42500, 100_000);
    assert_eq!(a, b);
}

#[test]
fn test_redact_sync_error_ips() {
    let msg = "connection failed to 192.168.1.100:9067";
    let redacted = redact_sync_error(msg);
    assert!(!redacted.contains("192.168.1.100"));
    assert!(redacted.contains("[redacted-addr]"));
}

#[test]
fn test_redact_sync_error_urls() {
    let msg = "failed: http://lw.darkfi.xyz:9067/rpc timeout";
    let redacted = redact_sync_error(msg);
    assert!(!redacted.contains("lw.darkfi.xyz"));
    assert!(redacted.contains("[redacted-url]"));
}

#[test]
fn test_redact_preserves_safe() {
    let msg = "OMR not available on server";
    assert_eq!(redact_sync_error(msg), msg);
}

#[test]
fn test_trial_decrypt_too_short() {
    assert!(trial_decrypt_note(&[0u8; 10], &[0u8; 32]).is_none());
}

#[test]
fn trial_decrypt_roundtrip_pow_style_memo() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::DARK_TOKEN_ID;
    use darkfi_sdk::crypto::note::AeadEncryptedNote;
    use darkfi_sdk::crypto::pasta_prelude::{Field, PrimeField};
    use darkfi_sdk::crypto::{Blind, FuncId, Keypair};
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::serialize;

    let kp = Keypair::default();
    let note = MoneyNote {
        value: 100_000_000,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        coin_blind: Blind::from(1u64),
        value_blind: Blind(pallas::Scalar::from(2u64)),
        token_blind: Blind::from(3u64),
        memo: serialize(&kp.secret),
    };
    let enc = AeadEncryptedNote::encrypt(&note, &kp.public, &mut rand_core::OsRng).unwrap();
    let bytes = serialize(&enc);
    let dec = trial_decrypt_note(&bytes, &kp.secret.inner().to_repr()).expect("decrypt");
    assert_eq!(dec.value, note.value);
    assert_eq!(dec.token_id, note.token_id.to_bytes());
    let derived = derived_coin_from_note(&dec, &kp.secret.inner().to_repr()).unwrap();
    let coin = darkfi_money_contract::model::CoinAttributes {
        public_key: kp.public,
        value: note.value,
        token_id: note.token_id,
        spend_hook: note.spend_hook,
        user_data: note.user_data,
        blind: note.coin_blind,
    }
    .to_coin();
    assert_eq!(derived, coin.to_bytes());
}

#[test]
fn test_inter_match_gap_11_blocks() {
    // Gap of exactly 11 empty blocks between matches (100 -> 112)
    // 112 - 100 - 1 = 11 blocks (101..=111)
    let matches = vec![100, 112];
    let extra = compute_supplemental_heights(0, 200, 200, &matches);

    assert!(extra.contains(&101));
    assert!(extra.contains(&111));
    assert_eq!(extra.iter().filter(|&&h| h > 100 && h < 112).count(), 11);
}

#[test]
fn snapshot_integrity_hash_lockstep() {
    let height = 42u32;
    let tree = b"tree-bytes";
    let nfs = b"nullifiers";
    let a = snapshot_integrity_hash(height, tree, nfs);
    let mut hasher = blake3::Hasher::new();
    hasher.update(&height.to_le_bytes());
    hasher.update(tree);
    hasher.update(nfs);
    assert_eq!(a, *hasher.finalize().as_bytes());
    assert!(snapshot_integrity_hash(height, tree, b"").as_slice() != blake3::hash(tree).as_bytes());
}

#[test]
fn reorg_rewind_never_exceeds_tip_even_when_tip_below_birthday() {
    assert_eq!(reorg_rewind_height(0), 0);
    assert_eq!(reorg_rewind_height(1), 0);
    assert_eq!(reorg_rewind_height(50), 49);
    // Must never be pushed back up above tip_height when birthday = 100 > tip_height = 50.
    assert!(reorg_rewind_height(50) < 50);
}

#[test]
fn redact_sync_error_strips_onion_ipv6_and_hostport() {
    let onion = "dial failed to abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion:9067";
    let r_onion = redact_sync_error(onion);
    assert!(!r_onion.contains(".onion"));
    assert!(r_onion.contains("[redacted-onion]"));

    let v6 = "connect [2001:db8::1]:9067 refused";
    let r_v6 = redact_sync_error(v6);
    assert!(!r_v6.contains("2001:db8"));
    assert!(r_v6.contains("[redacted-addr]"));

    let hp = "connect lwd.darkfi.example:9067 reset";
    let r_hp = redact_sync_error(hp);
    assert!(!r_hp.contains("lwd.darkfi.example"));
    assert!(r_hp.contains("[redacted-addr]"));
}

#[test]
fn batch_open_and_trial_decrypt_multi_output_and_extra_token_mint_no_collision() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::note::AeadEncryptedNote;
    use darkfi_sdk::crypto::pasta_prelude::{Field, PrimeField};
    use darkfi_sdk::crypto::{Blind, FuncId, Keypair};
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::serialize;

    let kp = Keypair::random(&mut rand_core::OsRng);
    let sk_bytes = kp.secret.inner().to_repr().to_vec();
    let mk_out = |val: u64, memo: Vec<u8>| {
        let cb = Blind::random(&mut rand_core::OsRng);
        let note = MoneyNote {
            value: val,
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            coin_blind: cb,
            value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
            memo,
        };
        let coin = CoinAttributes {
            public_key: kp.public,
            value: val,
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            blind: cb,
        }
        .to_coin();
        let enc = AeadEncryptedNote::encrypt(&note, &kp.public, &mut rand_core::OsRng).unwrap();
        crate::client::proto::CompactOutput {
            coin: coin.to_bytes().to_vec(),
            encrypted_note: serialize(&enc),
            value_commit: Vec::new(),
            token_commit: Vec::new(),
            omr_clue: Vec::new(),
            omr_metadata_enc: Vec::new(),
            func_code: 0,
        }
    };

    let tx_hash = vec![0x42u8; 32];
    let out0 = mk_out(300, b"part1".to_vec());
    let out1 = mk_out(450, Vec::new());
    let out_mint_extra = mk_out(250, Vec::new());

    // Block 0: normal compact block with 2 outputs for our wallet.
    let main_block = crate::client::proto::CompactBlock {
        height: 77,
        hash: vec![0x01; 32],
        prev_hash: vec![0x00; 32],
        timestamp: 1,
        txs: vec![crate::client::proto::CompactTx {
            tx_hash: tx_hash.clone(),
            outputs: vec![out0.clone(), out1],
            nullifiers: Vec::new(),
            fee: 0,
        }],
    };
    // Extra TOKEN_MINT block at the SAME height and SAME tx_hash with synthetic idx=0:
    // contains both a duplicate of out0 and a distinct extra output out_mint_extra!
    let extra_raw = vec![crate::client::proto::CompactBlock {
        height: 77,
        hash: vec![0x01; 32],
        prev_hash: vec![0x00; 32],
        timestamp: 1,
        txs: vec![crate::client::proto::CompactTx {
            tx_hash: tx_hash.clone(),
            outputs: vec![out0, out_mint_extra],
            nullifiers: Vec::new(),
            fee: 0,
        }],
    }];
    let mut combined = vec![main_block];
    let extra_deduped = dedup_extra_blocks_against_window(&combined, extra_raw);
    assert_eq!(extra_deduped.len(), 1);
    assert_eq!(extra_deduped[0].txs[0].outputs.len(), 1);
    combined.extend(extra_deduped);

    let db = WalletDb::in_memory().unwrap();
    let engine = SyncEngine::new(
        db,
        "http://127.0.0.1:9067",
        vec![sk_bytes.into()],
        None,
        0x01,
        false,
        false,
        false,
    );
    let found = engine.trial_decrypt_blocks(&combined).unwrap();
    assert_eq!(
        found, 3,
        "all 3 distinct outputs must be stored without synthetic idx=0 collision"
    );
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 1000);
    let tx_row = engine
        .db
        .get_transaction(&hex::encode(&tx_hash))
        .unwrap()
        .expect("incoming tx row must exist");
    assert_eq!(
        tx_row.value_raw, 1000,
        "multi-output incoming tx must sum all 3 outputs"
    );
}

#[test]
fn batch_open_blocks_enforces_trailing_byte_check_and_falls_back() {
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID};
    use darkfi_sdk::crypto::note::AeadEncryptedNote;
    use darkfi_sdk::crypto::pasta_prelude::{Field, PrimeField};
    use darkfi_sdk::crypto::{Blind, FuncId, Keypair};
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::serialize;

    let kp = Keypair::random(&mut rand_core::OsRng);
    let sk_bytes = kp.secret.inner().to_repr().to_vec();
    let cb = Blind::random(&mut rand_core::OsRng);
    let note = MoneyNote {
        value: 123_456,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        coin_blind: cb,
        value_blind: Blind::random(&mut rand_core::OsRng),
        token_blind: Blind::random(&mut rand_core::OsRng),
        memo: Vec::new(),
    };
    let coin = CoinAttributes {
        public_key: kp.public,
        value: 123_456,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        blind: cb,
    }
    .to_coin();
    let enc = AeadEncryptedNote::encrypt(&note, &kp.public, &mut rand_core::OsRng).unwrap();
    // Raw (ephem_pk || ciphertext) encoding without VarInt length prefix — only
    // handled by fallback `aead_note_candidates`, NOT `AeadEncryptedNote::decode`!
    let mut raw_enc = serialize(&enc.ephem_public);
    raw_enc.extend_from_slice(&enc.ciphertext);

    let block = crate::client::proto::CompactBlock {
        height: 10,
        hash: vec![0x02; 32],
        prev_hash: vec![0x01; 32],
        timestamp: 1,
        txs: vec![crate::client::proto::CompactTx {
            tx_hash: vec![0x99; 32],
            outputs: vec![crate::client::proto::CompactOutput {
                coin: coin.to_bytes().to_vec(),
                encrypted_note: raw_enc,
                value_commit: Vec::new(),
                token_commit: Vec::new(),
                omr_clue: Vec::new(),
                omr_metadata_enc: Vec::new(),
                func_code: 0,
            }],
            nullifiers: Vec::new(),
            fee: 0,
        }],
    };

    let hits = batch_open_blocks(&[sk_bytes.into()], &[block]);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits.get(&(0, 0, 0)).unwrap().0.value, 123_456);
}

#[test]
fn strict_tree_state_reorg_rejects_mismatch_and_unserved_cursor() {
    use super::engine::{
        ServedBlockHash, StrictReorgStep, classify_tree_state_hash, strict_reorg_step,
    };

    fn drive(
        last_synced: u32,
        expected: [u8; 32],
        anchors: &[(u32, [u8; 32])],
        script: &[(u32, ServedBlockHash)],
    ) -> (Result<Option<u32>, String>, Vec<u32>) {
        let mut known = Vec::new();
        let mut requested = Vec::new();
        for _ in 0..64 {
            match strict_reorg_step(last_synced, expected, anchors, &known) {
                Err(e) => return (Err(e), requested),
                Ok(StrictReorgStep::Done(found)) => return (Ok(found), requested),
                Ok(StrictReorgStep::Need(height)) => {
                    requested.push(height);
                    let served = script
                        .iter()
                        .find(|(h, _)| *h == height)
                        .map(|(_, served)| *served)
                        .unwrap_or_else(|| panic!("no scripted GetTreeState for {height}"));
                    known.push((height, served));
                }
            }
        }
        panic!("reorg step did not finish");
    }

    let cursor = 5000u32;
    let stored = [0x11u8; 32];
    let fork = [0x22u8; 32];
    let floor = 4096u32;
    let floor_hash = [0x33u8; 32];
    let older = 2048u32;
    let older_hash = [0x44u8; 32];

    // A snapshot cursor is checked directly. Served hash matches: stay put.
    let snap = 6144u32;
    let (found, requested) = drive(
        snap,
        stored,
        &[(floor, floor_hash), (snap, stored)],
        &[(snap, ServedBlockHash::Hash(stored))],
    );
    assert_eq!(found.unwrap(), None);
    assert_eq!(requested, vec![snap]);

    // Served hash disagrees. Walk snapshot anchors; skip the non-snapshot one.
    let (found, requested) = drive(
        snap,
        stored,
        &[(older, older_hash), (4500, [0x55; 32]), (snap, stored)],
        &[
            (snap, ServedBlockHash::Hash(fork)),
            (older, ServedBlockHash::Hash(older_hash)),
        ],
    );
    assert_eq!(found.unwrap(), Some(older));
    assert_eq!(requested, vec![snap, older]);

    // Nothing checkable matches: rewind to genesis, not Ok(None).
    let (found, _) = drive(
        snap,
        stored,
        &[(snap, stored)],
        &[(snap, ServedBlockHash::Hash(fork))],
    );
    assert_eq!(found.unwrap(), Some(0));

    // H5a: Non-snapshot cursor (normal >=2-block advance or truncated digest).
    // Highest stored snapshot anchor matches -> continuity (Done(None)), no tree wipe.
    let (found, requested) = drive(
        cursor,
        stored,
        &[(floor, floor_hash), (cursor, stored)],
        &[(floor, ServedBlockHash::Hash(floor_hash))],
    );
    assert_eq!(found.unwrap(), None);
    assert_eq!(requested, vec![floor]);

    // H5b: Truncated digest ending on a non-snapshot height with stored snapshot anchor.
    let trunc = floor + 500;
    let (found, requested) = drive(
        trunc,
        stored,
        &[(floor, floor_hash), (trunc, stored)],
        &[(floor, ServedBlockHash::Hash(floor_hash))],
    );
    assert_eq!(found.unwrap(), None);
    assert_eq!(requested, vec![floor]);

    // H4: No stored snapshot anchor <= cursor: fail closed rather than skipping reorg detection.
    let (found, requested) = drive(cursor, stored, &[(cursor, stored)], &[]);
    let err = found.unwrap_err();
    assert!(err.contains("no stored snapshot anchor"), "{err}");
    assert!(requested.is_empty());

    // Non-snapshot cursor whose only snapshot anchor moved: rewind to 0.
    let (found, requested) = drive(
        cursor,
        stored,
        &[(floor, floor_hash), (cursor, stored)],
        &[(floor, ServedBlockHash::Hash(fork))],
    );
    assert_eq!(found.unwrap(), Some(0));
    assert_eq!(requested, vec![floor]);

    // H4 + H5c: Stored floor moved: keep walking to the older snapshot that still matches.
    let (found, requested) = drive(
        cursor,
        stored,
        &[(older, older_hash), (floor, floor_hash), (cursor, stored)],
        &[
            (floor, ServedBlockHash::Hash(fork)),
            (older, ServedBlockHash::Hash(older_hash)),
        ],
    );
    assert_eq!(found.unwrap(), Some(older));
    assert_eq!(requested, vec![floor, older]);

    // Snapshot cursor itself moved with no older snapshot matching -> rewind to 0.
    let (found, requested) = drive(
        floor,
        floor_hash,
        &[(floor, floor_hash)],
        &[(floor, ServedBlockHash::Hash(fork))],
    );
    assert_eq!(found.unwrap(), Some(0));
    assert_eq!(requested, vec![floor]);

    // Empty block_hash on a successful GetTreeState is not continuity.
    let unbound = classify_tree_state_hash(floor, floor, &[]).unwrap();
    assert_eq!(unbound, ServedBlockHash::Unbound(0));
    let err = strict_reorg_step(
        floor,
        floor_hash,
        &[(floor, floor_hash)],
        &[(floor, unbound)],
    )
    .unwrap_err();
    assert!(err.contains("0-byte"), "{err}");
    assert!(err.contains("refusing to skip"), "{err}");
    assert!(classify_tree_state_hash(cursor, floor, &[9u8; 32]).is_err());
}

#[test]
fn strict_reorg_step_fails_closed_when_all_anchors_not_served() {
    use super::engine::{ServedBlockHash, StrictReorgStep, strict_reorg_step};

    let drive = |last_synced: u32,
                 expected: [u8; 32],
                 anchors: &[(u32, [u8; 32])],
                 script: &[(u32, ServedBlockHash)]|
     -> Result<Option<u32>, String> {
        let mut known = Vec::new();
        for _ in 0..32 {
            match strict_reorg_step(last_synced, expected, anchors, &known)? {
                StrictReorgStep::Done(found) => return Ok(found),
                StrictReorgStep::Need(h) => {
                    let served = script
                        .iter()
                        .find(|(sh, _)| *sh == h)
                        .map(|(_, s)| *s)
                        .unwrap_or_else(|| panic!("missing scripted height {h}"));
                    known.push((h, served));
                }
            }
        }
        panic!("strict_reorg_step did not terminate");
    };

    let cursor = 5000u32;
    let stored = [0x11u8; 32];
    let fork = [0x22u8; 32];
    let h4096 = [0x33u8; 32];
    let h2048 = [0x44u8; 32];
    let anchors = [(2048, h2048), (4096, h4096), (cursor, stored)];

    // MS-02: Non-snapshot cursor where every stored snapshot anchor returns NotServed:
    // zero hashes were compared -> MUST fail closed (Err), never rewind to genesis (Some(0)).
    let err = drive(
        cursor,
        stored,
        &anchors,
        &[
            (4096, ServedBlockHash::NotServed),
            (2048, ServedBlockHash::NotServed),
        ],
    )
    .unwrap_err();
    assert!(err.contains("NotServed"), "{err}");

    // Snapshot cursor itself and all older anchors return NotServed -> Err (never Some(0)).
    let snap = 6144u32;
    let err = drive(
        snap,
        stored,
        &[(4096, h4096), (snap, stored)],
        &[
            (snap, ServedBlockHash::NotServed),
            (4096, ServedBlockHash::NotServed),
        ],
    )
    .unwrap_err();
    assert!(err.contains("NotServed"), "{err}");

    // Snapshot cursor with no older snapshot anchors returns NotServed -> Err.
    let err = drive(
        snap,
        stored,
        &[(snap, stored)],
        &[(snap, ServedBlockHash::NotServed)],
    )
    .unwrap_err();
    assert!(err.contains("NotServed"), "{err}");

    // Mixed: 4096 NotServed, 2048 matches -> continuity (None).
    let res = drive(
        cursor,
        stored,
        &anchors,
        &[
            (4096, ServedBlockHash::NotServed),
            (2048, ServedBlockHash::Hash(h2048)),
        ],
    )
    .unwrap();
    assert_eq!(res, None);

    // Mixed: 4096 actually mismatches, 2048 NotServed -> genuine mismatch -> rewind to 0.
    let res = drive(
        cursor,
        stored,
        &anchors,
        &[
            (4096, ServedBlockHash::Hash(fork)),
            (2048, ServedBlockHash::NotServed),
        ],
    )
    .unwrap();
    assert_eq!(res, Some(0));
}

#[tokio::test]
async fn strict_reorg_checks_fall_back_to_highest_anchor_and_fail_closed_without_snapshot() {
    use super::engine::{ReorgProbe, ServedBlockHash, WindowEndAnchorParams, strict_reorg_step};
    use crate::client::proto::{ChainTip, CompactBlock};

    struct MockProbe {
        tree_states: std::collections::HashMap<u32, ServedBlockHash>,
        tree_state_calls: Vec<u32>,
    }

    impl ReorgProbe for MockProbe {
        async fn output_bodies_window(
            &mut self,
            _start: u32,
            _end: u32,
            _tip: u32,
        ) -> Result<Vec<CompactBlock>, Box<dyn std::error::Error>> {
            panic!("strict_omr must never call GetCompactOutputBodies");
        }
        async fn tree_state_hash(
            &mut self,
            height: u32,
        ) -> Result<ServedBlockHash, Box<dyn std::error::Error>> {
            self.tree_state_calls.push(height);
            Ok(*self
                .tree_states
                .get(&height)
                .unwrap_or(&ServedBlockHash::NotServed))
        }
        async fn block_range_window(
            &mut self,
            _start: u32,
            _end: u32,
        ) -> Result<Vec<CompactBlock>, Box<dyn std::error::Error>> {
            panic!("strict_omr must never call GetBlockRange");
        }
    }

    let stored = [0x11u8; 32];
    let h4096 = [0x33u8; 32];
    let fork = [0x22u8; 32];
    let tip = ChainTip {
        height: 5050,
        hash: vec![0x55; 32],
        prev_hash: vec![0x54; 32],
        ..Default::default()
    };

    // Subcase 1: strict_reorg_step with no stored snapshot anchor <= cursor must fail closed.
    let err = strict_reorg_step(5000, stored, &[(5000, stored)], &[]).unwrap_err();
    assert!(
        err.contains("no stored snapshot anchor"),
        "expected fail-closed error, got: {err}"
    );

    // Subcase 2: detect_hash_reorg_ancestor_with falls back to highest stored anchor <= cursor.
    let db = WalletDb::in_memory().unwrap();
    db.record_synced_block_hash(4096, &h4096).unwrap();
    let engine = SyncEngine::new(
        db,
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        true,
        false,
    );

    let mut fork_probe = MockProbe {
        tree_states: std::collections::HashMap::from([(4096, ServedBlockHash::Hash(fork))]),
        tree_state_calls: vec![],
    };
    let res = engine
        .detect_hash_reorg_ancestor_with(&mut fork_probe, 5000, &tip)
        .await
        .unwrap();
    assert_eq!(res, Some(0));
    assert_eq!(fork_probe.tree_state_calls, vec![4096]);

    let mut match_probe = MockProbe {
        tree_states: std::collections::HashMap::from([(4096, ServedBlockHash::Hash(h4096))]),
        tree_state_calls: vec![],
    };
    let res = engine
        .detect_hash_reorg_ancestor_with(&mut match_probe, 5000, &tip)
        .await
        .unwrap();
    assert_eq!(res, None);
    assert_eq!(match_probe.tree_state_calls, vec![4096]);

    // Subcase 3: zero stored anchors <= cursor in strict mode must fail closed.
    let empty_engine = SyncEngine::new(
        WalletDb::in_memory().unwrap(),
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        true,
        false,
    );
    let mut empty_probe = MockProbe {
        tree_states: std::collections::HashMap::new(),
        tree_state_calls: vec![],
    };
    let err = empty_engine
        .detect_hash_reorg_ancestor_with(&mut empty_probe, 5000, &tip)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("no stored block anchor"),
        "expected fail-closed error, got: {err}"
    );

    // Subcase 4a: Sub-interval strict window records genesis snapshot 0 and window end.
    let sub_engine = SyncEngine::new(
        WalletDb::in_memory().unwrap(),
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        true,
        false,
    );
    let h0 = [0x01u8; 32];
    let h500 = [0x05u8; 32];
    let tip500 = ChainTip {
        height: 500,
        hash: h500.to_vec(),
        prev_hash: [0x04u8; 32].to_vec(),
        ..Default::default()
    };
    let mut snap0_probe = MockProbe {
        tree_states: std::collections::HashMap::from([(0, ServedBlockHash::Hash(h0))]),
        tree_state_calls: vec![],
    };
    sub_engine
        .record_window_end_anchors_with(
            &mut snap0_probe,
            WindowEndAnchorParams {
                scan_end: 500,
                tip: &tip500,
                window_anchors: &[],
            },
        )
        .await;
    assert_eq!(snap0_probe.tree_state_calls, vec![0]);
    let mut fork0_probe = MockProbe {
        tree_states: std::collections::HashMap::from([(0, ServedBlockHash::Hash(fork))]),
        tree_state_calls: vec![],
    };
    let tip505 = ChainTip {
        height: 505,
        hash: vec![0x55; 32],
        prev_hash: vec![0x54; 32],
        ..Default::default()
    };
    let res = sub_engine
        .detect_hash_reorg_ancestor_with(&mut fork0_probe, 500, &tip505)
        .await
        .unwrap();
    assert_eq!(res, Some(0));
    assert_eq!(fork0_probe.tree_state_calls, vec![0]);

    // Subcase 4b: Non-tip strict window records the window-end hash
    // and the window's snapshot boundary so the next cycle checks that snapshot.
    let nontip_engine = SyncEngine::new(
        WalletDb::in_memory().unwrap(),
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        true,
        false,
    );
    let h3072 = [0x37u8; 32];
    let h4095 = [0x45u8; 32];
    let tip8000 = ChainTip {
        height: 8000,
        hash: vec![0x88; 32],
        prev_hash: vec![0x87; 32],
        ..Default::default()
    };
    let window_end = [(4095, h4095)];
    let mut snap3072_probe = MockProbe {
        tree_states: std::collections::HashMap::from([(3072, ServedBlockHash::Hash(h3072))]),
        tree_state_calls: vec![],
    };
    nontip_engine
        .record_window_end_anchors_with(
            &mut snap3072_probe,
            WindowEndAnchorParams {
                scan_end: 4095,
                tip: &tip8000,
                window_anchors: &window_end,
            },
        )
        .await;
    let saved_anchors = nontip_engine.db.get_synced_block_anchors().unwrap();
    assert!(saved_anchors.contains(&(3072, h3072)), "{saved_anchors:?}");
    assert!(saved_anchors.contains(&(4095, h4095)), "{saved_anchors:?}");
    let mut fork3072_probe = MockProbe {
        tree_states: std::collections::HashMap::from([(3072, ServedBlockHash::Hash(fork))]),
        tree_state_calls: vec![],
    };
    let res = nontip_engine
        .detect_hash_reorg_ancestor_with(&mut fork3072_probe, 4095, &tip8000)
        .await
        .unwrap();
    assert_eq!(res, Some(0));
    assert_eq!(fork3072_probe.tree_state_calls, vec![3072]);
}

#[test]
fn checkpoint_authentication_fails_closed_on_missing_or_mismatched_hashes() {
    use super::engine::authenticate_checkpoint_snapshot;
    use crate::client::proto::TreeState;

    let tree = genesis_money_tree();
    let snap_root = tree.root(0).unwrap();
    let mut tree_data = Vec::new();
    darkfi_serial::Encodable::encode(&tree, &mut tree_data).unwrap();

    let mut other_tree = genesis_money_tree();
    other_tree.append(MerkleNode::from(pallas::Base::from(99u64)));
    let mut other_tree_data = Vec::new();
    darkfi_serial::Encodable::encode(&other_tree, &mut other_tree_data).unwrap();

    let good_hash = [0xAAu8; 32];
    let bad_hash = [0xBBu8; 32];

    // MS-05: snapshot block_hash must be 32 bytes.
    let valid_ts = TreeState {
        height: 4096,
        tree_data: tree_data.clone(),
        block_hash: good_hash.to_vec(),
        ..Default::default()
    };
    let err = authenticate_checkpoint_snapshot(4096, &[], snap_root, &valid_ts).unwrap_err();
    assert!(err.contains("0-byte block_hash"), "{err}");

    // Ok(ts) requires matching 32-byte ts.block_hash, height, and root.
    let mut empty_ts_hash = valid_ts.clone();
    empty_ts_hash.block_hash.clear();
    let err =
        authenticate_checkpoint_snapshot(4096, &good_hash, snap_root, &empty_ts_hash).unwrap_err();
    assert!(err.contains("0-byte block_hash"), "{err}");

    let mut wrong_ts_hash = valid_ts.clone();
    wrong_ts_hash.block_hash = bad_hash.to_vec();
    assert!(
        authenticate_checkpoint_snapshot(4096, &good_hash, snap_root, &wrong_ts_hash,).is_err()
    );

    let mut wrong_ts_root = valid_ts.clone();
    wrong_ts_root.tree_data = other_tree_data;
    assert!(
        authenticate_checkpoint_snapshot(4096, &good_hash, snap_root, &wrong_ts_root,).is_err()
    );

    let mut wrong_ts_height = valid_ts.clone();
    wrong_ts_height.height = 4095;
    assert!(
        authenticate_checkpoint_snapshot(4096, &good_hash, snap_root, &wrong_ts_height,).is_err()
    );

    assert_eq!(
        authenticate_checkpoint_snapshot(4096, &good_hash, snap_root, &valid_ts,).unwrap(),
        good_hash
    );
}

#[tokio::test]
async fn rebuild_verification_fails_closed_and_verifies_catchup_before_marking_genesis() {
    use super::engine::{CommitmentApplyState, RebuildProbe};
    use crate::client::proto::{NoteCommitmentUpdate, TreeState};

    fn encode_tree(t: &MerkleTree) -> Vec<u8> {
        let mut out = Vec::new();
        darkfi_serial::Encodable::encode(t, &mut out).unwrap();
        out
    }

    struct ScriptedRebuild {
        tree_states: std::collections::HashMap<u32, Result<TreeState, String>>,
        tip_result: Result<u32, String>,
        catchup_updates: Vec<NoteCommitmentUpdate>,
        requested_windows: Vec<(u32, u32)>,
    }

    impl RebuildProbe for ScriptedRebuild {
        async fn get_tree_state(
            &mut self,
            height: u32,
        ) -> Result<TreeState, Box<dyn std::error::Error>> {
            match self.tree_states.get(&height) {
                Some(Ok(ts)) => Ok(ts.clone()),
                Some(Err(e)) => Err(e.clone().into()),
                None => Err(format!("not served at {height}").into()),
            }
        }
        async fn get_chain_tip_height(&mut self) -> Result<u32, Box<dyn std::error::Error>> {
            self.tip_result.clone().map_err(Into::into)
        }
        async fn fetch_commitments_window(
            &mut self,
            pad_start: u32,
            pad_end: u32,
        ) -> Result<Vec<NoteCommitmentUpdate>, Box<dyn std::error::Error>> {
            self.requested_windows.push((pad_start, pad_end));
            Ok(self.catchup_updates.clone())
        }
    }

    let mk_engine = || {
        SyncEngine::new(
            WalletDb::in_memory().unwrap(),
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            false,
            false,
        )
    };

    // Case 1: GetTreeState(tip) fails and tip stayed at `tip` -> Err, merkle_from_genesis stays false.
    {
        let engine = mk_engine();
        let mut tree = genesis_money_tree();
        let owned = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        let mut prev = Some(10);
        let mut probe = ScriptedRebuild {
            tree_states: std::collections::HashMap::from([(10, Err("unavailable".into()))]),
            tip_result: Ok(10),
            catchup_updates: vec![],
            requested_windows: vec![],
        };
        let mut state = CommitmentApplyState {
            tree: &mut tree,
            owned_commitments: &owned,
            seen: &mut seen,
            prev_height: &mut prev,
            leaf_positions: &mut Vec::new(),
        };
        let err = engine
            .verify_and_finalize_rebuilt_tree(&mut probe, &mut state, 10)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("tip remained at 10"), "{err}");
        assert!(!engine.db.merkle_from_genesis());
    }

    // Case 2: GetTreeState(tip) fails and get_chain_tip fails -> Err, merkle_from_genesis stays false.
    {
        let engine = mk_engine();
        let mut tree = genesis_money_tree();
        let owned = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        let mut prev = Some(10);
        let mut probe = ScriptedRebuild {
            tree_states: std::collections::HashMap::from([(10, Err("unavailable".into()))]),
            tip_result: Err("connection reset".into()),
            catchup_updates: vec![],
            requested_windows: vec![],
        };
        let mut state = CommitmentApplyState {
            tree: &mut tree,
            owned_commitments: &owned,
            seen: &mut seen,
            prev_height: &mut prev,
            leaf_positions: &mut Vec::new(),
        };
        let err = engine
            .verify_and_finalize_rebuilt_tree(&mut probe, &mut state, 10)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("GetChainTip failed"), "{err}");
        assert!(!engine.db.merkle_from_genesis());
    }

    // Case 3: Tip advanced 10 -> 12, catchup runs, GetTreeState(12) FAILS -> Err, not saved.
    let coin_11 = MerkleNode::from(pallas::Base::from(111u64))
        .to_bytes()
        .to_vec();
    let coin_12 = MerkleNode::from(pallas::Base::from(222u64))
        .to_bytes()
        .to_vec();
    let catchup = vec![
        NoteCommitmentUpdate {
            height: 11,
            coins: vec![coin_11.clone()],
        },
        NoteCommitmentUpdate {
            height: 12,
            coins: vec![coin_12.clone()],
        },
    ];
    {
        let engine = mk_engine();
        let mut tree = genesis_money_tree();
        let owned = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        let mut prev = Some(10);
        let mut probe = ScriptedRebuild {
            tree_states: std::collections::HashMap::from([
                (10, Err("moved".into())),
                (12, Err("still failing".into())),
            ]),
            tip_result: Ok(12),
            catchup_updates: catchup.clone(),
            requested_windows: vec![],
        };
        let mut state = CommitmentApplyState {
            tree: &mut tree,
            owned_commitments: &owned,
            seen: &mut seen,
            prev_height: &mut prev,
            leaf_positions: &mut Vec::new(),
        };
        let err = engine
            .verify_and_finalize_rebuilt_tree(&mut probe, &mut state, 10)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("tip remained at 12"), "{err}");
        assert!(!engine.db.merkle_from_genesis());
    }

    // Case 4: Tip advanced 10 -> 12, catchup runs, GetTreeState(12) matches -> Ok & saved.
    {
        let mut expected_tree = genesis_money_tree();
        expected_tree.append(MerkleNode::from(pallas::Base::from(111u64)));
        expected_tree.append(MerkleNode::from(pallas::Base::from(222u64)));
        let ts_12 = TreeState {
            height: 12,
            tree_data: encode_tree(&expected_tree),
            block_hash: vec![0xCC; 32],
            ..Default::default()
        };

        let engine = mk_engine();
        let mut tree = genesis_money_tree();
        let owned = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        let mut prev = Some(10);
        let mut probe = ScriptedRebuild {
            tree_states: std::collections::HashMap::from([
                (10, Err("moved".into())),
                (12, Ok(ts_12)),
            ]),
            tip_result: Ok(12),
            catchup_updates: catchup,
            requested_windows: vec![],
        };
        let mut state = CommitmentApplyState {
            tree: &mut tree,
            owned_commitments: &owned,
            seen: &mut seen,
            prev_height: &mut prev,
            leaf_positions: &mut Vec::new(),
        };
        let (extra_app, verified_tip) = engine
            .verify_and_finalize_rebuilt_tree(&mut probe, &mut state, 10)
            .await
            .unwrap();
        assert_eq!(extra_app, 2);
        assert_eq!(verified_tip, 12);
        assert!(engine.db.merkle_from_genesis());
        assert_eq!(engine.tree_applied_height(), 12);
        assert_eq!(probe.requested_windows, vec![(0, 12)]);
    }
}

#[tokio::test]
async fn detect_hash_reorg_ancestor_handles_missing_body_and_avoids_unpadded_get_block() {
    use super::engine::{ReorgProbe, ServedBlockHash};
    use crate::client::proto::{ChainTip, CompactBlock};

    struct MockReorgProbe {
        output_bodies: Vec<CompactBlock>,
        tree_states: std::collections::HashMap<u32, ServedBlockHash>,
        block_range_blocks: Vec<CompactBlock>,
        output_body_calls: usize,
        tree_state_calls: Vec<u32>,
        block_range_calls: Vec<(u32, u32)>,
    }

    impl ReorgProbe for MockReorgProbe {
        async fn output_bodies_window(
            &mut self,
            _start: u32,
            _end: u32,
            _tip: u32,
        ) -> Result<Vec<CompactBlock>, Box<dyn std::error::Error>> {
            self.output_body_calls += 1;
            Ok(self.output_bodies.clone())
        }
        async fn tree_state_hash(
            &mut self,
            height: u32,
        ) -> Result<ServedBlockHash, Box<dyn std::error::Error>> {
            self.tree_state_calls.push(height);
            Ok(self
                .tree_states
                .get(&height)
                .copied()
                .unwrap_or(ServedBlockHash::NotServed))
        }
        async fn block_range_window(
            &mut self,
            start: u32,
            end: u32,
        ) -> Result<Vec<CompactBlock>, Box<dyn std::error::Error>> {
            self.block_range_calls.push((start, end));
            Ok(self
                .block_range_blocks
                .iter()
                .filter(|b| b.height >= start && b.height <= end)
                .cloned()
                .collect())
        }
    }

    let h4096 = [0x10u8; 32];
    let h4990 = [0x20u8; 32];
    let h5000 = [0x30u8; 32];
    let fork5000 = [0x99u8; 32];
    let tip = ChainTip {
        height: 5050,
        hash: vec![0x55; 32],
        prev_hash: vec![0x54; 32],
        ..Default::default()
    };

    // Case 1: GetCompactOutputBodies omits last_synced=5000 (empty block / withheld).
    // Must NOT silently return true; falls back to padded GetBlockRange, detects fork,
    // and walks anchors via cached padded GetBlockRange (no unpadded GetBlock!).
    {
        let db = WalletDb::in_memory().unwrap();
        db.record_synced_block_hash(4096, &h4096).unwrap();
        db.record_synced_block_hash(4990, &h4990).unwrap();
        db.record_synced_block_hash(5000, &h5000).unwrap();
        let engine = SyncEngine::new(
            db,
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            false,
            false,
        );
        let mut probe = MockReorgProbe {
            output_bodies: vec![], // 5000 is missing!
            tree_states: std::collections::HashMap::from([(4096, ServedBlockHash::Hash(h4096))]),
            block_range_blocks: vec![
                CompactBlock {
                    height: 4990,
                    hash: h4990.to_vec(),
                    ..Default::default()
                },
                CompactBlock {
                    height: 5000,
                    hash: fork5000.to_vec(),
                    ..Default::default()
                },
            ],
            output_body_calls: 0,
            tree_state_calls: vec![],
            block_range_calls: vec![],
        };
        let ancestor = engine
            .detect_hash_reorg_ancestor_with(&mut probe, 5000, &tip)
            .await
            .unwrap();
        assert_eq!(ancestor, Some(4990));
        // Both 5000 and 4990 sit in the same padded bucket [4096, 5050], fetched once!
        assert_eq!(probe.block_range_calls.len(), 1);
        let (ps, pe) = probe.block_range_calls[0];
        assert!(padded_range_accepted(ps, pe, tip.height));
        assert!(ps <= 4990 && pe >= 5000);
    }

    // Case 2: Both GetCompactOutputBodies AND padded GetBlockRange omit 5000 -> Err (fail closed).
    {
        let db = WalletDb::in_memory().unwrap();
        db.record_synced_block_hash(5000, &h5000).unwrap();
        let engine = SyncEngine::new(
            db,
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            false,
            false,
        );
        let mut probe = MockReorgProbe {
            output_bodies: vec![],
            tree_states: std::collections::HashMap::new(),
            block_range_blocks: vec![],
            output_body_calls: 0,
            tree_state_calls: vec![],
            block_range_calls: vec![],
        };
        let err = engine
            .detect_hash_reorg_ancestor_with(&mut probe, 5000, &tip)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("omitted block at height 5000"),
            "{err}"
        );
    }

    // Case 3: Snapshot anchor walk uses GetTreeState(4096) when 4990 also forked.
    {
        let db = WalletDb::in_memory().unwrap();
        db.record_synced_block_hash(4096, &h4096).unwrap();
        db.record_synced_block_hash(4990, &h4990).unwrap();
        db.record_synced_block_hash(5000, &h5000).unwrap();
        let engine = SyncEngine::new(
            db,
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            false,
            false,
        );
        let mut probe = MockReorgProbe {
            output_bodies: vec![],
            tree_states: std::collections::HashMap::from([(4096, ServedBlockHash::Hash(h4096))]),
            block_range_blocks: vec![
                CompactBlock {
                    height: 4990,
                    hash: [0x88; 32].to_vec(),
                    ..Default::default()
                },
                CompactBlock {
                    height: 5000,
                    hash: fork5000.to_vec(),
                    ..Default::default()
                },
            ],
            output_body_calls: 0,
            tree_state_calls: vec![],
            block_range_calls: vec![],
        };
        let ancestor = engine
            .detect_hash_reorg_ancestor_with(&mut probe, 5000, &tip)
            .await
            .unwrap();
        assert_eq!(ancestor, Some(4096));
        assert_eq!(probe.tree_state_calls, vec![4096]);
    }

    // Case 4: unifomr_v4 same-height reorg at tip walks ONLY snapshot anchors via GetTreeState.
    {
        let db = WalletDb::in_memory().unwrap();
        db.record_synced_block_hash(4096, &h4096).unwrap();
        db.record_synced_block_hash(4990, &h4990).unwrap();
        db.record_synced_block_hash(5000, &h5000).unwrap();
        let engine = SyncEngine::new(
            db,
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            true,
            false,
        );
        let same_height_fork_tip = ChainTip {
            height: 5000,
            hash: fork5000.to_vec(),
            prev_hash: vec![0x98; 32],
            ..Default::default()
        };
        let mut probe = MockReorgProbe {
            output_bodies: vec![],
            tree_states: std::collections::HashMap::from([(4096, ServedBlockHash::Hash(h4096))]),
            block_range_blocks: vec![],
            output_body_calls: 0,
            tree_state_calls: vec![],
            block_range_calls: vec![],
        };
        let ancestor = engine
            .detect_hash_reorg_ancestor_with(&mut probe, 5000, &same_height_fork_tip)
            .await
            .unwrap();
        assert_eq!(ancestor, Some(4096));
        assert_eq!(probe.output_body_calls, 0);
        assert!(probe.block_range_calls.is_empty());
        assert_eq!(probe.tree_state_calls, vec![4096]);
    }

    // Case 5: a one-block reorg at the tip, in both modes. The tip names its parent and
    // that anchor is stored, so rewind one block with no request at all. There is no
    // snapshot anchor here: a strict wallet used to rewind to genesis.
    for strict in [true, false] {
        let h4999 = [0x2Fu8; 32];
        let db = WalletDb::in_memory().unwrap();
        db.record_synced_block_hash(4999, &h4999).unwrap();
        db.record_synced_block_hash(5000, &h5000).unwrap();
        let engine = SyncEngine::new(
            db,
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            strict,
            false,
        );
        let replaced_tip = ChainTip {
            height: 5000,
            hash: fork5000.to_vec(),
            prev_hash: h4999.to_vec(),
            ..Default::default()
        };
        let mut probe = MockReorgProbe {
            output_bodies: vec![],
            tree_states: std::collections::HashMap::new(),
            block_range_blocks: vec![],
            output_body_calls: 0,
            tree_state_calls: vec![],
            block_range_calls: vec![],
        };
        let ancestor = engine
            .detect_hash_reorg_ancestor_with(&mut probe, 5000, &replaced_tip)
            .await
            .unwrap();
        assert_eq!(ancestor, Some(4999), "strict={strict}");
        assert_eq!(probe.output_body_calls, 0);
        assert!(probe.tree_state_calls.is_empty());
        assert!(probe.block_range_calls.is_empty());
    }

    // Case 6: the cursor sits on a snapshot height. GetTreeState(cursor) would tell the
    // server exactly where this wallet is, so only the padded range may be requested.
    {
        let h5120 = [0x40u8; 32];
        let db = WalletDb::in_memory().unwrap();
        db.record_synced_block_hash(5120, &h5120).unwrap();
        let engine = SyncEngine::new(
            db,
            "http://127.0.0.1:9067",
            vec![],
            None,
            0x01,
            false,
            false,
            false,
        );
        let later_tip = ChainTip {
            height: 6200,
            hash: vec![0x65; 32],
            prev_hash: vec![0x64; 32],
            ..Default::default()
        };
        let mut probe = MockReorgProbe {
            output_bodies: vec![],
            tree_states: std::collections::HashMap::from([(5120, ServedBlockHash::Hash(h5120))]),
            block_range_blocks: vec![CompactBlock {
                height: 5120,
                hash: h5120.to_vec(),
                ..Default::default()
            }],
            output_body_calls: 0,
            tree_state_calls: vec![],
            block_range_calls: vec![],
        };
        let ancestor = engine
            .detect_hash_reorg_ancestor_with(&mut probe, 5120, &later_tip)
            .await
            .unwrap();
        assert_eq!(ancestor, None);
        assert!(probe.tree_state_calls.is_empty());
        assert_eq!(probe.block_range_calls, vec![(5120, 6143)]);
    }
}

/// A chain served through [`super::engine::RebuildProbe`]: coins by height, the
/// heights `GetTreeState` answers, and an optional coin left out of the stream.
struct ScriptedChain {
    coins: std::collections::BTreeMap<u32, [u8; 32]>,
    served: Vec<u32>,
    withheld: Option<u32>,
    tree_state_calls: Vec<u32>,
    /// First height of every commitment request.
    fetched_from: Vec<u32>,
}

impl ScriptedChain {
    fn new(heights: &[u32], served: &[u32]) -> Self {
        let coin = |h: &u32| MerkleNode::from(pallas::Base::from(u64::from(*h) + 1)).to_bytes();
        Self {
            coins: heights.iter().map(|h| (*h, coin(h))).collect(),
            served: served.to_vec(),
            withheld: None,
            tree_state_calls: vec![],
            fetched_from: vec![],
        }
    }

    fn block_hash(height: u32) -> Vec<u8> {
        blake3::hash(&height.to_le_bytes()).as_bytes().to_vec()
    }

    fn tip(height: u32) -> crate::client::proto::ChainTip {
        crate::client::proto::ChainTip {
            height,
            hash: Self::block_hash(height),
            ..Default::default()
        }
    }
}

impl super::engine::RebuildProbe for ScriptedChain {
    async fn get_tree_state(
        &mut self,
        height: u32,
    ) -> Result<crate::client::proto::TreeState, Box<dyn std::error::Error>> {
        self.tree_state_calls.push(height);
        if !self.served.contains(&height) {
            return Err(Box::new(tonic::Status::failed_precondition("no snapshot")));
        }
        let mut tree = genesis_money_tree();
        for coin in self.coins.range(..=height).map(|(_, coin)| *coin) {
            tree.append(MerkleNode::from_bytes(coin).unwrap());
        }
        let mut tree_data = Vec::new();
        darkfi_serial::Encodable::encode(&tree, &mut tree_data).unwrap();
        Ok(crate::client::proto::TreeState {
            height,
            tree_data,
            block_hash: Self::block_hash(height),
            ..Default::default()
        })
    }

    async fn get_chain_tip_height(&mut self) -> Result<u32, Box<dyn std::error::Error>> {
        Err("not scripted".into())
    }

    async fn fetch_commitments_window(
        &mut self,
        pad_start: u32,
        pad_end: u32,
    ) -> Result<Vec<crate::client::proto::NoteCommitmentUpdate>, Box<dyn std::error::Error>> {
        self.fetched_from.push(pad_start);
        Ok(self
            .coins
            .range(pad_start..=pad_end)
            .filter(|(height, _)| Some(**height) != self.withheld)
            .map(
                |(height, coin)| crate::client::proto::NoteCommitmentUpdate {
                    height: *height,
                    coins: vec![coin.to_vec()],
                },
            )
            .collect())
    }
}

/// An engine whose wallet owns the coins at `owned` heights of `chain`.
fn engine_owning(chain: &ScriptedChain, owned: &[u32]) -> SyncEngine {
    let db = WalletDb::in_memory().unwrap();
    for height in owned {
        db.insert_note(
            &format!("tx{height}"),
            0,
            100,
            "DRK",
            &[1u8; 32],
            *height,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&chain.coins[height]),
            None,
            None,
        )
        .unwrap();
    }
    SyncEngine::new(
        db,
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        false,
        false,
    )
}

#[tokio::test]
async fn genesis_backfill_marks_the_tree_complete_only_after_a_root_match() {
    let heights = [0, 5, 1024, 2047, 2048, 2060];

    // The root is checked at the highest snapshot passed, 2048, not at the end height.
    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048]);
    let engine = engine_owning(&chain, &[1024]);
    engine
        .ensure_genesis_merkle(&mut chain, 2100, 5000)
        .await
        .unwrap();
    assert_eq!(chain.tree_state_calls, vec![2048]);
    assert!(engine.db.merkle_from_genesis());
    assert_eq!(engine.tree_applied_height(), 2099);
    // Dummy leaf, coins at 0 and 5, then ours.
    assert_eq!(engine.db.leaf_position_for_test("tx1024"), Some(3));

    // One coin is missing from the stream. Nothing from that replay may be kept.
    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048]);
    chain.withheld = Some(5);
    let engine = engine_owning(&chain, &[1024]);
    let err = engine
        .ensure_genesis_merkle(&mut chain, 2100, 5000)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    assert!(!engine.db.merkle_from_genesis());
    assert_eq!(engine.tree_applied_recorded(), None);
    assert_eq!(engine.db.leaf_position_for_test("tx1024"), None);

    // The server has no snapshot to compare with: usable, but not marked complete.
    let mut chain = ScriptedChain::new(&heights, &[]);
    let engine = engine_owning(&chain, &[1024]);
    engine
        .ensure_genesis_merkle(&mut chain, 2100, 5000)
        .await
        .unwrap();
    assert!(!engine.db.merkle_from_genesis());
    assert_eq!(engine.tree_applied_height(), 2099);
}

/// A catch-up takes many windows. While the server cannot confirm the tree, each
/// of them must continue the replay instead of starting it over at height 0.
#[tokio::test]
async fn an_unconfirmed_replay_is_continued_not_repeated() {
    let mut chain = ScriptedChain::new(&[0, 5, 1024, 2047, 2060, 2100, 2200, 2300], &[2300]);
    let engine = engine_owning(&chain, &[2060]);
    let tip = ScriptedChain::tip(2300);
    for (start, end) in [(2050, 2099), (2100, 2199)] {
        engine
            .ensure_genesis_merkle(&mut chain, start, 2300)
            .await
            .unwrap();
        engine
            .apply_note_commitments(&mut chain, start, end, &tip)
            .await
            .unwrap();
        assert!(!engine.db.merkle_from_genesis(), "nothing confirmed it yet");
    }
    let from_genesis = chain.fetched_from.iter().filter(|h| **h == 0).count();
    assert_eq!(from_genesis, 1, "{:?}", chain.fetched_from);

    // The first root the server does have covers all of it.
    engine
        .apply_note_commitments(&mut chain, 2200, 2300, &tip)
        .await
        .unwrap();
    assert!(engine.db.merkle_from_genesis());
    // Dummy leaf, then the coins at 0, 5, 1024 and 2047.
    assert_eq!(engine.db.leaf_position_for_test("tx2060"), Some(5));

    // A coin the server withheld earlier shows at that root, and nothing is kept.
    let mut chain = ScriptedChain::new(&[0, 5, 2060, 2100], &[2100]);
    chain.withheld = Some(5);
    let engine = engine_owning(&chain, &[]);
    engine
        .ensure_genesis_merkle(&mut chain, 2050, 2100)
        .await
        .unwrap();
    engine
        .apply_note_commitments(&mut chain, 2050, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap_err();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Unknown);
    assert_eq!(engine.tree_applied_recorded(), None);
}

#[tokio::test]
async fn note_commitments_are_checked_at_the_tip() {
    let heights = [0, 5, 1024, 2047, 2048, 2060, 2100];

    // A tip match completes a tree whose backfill could not be checked.
    let mut chain = ScriptedChain::new(&heights, &[2100]);
    let engine = engine_owning(&chain, &[2100]);
    engine
        .ensure_genesis_merkle(&mut chain, 2090, 2100)
        .await
        .unwrap();
    assert!(!engine.db.merkle_from_genesis());
    engine
        .apply_note_commitments(&mut chain, 2090, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap();
    assert!(engine.db.merkle_from_genesis());
    assert_eq!(engine.db.leaf_position_for_test("tx2100"), Some(7));

    // The tip block was replaced after GetChainTip: no verdict, and no false alarm.
    let mut chain = ScriptedChain::new(&heights, &[2100]);
    let engine = engine_owning(&chain, &[]);
    let mut stale_tip = ScriptedChain::tip(2100);
    stale_tip.hash = vec![0xEE; 32];
    engine
        .apply_note_commitments(&mut chain, 0, 2100, &stale_tip)
        .await
        .unwrap();
    assert!(!engine.db.merkle_from_genesis());

    // A tree already marked complete that no longer matches is reset, not kept.
    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048, 2100]);
    let engine = engine_owning(&chain, &[2060]);
    engine
        .ensure_genesis_merkle(&mut chain, 2050, 2100)
        .await
        .unwrap();
    assert!(engine.db.merkle_from_genesis());
    chain.withheld = Some(2060);
    let err = engine
        .apply_note_commitments(&mut chain, 2050, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    assert!(!engine.db.merkle_from_genesis());
    assert_eq!(engine.tree_applied_recorded(), None);

    // The next sync replays from height 0 and recovers.
    chain.withheld = None;
    engine
        .ensure_genesis_merkle(&mut chain, 2050, 2100)
        .await
        .unwrap();
    engine
        .apply_note_commitments(&mut chain, 2050, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap();
    assert!(engine.db.merkle_from_genesis());
    assert_eq!(engine.db.leaf_position_for_test("tx2060"), Some(6));
}

#[tokio::test]
async fn unverified_merkle_tail_downgrades_confirmed_tree_to_replayed() {
    let heights = [0, 5, 1024, 2047, 2048, 2060, 2100, 2101];

    // Subcase A: Previously Confirmed tree appends an unverified tip tail when
    // GetTreeState(tip) returns NotServed/FailedPrecondition. Must downgrade to Replayed.
    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048]);
    let engine = engine_owning(&chain, &[2060]);
    engine
        .ensure_genesis_merkle(&mut chain, 2050, 2100)
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Confirmed);
    assert!(engine.db.merkle_from_genesis());

    engine
        .apply_note_commitments(&mut chain, 2050, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Replayed);
    assert!(!engine.db.merkle_from_genesis());

    // Subcase B: Previously Confirmed tree appends a window reaching the tip, an
    // earlier snapshot (2048) matches, and GetTreeState(2100) has a mismatched
    // block_hash. Must still downgrade to Replayed rather than trusting the tail.
    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048, 2100]);
    let engine = engine_owning(&chain, &[2060]);
    engine
        .ensure_genesis_merkle(&mut chain, 2040, 2100)
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Confirmed);
    assert!(engine.db.merkle_from_genesis());

    let mut stale_tip = ScriptedChain::tip(2100);
    stale_tip.hash = vec![0xEE; 32];
    engine
        .apply_note_commitments(&mut chain, 2040, 2100, &stale_tip)
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Replayed);
    assert!(!engine.db.merkle_from_genesis());

    // Subcase C: Recovery restores Confirmed once the tip is served and matches;
    // a withheld coin in the unverified tail triggers a reset to Unknown.
    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048, 2101]);
    let engine = engine_owning(&chain, &[2060]);
    engine
        .ensure_genesis_merkle(&mut chain, 2050, 2100)
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Confirmed);
    engine
        .apply_note_commitments(&mut chain, 2050, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Replayed);
    engine
        .apply_note_commitments(&mut chain, 2101, 2101, &ScriptedChain::tip(2101))
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Confirmed);
    assert!(engine.db.merkle_from_genesis());

    let mut chain = ScriptedChain::new(&heights, &[0, 1024, 2048, 2101]);
    let engine = engine_owning(&chain, &[2060]);
    engine
        .ensure_genesis_merkle(&mut chain, 2050, 2100)
        .await
        .unwrap();
    chain.withheld = Some(2060);
    engine
        .apply_note_commitments(&mut chain, 2050, 2100, &ScriptedChain::tip(2100))
        .await
        .unwrap();
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Replayed);
    let err = engine
        .apply_note_commitments(&mut chain, 2101, 2101, &ScriptedChain::tip(2101))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    assert_eq!(engine.db.tree_origin(), TreeOrigin::Unknown);
    assert!(!engine.db.merkle_from_genesis());
}

/// The server answers the outputs and the commitments separately.
#[test]
fn an_output_the_server_left_out_stops_the_sync() {
    use crate::client::proto::{CompactOutputBody, NoteCommitmentUpdate};

    let body = |height: u32, coin: u8| CompactOutputBody {
        height,
        hash: vec![height as u8; 32],
        tx_hash: vec![0xA1; 32],
        coin: vec![coin; 32],
        ..Default::default()
    };
    let update = |height: u32, coins: &[u8]| NoteCommitmentUpdate {
        height,
        coins: coins.iter().map(|c| vec![*c; 32]).collect(),
    };
    let blocks = compact_blocks_from_output_bodies(vec![body(10, 1), body(10, 2)]).unwrap();
    let scanned = ScannedOutputs::new(10..=12, &blocks);
    // Height 9 is padding and 11 has no output.
    let complete = [update(9, &[7]), update(10, &[1, 2]), update(11, &[])];
    scanned.require_all(&complete).unwrap();
    let error = scanned.require_all(&[update(12, &[3])]).unwrap_err();
    assert!(error.contains("height 12"), "{error}");
}

#[tokio::test]
async fn an_endless_stream_is_cut_off() {
    use crate::client::proto::NoteCommitmentUpdate;

    let empty = || Ok(NoteCommitmentUpdate::default());
    let three = futures::stream::iter([empty(), empty(), empty()]);
    assert_eq!(collect_up_to(three, "Test", 1000).await.unwrap().len(), 3);
    let endless = futures::stream::repeat_with(empty);
    assert!(collect_up_to(endless, "Test", 1000).await.is_err());
}

#[test]
fn compact_blocks_from_output_bodies_validates_hashes_conflicts_and_duplicates() {
    use crate::client::proto::CompactOutputBody;

    let mk_body = |height: u32, hash: Vec<u8>, prev: Vec<u8>, tx: u8, coin: u8| CompactOutputBody {
        height,
        hash,
        prev_hash: prev,
        tx_hash: vec![tx; 32],
        coin: vec![coin; 32],
        encrypted_note: vec![0xAA; 8],
        omr_clue: vec![],
        omr_metadata_enc: vec![],
        func_code: 0,
        timestamp: 1_766_000_000,
    };

    // Valid bodies with distinct coins at the same height/tx.
    let blocks = compact_blocks_from_output_bodies(vec![
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01),
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x02),
        mk_body(11, vec![], vec![], 0xA2, 0x03),
    ])
    .unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].txs[0].outputs.len(), 2);

    // Non-32-byte non-empty block hash rejected.
    let err =
        compact_blocks_from_output_bodies(vec![mk_body(10, vec![1; 16], vec![0; 32], 0xA1, 0x01)])
            .unwrap_err();
    assert!(err.contains("16-byte block hash"), "{err}");

    // Non-32-byte non-empty prev_hash rejected.
    let err =
        compact_blocks_from_output_bodies(vec![mk_body(10, vec![1; 32], vec![0; 33], 0xA1, 0x01)])
            .unwrap_err();
    assert!(err.contains("33-byte prev_hash"), "{err}");

    // Conflicting hash at one height rejected.
    let err = compact_blocks_from_output_bodies(vec![
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01),
        mk_body(10, vec![2; 32], vec![0; 32], 0xA2, 0x02),
    ])
    .unwrap_err();
    assert!(err.contains("disagree on block hash"), "{err}");

    // Conflicting prev_hash at one height rejected.
    let err = compact_blocks_from_output_bodies(vec![
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01),
        mk_body(10, vec![1; 32], vec![9; 32], 0xA2, 0x02),
    ])
    .unwrap_err();
    assert!(err.contains("disagree on prev_hash"), "{err}");

    // Duplicate (height, tx_hash, coin) rejected.
    let err = compact_blocks_from_output_bodies(vec![
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01),
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01),
    ])
    .unwrap_err();
    assert!(err.contains("repeated"), "{err}");

    // Conflicting non-zero timestamp at one height rejected.
    let mut different_ts = mk_body(10, vec![1; 32], vec![0; 32], 0xA2, 0x02);
    different_ts.timestamp = 1_766_000_001;
    let err = compact_blocks_from_output_bodies(vec![
        mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01),
        different_ts,
    ])
    .unwrap_err();
    assert!(err.contains("disagree on timestamp"), "{err}");

    // Zero timestamp followed by non-zero fills the block timestamp.
    let mut zero_ts = mk_body(10, vec![1; 32], vec![0; 32], 0xA1, 0x01);
    zero_ts.timestamp = 0;
    let blocks = compact_blocks_from_output_bodies(vec![
        zero_ts,
        mk_body(10, vec![1; 32], vec![0; 32], 0xA2, 0x02),
    ])
    .unwrap();
    assert_eq!(blocks[0].timestamp, 1_766_000_000);
}

#[test]
fn commitment_updates_enforce_order_uniqueness_and_shape_and_save_atomically() {
    use super::engine::{CommitmentApplyState, leaf_position_to_u32};
    use crate::client::proto::NoteCommitmentUpdate;

    // Checked u64 -> u32 leaf position conversion.
    assert_eq!(leaf_position_to_u32(0).unwrap(), 0);
    assert_eq!(leaf_position_to_u32(u64::from(u32::MAX)).unwrap(), u32::MAX);
    assert!(leaf_position_to_u32(u64::from(u32::MAX) + 1).is_err());

    let c1 = MerkleNode::from(pallas::Base::from(11u64)).to_bytes();
    let c2 = MerkleNode::from(pallas::Base::from(22u64)).to_bytes();
    let c3 = MerkleNode::from(pallas::Base::from(33u64)).to_bytes();

    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "deadbeef",
        0,
        100,
        "DRK",
        &[1u8; 32],
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&c1),
        None,
        None,
    )
    .unwrap();
    let engine = SyncEngine::new(
        db,
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        false,
        false,
    );

    let owned = std::collections::HashSet::from([c1, c3]);
    let mut tree = genesis_money_tree();
    let mut seen = std::collections::HashSet::new();
    let mut prev = None;
    let mut positions = Vec::new();
    let mut state = CommitmentApplyState {
        tree: &mut tree,
        owned_commitments: &owned,
        seen: &mut seen,
        prev_height: &mut prev,
        leaf_positions: &mut positions,
    };

    // Monotonic heights (10, then 10 again with distinct coin) succeed and mark owned c1.
    let (app, mk) = engine
        .apply_commitment_update(
            NoteCommitmentUpdate {
                height: 10,
                coins: vec![c1.to_vec()],
            },
            &mut state,
        )
        .unwrap();
    assert_eq!((app, mk), (1, 1));
    let (app, mk) = engine
        .apply_commitment_update(
            NoteCommitmentUpdate {
                height: 10,
                coins: vec![c2.to_vec()],
            },
            &mut state,
        )
        .unwrap();
    assert_eq!((app, mk), (1, 0));

    // Out-of-order height (9 < 10) rejected.
    let err = engine
        .apply_commitment_update(
            NoteCommitmentUpdate {
                height: 9,
                coins: vec![c3.to_vec()],
            },
            &mut state,
        )
        .unwrap_err();
    assert!(err.to_string().contains("out of order"), "{err}");

    // Duplicate 32-byte commitment rejected.
    let err = engine
        .apply_commitment_update(
            NoteCommitmentUpdate {
                height: 11,
                coins: vec![c1.to_vec()],
            },
            &mut state,
        )
        .unwrap_err();
    assert!(err.to_string().contains("duplicate"), "{err}");

    // A malformed coin is an error. Skipping it would shift every later leaf.
    for (bad, reason) in [
        (vec![7u8; 31], "31 bytes"),
        (vec![], "0 bytes"),
        (vec![0xFF; 32], "not a field element"),
    ] {
        let err = engine
            .apply_commitment_update(
                NoteCommitmentUpdate {
                    height: 11,
                    coins: vec![bad],
                },
                &mut state,
            )
            .unwrap_err();
        assert!(err.to_string().contains(reason), "{err}");
    }

    // Positions reach the DB with the tree or not at all.
    assert_eq!(positions, vec![(c1, 1)]);
    assert_eq!(engine.db.leaf_position_for_test("deadbeef"), None);
    engine
        .db
        .exec_sql_for_test(
            "CREATE TRIGGER fail_leaf_pos BEFORE UPDATE OF leaf_position ON notes \
             BEGIN SELECT RAISE(ABORT, 'simulated disk full'); END;",
        )
        .unwrap();
    let err = engine
        .save_money_tree(&tree, 11, TreeOrigin::Confirmed, &positions)
        .unwrap_err();
    assert!(err.to_string().contains("simulated disk full"), "{err}");
    assert!(engine.db.get_meta("tree_state").unwrap().is_none());
    assert!(!engine.db.merkle_from_genesis());

    engine
        .db
        .exec_sql_for_test("DROP TRIGGER fail_leaf_pos;")
        .unwrap();
    engine
        .save_money_tree(&tree, 11, TreeOrigin::Confirmed, &positions)
        .unwrap();
    assert_eq!(engine.db.leaf_position_for_test("deadbeef"), Some(1));
}

#[test]
fn classify_optional_func_stream_ignores_only_unimplemented() {
    use super::engine::classify_optional_func_stream;

    assert_eq!(classify_optional_func_stream(Ok(7u32)).unwrap(), Some(7u32));

    let unimpl: Result<u32, Box<dyn std::error::Error>> =
        Err(Box::new(tonic::Status::unimplemented("old server")));
    assert_eq!(classify_optional_func_stream(unimpl).unwrap(), None);

    for status in [
        tonic::Status::unavailable("network down"),
        tonic::Status::internal("db error"),
        tonic::Status::permission_denied("denied"),
        tonic::Status::deadline_exceeded("timeout"),
    ] {
        let res: Result<u32, Box<dyn std::error::Error>> = Err(Box::new(status));
        assert!(classify_optional_func_stream(res).is_err());
    }

    let other: Result<u32, Box<dyn std::error::Error>> = Err("transport error".into());
    assert!(classify_optional_func_stream(other).is_err());
}

/// A wallet synced to 5000 with a pending send meets a server at 500.
async fn engine_after_a_chain_reset() -> SyncEngine {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "held",
        0,
        1000,
        "DRK",
        &[1],
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1; 32]),
        Some(&[1]),
        None,
    )
    .unwrap();
    db.note_seen_tip(5_000).unwrap();
    db.set_sync_height(5_000).unwrap();
    db.reserve_note(&[1], db.reservation_height(None)).unwrap();
    // Nothing on this path needs darkfid.
    let url = crate::broadcast::tests::spawn_lightwalletd("http://127.0.0.1:1").await;
    SyncEngine::new(db, &url, vec![], None, 0x01, false, false, false)
}

#[tokio::test]
async fn a_tip_regression_does_not_lower_the_hold() {
    use crate::broadcast::tests::TIP;
    const GRACE: u32 = WalletDb::RESERVATION_GRACE_BLOCKS;
    let engine = engine_after_a_chain_reset().await;
    let result = engine.sync_once().await.unwrap();
    assert!(result.rewound);
    assert_eq!(engine.db.last_seen_tip(), Some(TIP));
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 0);
    let released = |tip| engine.db.release_stale_reservations(tip, GRACE).unwrap();
    assert_eq!(released(TIP + GRACE + 1), 0);
    assert_eq!(released(5_000), 0);
    assert_eq!(released(5_000 + GRACE + 1), 1);
}

/// The server's block is one the wallet scanned: it is behind, not on another chain.
#[tokio::test]
async fn a_server_that_is_behind_does_not_undo_the_scan() {
    use crate::broadcast::tests::TIP;
    for (served, rewound) in [([5; 32], false), ([6; 32], true)] {
        let engine = engine_after_a_chain_reset().await;
        engine.db.record_synced_block_hash(TIP, &served).unwrap();
        let result = engine.sync_once().await.unwrap();
        assert_eq!(result.rewound, rewound);
        assert_eq!(engine.db.get_sync_state().unwrap().0 == 5_000, !rewound);
    }
}

/// The fallback deletes every note, so the scan has to start over to find
/// them, and to confirm the sent transactions again.
#[test]
fn a_failed_rewind_rescans_from_the_start() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_transaction("sent", 50, "outgoing", 300, "DRK", Some("alice"), None)
        .unwrap();
    db.set_sync_height(200).unwrap();
    db.exec_sql_for_test(
        "CREATE TRIGGER fail_rewind BEFORE DELETE ON wallet_meta \
         WHEN OLD.key = 'tree_state' AND (SELECT COUNT(*) FROM sync_state WHERE last_synced_height = 200) \
         AND (SELECT COUNT(*) FROM notes) > 0 \
         BEGIN SELECT RAISE(ABORT, 'disk trouble'); END",
    )
    .unwrap();
    db.set_meta("tree_state", &[1]).unwrap();
    db.insert_note(
        "old",
        0,
        1000,
        "DRK",
        &[1],
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let engine = SyncEngine::new(
        db,
        "http://127.0.0.1:9067",
        vec![],
        None,
        0x01,
        false,
        false,
        false,
    );
    engine.perform_reorg_rewind(150).unwrap();
    assert!(engine.db.list_unspent().unwrap().is_empty());
    assert_eq!(engine.db.get_sync_state().unwrap().0, 0);
    let row = engine.db.get_transaction("sent").unwrap().unwrap();
    assert_eq!((row.block_height, row.direction.as_str()), (0, "outgoing"));
}

#[test]
fn batch_open_blocks_rejects_non_32_byte_coin() {
    use darkfi_money_contract::{client::MoneyNote, model::DARK_TOKEN_ID};
    use darkfi_sdk::crypto::{
        Blind, FuncId, Keypair, note::AeadEncryptedNote, pasta_prelude::PrimeField,
    };
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::Encodable;
    use rand_core::OsRng;

    let kp = Keypair::random(&mut OsRng);
    let note = MoneyNote {
        value: 42,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::from(0u64),
        coin_blind: Blind::random(&mut OsRng),
        value_blind: Blind::random(&mut OsRng),
        token_blind: Blind::random(&mut OsRng),
        memo: vec![],
    };
    let enc = AeadEncryptedNote::encrypt(&note, &kp.public, &mut OsRng).unwrap();
    let mut enc_bytes = Vec::new();
    enc.encode(&mut enc_bytes).unwrap();
    let block = crate::client::proto::CompactBlock {
        height: 1,
        hash: vec![1u8; 32],
        prev_hash: vec![0u8; 32],
        timestamp: 1,
        txs: vec![crate::client::proto::CompactTx {
            tx_hash: vec![2u8; 32],
            outputs: vec![crate::client::proto::CompactOutput {
                coin: vec![], // invalid: not 32 bytes
                encrypted_note: enc_bytes,
                value_commit: vec![],
                token_commit: vec![],
                omr_clue: vec![],
                omr_metadata_enc: vec![],
                func_code: 0,
            }],
            nullifiers: vec![],
            fee: 0,
        }],
    };
    let sk = kp.secret.inner().to_repr().to_vec();
    let hits = trial::batch_open_blocks(&[sk.into()], &[block]);
    assert!(hits.is_empty(), "non-32-byte coin must never be accepted");
}

#[tokio::test]
async fn automatic_merkle_rebuild_never_calls_get_block_range_for_unspent_notes() {
    use darkfi_lightwalletd::cache::Cache;
    use darkfi_lightwalletd::compact_block::{CompactBlock, CompactOutput, CompactTx};
    use darkfi_lightwalletd::proto::dark_fi_light_wallet_server::DarkFiLightWalletServer;
    use darkfi_lightwalletd::rpc_client::DarkfidRpcClient;
    use darkfi_lightwalletd::server::LightWalletService;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct RecordPathLayer {
        paths: Arc<Mutex<Vec<String>>>,
    }

    #[derive(Clone)]
    struct RecordPathService<S> {
        inner: S,
        paths: Arc<Mutex<Vec<String>>>,
    }

    impl<S> tower::Layer<S> for RecordPathLayer {
        type Service = RecordPathService<S>;
        fn layer(&self, inner: S) -> Self::Service {
            RecordPathService {
                inner,
                paths: Arc::clone(&self.paths),
            }
        }
    }

    impl<S, B> tower::Service<tonic::codegen::http::Request<B>> for RecordPathService<S>
    where
        S: tower::Service<tonic::codegen::http::Request<B>>,
    {
        type Response = S::Response;
        type Error = S::Error;
        type Future = S::Future;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            self.inner.poll_ready(cx)
        }

        fn call(&mut self, req: tonic::codegen::http::Request<B>) -> Self::Future {
            self.paths
                .lock()
                .unwrap()
                .push(req.uri().path().to_string());
            self.inner.call(req)
        }
    }

    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let note_coin = MerkleNode::from(pallas::Base::from(777u64)).to_bytes();

    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = TempDir(std::env::temp_dir().join(format!(
        "moonshine-n2-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    )));
    let cache = Cache::new(dir.0.to_str().unwrap()).unwrap();
    for h in 0u32..=20 {
        let txs = if h == 10 {
            vec![CompactTx {
                tx_hash: [0x11; 32],
                outputs: vec![CompactOutput {
                    coin: note_coin,
                    encrypted_note: vec![],
                    value_commit: vec![],
                    token_commit: [0u8; 32],
                    omr_clue: vec![],
                    omr_metadata_enc: vec![],
                    func_code: 3,
                }],
                nullifiers: vec![],
                fee: 0,
            }]
        } else {
            vec![]
        };
        let hash = *blake3::hash(&h.to_le_bytes()).as_bytes();
        let prev_hash = if h == 0 {
            [0u8; 32]
        } else {
            *blake3::hash(&(h - 1).to_le_bytes()).as_bytes()
        };
        cache
            .insert_compact_block(&CompactBlock {
                height: h,
                hash,
                prev_hash,
                timestamp: 1_000 + u64::from(h),
                txs,
                dao_calls: vec![],
                func_events: vec![],
            })
            .unwrap();
    }
    let genesis_hash = *blake3::hash(&0u32.to_le_bytes()).as_bytes();
    let (_tip_tx, tip_rx) = tokio::sync::watch::channel(20u32);
    let service = LightWalletService::new(
        Arc::new(cache),
        Arc::new(DarkfidRpcClient::new_simple(
            "http://127.0.0.1:1".parse().unwrap(),
        )),
        "testnet".into(),
        0x01,
        tip_rx,
    );
    let paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let layer = RecordPathLayer {
        paths: Arc::clone(&paths),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async move {
        Some((listener.accept().await.map(|(s, _)| s), listener))
    });
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .layer(layer)
            .add_service(DarkFiLightWalletServer::new(service))
            .serve_with_incoming(incoming)
            .await;
        drop(dir);
    });
    let url = format!("http://{addr}");

    let make_engine = |strict_omr: bool| {
        let db = WalletDb::in_memory().unwrap();
        db.insert_note(
            &hex::encode([0x11; 32]),
            0,
            100,
            "DRK",
            &[1u8; 32],
            10,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&note_coin),
            None,
            None,
        )
        .unwrap();
        db.set_sync_height(20).unwrap();
        // last_synced=20 is below the first snapshot interval, so the strict
        // UnifOMR reorg check uses genesis snapshot 0. Seed the mock chain's
        // block-0 hash so automatic Merkle rebuild runs under that invariant.
        db.record_synced_block_hash(0, &genesis_hash).unwrap();
        // Non-strict continuity at height 0 would fall back to GetBlockRange
        // because genesis has no Money outputs. Keep the cursor hash so that
        // subcase still asserts rebuilds never fetch unspent-note ranges.
        if !strict_omr {
            db.record_synced_block_hash(20, blake3::hash(&20u32.to_le_bytes()).as_bytes())
                .unwrap();
        }
        SyncEngine::new(db, &url, vec![], None, 0x01, false, strict_omr, false)
    };

    // Subcase 1: sync_once automatic rebuild (both strict_omr=true and strict_omr=false)
    for strict in [true, false] {
        paths.lock().unwrap().clear();
        let engine = make_engine(strict);
        engine.sync_once().await.unwrap();
        assert!(engine.db.merkle_from_genesis(), "strict={strict}");
        let recorded = paths.lock().unwrap().clone();
        assert!(
            !recorded.iter().any(|p| p.ends_with("/GetBlockRange")),
            "sync_once (strict={strict}) leaked unspent note range via GetBlockRange: {recorded:?}"
        );
    }

    // Subcase 2: send-style automatic rebuild_money_tree_from_genesis with strict_omr=true
    paths.lock().unwrap().clear();
    let engine = make_engine(true);
    engine.rebuild_money_tree_from_genesis().await.unwrap();
    assert!(engine.db.merkle_from_genesis());
    let recorded = paths.lock().unwrap().clone();
    assert!(
        !recorded.iter().any(|p| p.ends_with("/GetBlockRange")),
        "rebuild_money_tree_from_genesis leaked unspent note range via GetBlockRange: {recorded:?}"
    );

    // Subcase 3: direct restore_commitments_from_compact refuses when strict_omr=true
    paths.lock().unwrap().clear();
    let engine = make_engine(true);
    let mut client = LightwalletClient::new(&url, None).with_tor(false);
    let err = engine
        .restore_commitments_from_compact(&mut client)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("strict UnifOMR"),
        "expected strict UnifOMR refusal, got: {err}"
    );
    assert!(
        paths.lock().unwrap().is_empty(),
        "refused restore_commitments_from_compact must issue zero RPCs"
    );

    // Subcase 4: explicit rebuild_money_tree_from_genesis_and_restore skips GetBlockRange
    // in strict_omr=true mode and calls it only in strict_omr=false mode.
    paths.lock().unwrap().clear();
    let engine = make_engine(true);
    engine
        .rebuild_money_tree_from_genesis_and_restore()
        .await
        .unwrap();
    let recorded = paths.lock().unwrap().clone();
    assert!(
        !recorded.iter().any(|p| p.ends_with("/GetBlockRange")),
        "explicit rebuild (strict=true) must not call GetBlockRange: {recorded:?}"
    );

    paths.lock().unwrap().clear();
    let engine = make_engine(false);
    engine
        .rebuild_money_tree_from_genesis_and_restore()
        .await
        .unwrap();
    let recorded = paths.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|p| p.ends_with("/GetBlockRange")),
        "explicit rebuild (strict=false) should restore via GetBlockRange: {recorded:?}"
    );
}

#[test]
fn verify_rebuilt_tree_state_rejects_root_mismatch_and_empty_tree() {
    use super::engine::verify_rebuilt_tree_state;
    use crate::client::proto::TreeState;

    fn encode_tree(t: &MerkleTree) -> Vec<u8> {
        let mut out = Vec::new();
        darkfi_serial::Encodable::encode(t, &mut out).unwrap();
        out
    }

    let mut local = genesis_money_tree();
    local.append(MerkleNode::from(pallas::Base::from(111u64)));
    let mut server_diff = genesis_money_tree();
    server_diff.append(MerkleNode::from(pallas::Base::from(222u64)));

    // Matching non-empty roots succeed.
    let matching = TreeState {
        height: 42,
        tree_data: encode_tree(&local),
        block_hash: vec![0xAA; 32],
        ..Default::default()
    };
    verify_rebuilt_tree_state(&local, 42, &matching).unwrap();

    // Mismatched non-empty roots must fail even with matching height and valid tree_data.
    let mismatched = TreeState {
        height: 42,
        tree_data: encode_tree(&server_diff),
        block_hash: vec![0xAA; 32],
        ..Default::default()
    };
    let err = verify_rebuilt_tree_state(&local, 42, &mismatched).unwrap_err();
    assert!(
        err.contains("does not match LWD GetTreeState at tip 42"),
        "{err}"
    );

    // Empty tree (no dummy/coin leaves) must fail against a non-empty server tree.
    let empty_tree = MerkleTree::new(u32::MAX as usize);
    let err = verify_rebuilt_tree_state(&empty_tree, 42, &matching).unwrap_err();
    assert!(
        err.contains("does not match LWD GetTreeState at tip 42"),
        "{err}"
    );

    // Height mismatch must fail.
    let wrong_height = TreeState {
        height: 41,
        tree_data: encode_tree(&local),
        block_hash: vec![0xAA; 32],
        ..Default::default()
    };
    let err = verify_rebuilt_tree_state(&local, 42, &wrong_height).unwrap_err();
    assert!(err.contains("returned height 41"), "{err}");

    // Undecodable tree_data must fail.
    let bad_data = TreeState {
        height: 42,
        tree_data: vec![0xFF],
        block_hash: vec![0xAA; 32],
        ..Default::default()
    };
    let err = verify_rebuilt_tree_state(&local, 42, &bad_data).unwrap_err();
    assert!(err.contains("Failed to decode LWD GetTreeState"), "{err}");
}
