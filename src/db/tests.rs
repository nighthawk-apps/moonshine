#[allow(unused_imports)]
use super::*;

const GRACE: u32 = WalletDb::RESERVATION_GRACE_BLOCKS;

#[test]
fn test_db_initialize() {
    let db = WalletDb::in_memory().unwrap();
    let (height, birthday) = db.get_sync_state().unwrap();
    assert_eq!(height, 0);
    assert_eq!(birthday, 0);
    let version: i32 = db
        .conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
}

#[test]
fn test_secret_not_stored_plaintext() {
    let db = WalletDb::in_memory().unwrap();
    let secret = [0xABu8; 32];
    db.insert_address("pk", &secret).unwrap();
    let stored: Vec<u8> = db
        .conn
        .query_row(
            "SELECT secret_key FROM addresses WHERE public_key = ?1",
            params!["pk"],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        stored.starts_with(b"MSK2"),
        "secret_key must be wrapped (MSK2), got {:?}",
        &stored[..stored.len().min(8)]
    );
    assert_ne!(stored, secret.to_vec());
    // Round-trip via public API still yields plaintext.
    let secrets = db.get_all_secrets().unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0].as_slice(), &secret);
}

#[test]
fn test_all_sensitive_secrets_wrapped_at_rest_and_fail_closed() {
    let db = WalletDb::in_memory().unwrap();

    // 1. Fresh inserts wrap derivation_seed, token_mints, deploy_auths, dao_records with MSK2.
    db.set_wrapped_meta("derivation_seed", &[0x55u8; 32])
        .unwrap();
    let raw_seed: Vec<u8> = db
        .conn
        .query_row(
            "SELECT value FROM wallet_meta WHERE key = 'derivation_seed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(raw_seed.starts_with(b"MSK2"));
    assert_eq!(
        db.get_wrapped_meta("derivation_seed")
            .unwrap()
            .unwrap()
            .as_slice(),
        &[0x55u8; 32]
    );

    db.insert_token_mint("tok1", &[0x11u8; 32], &[0x22u8; 32], Some("T1"))
        .unwrap();
    let (raw_auth, raw_blind): (Vec<u8>, Vec<u8>) = db
        .conn
        .query_row(
            "SELECT mint_authority, token_blind FROM token_mints WHERE token_id = 'tok1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(raw_auth.starts_with(b"MSK2"));
    assert!(raw_blind.starts_with(b"MSK2"));

    db.insert_deploy_auth("cid1", &[0x33u8; 32]).unwrap();
    let raw_deploy: Vec<u8> = db
        .conn
        .query_row(
            "SELECT secret_key FROM deploy_auths WHERE contract_id = 'cid1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(raw_deploy.starts_with(b"MSK2"));

    db.upsert_dao_record("d1", "notes_secret_key = \"supersecret\"", None, None)
        .unwrap();
    let raw_dao: String = db
        .conn
        .query_row(
            "SELECT params_toml FROM dao_records WHERE name = 'd1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(raw_dao.starts_with("MSK2:"));
    assert!(!raw_dao.contains("supersecret"));
    assert_eq!(
        db.get_dao_toml("d1").unwrap().unwrap().as_str(),
        "notes_secret_key = \"supersecret\""
    );

    // 2. Plaintext rows (not MSK2) are refused: there is no migration path.
    db.conn
        .execute(
            "UPDATE wallet_meta SET value = ?1 WHERE key = 'derivation_seed'",
            params![vec![0x66u8; 32]],
        )
        .unwrap();
    db.conn
        .execute(
            "UPDATE token_mints SET mint_authority = ?1 WHERE token_id = 'tok1'",
            params![vec![0x88u8; 32]],
        )
        .unwrap();
    db.conn
        .execute(
            "UPDATE deploy_auths SET secret_key = ?1 WHERE contract_id = 'cid1'",
            params![vec![0xAAu8; 32]],
        )
        .unwrap();
    db.conn
        .execute(
            "UPDATE dao_records SET params_toml = 'plain = true' WHERE name = 'd1'",
            [],
        )
        .unwrap();
    assert!(db.get_wrapped_meta("derivation_seed").is_err());
    assert!(db.get_token_mint("tok1").is_err());
    assert!(db.get_deploy_auth("cid1").is_err());
    assert!(db.get_dao_toml("d1").is_err());
}

#[test]
fn test_multi_output_incoming_tx_sums_and_avoids_synthetic_idx_collision() {
    let db = WalletDb::in_memory().unwrap();
    let tok = WalletDb::dark_token_id_hex();
    let c0 = [0x10u8; 32];
    let c1 = [0x20u8; 32];

    // First output at idx=0
    let idx0 = db
        .resolve_note_output_index("tx_multi", 0, Some(&c0))
        .unwrap();
    assert_eq!(idx0, 0);
    db.insert_note(
        "tx_multi",
        idx0,
        500,
        &tok,
        &[1],
        100,
        Some("split"),
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&c0),
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.upsert_incoming_transaction("tx_multi", 100, 500, &tok, Some("split"))
        .unwrap();
    assert_eq!(
        db.get_transaction("tx_multi").unwrap().unwrap().value_raw,
        500
    );

    // Second output with synthetic idx=0 but DIFFERENT commitment c1 -> gets idx=1, no collision!
    assert!(!db.note_exists_by_commitment("tx_multi", &c1).unwrap());
    let idx1 = db
        .resolve_note_output_index("tx_multi", 0, Some(&c1))
        .unwrap();
    assert_eq!(idx1, 1);
    db.insert_note(
        "tx_multi",
        idx1,
        700,
        &tok,
        &[2],
        100,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&c1),
        Some(&[2]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.upsert_incoming_transaction("tx_multi", 100, 700, &tok, None)
        .unwrap();

    let tx_row = db.get_transaction("tx_multi").unwrap().unwrap();
    assert_eq!(
        tx_row.value_raw, 1200,
        "multi-output incoming tx must sum all outputs"
    );
    assert_eq!(tx_row.memo.as_deref(), Some("split"));

    // Re-scanning is idempotent (no double-counting).
    assert!(db.note_exists_by_commitment("tx_multi", &c0).unwrap());
    db.upsert_incoming_transaction("tx_multi", 100, 500, &tok, Some("split"))
        .unwrap();
    assert_eq!(
        db.get_transaction("tx_multi").unwrap().unwrap().value_raw,
        1200
    );
}

#[test]
fn test_insert_and_list_addresses() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_address("addr1_public_key_hex", &[1, 2, 3])
        .unwrap();
    db.insert_address("addr2_public_key_hex", &[4, 5, 6])
        .unwrap();
    db.set_default_address("addr1_public_key_hex").unwrap();

    let addrs = db.list_addresses().unwrap();
    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0].0, "addr1_public_key_hex");
    assert!(addrs[0].1); // is_default

    let def = db.get_default_address().unwrap();
    assert_eq!(def, Some("addr1_public_key_hex".to_string()));
}

#[test]
fn test_insert_note_and_balance() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "txhash1",
        0,
        1000,
        "DRK",
        &[1, 2, 3, 4],
        100,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1, 2, 3, 4]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_note(
        "txhash2",
        0,
        500,
        "DRK",
        &[5, 6, 7, 8],
        101,
        Some("test memo"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[5, 6, 7, 8]),
        Some(&[9u8; 32]),
    )
    .unwrap();

    let balance = db.confirmed_balance("DRK").unwrap();
    assert_eq!(balance, 1500);

    let unspent = db.list_unspent().unwrap();
    assert_eq!(unspent.len(), 2);
}

#[test]
fn test_mark_spent_reduces_balance() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "tx1",
        0,
        1000,
        "DRK",
        &[1, 2, 3, 4],
        100,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1, 2, 3, 4]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_note(
        "tx2",
        0,
        500,
        "DRK",
        &[5, 6, 7, 8],
        101,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[5, 6, 7, 8]),
        Some(&[9u8; 32]),
    )
    .unwrap();

    db.mark_note_spent(&[1, 2, 3, 4]).unwrap();

    let balance = db.confirmed_balance("DRK").unwrap();
    assert_eq!(balance, 500);
}

#[test]
fn test_release_stale_reservations_keeps_confirmed_spends() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "reserved",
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
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_note(
        "confirmed",
        0,
        2000,
        "DRK",
        &[2],
        11,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[2]),
        Some(&[8u8; 32]),
    )
    .unwrap();
    assert_eq!(db.reserve_note(&[1], 100).unwrap(), 1);
    assert_eq!(db.mark_note_spent_at(&[2], Some(100)).unwrap(), 1);
    // Still inside the grace window.
    assert_eq!(db.release_stale_reservations(99 + GRACE, GRACE).unwrap(), 0);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);
    // Chain moved on; the unconfirmed reservation is spendable again.
    assert_eq!(
        db.release_stale_reservations(101 + GRACE, GRACE).unwrap(),
        1
    );
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 1000);
    // Confirmed spend stays spent.
    assert_eq!(
        db.release_stale_reservations(200 + GRACE, GRACE).unwrap(),
        0
    );
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 1000);
}

#[test]
fn test_mark_spent_by_commitment_and_loc() {
    let db = WalletDb::in_memory().unwrap();
    let commit_a = [0xAAu8; 32];
    let commit_b = [0xBBu8; 32];
    db.insert_note(
        "aabbccdd1111",
        0,
        1000,
        "DRK",
        &[1, 2, 3, 4],
        100,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&commit_a),
        Some(&[1, 2, 3, 4]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_note(
        "ccddeeff2222",
        1,
        500,
        "DRK",
        &[5, 6, 7, 8],
        101,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&commit_b),
        Some(&[5, 6, 7, 8]),
        Some(&[9u8; 32]),
    )
    .unwrap();

    assert_eq!(db.mark_note_spent_by_commitment(&commit_a).unwrap(), 1);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 500);
    assert_eq!(db.mark_note_spent_by_loc("ccddeeff", 1).unwrap(), 1);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);
    assert_eq!(db.list_unspent().unwrap().len(), 0);
}

#[test]
fn test_sync_state_update() {
    let db = WalletDb::in_memory().unwrap();
    db.set_sync_height(42).unwrap();
    db.set_birthday_height(10).unwrap();

    let (height, birthday) = db.get_sync_state().unwrap();
    assert_eq!(height, 42);
    assert_eq!(birthday, 10);
}

#[test]
fn test_prune_spent_notes() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "tx1",
        0,
        100,
        "DRK",
        &[1],
        50,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_note(
        "tx2",
        0,
        200,
        "DRK",
        &[2],
        60,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[2]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.mark_note_spent_at(&[1], Some(52)).unwrap();

    let pruned = db.prune_spent_below(55).unwrap();
    assert_eq!(pruned, 1);

    // Unspent note still there
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 200);
}

#[test]
fn test_prune_spent_below_preserves_reserved_and_recently_spent_old_coins() {
    let db = WalletDb::in_memory().unwrap();
    // Old coin (height 10) reserved at broadcast (spent_height IS NULL).
    db.insert_note(
        "tx_reserved",
        0,
        100,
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
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.reserve_note(&[1], 1000).unwrap();

    // Old coin (height 10) spent recently at height 950.
    db.insert_note(
        "tx_recent",
        0,
        200,
        "DRK",
        &[2],
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[2]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.mark_note_spent_at(&[2], Some(950)).unwrap();

    // Old coin (height 10) spent long ago at height 100.
    db.insert_note(
        "tx_old",
        0,
        300,
        "DRK",
        &[3],
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[3]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.mark_note_spent_at(&[3], Some(100)).unwrap();

    let pruned = db.prune_spent_below(500).unwrap();
    assert_eq!(pruned, 1, "only tx_old spent at 100 should be pruned");

    let count: i64 = db
        .conn
        .query_row("SELECT COUNT(*) FROM notes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count, 2,
        "reserved and recently spent old coins must remain"
    );
}

#[test]
fn test_metadata_roundtrip() {
    let db = WalletDb::in_memory().unwrap();
    db.set_meta("seed_hash", &[0xDE, 0xAD]).unwrap();
    let val = db.get_meta("seed_hash").unwrap();
    assert_eq!(val, Some(vec![0xDE, 0xAD]));

    assert_eq!(db.get_meta("nonexistent").unwrap(), None);
}

#[test]
fn test_duplicate_note_ignored() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "tx1",
        0,
        100,
        "DRK",
        &[1],
        50,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    // Same tx_hash + output_index should be ignored (INSERT OR IGNORE)
    db.insert_note(
        "tx1",
        0,
        999,
        "DRK",
        &[1],
        50,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();

    let balance = db.confirmed_balance("DRK").unwrap();
    assert_eq!(balance, 100); // Not 999
}

#[test]
fn test_invalidate_above_height_removes_notes() {
    let db = WalletDb::in_memory().unwrap();
    for (h, ser) in [(100u32, &[10u8][..]), (200, &[20u8]), (300, &[30u8])] {
        db.insert_note(
            &format!("tx_{h}"),
            0,
            1000,
            "DRK",
            ser,
            h,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(ser),
            Some(&[9u8; 32]),
        )
        .unwrap();
    }
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 3000);

    let (notes_del, _) = db.invalidate_above_height(150).unwrap();
    assert_eq!(notes_del, 2);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 1000);
    let (sync_h, _) = db.get_sync_state().unwrap();
    assert_eq!(sync_h, 150);
}

#[test]
fn test_invalidate_above_height_unspends_coins() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "tx_lo",
        0,
        500,
        "DRK",
        &[1],
        100,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_note(
        "tx_hi",
        0,
        300,
        "DRK",
        &[2],
        200,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[2]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    // Spent in a block that the rewind keeps (height 80).
    db.mark_note_spent_at(&[1], Some(80)).unwrap();
    // Spent in a block the rewind orphans (height 200).
    db.mark_note_spent_at(&[2], Some(200)).unwrap();
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);

    db.invalidate_above_height(150).unwrap();
    // The height-200 note is deleted. The height-100 note was spent at 80,
    // which is still canonical, so it stays spent.
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);

    db.insert_note(
        "tx_reorg_spend",
        0,
        700,
        "DRK",
        &[3],
        120,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[3]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.mark_note_spent_at(&[3], Some(180)).unwrap();
    db.invalidate_above_height(150).unwrap();
    // Spend was above the fork, so the coin is unspent again.
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 700);
}

#[test]
fn test_invalidate_above_height_removes_transactions() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_transaction("hash_100", 100, "incoming", 1000, "DRK", None, None)
        .unwrap();
    db.insert_transaction(
        "hash_200",
        200,
        "outgoing",
        500,
        "DRK",
        Some("alice"),
        Some("rent"),
    )
    .unwrap();
    db.insert_transaction("hash_300", 300, "incoming", 200, "DRK", None, None)
        .unwrap();

    let (_, txs_del) = db.invalidate_above_height(150).unwrap();
    assert_eq!(txs_del, 1);

    let remaining = db.list_transactions(100).unwrap();
    let heights: Vec<_> = remaining
        .iter()
        .map(|tx| (tx.hash.as_str(), tx.block_height))
        .collect();
    // The sent transaction is unconfirmed again, not forgotten.
    assert_eq!(heights, [("hash_100", 100), ("hash_200", 0)]);

    // The new chain mines it, and the scan finds its change.
    assert_eq!(db.confirm_transaction("hash_200", 160).unwrap(), 1);
    db.upsert_incoming_transaction("hash_200", 160, 40, "DRK", None)
        .unwrap();
    let row = db.get_transaction("hash_200").unwrap().unwrap();
    assert_eq!((row.direction.as_str(), row.value_raw), ("outgoing", 500));
    assert_eq!(row.block_height, 160);
    assert_eq!(row.counterparty.as_deref(), Some("alice"));
    assert_eq!(row.memo.as_deref(), Some("rent"));
}

#[test]
fn a_transaction_shows_the_time_of_its_block() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_transaction("hash_100", 100, "incoming", 1000, "DRK", None, None)
        .unwrap();
    db.set_transaction_time("hash_100", 1_766_000_000).unwrap();
    db.set_transaction_time("hash_100", 0).unwrap();
    let rows = db.list_transactions(1).unwrap();
    assert_eq!(rows[0].timestamp, "2025-12-17 19:33:20");
}

#[test]
fn test_insert_transaction_promotes_mempool_height() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_transaction(
        "685d3b0f",
        0,
        "outgoing",
        1_000_000,
        "DRK",
        None,
        Some("e2e"),
    )
    .unwrap();
    db.insert_transaction("685d3b0f", 62369, "incoming", 4_000_000, "DRK", None, None)
        .unwrap();
    let tx = db.get_transaction("685d3b0f").unwrap().expect("row");
    assert_eq!(tx.block_height, 62369);
    assert_eq!(tx.direction, "outgoing");
    assert_eq!(tx.memo.as_deref(), Some("e2e"));

    db.insert_transaction("aabbccdd", 0, "outgoing", 1, "DRK", None, None)
        .unwrap();
    assert_eq!(db.confirm_transaction("aabbccdd", 61675).unwrap(), 1);
    assert_eq!(
        db.get_transaction("aabbccdd")
            .unwrap()
            .unwrap()
            .block_height,
        61675
    );
}

#[test]
fn test_reset_for_rescan_wipes_everything() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "tx1",
        0,
        1000,
        "DRK",
        &[1],
        100,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.insert_transaction("hash1", 100, "incoming", 1000, "DRK", None, None)
        .unwrap();
    db.set_meta("tree_state", &[0xFF; 64]).unwrap();
    db.set_sync_height(100).unwrap();

    db.set_meta("trial_synced_height", &500u32.to_le_bytes())
        .unwrap();
    db.reset_for_rescan(0).unwrap();

    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);
    assert_eq!(db.get_meta("trial_synced_height").unwrap(), None);
    assert!(db.list_transactions(100).unwrap().is_empty());
    assert_eq!(db.get_meta("tree_state").unwrap(), None);
    assert!(!db.merkle_from_genesis());
    let (h, _) = db.get_sync_state().unwrap();
    assert_eq!(h, 0);
}

#[test]
fn test_merkle_from_genesis_flag_roundtrip() {
    let db = WalletDb::in_memory().unwrap();
    assert!(!db.merkle_from_genesis());
    db.set_merkle_from_genesis(true).unwrap();
    assert!(db.merkle_from_genesis());
    db.set_meta("tree_state", &[0xFF; 8]).unwrap();
    db.reset_for_rescan(52999).unwrap();
    assert!(!db.merkle_from_genesis());
    assert_eq!(db.get_meta("tree_state").unwrap(), None);
}

#[test]
fn test_invalidate_clears_merkle_state_and_clamps_trial_cursor() {
    let db = WalletDb::in_memory().unwrap();
    db.set_meta("tree_state", &[0xAA; 16]).unwrap();
    db.set_merkle_from_genesis(true).unwrap();
    db.set_meta("trial_synced_height", &6_000u32.to_le_bytes())
        .unwrap();
    db.set_meta("tree_applied_height", &6_000u32.to_le_bytes())
        .unwrap();
    db.record_synced_block_hash(90, &[0x11; 32]).unwrap();
    db.record_synced_block_hash(120, &[0x22; 32]).unwrap();
    db.insert_note(
        "tx_keep",
        0,
        500,
        "DRK",
        &[7],
        50,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(42),
        Some(&[8u8; 32]),
        Some(&[7]),
        Some(&[9u8; 32]),
    )
    .unwrap();

    db.invalidate_above_height(100).unwrap();
    assert_eq!(db.get_meta("tree_state").unwrap(), None);
    assert_eq!(db.get_meta("tree_applied_height").unwrap(), None);
    assert!(!db.merkle_from_genesis());
    assert_eq!(
        db.get_meta("trial_synced_height").unwrap().unwrap(),
        100u32.to_le_bytes()
    );
    assert_eq!(db.get_last_synced_hash().unwrap(), Some((90, [0x11; 32])));
    let leaf_pos: Option<u32> = db
        .conn
        .query_row(
            "SELECT leaf_position FROM notes WHERE tx_hash = 'tx_keep'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaf_pos, None, "leaf_position must be cleared on reorg");
}

#[test]
fn test_list_unspent_for_dao_requires_both_hook_and_bulla() {
    let db = WalletDb::in_memory().unwrap();
    let hook_dao = [0xA1u8; 32];
    let hook_other = [0xB2u8; 32];
    let bulla_a = [0x11u8; 32];
    let bulla_b = [0x22u8; 32];

    // DAO A treasury coin (matches hook_dao + bulla_a).
    db.insert_note(
        "tx_dao_a",
        0,
        1000,
        "DRK",
        &[1],
        10,
        None,
        None,
        None,
        None,
        Some(&hook_dao),
        Some(&bulla_a),
        Some(1),
        Some(&[1u8; 32]),
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.set_spend_hook("tx_dao_a", 0, &hook_dao).unwrap();

    // DAO B treasury coin (same hook_dao, different bulla_b).
    db.insert_note(
        "tx_dao_b",
        0,
        2000,
        "DRK",
        &[2],
        11,
        None,
        None,
        None,
        None,
        Some(&hook_dao),
        Some(&bulla_b),
        Some(2),
        Some(&[2u8; 32]),
        Some(&[2]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.set_spend_hook("tx_dao_b", 0, &hook_dao).unwrap();

    // Unrelated hooked coin sharing bulla_a but different spend_hook.
    db.insert_note(
        "tx_other_hook",
        0,
        3000,
        "DRK",
        &[3],
        12,
        None,
        None,
        None,
        None,
        Some(&hook_other),
        Some(&bulla_a),
        Some(3),
        Some(&[3u8; 32]),
        Some(&[3]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    db.set_spend_hook("tx_other_hook", 0, &hook_other).unwrap();

    let dao_a_coins = db.list_unspent_for_dao(&hook_dao, &bulla_a).unwrap();
    assert_eq!(dao_a_coins.len(), 1);
    assert_eq!(dao_a_coins[0].0, "tx_dao_a");
    assert_eq!(dao_a_coins[0].2, 1000);

    let dao_b_coins = db.list_unspent_for_dao(&hook_dao, &bulla_b).unwrap();
    assert_eq!(dao_b_coins.len(), 1);
    assert_eq!(dao_b_coins[0].0, "tx_dao_b");
    assert_eq!(dao_b_coins[0].2, 2000);

    // Hooked DAO coins must never appear in ordinary spendable queries.
    assert!(db.list_unspent().unwrap().is_empty());
    assert!(db.list_unspent_full().unwrap().is_empty());
}

#[test]
fn test_list_token_balances_resolves_alias_across_hex_and_base58() {
    use darkfi_money_contract::model::TokenId;
    use std::str::FromStr;

    let db = WalletDb::in_memory().unwrap();
    let b58_id = "DkKtPmBw2LKCpo5KXq5RKR7Cp3V4pTzVchtJ4kJaPjpK";
    let id = TokenId::from_str(b58_id).unwrap();
    let hex_id = hex::encode(id.to_bytes());

    db.insert_token_mint(b58_id, &[1u8; 32], &[2u8; 32], Some("ANON"))
        .unwrap();
    db.insert_note(
        "tx_tok",
        0,
        555_000,
        &hex_id,
        &[1],
        50,
        None,
        None,
        None,
        None,
        Some(&[0u8; 32]),
        None,
        Some(1),
        Some(&[7u8; 32]),
        Some(&[1]),
        Some(&[9u8; 32]),
    )
    .unwrap();

    let balances = db.list_token_balances().unwrap();
    assert_eq!(balances.len(), 1);
    assert_eq!(balances[0].0, hex_id);
    assert_eq!(balances[0].1.as_deref(), Some("ANON"));
    assert_eq!(balances[0].2, 555_000);
}

#[test]
fn test_reimport_preserves_freeze_and_lock_state_and_prefers_unfrozen() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_token_mint("tok_a", &[1u8; 32], &[2u8; 32], Some("SHARED"))
        .unwrap();
    db.set_token_frozen("tok_a", Some(123)).unwrap();
    // Re-importing must preserve is_frozen and freeze_height.
    db.insert_token_mint("tok_a", &[1u8; 32], &[2u8; 32], None)
        .unwrap();
    let rows = db.list_token_mints().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].3.as_deref(), Some("SHARED"));
    assert!(rows[0].4, "is_frozen must be preserved on re-import");
    assert_eq!(rows[0].5, Some(123), "freeze_height must be preserved");

    // Second mint sharing alias "SHARED" (unfrozen) must win get_token_mint.
    db.insert_token_mint("tok_b", &[3u8; 32], &[4u8; 32], Some("SHARED"))
        .unwrap();
    let picked = db.get_token_mint("SHARED").unwrap().unwrap();
    assert_eq!(picked.0, "tok_b");
    assert!(!picked.3);

    // Same preservation check for deploy_auths.
    db.insert_deploy_auth("cid_1", &[5u8; 32]).unwrap();
    db.set_deploy_locked("cid_1", Some(456)).unwrap();
    db.insert_deploy_auth("cid_1", &[5u8; 32]).unwrap();
    let auths = db.list_deploy_auths().unwrap();
    assert_eq!(auths, vec![("cid_1".to_string(), true, Some(456))]);
}

#[test]
fn test_get_all_secrets_orders_default_first() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_address("addr_first", &[1u8; 32]).unwrap();
    db.insert_address("addr_second", &[2u8; 32]).unwrap();
    db.set_default_address("addr_second").unwrap();
    let secrets = db.get_all_secrets().unwrap();
    assert_eq!(secrets[0].as_slice(), &[2u8; 32]);
    assert_eq!(secrets[1].as_slice(), &[1u8; 32]);
}

#[test]
fn test_invalidate_empty_db_succeeds() {
    let db = WalletDb::in_memory().unwrap();
    let (notes, txs) = db.invalidate_above_height(0).unwrap();
    assert_eq!(notes, 0);
    assert_eq!(txs, 0);
}

#[test]
fn test_zeroblob_spend_hook_bytes_count_as_unhooked() {
    let db = WalletDb::in_memory().unwrap();
    let drk = WalletDb::dark_token_id_hex();
    db.insert_note(
        "tx-zero-hook",
        0,
        2_000_000_000,
        &drk,
        &[1, 2, 3, 4],
        50,
        None,
        None,
        None,
        None,
        Some(&[0u8; 32]),
        None,
        Some(1),
        Some(&[7u8; 32]),
        Some(&[1, 2, 3, 4]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    // Compact sync stores FuncId::none() as 32 zero bytes, not NULL/empty.
    db.set_spend_hook("tx-zero-hook", 0, &[0u8; 32]).unwrap();
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 2_000_000_000);
    let listed = db.list_token_balances().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(WalletDb::is_drk_token(&listed[0].0));
    assert_eq!(listed[0].2, 2_000_000_000);
}

#[test]
fn confirmed_balance_matches_base58_token_id_to_hex_note() {
    use std::str::FromStr;

    use darkfi_money_contract::model::TokenId;

    let db = WalletDb::in_memory().unwrap();
    let id = TokenId::from_str("DkKtPmBw2LKCpo5KXq5RKR7Cp3V4pTzVchtJ4kJaPjpK").unwrap();
    let hex_id = hex::encode(id.to_bytes());
    assert_eq!(
        WalletDb::token_id_hex("DkKtPmBw2LKCpo5KXq5RKR7Cp3V4pTzVchtJ4kJaPjpK").as_deref(),
        Some(hex_id.as_str())
    );
    db.insert_note(
        "tx-omr2",
        0,
        100_000_000,
        &hex_id,
        &[1, 2, 3, 4],
        50,
        None,
        None,
        None,
        None,
        Some(&[0u8; 32]),
        None,
        Some(1),
        Some(&[7u8; 32]),
        Some(&[1, 2, 3, 4]),
        Some(&[9u8; 32]),
    )
    .unwrap();
    assert_eq!(
        db.confirmed_balance("DkKtPmBw2LKCpo5KXq5RKR7Cp3V4pTzVchtJ4kJaPjpK")
            .unwrap(),
        100_000_000
    );
}

#[test]
fn reservation_height_uses_chain_tip_when_wallet_lags() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_note(
        "lagging",
        0,
        1000,
        "DRK",
        &[3],
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[3]),
        Some(&[7u8; 32]),
    )
    .unwrap();
    // Wallet synced to 100 while the chain tip is 500 when the tx is broadcast.
    db.set_sync_height(100).unwrap();
    let at = db.reservation_height(Some(500));
    assert_eq!(at, 500);
    assert_eq!(db.reserve_note(&[3], at).unwrap(), 1);
    // The next sync sees tip 505: a reservation stamped at the old sync height
    // (100) would be released here, before the sync scans up to the spend.
    assert_eq!(db.release_stale_reservations(505, GRACE).unwrap(), 0);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);
    // No tip from the server falls back to the synced height; never lower.
    assert_eq!(db.reservation_height(None), 100);
    assert_eq!(db.reservation_height(Some(50)), 100);
}

#[test]
fn reservation_height_falls_back_to_last_seen_tip() {
    let db = WalletDb::in_memory().unwrap();
    assert_eq!(db.reservation_height(None), 0);
    db.note_seen_tip(4_000).unwrap();
    db.note_seen_tip(5_000).unwrap();
    assert_eq!(db.last_seen_tip(), Some(5_000));
    // Tip read failed after broadcast: still stamped at the newest known tip.
    assert_eq!(db.reservation_height(None), 5_000);
    assert_eq!(db.reservation_height(Some(5_010)), 5_010);
}

#[test]
fn v4_session_and_overflow_are_msk2_and_fail_closed() {
    let db = WalletDb::in_memory().unwrap();
    let owner = [0x11u8; 32];
    let other_owner = [0x22u8; 32];
    let handle = [0xABu8; 32];
    let salt = [0xCDu8; 32];

    db.save_v4_session(&owner, &handle, &salt, 42).unwrap();
    let skey = format!("unifomr_v4_session:{}", hex::encode(owner));
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT value FROM wallet_meta WHERE key = ?1",
            [&skey],
            |row| row.get(0),
        )
        .unwrap();
    assert!(raw.starts_with(b"MSK2"), "v4 session must be MSK2-wrapped");
    let (got_h, got_s, got_exp) = db.load_v4_session(&owner).unwrap().unwrap();
    assert_eq!(got_h, handle);
    assert_eq!(*got_s, salt);
    assert_eq!(got_exp, 42);
    assert!(db.load_v4_session(&other_owner).unwrap().is_none());
    db.set_meta(&skey, b"not-msk2").unwrap();
    assert!(
        db.load_v4_session(&owner).is_err(),
        "a tampered session blob must fail closed"
    );
    db.clear_v4_session(&owner).unwrap();
    assert!(db.load_v4_session(&owner).unwrap().is_none());

    // Block-0 overflow persists while scanned == 0 and clears once cursor moves.
    db.save_v4_overflow(&owner, 0, 0).unwrap();
    let okey = format!("unifomr_v4_overflow:{}", hex::encode(owner));
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT value FROM wallet_meta WHERE key = ?1",
            [&okey],
            |row| row.get(0),
        )
        .unwrap();
    assert!(raw.starts_with(b"MSK2"), "v4 overflow must be MSK2-wrapped");
    assert_eq!(db.load_v4_overflow(&owner, 0).unwrap(), Some(0));
    assert_eq!(db.list_v4_overflows().unwrap(), vec![0]);
    assert_eq!(db.load_v4_overflow(&owner, 1).unwrap(), None);
    assert_eq!(db.load_v4_overflow(&owner, 0).unwrap(), None);

    // Rescan and reorg rewind clear saved overflows.
    db.save_v4_overflow(&owner, 50, 51).unwrap();
    db.reset_for_rescan(0).unwrap();
    assert_eq!(db.load_v4_overflow(&owner, 50).unwrap(), None);
    db.save_v4_overflow(&owner, 50, 51).unwrap();
    db.invalidate_above_height(40).unwrap();
    assert_eq!(db.load_v4_overflow(&owner, 50).unwrap(), None);

    // Tampered overflow blob fails closed.
    db.set_meta(&okey, b"corrupt").unwrap();
    assert!(db.load_v4_overflow(&owner, 40).is_err());
}

#[test]
fn schema_v1_upgrades_to_v2_purging_legacy_omr_state_and_keeping_funds() {
    let dir = std::env::temp_dir().join(format!(
        "moonshine-v1-v2-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wallet.db").to_string_lossy().into_owned();
    let pass = crate::secret_wrap::test_passphrase();
    let wrap_before = {
        let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
        db.insert_address("addr0", &[0x33u8; 32]).unwrap();
        db.insert_note(
            "fund1",
            0,
            500,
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
            Some(&[0x33; 32]),
        )
        .unwrap();
        db.conn
            .execute_batch(
                "CREATE TABLE detection_keys (key_id BLOB PRIMARY KEY, det_key BLOB NOT NULL);
                 INSERT INTO detection_keys VALUES (x'01', x'02');
                 INSERT INTO wallet_meta VALUES ('omr_pool_handle:1:https://lwd.example', x'03');
                 INSERT INTO wallet_meta VALUES ('clue_reg_v3:abc', x'04');
                 DROP TABLE clue_keys;
                 DROP TABLE payment_notices;
                 DROP TABLE sent_notices;
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        db.get_meta(crate::secret_wrap::META_WRAP_KEY).unwrap()
    };

    let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
    let version: i32 = db
        .conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
    assert_eq!(
        db.get_meta(crate::secret_wrap::META_WRAP_KEY).unwrap(),
        wrap_before
    );
    let det_table: i64 = db
        .conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'detection_keys'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(det_table, 0);
    let legacy_meta: i64 = db
        .conn
        .query_row(
            "SELECT COUNT(*) FROM wallet_meta \
             WHERE instr(key, 'omr_pool_handle:') = 1 OR instr(key, 'clue_reg_v3:') = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(legacy_meta, 0);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 500);
    assert_eq!(
        db.get_all_address_keys().unwrap()[0].1.as_slice(),
        &[0x33u8; 32]
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn schema_v1_without_wrap_key_fails_closed_without_upgrading() {
    let dir = std::env::temp_dir().join(format!(
        "moonshine-v1-nowrap-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wallet.db").to_string_lossy().into_owned();
    let pass = crate::secret_wrap::test_passphrase();
    {
        let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
        db.insert_address("addr0", &[0x44u8; 32]).unwrap();
        db.conn
            .execute_batch(
                "DELETE FROM wallet_meta WHERE key IN ('wrap_key', 'pass_salt');
                 CREATE TABLE detection_keys (key_id BLOB PRIMARY KEY, det_key BLOB NOT NULL);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
    }
    let err = match WalletDb::open_with_passphrase(&path, pass) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("v1 DB missing wrap_key must fail closed"),
    };
    assert!(err.contains("wrap_key"), "{err}");
    let conn = super::Connection::open(&path).unwrap();
    conn.pragma_update(None, "key", pass).unwrap();
    let version: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 1, "refused v1 DB must not be stamped v2");
    let det_table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'detection_keys'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(det_table, 1, "refused v1 DB must not be mutated");
    let wraps: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wallet_meta WHERE key = 'wrap_key'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(wraps, 0);
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 3.2.10 made the same tables but never stamped `user_version`. Its wallets must
/// open with their own keys; any other unstamped file with rows stays refused.
#[test]
fn a_3_2_10_wallet_opens_and_is_stamped() {
    let dir = std::env::temp_dir().join(format!("moonshine-3210-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let pass = crate::secret_wrap::test_passphrase();
    let make = |name: &str| {
        let path = dir.join(name).to_string_lossy().into_owned();
        let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
        db.insert_address("addr", &[0x22u8; 32]).unwrap();
        db.conn.pragma_update(None, "user_version", 0).unwrap();
        (path, db)
    };

    let (path, db) = make("release.db");
    let wrap = db.get_meta(crate::secret_wrap::META_WRAP_KEY).unwrap();
    drop(db);
    let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
    assert_eq!(
        db.get_all_address_keys().unwrap()[0].1.as_slice(),
        [0x22; 32]
    );
    assert_eq!(
        db.get_meta(crate::secret_wrap::META_WRAP_KEY).unwrap(),
        wrap
    );
    let version: i32 = db
        .conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, SCHEMA_VERSION);
    drop(db);

    // Another table layout, or a wrap key that does not open: refused.
    for (name, change) in [
        ("layout.db", "ALTER TABLE notes DROP COLUMN reserved_height"),
        (
            "key.db",
            "UPDATE wallet_meta SET value = x'00' WHERE key = 'wrap_key'",
        ),
    ] {
        let (path, db) = make(name);
        db.conn.execute_batch(change).unwrap();
        drop(db);
        let err = match WalletDb::open_with_passphrase(&path, pass) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{name} must be refused"),
        };
        assert!(err.contains("schema version 0"), "{name}: {err}");
    }

    // M12: user_version == 0 with 0 sensitive rows MUST still refuse incompatible tables.
    {
        // A real SQLCipher wallet with no sensitive rows, then a foreign table: the
        // old rule (0 sensitive rows => stamp) would have opened it.
        let path = dir.join("zero-rows-bad.db").to_string_lossy().into_owned();
        let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
        db.conn
            .execute_batch("CREATE TABLE other (x INTEGER); PRAGMA user_version = 0;")
            .unwrap();
        drop(db);
        let err = match WalletDb::open_with_passphrase(&path, pass) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("zero-rows incompatible schema must be refused"),
        };
        assert!(err.contains("schema version 0"), "{err}");
    }

    // M12: user_version == 0 with 0 sensitive rows and matching current schema (e.g. empty 3.2.10) opens.
    {
        let path = dir.join("zero-rows-ok.db").to_string_lossy().into_owned();
        let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
        db.conn.pragma_update(None, "user_version", 0).unwrap();
        drop(db);
        let db = WalletDb::open_with_passphrase(&path, pass).unwrap();
        let version: i32 = db
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pre_user_version_db_with_rows_does_not_replace_wrap_key() {
    // A private directory: open chmods the parent to 0700, which the system
    // temp directory does not allow.
    let dir = std::env::temp_dir().join(format!(
        "moonshine-schema-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pre.db");
    let path_str = path.to_string_lossy().into_owned();
    let original_wrap = b"original-wrap-key-must-stay".to_vec();
    {
        let conn = super::Connection::open(&path).unwrap();
        conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())
            .unwrap();
        conn.execute_batch(
            "CREATE TABLE wallet_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE addresses (
                id INTEGER PRIMARY KEY,
                public_key TEXT NOT NULL,
                secret_key BLOB NOT NULL
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wallet_meta (key, value) VALUES ('wrap_key', ?1)",
            params![original_wrap.clone()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO addresses (public_key, secret_key) VALUES ('addr', ?1)",
            params![vec![0x11u8; 40]],
        )
        .unwrap();
    }

    let err = match WalletDb::open_with_passphrase(&path_str, crate::secret_wrap::test_passphrase())
    {
        Err(e) => e,
        Ok(_) => panic!("opening a pre-version wallet with rows must fail"),
    };
    let msg = err.to_string();
    assert!(
        msg.contains("schema version"),
        "open must fail closed, got {msg}"
    );
    assert!(
        !msg.contains("0 DRK") && msg.contains("zero balance"),
        "the error must say why, got {msg}"
    );

    let conn = super::Connection::open(&path).unwrap();
    conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())
        .unwrap();
    let stored: Vec<u8> = conn
        .query_row(
            "SELECT value FROM wallet_meta WHERE key = 'wrap_key'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, original_wrap, "wrap_key must not be overwritten");
    let version: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 0, "a rejected file must not be stamped");
    drop(conn);

    // Version matches, rows exist, wrap_key is gone: do not mint a new one.
    let fresh = dir.join("fresh.db");
    let fresh_str = fresh.to_string_lossy().into_owned();
    {
        let db = WalletDb::open_with_passphrase(&fresh_str, crate::secret_wrap::test_passphrase())
            .unwrap();
        db.insert_address("addr", &[0x22u8; 32]).unwrap();
    }
    {
        let conn = super::Connection::open(&fresh).unwrap();
        conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())
            .unwrap();
        conn.execute(
            "DELETE FROM wallet_meta WHERE key IN ('wrap_key', 'pass_salt')",
            [],
        )
        .unwrap();
    }
    let err =
        match WalletDb::open_with_passphrase(&fresh_str, crate::secret_wrap::test_passphrase()) {
            Err(e) => e,
            Ok(_) => panic!("a versioned wallet with rows and no wrap_key must fail"),
        };
    assert!(
        err.to_string().contains("wrap_key"),
        "missing wrap_key over existing rows must fail, got {err}"
    );
    let conn = super::Connection::open(&fresh).unwrap();
    conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())
        .unwrap();
    let still_missing: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wallet_meta WHERE key = 'wrap_key'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        still_missing, 0,
        "open must not insert a replacement wrap_key"
    );
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_wrap_key_rejects_deploy_auth_and_wrapped_meta() {
    fn reopen_without_wrap_key_fails(label: &str, insert: impl FnOnce(&super::Connection)) {
        let dir = std::env::temp_dir().join(format!(
            "moonshine-wrap-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wallet.db");
        let path_str = path.to_string_lossy().into_owned();
        WalletDb::open_with_passphrase(&path_str, crate::secret_wrap::test_passphrase()).unwrap();
        {
            let conn = super::Connection::open(&path).unwrap();
            conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())
                .unwrap();
            conn.execute(
                "DELETE FROM wallet_meta WHERE key IN ('wrap_key', 'pass_salt')",
                [],
            )
            .unwrap();
            let addresses: i64 = conn
                .query_row("SELECT COUNT(*) FROM addresses", [], |row| row.get(0))
                .unwrap();
            assert_eq!(addresses, 0, "fixture must not depend on address rows");
            insert(&conn);
        }
        let err = match WalletDb::open_with_passphrase(
            &path_str,
            crate::secret_wrap::test_passphrase(),
        ) {
            Err(e) => e,
            Ok(_) => panic!("{label}: open must not mint a wrap key over existing secrets"),
        };
        assert!(
            err.to_string().contains("wrap_key"),
            "{label}: missing wrap_key must fail, got {err}"
        );
        let conn = super::Connection::open(&path).unwrap();
        conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())
            .unwrap();
        let wraps: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM wallet_meta WHERE key = 'wrap_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            wraps, 0,
            "{label}: open must not insert a replacement wrap_key"
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    reopen_without_wrap_key_fails("deploy-auth", |conn| {
        conn.execute(
            "INSERT INTO deploy_auths (contract_id, secret_key, is_locked) VALUES ('cid', ?1, 0)",
            params![vec![0xABu8; 40]],
        )
        .unwrap();
    });
    reopen_without_wrap_key_fails("derivation-seed", |conn| {
        conn.execute(
            "INSERT INTO wallet_meta (key, value) VALUES ('derivation_seed', ?1)",
            params![b"MSK2-seed".to_vec()],
        )
        .unwrap();
    });
    reopen_without_wrap_key_fails("omr-pool-handle", |conn| {
        conn.execute(
            "INSERT INTO wallet_meta (key, value) VALUES ('omr_pool_handle:1:https://lwd.example', ?1)",
            params![b"MSK2-handle".to_vec()],
        )
        .unwrap();
    });
    reopen_without_wrap_key_fails("v4-session", |conn| {
        conn.execute(
            "INSERT INTO wallet_meta (key, value) VALUES ('unifomr_v4_session:aa', ?1)",
            params![b"MSK2-session".to_vec()],
        )
        .unwrap();
    });
    reopen_without_wrap_key_fails("v4-overflow", |conn| {
        conn.execute(
            "INSERT INTO wallet_meta (key, value) VALUES ('unifomr_v4_overflow:bb', ?1)",
            params![b"MSK2-overflow".to_vec()],
        )
        .unwrap();
    });
    reopen_without_wrap_key_fails("payment-notices", |conn| {
        conn.execute(
            "INSERT INTO payment_notices (coin, notice_wrapped, received_at, scanned_at_import, confirmed) \
             VALUES (?1, ?2, 1, 1, 0)",
            params![vec![0x11u8; 32], b"MSK2-notice".to_vec()],
        )
        .unwrap();
    });
    reopen_without_wrap_key_fails("sent-notices", |conn| {
        conn.execute(
            "INSERT INTO sent_notices (tx_hash, output_index, notice_wrapped, created_at) \
             VALUES ('tx1', 0, ?1, 1)",
            params![b"MSK2-sent".to_vec()],
        )
        .unwrap();
    });
}

/// Snapshot interval matches the server cache constant and core range blocks.
#[test]
fn merkle_snapshot_interval_matches_server_and_core() {
    assert_eq!(
        MERKLE_SNAPSHOT_INTERVAL,
        darkfi_lightwalletd::cache::MERKLE_SNAPSHOT_INTERVAL
    );
    assert_eq!(MERKLE_SNAPSHOT_INTERVAL, blackhawk_unifomr::RANGE_BLOCKS);
}

/// UnifOMR v4 can check only snapshot anchors, so pruning the anchor list
/// drops ordinary heights first and keeps the snapshot ones.
#[test]
fn anchor_pruning_keeps_snapshot_anchors() {
    let db = WalletDb::in_memory().unwrap();
    let interval = MERKLE_SNAPSHOT_INTERVAL;
    db.record_synced_block_hash(interval, &[0xaa; 32]).unwrap();
    db.record_synced_block_hash(2 * interval, &[0xbb; 32])
        .unwrap();
    for h in 0..300u32 {
        db.record_synced_block_hash(2 * interval + 1 + h, &[0x11; 32])
            .unwrap();
    }
    let anchors = db.get_synced_block_anchors().unwrap();
    assert_eq!(anchors.len(), 128);
    assert!(anchors.contains(&(interval, [0xaa; 32])));
    assert!(anchors.contains(&(2 * interval, [0xbb; 32])));
    assert_eq!(anchors.last().unwrap().0, 2 * interval + 300);
}

/// A 1000 DRK note whose serial, nullifier and commitment follow from `id`.
fn insert_simple_note(db: &WalletDb, id: u8, height: u32) {
    db.insert_note(
        &format!("note{id}"),
        0,
        1000,
        "DRK",
        &[id],
        height,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&[id; 32]),
        Some(&[id]),
        Some(&[9u8; 32]),
    )
    .unwrap();
}

/// The served tip is the last confirmed block. A mainnet transaction is
/// proposed up to 11 blocks above it, and may wait in the mempool before that.
#[test]
fn a_hold_outlasts_the_wait_for_confirmation() {
    let db = WalletDb::in_memory().unwrap();
    insert_simple_note(&db, 1, 10);
    db.reserve_note(&[1], 100).unwrap();
    let mined_at = 100 + 11 + 5;
    assert_eq!(db.release_stale_reservations(mined_at, GRACE).unwrap(), 0);
}

/// The transaction may still be in the mempool of the new chain.
#[test]
fn a_reorg_keeps_the_hold_of_a_pending_send() {
    let db = WalletDb::in_memory().unwrap();
    insert_simple_note(&db, 1, 10);
    // Created above the fork: the row goes, and the scan finds the coin again.
    insert_simple_note(&db, 2, 115);
    db.reserve_note(&[1], 120).unwrap();
    db.reserve_note(&[2], 120).unwrap();

    db.invalidate_above_height(110).unwrap();
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);
    insert_simple_note(&db, 2, 114);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);

    // Both come back once the chain has passed the hold.
    assert_eq!(
        db.release_stale_reservations(120 + GRACE, GRACE).unwrap(),
        0
    );
    assert_eq!(
        db.release_stale_reservations(121 + GRACE, GRACE).unwrap(),
        2
    );
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 2000);
}

/// A single lower served tip from a lagging or malicious server must not
/// lower `reserved_height` and prematurely release in-flight holds.
#[test]
fn a_lower_tip_does_not_lower_holds() {
    let db = WalletDb::in_memory().unwrap();
    insert_simple_note(&db, 1, 10);
    insert_simple_note(&db, 2, 10);
    insert_simple_note(&db, 3, 10);
    db.note_seen_tip(5_000).unwrap();
    db.reserve_note(&[1], db.reservation_height(None)).unwrap();
    db.reserve_note(&[2], 290).unwrap();
    db.mark_note_spent_at(&[3], Some(4_000)).unwrap();

    db.note_seen_tip(100).unwrap();
    assert_eq!(db.last_seen_tip(), Some(100));
    // A hold from such a tip would never lapse.
    db.note_seen_tip(u32::MAX).unwrap();
    assert_eq!(db.last_seen_tip(), Some(100));
    assert_eq!(db.reservation_height(Some(u32::MAX)), 100);
    // Note 1 (reserved at 5000) must NOT be released at 5000 (or at 100 + GRACE + 1).
    let released = |tip| db.release_stale_reservations(tip, GRACE).unwrap();
    assert_eq!(released(100 + GRACE + 1), 0);
    assert_eq!(released(5_000), 1); // only note 2 (reserved at 290) is released
    assert_eq!(released(5_000 + GRACE), 0);
    assert_eq!(released(5_000 + GRACE + 1), 1);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 2000);
}

#[test]
fn insert_note_removes_restored_nullifier_from_carried_holds() {
    let db = WalletDb::in_memory().unwrap();
    insert_simple_note(&db, 1, 10);
    db.reserve_note(&[1], 500).unwrap();
    // Resetting for rescan moves the active hold into `carried_holds`.
    db.reset_for_rescan(0).unwrap();
    assert!(db.get_meta("carried_holds").unwrap().is_some());

    // Reinserting the note restores the hold on the note and removes it from `carried_holds`.
    insert_simple_note(&db, 1, 10);
    assert!(db.get_meta("carried_holds").unwrap().is_none());
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 0);
    assert_eq!(
        db.release_stale_reservations(500 + GRACE, GRACE).unwrap(),
        0
    );
    assert_eq!(
        db.release_stale_reservations(500 + GRACE + 1, GRACE)
            .unwrap(),
        1
    );
}

/// The chain knows nothing about who was paid, or what the memo said.
#[test]
fn a_rescan_keeps_sent_transactions() {
    let db = WalletDb::in_memory().unwrap();
    db.insert_transaction(
        "sent",
        50,
        "outgoing",
        300,
        "DRK",
        Some("alice"),
        Some("rent"),
    )
    .unwrap();
    db.insert_transaction("got", 60, "incoming", 500, "DRK", None, None)
        .unwrap();
    db.reset_for_rescan(0).unwrap();

    let rows = db.list_transactions(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].hash.as_str(), rows[0].block_height), ("sent", 0));

    // The scan finds the change of the payment.
    db.upsert_incoming_transaction("sent", 51, 700, "DRK", None)
        .unwrap();
    let row = db.get_transaction("sent").unwrap().unwrap();
    assert_eq!((row.direction.as_str(), row.value_raw), ("outgoing", 300));
    assert_eq!(row.block_height, 51);
    assert_eq!(row.counterparty.as_deref(), Some("alice"));
    assert_eq!(row.memo.as_deref(), Some("rent"));
}

/// A rescan deletes every note and finds it again. The coins of a pending send
/// must not become spendable on the way.
#[test]
fn a_rescan_keeps_the_hold_of_a_pending_send() {
    let db = WalletDb::in_memory().unwrap();
    for id in 1..=3 {
        insert_simple_note(&db, id, 10);
    }
    db.reserve_note(&[1], 120).unwrap();
    db.reserve_note(&[2], 120).unwrap();

    // Twice: a second rescan before the first sync finds no notes to read.
    db.reset_for_rescan(0).unwrap();
    db.reset_for_rescan(0).unwrap();
    for id in 1..=3 {
        insert_simple_note(&db, id, 10);
        assert!(db.changed(), "the scan counts a found note");
    }
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 1000);

    // One send lands, the other never does.
    assert_eq!(db.mark_note_spent_at(&[1], Some(125)).unwrap(), 1);
    assert_eq!(
        db.release_stale_reservations(121 + GRACE, GRACE).unwrap(),
        1
    );
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 2000);

    // An expired hold does not come back with the next rescan.
    db.reset_for_rescan(0).unwrap();
    insert_simple_note(&db, 2, 10);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 1000);
}

/// A tree rebuilt while a coin is held must mark that coin too, or it cannot
/// be spent once the hold ends.
#[test]
fn a_held_note_keeps_its_place_in_the_tree() {
    let db = WalletDb::in_memory().unwrap();
    insert_simple_note(&db, 1, 10);
    insert_simple_note(&db, 2, 10);
    db.reserve_note(&[1], 100).unwrap();
    db.mark_note_spent_at(&[2], Some(90)).unwrap();
    assert_eq!(db.list_owned_commitments().unwrap(), [vec![1u8; 32]]);
    db.save_money_tree_state(&[0xAA], 100, TreeOrigin::Confirmed, &[([1; 32], 7)])
        .unwrap();
    db.release_stale_reservations(101 + GRACE, GRACE).unwrap();
    assert_eq!(db.leaf_position_for_test("note1"), Some(7));
}

/// Broadcasting a raw transaction moves an old hold up. It must not touch a
/// confirmed spend, or a coin spent before holds existed: a hold on either
/// would lapse and make a spent coin look spendable.
#[test]
fn holding_a_coin_leaves_finished_spends_alone() {
    let db = WalletDb::in_memory().unwrap();
    for id in 1..=4 {
        insert_simple_note(&db, id, 10);
    }
    db.reserve_note(&[2], 100).unwrap();
    db.mark_note_spent_at(&[3], Some(90)).unwrap();
    db.mark_note_spent(&[4]).unwrap();
    let held = |id: u8| db.hold_note(&[id], 500).unwrap();
    let coin = Some((1000, "DRK".to_string()));
    assert_eq!(held(1), coin);
    assert_eq!(held(2), coin);
    assert_eq!(held(3), None);
    assert_eq!(held(4), None);
    assert_eq!(held(5), None);
    let released = |tip| db.release_stale_reservations(tip, GRACE).unwrap();
    assert_eq!(released(500 + GRACE), 0);
    assert_eq!(released(501 + GRACE), 2);
    assert_eq!(db.confirmed_balance("DRK").unwrap(), 2000);
}
