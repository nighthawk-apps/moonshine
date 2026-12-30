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

//! Local SQLite wallet database for Moonshine.
//!
//! Stores wallet metadata, derived keys, discovered notes (coins),
//! transaction history, and sync progress.
//!
//! Address `secret_key` BLOBs are wrapped at rest with [`crate::secret_wrap`]
//! (S14) — never stored as raw plaintext. The DB itself is SQLCipher-encrypted
//! with the passphrase from `MOONSHINE_WALLET_PASS`.

use rusqlite::{Connection, Result as SqlResult, params};
use std::path::Path;
use zeroize::Zeroize;

/// Local wallet database backed by SQLCipher.
pub struct WalletDb {
    pub(super) conn: Connection,
    /// Key for wrapping address secrets at rest (S14).
    pub(super) wrap_key: [u8; 32],
}

impl Drop for WalletDb {
    fn drop(&mut self) {
        self.wrap_key.zeroize();
    }
}

#[cfg(test)]
impl WalletDb {
    pub(crate) fn exec_sql_for_test(&self, sql: &str) -> SqlResult<()> {
        self.conn.execute_batch(sql)
    }

    pub(crate) fn leaf_position_for_test(&self, tx_hash: &str) -> Option<u32> {
        self.conn
            .query_row(
                "SELECT leaf_position FROM notes WHERE tx_hash = ?1",
                [tx_hash],
                |row| row.get(0),
            )
            .unwrap()
    }
}

/// `(height, tx_hash, kind, bulla)` from `dao_calls`.
pub type DaoCallRow = (u32, Vec<u8>, u32, Vec<u8>);
/// `(height, tx_hash, kind, bulla, payload)` from `dao_calls`.
pub type DaoCallFullRow = (u32, Vec<u8>, u32, Vec<u8>, Vec<u8>);
/// Unwrapped secret bytes, zeroized on drop.
pub type Secret = zeroize::Zeroizing<Vec<u8>>;
/// `(token_id, mint_authority, token_blind, alias, is_frozen, freeze_height)`.
pub type TokenMintRow = (String, Secret, Secret, Option<String>, bool, Option<u32>);
/// `(token_id, mint_authority, token_blind, is_frozen)`.
pub type TokenMintLookup = (String, Secret, Secret, bool);
/// `(name, bulla, tx_hash)` from `dao_records`.
pub type DaoRecordRow = (String, Option<String>, Option<String>);

/// `(tx_hash, output_index, block_height, commitment)` of an unspent note.
pub type NoteLoc = (String, u32, u32, Option<Vec<u8>>);

mod queries;
mod schema;
#[cfg(test)]
mod tests;

pub use queries::TreeOrigin;

/// SQLite `user_version` stamped on every wallet this build creates.
///
/// Version 2 introduces UnifOMR v4 (`clue_keys`, `payment_notices`,
/// `sent_notices`) and drops the legacy `detection_keys` table and v3 OMR meta
/// keys (`omr_pool_handle:*`, `clue_reg_v3:*`). Version 1 wallets upgrade
/// atomically to version 2 only after verifying `wrap_key` opens with the
/// passphrase. Any other version is refused.
pub const SCHEMA_VERSION: i32 = 2;

/// Height interval between retained Merkle tree snapshots (1,024 blocks).
pub const MERKLE_SNAPSHOT_INTERVAL: u32 = blackhawk_unifomr::RANGE_BLOCKS;

/// An unspent note with every field needed to spend it, from
/// [`WalletDb::list_unspent_full`] or [`WalletDb::list_unspent_dao_full`].
///
/// Field bytes are as stored; [`crate::coins`] validates and decodes them.
/// `owner_secret` is already unwrapped and is zeroized on drop.
pub struct SpendableNote {
    pub value: i64,
    pub token_id: String,
    pub coin_blind: Vec<u8>,
    pub value_blind: Vec<u8>,
    pub token_blind: Vec<u8>,
    /// 32-byte spend hook. Missing or all zeros means unhooked.
    pub spend_hook: Vec<u8>,
    pub user_data: Vec<u8>,
    pub leaf_position: u32,
    pub commitment: Vec<u8>,
    pub owner_secret: Secret,
}

/// A row from the `transactions` table.
#[derive(Debug, Clone)]
pub struct TransactionRow {
    pub hash: String,
    pub block_height: u32,
    pub direction: String,
    pub value_raw: i64,
    pub token_id: String,
    pub counterparty: Option<String>,
    pub memo: Option<String>,
    pub timestamp: String,
    pub kind: String,
}

pub(super) fn kind_from_direction(direction: &str) -> &str {
    match direction {
        "incoming" => "receive",
        "outgoing" => "send",
        other => other,
    }
}
