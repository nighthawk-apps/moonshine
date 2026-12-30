use super::*;

/// `(table, column, type)` of every table, sorted by name: a column an older
/// release added with `ALTER TABLE` sits at another position than in a fresh
/// `CREATE`, and queries name their columns.
fn table_columns(conn: &Connection) -> SqlResult<Vec<(String, String, String)>> {
    conn.prepare(
        "SELECT m.name, c.name, c.type FROM sqlite_master m, pragma_table_info(m.name) c \
         WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' ORDER BY m.name, c.name",
    )?
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
    .collect()
}

impl WalletDb {
    /// Open or create the wallet database at the given path.
    ///
    /// The database is SQLCipher-encrypted under `MOONSHINE_WALLET_PASS`. The
    /// secret wrap key lives inside it, wrapped under an Argon2id key from the
    /// same passphrase; a new database gets a fresh random wrap key.
    pub fn open(path: &str) -> SqlResult<Self> {
        let to_sql = |e: String| rusqlite::Error::ToSqlConversionFailure(e.into());
        let passphrase = crate::secret_wrap::load_passphrase().map_err(to_sql)?;
        Self::open_with_passphrase(path, &passphrase)
    }

    /// Open or create `path`, SQLCipher-encrypted under `passphrase`.
    ///
    /// A new database is stamped `SCHEMA_VERSION` and given a fresh wrap key.
    /// Existing version 2 databases open directly; version 1 databases upgrade
    /// atomically to version 2 (dropping `detection_keys` and purging v3 OMR
    /// metadata without migration) only after confirming `wrap_key` unwraps.
    /// An unstamped version 0 database is allowed only when empty or when its
    /// tables match the current schema and its own `wrap_key` opens. Rows in
    /// `addresses`, `notes`, `token_mints`, `dao_records`, `deploy_auths`,
    /// `payment_notices`, `sent_notices`, or wrapped `wallet_meta`
    /// (`derivation_seed`, `unifomr_v4_session:*`, `unifomr_v4_overflow:*`,
    /// `omr_pool_handle:*`) without a wrap key are an error: generating one
    /// would leave those secrets undecryptable and hide funds.
    pub(crate) fn open_with_passphrase(path: &str, passphrase: &str) -> SqlResult<Self> {
        let to_sql = |e: String| rusqlite::Error::ToSqlConversionFailure(e.into());
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            crate::secret_wrap::ensure_dir_0700(parent).map_err(to_sql)?;
        }
        let conn = Connection::open(path)?;
        crate::secret_wrap::set_file_mode_0600(Path::new(path)).map_err(to_sql)?;
        // SQLCipher logs a failed key check to stderr itself; the error below
        // already explains it.
        let _ = conn.pragma_update(None, "cipher_log_level", "NONE");
        // SQLCipher: unlock / encrypt the database with the wallet passphrase.
        conn.pragma_update(None, "key", passphrase)?;
        // The key is only checked on first read. Turn SQLite's "file is not a
        // database" into an error that names the likely cause.
        if let Err(e) = conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
            if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) {
                return Err(to_sql(format!(
                    "cannot unlock wallet database {path}: wrong MOONSHINE_WALLET_PASS, \
                     or the file is not a Moonshine wallet"
                )));
            }
            return Err(e);
        }
        let mut db = Self {
            conn,
            wrap_key: [0u8; 32],
        };
        // Refuse a mismatched schema before CREATE/ALTER writes, and before
        // any wrap-key decision. An unstamped file that already holds notes is
        // stamped only if it is a 3.2.10 wallet with matching tables whose own
        // wrap key opens; it is never given a new key.
        db.refuse_incompatible_schema(passphrase)?;
        db.initialize()?;
        let _ = crate::secret_wrap::set_file_mode_0600(Path::new(&format!("{path}-wal")));
        let _ = crate::secret_wrap::set_file_mode_0600(Path::new(&format!("{path}-shm")));

        let stored = db.get_meta(crate::secret_wrap::META_WRAP_KEY)?;
        let salt = db.get_meta(crate::secret_wrap::META_PASS_SALT)?;
        let wrap_key = match (stored, salt) {
            (Some(stored), Some(salt)) => {
                crate::secret_wrap::unwrap_meta_wrap_key(&stored, passphrase, &salt)
                    .map_err(to_sql)?
            }
            (None, _) => {
                if db.sensitive_row_count()? > 0 {
                    return Err(to_sql(
                        "wallet database already has wrapped secrets (addresses, notes, token \
                         mints, DAO records, deploy auths, payment notices, derivation_seed, or \
                         OMR state) but no wrap_key. Refusing to generate a new wrap key: existing \
                         secrets would not decrypt and the wallet would show a zero balance."
                            .into(),
                    ));
                }
                let wrap_key = crate::secret_wrap::random_wrap_key();
                crate::secret_wrap::store_wrap_key_in_meta(
                    |k, v| db.set_meta(k, v).map_err(|e| e.to_string()),
                    &wrap_key,
                    passphrase,
                    &crate::secret_wrap::random_pass_salt(),
                )
                .map_err(to_sql)?;
                wrap_key
            }
            (Some(_), None) => {
                return Err(to_sql("wallet_meta has a wrap key but no pass_salt".into()));
            }
        };
        db.wrap_key = *wrap_key;
        Ok(db)
    }

    /// Open an in-memory database for testing.
    #[cfg(test)]
    pub fn in_memory() -> SqlResult<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "key", crate::secret_wrap::test_passphrase())?;
        let db = Self {
            conn,
            wrap_key: crate::secret_wrap::test_wrap_key(),
        };
        db.initialize()?;
        Ok(db)
    }

    /// `user_version` must be [`SCHEMA_VERSION`], `1` (upgraded atomically to
    /// `2` only after validating `wrap_key`), or `0` on a brand-new empty DB,
    /// an empty matching-schema DB (without a broken `wrap_key`), or an
    /// unstamped wallet whose tables match current and whose `wrap_key` opens.
    fn refuse_incompatible_schema(&self, passphrase: &str) -> SqlResult<()> {
        let version = self.user_version()?;
        if version == SCHEMA_VERSION {
            return Ok(());
        }
        if version == 1 {
            self.upgrade_v1_to_v2(passphrase)?;
            return Ok(());
        }
        if version == 0 && self.is_allowed_unstamped_db(passphrase)? {
            return Ok(());
        }
        Err(rusqlite::Error::ToSqlConversionFailure(
            format!(
                "wallet database schema version {version} does not match {SCHEMA_VERSION}. \
                 Refusing to open it or replace wrap_key (that would hide funds as a zero balance)."
            )
            .into(),
        ))
    }

    /// Upgrade a schema v1 database to v2 atomically, purging legacy UnifOMR v3
    /// state (`detection_keys`, `omr_pool_handle:*`, `clue_reg_v3:*`) without
    /// migrating it. Fails closed before modifying anything if `wrap_key` is
    /// missing over sensitive rows or cannot unwrap with `passphrase`.
    fn upgrade_v1_to_v2(&self, passphrase: &str) -> SqlResult<()> {
        let to_sql = |e: String| rusqlite::Error::ToSqlConversionFailure(e.into());
        let has_rows = self.sensitive_row_count()? > 0;
        let stored = self.get_meta(crate::secret_wrap::META_WRAP_KEY)?;
        let salt = self.get_meta(crate::secret_wrap::META_PASS_SALT)?;
        match (stored, salt) {
            (Some(stored), Some(salt)) => {
                crate::secret_wrap::unwrap_meta_wrap_key(&stored, passphrase, &salt)
                    .map_err(to_sql)?;
            }
            (Some(_), None) => {
                return Err(to_sql(
                    "wallet database schema version 1 has a wrap_key but no pass_salt. \
                     Refusing to upgrade."
                        .into(),
                ));
            }
            (None, _) if has_rows => {
                return Err(to_sql(
                    "wallet database schema version 1 has wrapped secrets but no wrap_key. \
                     Refusing to upgrade or generate a new wrap key."
                        .into(),
                ));
            }
            (None, _) => {}
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute_batch(
            "
            DROP TABLE IF EXISTS detection_keys;
            DELETE FROM wallet_meta
              WHERE instr(key, 'omr_pool_handle:') = 1
                 OR instr(key, 'clue_reg_v3:') = 1;
            CREATE TABLE IF NOT EXISTS clue_keys (
                network INTEGER NOT NULL,
                payment_pubkey BLOB NOT NULL,
                key_version INTEGER NOT NULL,
                clue_public_key BLOB NOT NULL,
                ownership_proof BLOB NOT NULL,
                source TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (network, payment_pubkey)
            );
            CREATE TABLE IF NOT EXISTS payment_notices (
                coin BLOB PRIMARY KEY,
                notice_wrapped BLOB NOT NULL,
                received_at INTEGER NOT NULL,
                scanned_at_import INTEGER NOT NULL,
                confirmed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sent_notices (
                tx_hash TEXT NOT NULL,
                output_index INTEGER NOT NULL,
                notice_wrapped BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (tx_hash, output_index)
            );
            ",
        )?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether a `user_version == 0` database is safe to open and stamp:
    /// - completely empty (no user tables yet), OR
    /// - tables match current schema AND:
    ///   - if sensitive rows exist, wrap_key + pass_salt exist and unwrap with `passphrase` (3.2.10),
    ///   - if 0 sensitive rows exist and wrap_key is present, pass_salt exists and unwraps with `passphrase`.
    fn is_allowed_unstamped_db(&self, passphrase: &str) -> SqlResult<bool> {
        let existing = table_columns(&self.conn)?;
        if existing.is_empty() {
            return Ok(true);
        }
        let current = Self {
            conn: Connection::open_in_memory()?,
            wrap_key: [0u8; 32],
        };
        current.initialize()?;
        if existing != table_columns(&current.conn)? {
            return Ok(false);
        }
        let has_rows = self.sensitive_row_count()? > 0;
        let stored = self.get_meta(crate::secret_wrap::META_WRAP_KEY)?;
        let salt = self.get_meta(crate::secret_wrap::META_PASS_SALT)?;
        if !has_rows && stored.is_none() {
            return Ok(true);
        }
        Ok(stored.zip(salt).is_some_and(|(stored, salt)| {
            crate::secret_wrap::unwrap_meta_wrap_key(&stored, passphrase, &salt).is_ok()
        }))
    }

    fn user_version(&self) -> SqlResult<i32> {
        self.conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
    }

    /// Rows whose secrets are wrapped under `wrap_key`. Missing tables count as 0
    /// so a brand-new file (no schema yet) is not treated as an existing wallet.
    ///
    /// `deploy_auths` and the wrapped `wallet_meta` keys are included so a fresh
    /// wrap key is never minted over a database that already holds them.
    /// `wrap_key` and `pass_salt` themselves are not counted: this runs only
    /// when `wrap_key` is absent, and a lone salt is the crash window before
    /// that row is written.
    fn sensitive_row_count(&self) -> SqlResult<i64> {
        let mut total = 0i64;
        for table in [
            "addresses",
            "notes",
            "token_mints",
            "dao_records",
            "deploy_auths",
            "payment_notices",
            "sent_notices",
        ] {
            let present: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )?;
            if present == 0 {
                continue;
            }
            let count: i64 =
                self.conn
                    .query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |row| {
                        row.get(0)
                    })?;
            total = total.saturating_add(count);
        }
        let meta_present: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'wallet_meta'",
            [],
            |row| row.get(0),
        )?;
        if meta_present > 0 {
            // `instr` so underscores in key prefixes are not LIKE wildcards.
            let wrapped_meta: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM wallet_meta \
                 WHERE key = 'derivation_seed' \
                    OR instr(key, 'unifomr_v4_session:') = 1 \
                    OR instr(key, 'unifomr_v4_overflow:') = 1 \
                    OR instr(key, 'omr_pool_handle:') = 1",
                [],
                |row| row.get(0),
            )?;
            total = total.saturating_add(wrapped_meta);
        }
        Ok(total)
    }

    /// Create all tables if they don't exist.
    pub(super) fn initialize(&self) -> SqlResult<()> {
        // S14: overwrite deleted pages; use WAL for crash-safe writes.
        self.conn.execute_batch(
            "
            PRAGMA secure_delete = ON;
            PRAGMA journal_mode = WAL;
            ",
        )?;
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS wallet_meta (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS addresses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                public_key TEXT NOT NULL UNIQUE,
                secret_key BLOB NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tx_hash TEXT NOT NULL,
                output_index INTEGER NOT NULL,
                value_raw INTEGER NOT NULL,
                token_id TEXT NOT NULL,
                serial_number BLOB NOT NULL,
                nullifier BLOB,
                block_height INTEGER NOT NULL,
                spent INTEGER NOT NULL DEFAULT 0,
                memo TEXT,
                coin_blind BLOB,
                value_blind BLOB,
                token_blind BLOB,
                -- 32-byte FuncId; NULL or all zeros means unhooked.
                spend_hook BLOB,
                user_data BLOB,
                leaf_position INTEGER,
                commitment BLOB,
                owner_secret BLOB,
                -- Height at which the nullifier was observed.
                spent_height INTEGER,
                -- Wallet tip when a broadcast reserved the note. Cleared once the
                -- nullifier is seen on chain; sync drops a reservation the chain
                -- moved past without that nullifier (mempool GC).
                reserved_height INTEGER,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(tx_hash, output_index)
            );

            CREATE TABLE IF NOT EXISTS transactions (
                hash TEXT PRIMARY KEY,
                block_height INTEGER NOT NULL,
                direction TEXT NOT NULL, -- 'incoming' or 'outgoing'
                value_raw INTEGER NOT NULL,
                token_id TEXT NOT NULL,
                counterparty TEXT,
                memo TEXT,
                kind TEXT NOT NULL DEFAULT 'transfer',
                timestamp TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                last_synced_height INTEGER NOT NULL DEFAULT 0,
                birthday_height INTEGER NOT NULL DEFAULT 0,
                last_sync_timestamp TEXT
            );

            INSERT OR IGNORE INTO sync_state (id, last_synced_height, birthday_height)
            VALUES (1, 0, 0);

            CREATE TABLE IF NOT EXISTS dao_calls (
                height INTEGER NOT NULL,
                tx_hash BLOB NOT NULL,
                kind INTEGER NOT NULL,
                bulla BLOB NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY (height, tx_hash, kind, bulla)
            );

            CREATE TABLE IF NOT EXISTS func_events (
                height INTEGER NOT NULL,
                tx_hash BLOB NOT NULL,
                func_code INTEGER NOT NULL,
                PRIMARY KEY (height, tx_hash, func_code)
            );

            CREATE TABLE IF NOT EXISTS token_mints (
                token_id TEXT PRIMARY KEY,
                mint_authority BLOB NOT NULL,
                token_blind BLOB NOT NULL,
                alias TEXT,
                is_frozen INTEGER NOT NULL DEFAULT 0,
                freeze_height INTEGER
            );

            CREATE TABLE IF NOT EXISTS dao_records (
                name TEXT PRIMARY KEY,
                params_toml TEXT NOT NULL,
                bulla TEXT,
                tx_hash TEXT
            );

            CREATE TABLE IF NOT EXISTS deploy_auths (
                contract_id TEXT PRIMARY KEY,
                secret_key BLOB NOT NULL,
                is_locked INTEGER NOT NULL DEFAULT 0,
                lock_height INTEGER
            );

            CREATE TABLE IF NOT EXISTS clue_keys (
                network INTEGER NOT NULL,
                payment_pubkey BLOB NOT NULL,
                key_version INTEGER NOT NULL,
                clue_public_key BLOB NOT NULL,
                ownership_proof BLOB NOT NULL,
                source TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (network, payment_pubkey)
            );

            CREATE TABLE IF NOT EXISTS payment_notices (
                coin BLOB PRIMARY KEY,
                notice_wrapped BLOB NOT NULL,
                received_at INTEGER NOT NULL,
                scanned_at_import INTEGER NOT NULL,
                confirmed INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sent_notices (
                tx_hash TEXT NOT NULL,
                output_index INTEGER NOT NULL,
                notice_wrapped BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (tx_hash, output_index)
            );

            CREATE TABLE IF NOT EXISTS dao_proposals (
                proposal_bulla TEXT PRIMARY KEY,
                dao_bulla TEXT NOT NULL,
                proposal_bytes BLOB NOT NULL,
                coin_attrs_bytes BLOB,
                mint_height INTEGER,
                tx_hash TEXT,
                exec_height INTEGER,
                exec_tx_hash TEXT
            );
        ",
        )?;
        let version = self.user_version()?;
        if version == 0 {
            self.conn
                .pragma_update(None, "user_version", SCHEMA_VERSION)?;
        } else if version != SCHEMA_VERSION {
            return Err(rusqlite::Error::ToSqlConversionFailure(
                format!("wallet database schema version {version} does not match {SCHEMA_VERSION}")
                    .into(),
            ));
        }
        Ok(())
    }

    /// Return all 32-byte commitment blobs for unspent owned notes.
    /// Unlike `list_unspent_full`, this does NOT require `leaf_position` to be set,
    /// which is important during sync when notes are discovered before tree positions
    /// are assigned.
    pub fn list_owned_commitments(&self) -> SqlResult<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT commitment FROM notes WHERE {} \
             AND commitment IS NOT NULL AND length(commitment) = 32",
            super::queries::SPENDABLE_OR_HELD
        ))?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        rows.collect()
    }

    /// `(tx_hash, output_index, block_height, commitment)` of every unspent note.
    pub fn list_unspent_note_locs(&self) -> SqlResult<Vec<NoteLoc>> {
        let mut stmt = self.conn.prepare(
            "SELECT tx_hash, output_index, block_height, commitment FROM notes \
             WHERE spent = 0 ORDER BY block_height",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, u32>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
            ))
        })?;
        rows.collect()
    }

    #[cfg(test)]
    pub fn set_spend_hook(
        &self,
        tx_hash: &str,
        output_index: u32,
        spend_hook: &[u8],
    ) -> SqlResult<usize> {
        self.conn.execute(
            "UPDATE notes SET spend_hook = ?1 \
             WHERE tx_hash = ?2 AND output_index = ?3 AND spent = 0",
            params![spend_hook, tx_hash, output_index],
        )
    }

    /// Refresh spend fields from a re-decrypted MoneyNote (plus on-chain coin).
    #[allow(clippy::too_many_arguments)]
    pub fn update_note_spend_fields(
        &self,
        tx_hash: &str,
        output_index: u32,
        value_raw: i64,
        token_id: &str,
        coin_blind: &[u8],
        value_blind: &[u8],
        token_blind: &[u8],
        spend_hook: &[u8],
        user_data: &[u8],
        commitment: &[u8],
        owner_secret: &[u8],
    ) -> SqlResult<usize> {
        let wrapped_owner = crate::secret_wrap::wrap_secret(owner_secret, &self.wrap_key);
        self.conn.execute(
            "UPDATE notes SET value_raw = ?1, token_id = ?2, coin_blind = ?3, \
             value_blind = ?4, token_blind = ?5, spend_hook = ?6, \
             user_data = ?7, commitment = ?8, owner_secret = ?9, leaf_position = NULL \
             WHERE tx_hash = ?10 AND output_index = ?11 AND spent = 0",
            params![
                value_raw,
                token_id,
                coin_blind,
                value_blind,
                token_blind,
                spend_hook,
                user_data,
                commitment,
                wrapped_owner,
                tx_hash,
                output_index,
            ],
        )
    }

    /// Record a compact DAO call seen during sync.
    pub fn insert_dao_call(
        &self,
        height: u32,
        tx_hash: &[u8],
        kind: u32,
        bulla: &[u8],
        payload: &[u8],
    ) -> SqlResult<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO dao_calls (height, tx_hash, kind, bulla, payload) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![height, tx_hash, kind, bulla, payload],
        )?;
        Ok(())
    }

    pub fn insert_func_event(&self, height: u32, tx_hash: &[u8], func_code: u32) -> SqlResult<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO func_events (height, tx_hash, func_code) VALUES (?1, ?2, ?3)",
            rusqlite::params![height, tx_hash, func_code],
        )?;
        Ok(())
    }

    /// Synced compact DAO calls (most recent first).
    pub fn list_dao_calls(&self, limit: u32) -> SqlResult<Vec<DaoCallRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT height, tx_hash, kind, bulla FROM dao_calls \
             ORDER BY height DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, u32>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        rows.collect()
    }

    /// Synced Money/DAO/deploy func markers (most recent first).
    pub fn list_func_events(&self, limit: u32) -> SqlResult<Vec<(u32, Vec<u8>, u32)>> {
        let mut stmt = self.conn.prepare(
            "SELECT height, tx_hash, func_code FROM func_events \
             ORDER BY height DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, u32>(2)?,
            ))
        })?;
        rows.collect()
    }

    pub fn insert_token_mint(
        &self,
        token_id: &str,
        mint_authority: &[u8],
        token_blind: &[u8],
        alias: Option<&str>,
    ) -> SqlResult<()> {
        let wrapped_auth = crate::secret_wrap::wrap_secret(mint_authority, &self.wrap_key);
        let wrapped_blind = crate::secret_wrap::wrap_secret(token_blind, &self.wrap_key);
        self.conn.execute(
            "INSERT INTO token_mints (token_id, mint_authority, token_blind, alias, is_frozen) \
             VALUES (?1, ?2, ?3, ?4, 0) \
             ON CONFLICT(token_id) DO UPDATE SET \
               mint_authority = excluded.mint_authority, \
               token_blind = excluded.token_blind, \
               alias = COALESCE(excluded.alias, token_mints.alias)",
            rusqlite::params![token_id, wrapped_auth, wrapped_blind, alias],
        )?;
        Ok(())
    }

    pub fn list_token_mints(&self) -> SqlResult<Vec<TokenMintRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT token_id, mint_authority, token_blind, alias, is_frozen, freeze_height \
             FROM token_mints ORDER BY alias IS NULL, alias, token_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, i64>(4)? != 0,
                row.get::<_, Option<u32>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (tid, auth_stored, blind_stored, alias, frozen, fh) = r?;
            let auth = crate::secret_wrap::unwrap_secret(&auth_stored, &self.wrap_key)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
            let blind = crate::secret_wrap::unwrap_secret(&blind_stored, &self.wrap_key)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
            out.push((tid, auth, blind, alias, frozen, fh));
        }
        Ok(out)
    }

    pub fn get_token_mint(&self, token_or_alias: &str) -> SqlResult<Option<TokenMintLookup>> {
        let mut stmt = self.conn.prepare(
            "SELECT token_id, mint_authority, token_blind, is_frozen FROM token_mints \
             WHERE token_id = ?1 OR alias = ?1 \
             ORDER BY is_frozen ASC, token_id ASC \
             LIMIT 1",
        )?;
        let mut rows = stmt.query_map([token_or_alias], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)? != 0,
            ))
        })?;
        match rows.next() {
            Some(Ok((tid, auth_stored, blind_stored, frozen))) => {
                let auth = crate::secret_wrap::unwrap_secret(&auth_stored, &self.wrap_key)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
                let blind = crate::secret_wrap::unwrap_secret(&blind_stored, &self.wrap_key)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
                Ok(Some((tid, auth, blind, frozen)))
            }
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    pub fn set_token_frozen(&self, token_id: &str, height: Option<u32>) -> SqlResult<()> {
        self.conn.execute(
            "UPDATE token_mints SET is_frozen = 1, freeze_height = ?2 WHERE token_id = ?1",
            rusqlite::params![token_id, height],
        )?;
        Ok(())
    }

    pub fn upsert_dao_record(
        &self,
        name: &str,
        params_toml: &str,
        bulla: Option<&str>,
        tx_hash: Option<&str>,
    ) -> SqlResult<()> {
        let wrapped_toml = crate::secret_wrap::wrap_secret_text(params_toml, &self.wrap_key);
        self.conn.execute(
            "INSERT INTO dao_records (name, params_toml, bulla, tx_hash) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
               params_toml = excluded.params_toml,
               bulla = COALESCE(excluded.bulla, dao_records.bulla),
               tx_hash = COALESCE(excluded.tx_hash, dao_records.tx_hash)",
            rusqlite::params![name, wrapped_toml, bulla, tx_hash],
        )?;
        Ok(())
    }

    pub fn list_dao_records(&self) -> SqlResult<Vec<DaoRecordRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, bulla, tx_hash FROM dao_records ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        rows.collect()
    }

    pub fn get_dao_toml(&self, name: &str) -> SqlResult<Option<zeroize::Zeroizing<String>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT params_toml FROM dao_records WHERE name = ?1")?;
        let mut rows = stmt.query_map([name], |row| row.get::<_, String>(0))?;
        match rows.next() {
            Some(Ok(stored)) => {
                let plain = crate::secret_wrap::unwrap_secret_text(&stored, &self.wrap_key)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
                Ok(Some(plain))
            }
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    pub fn insert_deploy_auth(&self, contract_id: &str, secret_key: &[u8]) -> SqlResult<()> {
        let wrapped = crate::secret_wrap::wrap_secret(secret_key, &self.wrap_key);
        self.conn.execute(
            "INSERT INTO deploy_auths (contract_id, secret_key, is_locked) \
             VALUES (?1, ?2, 0) \
             ON CONFLICT(contract_id) DO UPDATE SET \
               secret_key = excluded.secret_key",
            rusqlite::params![contract_id, wrapped],
        )?;
        Ok(())
    }

    pub fn list_deploy_auths(&self) -> SqlResult<Vec<(String, bool, Option<u32>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT contract_id, is_locked, lock_height FROM deploy_auths ORDER BY contract_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? != 0,
                row.get::<_, Option<u32>>(2)?,
            ))
        })?;
        rows.collect()
    }

    pub fn get_deploy_auth(&self, contract_id: &str) -> SqlResult<Option<(Secret, bool)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT secret_key, is_locked FROM deploy_auths WHERE contract_id = ?1")?;
        let mut rows = stmt.query_map([contract_id], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)? != 0))
        })?;
        match rows.next() {
            Some(Ok((stored, locked))) => {
                let plain = crate::secret_wrap::unwrap_secret(&stored, &self.wrap_key)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
                Ok(Some((plain, locked)))
            }
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    pub fn set_deploy_locked(&self, contract_id: &str, height: Option<u32>) -> SqlResult<()> {
        self.conn.execute(
            "UPDATE deploy_auths SET is_locked = 1, lock_height = ?2 WHERE contract_id = ?1",
            rusqlite::params![contract_id, height],
        )?;
        Ok(())
    }
}
