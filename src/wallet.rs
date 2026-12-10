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

//! Moonshine wallet implementation.
//!
//! Manages key derivation, address generation, and local state
//! backed by the SQLite database. Uses the same DarkFi 22-word mnemonic
//! format as the Android/iOS wallet apps, ensuring full wallet compatibility.

use crate::db::WalletDb;
use crate::mnemonic::{self, DarkfiMnemonic};
use darkfi_sdk::crypto::SecretKey;
use darkfi_sdk::crypto::keypair::{Address, Network, StandardAddress};
use darkfi_sdk::crypto::pasta_prelude::PrimeField;
use std::error::Error;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Domain separation for `RegisterCluePublicKey` ownership proofs.
/// The signed message binds the network byte and `key_version`.
const CLUE_PK_OWNERSHIP_DOMAIN: &[u8] = b"DarkFi-UnifOMR-CluePK";

/// Sign `RegisterCluePublicKey` with the payment [`SecretKey`] (Schnorr + darkfi-serial).
///
/// Message: `domain || network || key_version (u64 LE) || payment_pubkey || clue_public_key`.
pub fn sign_clue_pk_ownership(
    payment_sk: &SecretKey,
    network: u8,
    key_version: u64,
    payment_pubkey: &[u8; 32],
    clue_public_key: &[u8],
) -> Vec<u8> {
    use darkfi_sdk::crypto::schnorr::SchnorrSecret;
    use darkfi_serial::serialize;
    let mut msg = Vec::with_capacity(
        CLUE_PK_OWNERSHIP_DOMAIN.len() + 9 + payment_pubkey.len() + clue_public_key.len(),
    );
    msg.extend_from_slice(CLUE_PK_OWNERSHIP_DOMAIN);
    msg.push(network);
    msg.extend_from_slice(&key_version.to_le_bytes());
    msg.extend_from_slice(payment_pubkey);
    msg.extend_from_slice(clue_public_key);
    let sig = payment_sk.sign(&msg);
    serialize(&sig)
}

const DIRECTORY_ATTEST_PIN_PREFIX: &str = "directory_attest_pin:";

fn directory_attest_pin_key(server_url: &str) -> String {
    let url = server_url.trim().trim_end_matches('/');
    format!("{DIRECTORY_ATTEST_PIN_PREFIX}{url}")
}

/// Pin `pubkey` for `server_url` on first use. A later different key is refused.
pub fn check_directory_attest_pin(
    db: &WalletDb,
    server_url: &str,
    pubkey: &[u8],
) -> Result<(), String> {
    let key = directory_attest_pin_key(server_url);
    let pinned = db
        .get_meta(&key)
        .map_err(|e| format!("read directory attestation pin: {e}"))?;
    if pubkey.len() != 32 {
        if pinned.is_some() {
            return Err(format!(
                "Directory attestation key for {server_url} changed: this server omitted the 32-byte key. \
                 Refusing to continue. If you intentionally reset that lightwalletd, run: \
                 moonshine --server {server_url} reset-attest-pin"
            ));
        }
        return Ok(());
    }
    match pinned {
        None => {
            db.set_meta(&key, pubkey)
                .map_err(|e| format!("store directory attestation pin: {e}"))?;
            Ok(())
        }
        Some(stored) if stored.as_slice() == pubkey => Ok(()),
        Some(stored) => Err(format!(
            "Directory attestation key for {server_url} changed (pinned {}, server now {}). \
             This is not the server this wallet pinned, or its cache was reset. \
             Refusing to continue. To accept the new key, run: \
             moonshine --server {server_url} reset-attest-pin",
            hex::encode(stored),
            hex::encode(pubkey)
        )),
    }
}

pub fn reset_directory_attest_pin(db: &WalletDb, server_url: &str) -> Result<(), String> {
    let key = directory_attest_pin_key(server_url);
    db.delete_meta(&key)
        .map_err(|e| format!("clear directory attestation pin: {e}"))
}

/// Clue-key version on every registration.
///
/// The clue key is derived from the wallet secret and does not rotate, so
/// this stays 1. A timestamp would distinguish real directory rows from decoys
/// (lightwalletd `decoy_key_version = 1`).
pub const CLUE_KEY_VERSION: u64 = 1;

/// Session-scoped clue-registration ids. Oldest insert is dropped at `cap`.
/// Updating an already-present id does not refresh FIFO position.
const MAX_CLUE_REG_CACHE: usize = 10_000;

struct BoundedIdSet {
    set: std::collections::HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
    cap: usize,
}

impl BoundedIdSet {
    fn with_capacity(cap: usize) -> Self {
        Self {
            set: std::collections::HashSet::new(),
            order: std::collections::VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn new() -> Self {
        Self::with_capacity(MAX_CLUE_REG_CACHE)
    }

    fn contains(&self, id: &[u8; 32]) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: [u8; 32]) {
        if self.set.len() >= self.cap
            && !self.set.contains(&id)
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        if self.set.insert(id) {
            self.order.push_back(id);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.set.len()
    }
}

static CLUE_PK_REGISTERED: std::sync::OnceLock<std::sync::Mutex<BoundedIdSet>> =
    std::sync::OnceLock::new();

fn clue_reg_cache() -> &'static std::sync::Mutex<BoundedIdSet> {
    CLUE_PK_REGISTERED.get_or_init(|| std::sync::Mutex::new(BoundedIdSet::new()))
}

fn normalize_server_url(server_url: &str) -> &str {
    server_url.trim().trim_end_matches('/')
}

fn clue_registration_id(
    server_url: &str,
    network: u8,
    pay_pk: &[u8; 32],
    clue_pk: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("moonshine clue-reg v2");
    let url = normalize_server_url(server_url);
    h.update(&(url.len() as u64).to_le_bytes());
    h.update(url.as_bytes());
    h.update(&[network]);
    h.update(pay_pk);
    h.update(clue_pk);
    *h.finalize().as_bytes()
}

pub fn clue_already_registered(
    server_url: &str,
    network: u8,
    pay_pk: &[u8; 32],
    clue_pk: &[u8],
) -> bool {
    let id = clue_registration_id(server_url, network, pay_pk, clue_pk);
    clue_reg_cache()
        .lock()
        .map(|s| s.contains(&id))
        .unwrap_or(false)
}

pub fn mark_clue_registered(server_url: &str, network: u8, pay_pk: &[u8; 32], clue_pk: &[u8]) {
    let id = clue_registration_id(server_url, network, pay_pk, clue_pk);
    if let Ok(mut s) = clue_reg_cache().lock() {
        s.insert(id);
    }
}

/// Wallet-DB meta key for a durable UnifOMR registration mark (survives CLI restarts).
fn clue_reg_meta_key(server_url: &str, network: u8, pay_pk: &[u8; 32], clue_pk: &[u8]) -> String {
    let id = clue_registration_id(server_url, network, pay_pk, clue_pk);
    format!("clue_reg_v2:{}", hex::encode(id))
}

/// Session cache **or** durable wallet meta — each `moonshine` CLI process is fresh,
/// so UnifOMR stress loops must not re-hit `RegisterCluePublicKey` every invocation.
pub fn clue_already_registered_db(
    db: &crate::db::WalletDb,
    server_url: &str,
    network: u8,
    pay_pk: &[u8; 32],
    clue_pk: &[u8],
) -> bool {
    if clue_already_registered(server_url, network, pay_pk, clue_pk) {
        return true;
    }
    let key = clue_reg_meta_key(server_url, network, pay_pk, clue_pk);
    match db.get_meta(&key) {
        Ok(Some(_)) => {
            mark_clue_registered(server_url, network, pay_pk, clue_pk);
            true
        }
        _ => false,
    }
}

pub fn mark_clue_registered_db(
    db: &crate::db::WalletDb,
    server_url: &str,
    network: u8,
    pay_pk: &[u8; 32],
    clue_pk: &[u8],
) {
    mark_clue_registered(server_url, network, pay_pk, clue_pk);
    let key = clue_reg_meta_key(server_url, network, pay_pk, clue_pk);
    let _ = db.set_meta(&key, &[1u8]);
}

/// Birthday for a freshly created wallet: the greatest multiple of 1000
/// strictly below the lightwalletd tip. `0` only when the tip is below 1000.
pub fn checkpoint_birthday(tip: u64) -> u64 {
    if tip == 0 {
        return 0;
    }
    let behind = tip - 1;
    behind - (behind % 1000)
}

/// The main wallet handle.
pub struct Wallet {
    pub name: String,
    pub db: WalletDb,
}

impl Wallet {
    /// Checks that need no network: run before dialling lightwalletd (and
    /// bootstrapping Tor) so a typo or an existing wallet fails fast.
    pub fn precheck_create(name: &str) -> Result<(), Box<dyn Error>> {
        Self::validate_wallet_name(name)?;
        // Refuse before opening the DB so a failed TTY check cannot leave an
        // unrecoverable wallet whose seed was never displayed.
        if !std::io::stderr().is_terminal()
            && std::env::var("MOONSHINE_ALLOW_NON_TTY_CREATE").is_err()
        {
            return Err("Refusing to print mnemonic: stderr is not a TTY. \
                 Run `moonshine wallet create` in an interactive terminal to back up the seed."
                .into());
        }
        let db_path = Self::db_path(name);
        if Path::new(&db_path).exists() {
            return Err(format!("Wallet '{}' already exists at {}", name, db_path).into());
        }
        Ok(())
    }

    /// Create a new wallet with a fresh DarkFi 22-word mnemonic.
    ///
    /// The mnemonic format is identical to the Android/iOS apps:
    /// - 22 words from the standard 2048-word English wordlist
    /// - Electrum-style BigUint encoding
    /// - HMAC-SHA512 prefix validation
    /// - 232 bits of entropy
    ///
    /// The resulting mnemonic can be imported into any DarkFi wallet
    /// (Android, iOS, Moonshine) and will produce the same secret key.
    ///
    /// Sync starts at `birthday`. If any step fails, the partly written wallet
    /// files are removed so the name can be retried.
    pub fn create(name: &str, network: &str, birthday: u32) -> Result<Self, Box<dyn Error>> {
        Self::precheck_create(name)?;
        Self::remove_on_error(name, Self::create_inner(name, network, birthday))
    }

    fn create_inner(name: &str, network: &str, birthday: u32) -> Result<Self, Box<dyn Error>> {
        let db_path = Self::db_path(name);

        // Ensure wallet directory exists with owner-only permissions (0700).
        if let Some(parent) = Path::new(&db_path).parent() {
            crate::secret_wrap::ensure_dir_0700(parent)?;
        }

        let db = WalletDb::open(&db_path)?;

        // Generate a new DarkFi 22-word mnemonic
        let mnemonic_engine = DarkfiMnemonic::default();
        let mut phrase = mnemonic_engine
            .make_seed(None, None)
            .map_err(|e| format!("Failed to generate mnemonic: {e}"))?;

        let mut words: Vec<String> = phrase.split_whitespace().map(|s| s.to_string()).collect();

        // Derive the secret key (same derivation as Android/iOS)
        let secret_key = mnemonic::secret_key_from_mnemonic(&words)
            .map_err(|e| format!("Key derivation failed: {e}"))?;

        let mut secret_bytes = secret_key.inner().to_repr();

        // Store seed hash for OMR key derivation (never store the seed/mnemonic)
        let seed_hash = blake3::hash(&secret_bytes);
        db.set_meta("seed_hash", seed_hash.as_bytes())?;
        // HD derivation seed for index >= 1 (same as mobile UniFFI) — wrapped at rest.
        let mut derivation_seed = mnemonic::derivation_seed_from_mnemonic(&words);
        db.set_wrapped_meta("derivation_seed", &derivation_seed)?;
        db.set_meta("wallet_version", &[0x02])?;
        db.set_meta("mnemonic_word_count", &[words.len() as u8])?;
        db.set_meta("network", network.as_bytes())?;
        // last_synced_height stays 0 so the first sync installs a checkpoint <= birthday.
        db.set_birthday_height(birthday)?;

        // Derive address from public key (DarkFi Address for configured network)
        let public_key = darkfi_sdk::crypto::PublicKey::from_secret(secret_key);
        let addr = Address::Standard(StandardAddress::from_public(
            Self::sdk_network(network),
            public_key,
        ));
        let public_hex = addr.to_string();

        db.insert_address(&public_hex, &secret_bytes)?;
        db.set_default_address(&public_hex)?;

        eprintln!();
        eprintln!("╔════════════════════════════════════════════════╗");
        eprintln!("║         BACKUP YOUR MNEMONIC SEED              ║");
        eprintln!("╠════════════════════════════════════════════════╣");
        for (i, word) in words.iter().enumerate() {
            eprintln!("║  {:2}. {:<42} ║", i + 1, word);
        }
        eprintln!("╠════════════════════════════════════════════════╣");
        eprintln!("║  WARNING: Write these words down and store     ║");
        eprintln!("║  them securely offline. Anyone with this       ║");
        eprintln!("║  mnemonic can spend your funds. It works in    ║");
        eprintln!("║  ALL DarkFi wallets and CANNOT be recovered.   ║");
        eprintln!("╚════════════════════════════════════════════════╝");
        eprintln!();

        phrase.zeroize();
        for w in &mut words {
            w.zeroize();
        }
        secret_bytes.zeroize();
        derivation_seed.zeroize();

        println!("Wallet '{}' created successfully.", name);
        println!("Default address: {}", public_hex);

        Ok(Self {
            name: name.to_string(),
            db,
        })
    }

    /// Import a wallet from an existing DarkFi mnemonic phrase.
    ///
    /// Accepts the same 22-word mnemonic used by Android/iOS DarkFi wallets.
    /// `birthday` (default genesis) is where sync starts. If any step fails,
    /// the partly written wallet files are removed.
    pub fn import(
        name: &str,
        mnemonic_words: &[String],
        network: &str,
        birthday: Option<u32>,
    ) -> Result<Self, Box<dyn Error>> {
        Self::validate_wallet_name(name)?;
        if Path::new(&Self::db_path(name)).exists() {
            return Err(format!(
                "Wallet '{}' already exists at {}",
                name,
                Self::db_path(name)
            )
            .into());
        }
        Self::remove_on_error(
            name,
            Self::import_inner(name, mnemonic_words, network, birthday),
        )
    }

    fn import_inner(
        name: &str,
        mnemonic_words: &[String],
        network: &str,
        birthday: Option<u32>,
    ) -> Result<Self, Box<dyn Error>> {
        let db_path = Self::db_path(name);

        if let Some(parent) = Path::new(&db_path).parent() {
            crate::secret_wrap::ensure_dir_0700(parent)?;
        }

        // Validate the mnemonic
        let engine = DarkfiMnemonic::default();
        let mut phrase = mnemonic_words.join(" ");
        let valid = engine.validate(&phrase);
        phrase.zeroize();
        if !valid {
            return Err("Invalid DarkFi mnemonic phrase. Check your words and try again.".into());
        }

        // Derive the same secret key as the mobile wallet
        let secret_key = mnemonic::secret_key_from_mnemonic(mnemonic_words)
            .map_err(|e| format!("Key derivation failed: {e}"))?;

        let mut secret_bytes = secret_key.inner().to_repr();

        let db = WalletDb::open(&db_path)?;

        // Store seed hash (same as create) + HD derivation seed for sub-addresses
        let seed_hash = blake3::hash(&secret_bytes);
        db.set_meta("seed_hash", seed_hash.as_bytes())?;
        let mut derivation_seed = mnemonic::derivation_seed_from_mnemonic(mnemonic_words);
        db.set_wrapped_meta("derivation_seed", &derivation_seed)?;
        db.set_meta("wallet_version", &[0x02])?;
        db.set_meta("network", network.as_bytes())?;
        if let Some(height) = birthday {
            // last_synced_height stays 0 so the first sync installs a checkpoint <= birthday.
            db.set_birthday_height(height)?;
        }

        let public_key = darkfi_sdk::crypto::PublicKey::from_secret(secret_key);
        let addr = Address::Standard(StandardAddress::from_public(
            Self::sdk_network(network),
            public_key,
        ));
        let public_hex = addr.to_string();
        db.insert_address(&public_hex, &secret_bytes)?;
        db.set_default_address(&public_hex)?;

        secret_bytes.zeroize();
        derivation_seed.zeroize();

        println!("Wallet '{}' imported successfully.", name);
        println!("Default address: {}", public_hex);

        Ok(Self {
            name: name.to_string(),
            db,
        })
    }

    /// Pass `result` through; on error, delete the files a failed create or
    /// import wrote for `name` (only called after checking it did not exist).
    fn remove_on_error(
        name: &str,
        result: Result<Self, Box<dyn Error>>,
    ) -> Result<Self, Box<dyn Error>> {
        if result.is_err() {
            let db_path = Self::db_path(name);
            for path in [
                db_path.clone(),
                format!("{db_path}-wal"),
                format!("{db_path}-shm"),
            ] {
                let _ = std::fs::remove_file(path);
            }
        }
        result
    }

    /// Open an existing wallet.
    pub fn open(name: &str) -> Result<Self, Box<dyn Error>> {
        Self::validate_wallet_name(name)?;
        let db_path = Self::db_path(name);
        if !Path::new(&db_path).exists() {
            return Err(format!("Wallet '{}' not found at {}", name, db_path).into());
        }

        let db = WalletDb::open(&db_path)?;
        Ok(Self {
            name: name.to_string(),
            db,
        })
    }

    /// Validate a config network name (`mainnet`, `testnet`, `localnet`).
    pub fn validate_network_name(network: &str) -> Result<String, Box<dyn Error>> {
        let norm = network.trim().to_ascii_lowercase();
        match norm.as_str() {
            "mainnet" | "testnet" | "localnet" => Ok(norm),
            _ => Err(format!(
                "Invalid network '{network}' (expected: mainnet, testnet, or localnet)"
            )
            .into()),
        }
    }

    /// Verify that an opened wallet's stored network matches the active config network.
    pub fn ensure_network_matches(&self, config_network: &str) -> Result<(), Box<dyn Error>> {
        let cfg = Self::validate_network_name(config_network)?;
        if let Some(bytes) = self.db.get_meta("network")? {
            let stored_raw = String::from_utf8_lossy(&bytes).trim().to_ascii_lowercase();
            if !stored_raw.is_empty() && stored_raw != cfg {
                return Err(format!(
                    "Wallet '{}' was created for network '{}', but config network is '{}'. \
                     Refusing to mix networks or derive mismatched addresses.",
                    self.name, stored_raw, cfg
                )
                .into());
            }
        }
        Ok(())
    }

    /// Max wallet pubkeys registered for UnifOMR clue PK (sub-address cap).
    pub const MAX_OMR_DETECT_PUBKEYS: usize = 16;

    /// Map config network string to SDK `Network`.
    ///
    /// Matches `drk` (`bin/drk` cli_util): **localnet uses Mainnet address
    /// prefixes** (`D…`), testnet uses Testnet (`f…`). OMR network byte is
    /// separate — see [`Self::network_byte`].
    pub fn sdk_network(network: &str) -> Network {
        if network.eq_ignore_ascii_case("mainnet") || network.eq_ignore_ascii_case("localnet") {
            Network::Mainnet
        } else {
            Network::Testnet
        }
    }

    /// Network stored at wallet create/import (defaults to testnet).
    pub fn stored_network(&self) -> Network {
        match self.db.get_meta("network") {
            Ok(Some(bytes)) => Self::sdk_network(&String::from_utf8_lossy(&bytes)),
            _ => Network::Testnet,
        }
    }

    /// Map config network string to OMR network byte (mainnet=0x00, else 0x01).
    pub fn network_byte(network: &str) -> u8 {
        if network.eq_ignore_ascii_case("mainnet") {
            0x00
        } else {
            0x01
        }
    }

    /// Build paper UnifOMR detection key (BFV Enc of RLWE sk_clue coeffs).
    pub fn derive_unifomr_detection_key(&self, network: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        let secret = self.wallet_secret_bytes()?;
        let net = Self::network_byte(network);
        let client = darkfi_lightwalletd::unifomr::UnifOmrClient::from_wallet(&secret, net)?;
        Ok(client.build_detection_key(net)?)
    }

    /// UnifOMR clue public key for one payment address.
    ///
    /// Every address gets its own RLWE public key under the wallet's single
    /// clue secret (same as the Nighthawk apps), so the clue directory cannot
    /// link a wallet's sub-addresses, while one detection key still covers all.
    pub fn clue_public_key_for(
        &self,
        network: &str,
        payment_pubkey: &[u8; 32],
    ) -> Result<darkfi_lightwalletd::unifomr::RlwePublicKey, Box<dyn Error>> {
        let secret = zeroize::Zeroizing::new(self.wallet_secret_bytes()?);
        let net = Self::network_byte(network);
        let (_sk, pk) =
            darkfi_lightwalletd::unifomr::clue_keypair_for_address(&*secret, net, payment_pubkey)?;
        Ok(pk)
    }

    /// Serialized [`Self::clue_public_key_for`], as `RegisterCluePublicKey` sends it.
    pub fn unifomr_clue_public_key(
        &self,
        network: &str,
        payment_pubkey: &[u8; 32],
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let pk = self.clue_public_key_for(network, payment_pubkey)?;
        Ok(darkfi_lightwalletd::unifomr::serialize_public_key(&pk))
    }

    /// Clue key for this wallet's own change and fee outputs (default address).
    pub fn own_clue_public_key(
        &self,
        network: &str,
    ) -> Result<darkfi_lightwalletd::unifomr::RlwePublicKey, Box<dyn Error>> {
        self.clue_public_key_for(network, &self.default_pubkey_bytes()?)
    }

    /// Collect recipient pubkeys for OMR: default first, then others, capped at 16.
    pub fn recipient_pubkeys_for_omr(&self) -> Result<Vec<[u8; 32]>, Box<dyn Error>> {
        use darkfi_sdk::crypto::{PublicKey, SecretKey};

        let rows = self.db.get_all_address_keys()?;
        if rows.is_empty() {
            return Err("No wallet addresses found".into());
        }

        let mut default_pk: Option<[u8; 32]> = None;
        let mut others: Vec<[u8; 32]> = Vec::new();

        for (_addr_str, secret_bytes, is_default) in rows {
            if secret_bytes.len() < 32 {
                continue;
            }
            let mut sk_arr = [0u8; 32];
            sk_arr.copy_from_slice(&secret_bytes[..32]);
            let Ok(sk) = SecretKey::from_bytes(sk_arr) else {
                continue;
            };
            let pk = PublicKey::from_secret(sk).to_bytes();
            if is_default {
                default_pk = Some(pk);
            } else if !others.iter().any(|e| e == &pk) {
                others.push(pk);
            }
        }

        let mut out = Vec::new();
        if let Some(pk) = default_pk {
            out.push(pk);
        }
        for pk in others {
            if !out.iter().any(|e| e == &pk) {
                out.push(pk);
            }
        }
        // Fallback: if no is_default row, use first derived pubkey.
        if out.is_empty() {
            out.push(self.default_pubkey_bytes()?);
        }
        if out.len() > Self::MAX_OMR_DETECT_PUBKEYS {
            tracing::warn!(
                "Wallet has {} addresses; OMR queries only the first {} (default-first)",
                out.len(),
                Self::MAX_OMR_DETECT_PUBKEYS
            );
            out.truncate(Self::MAX_OMR_DETECT_PUBKEYS);
        }
        Ok(out)
    }

    /// First wallet secret key bytes (32) used for UnifOMR KDF.
    pub fn wallet_secret_bytes(&self) -> Result<[u8; 32], Box<dyn Error>> {
        let secret_bytes = self
            .db
            .get_all_secrets()?
            .into_iter()
            .next()
            .ok_or("No wallet secrets found")?;
        if secret_bytes.len() < 32 {
            return Err("Wallet secret too short".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&secret_bytes[..32]);
        Ok(arr)
    }

    /// Default address public key bytes (32 bytes).
    pub fn default_pubkey_bytes(&self) -> Result<[u8; 32], Box<dyn Error>> {
        use darkfi_sdk::crypto::{PublicKey, SecretKey};

        let secret_bytes = self.wallet_secret_bytes()?;
        let sk = SecretKey::from_bytes(secret_bytes)
            .map_err(|e| -> Box<dyn Error> { format!("Invalid secret key: {e:?}").into() })?;
        Ok(PublicKey::from_secret(sk).to_bytes())
    }

    /// Return the 32-byte master secret (seed hash) for OMR clue derivation.
    ///
    /// This is the Blake3 hash of the wallet's secret key bytes. Hard-fails
    /// if `seed_hash` is missing (S6 — no zero-key fallback).
    #[cfg(test)]
    pub fn master_secret(&self) -> Result<[u8; 32], Box<dyn Error>> {
        let v = self
            .db
            .get_meta("seed_hash")?
            .ok_or("Wallet seed_hash missing — recreate or re-import wallet")?;
        if v.len() < 32 {
            return Err("Wallet seed_hash too short (need 32 bytes)".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&v[..32]);
        Ok(arr)
    }

    /// Generate a new address for this wallet.
    ///
    /// Sub-addresses (`index >= 1`) use the same HD path as Android/iOS UniFFI
    /// (`nighthawk-drk-v1` / `secret_key_from_seed_index`). Requires
    /// `derivation_seed` meta from create/import.
    pub fn generate_address(&self) -> Result<String, Box<dyn Error>> {
        let addrs = self.db.list_addresses()?;
        let index = addrs.len() as u32;
        if index == 0 {
            return Err("Wallet has no primary address — recreate or re-import".into());
        }

        let mut seed_bytes = self.db.get_wrapped_meta("derivation_seed")?.ok_or(
            "Wallet derivation_seed missing — re-import the mnemonic to enable \
                 mobile-compatible sub-addresses",
        )?;
        if seed_bytes.len() < 32 {
            seed_bytes.zeroize();
            return Err("Wallet derivation_seed too short".into());
        }
        let mut seed32 = [0u8; 32];
        seed32.copy_from_slice(&seed_bytes[..32]);
        seed_bytes.zeroize();

        let sk = mnemonic::secret_key_from_seed_index(&seed32, index)
            .map_err(|e| format!("HD address derivation failed: {e}"));
        seed32.zeroize();
        let sk = sk?;
        let mut secret_bytes = sk.inner().to_repr();
        let public_key = darkfi_sdk::crypto::PublicKey::from_secret(sk);
        let addr = Address::Standard(StandardAddress::from_public(
            self.stored_network(),
            public_key,
        ));
        let public_hex = addr.to_string();

        let res = self.db.insert_address(&public_hex, &secret_bytes);
        secret_bytes.zeroize();
        res?;
        println!("New address: {}", public_hex);
        Ok(public_hex)
    }

    /// Reject wallet names that could traverse directories or escape `wallets/`.
    /// Allowed: `^[A-Za-z0-9._-]+$`, excluding `.` and `..`.
    pub fn validate_wallet_name(name: &str) -> Result<(), String> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(format!(
                "Invalid wallet name '{name}': use only ASCII letters, digits, '.', '_', '-' (not '.' or '..')"
            ));
        }
        // `<x>.db.blocks` would open `<x>.db.blocks.db`, which is wallet `<x>`'s
        // block cache. Case-insensitive because macOS volumes usually are.
        let reserved = BLOCK_CACHE_SUFFIX.trim_end_matches(".db");
        if name.len() >= reserved.len()
            && name[name.len() - reserved.len()..].eq_ignore_ascii_case(reserved)
        {
            return Err(format!(
                "Invalid wallet name '{name}': names ending in '{reserved}' are reserved for block caches"
            ));
        }
        Ok(())
    }

    /// Sync block cache beside the wallet database.
    pub fn block_cache_path(name: &str) -> String {
        // `db_path` already ends in `.db`; only the part after it is appended.
        let db_path = Self::db_path(name);
        let stem = db_path.strip_suffix(".db").unwrap_or(&db_path);
        format!("{stem}{BLOCK_CACHE_SUFFIX}")
    }

    /// Get wallet database path.
    pub fn db_path(name: &str) -> String {
        Self::wallets_dir()
            .join(format!("{name}.db"))
            .to_string_lossy()
            .into_owned()
    }

    /// Folder holding every wallet database and its sidecar files.
    fn wallets_dir() -> PathBuf {
        crate::config::Config::data_dir().join("wallets")
    }

    /// Last failed/debug tx hex, scoped to this wallet (mode 0600).
    pub fn last_tx_path(name: &str) -> PathBuf {
        PathBuf::from(format!("{}.last-tx.hex", Self::db_path(name)))
    }

    /// Write serialized tx hex next to the wallet DB (not world-readable $TMPDIR).
    pub fn write_last_tx(name: &str, tx_data: &[u8]) -> PathBuf {
        let path = Self::last_tx_path(name);
        if let Err(e) =
            crate::secret_wrap::write_mode_0600_overwrite(&path, hex::encode(tx_data).as_bytes())
        {
            eprintln!(
                "Warning: failed to write last-tx hex to {}: {e}",
                path.display()
            );
        }
        path
    }

    /// Delete a wallet database.
    pub fn delete(name: &str) -> Result<(), Box<dyn Error>> {
        Self::validate_wallet_name(name)?;
        let db_path = Self::db_path(name);
        let mut removed = false;
        let extras = [
            db_path.clone(),
            format!("{db_path}-wal"),
            format!("{db_path}-shm"),
            Self::block_cache_path(name),
            format!("{}-wal", Self::block_cache_path(name)),
            format!("{}-shm", Self::block_cache_path(name)),
            Self::last_tx_path(name).to_string_lossy().into_owned(),
        ];
        for path in extras {
            if Path::new(&path).exists() {
                std::fs::remove_file(&path)?;
                removed = true;
            }
        }
        if removed {
            println!("Wallet '{}' deleted.", name);
        } else {
            println!("Wallet '{}' not found.", name);
        }
        Ok(())
    }

    /// List all wallet databases.
    pub fn list_wallets() -> Result<Vec<String>, Box<dyn Error>> {
        let files: Vec<String> = match std::fs::read_dir(Self::wallets_dir()) {
            Ok(entries) => entries
                .flatten()
                .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
                .collect(),
            Err(_) => Vec::new(),
        };
        Ok(wallet_names_from_files(files.iter().map(String::as_str)))
    }
}

/// Appended to a wallet's database path for its sync block cache.
const BLOCK_CACHE_SUFFIX: &str = ".db.blocks.db";

/// Wallet names from the files in the wallets folder: one per `<name>.db`,
/// skipping block caches (`<name>.db.blocks.db`), which also end in `.db`.
fn wallet_names_from_files<'a>(files: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut names: Vec<String> = files
        .filter(|file| !file.ends_with(BLOCK_CACHE_SUFFIX))
        .filter_map(|file| file.strip_suffix(".db"))
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_cache_sits_beside_wallet_db() {
        let db = Wallet::db_path("main");
        assert_eq!(Wallet::block_cache_path("main"), format!("{db}.blocks.db"));
        assert!(Wallet::block_cache_path("main").ends_with("/main.db.blocks.db"));
        assert_eq!(
            wallet_names_from_files(
                [Wallet::block_cache_path("main").rsplit('/').next().unwrap()].into_iter()
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn checkpoint_birthday_is_last_thousand_strictly_behind_tip() {
        assert_eq!(checkpoint_birthday(15_234), 15_000);
        assert_eq!(checkpoint_birthday(15_000), 14_000);
        assert_eq!(checkpoint_birthday(1_001), 1_000);
        assert_eq!(checkpoint_birthday(1_000), 0);
        assert_eq!(checkpoint_birthday(999), 0);
        assert_eq!(checkpoint_birthday(1), 0);
        assert_eq!(checkpoint_birthday(0), 0);
    }

    #[test]
    fn test_unifomr_detection_key_derivation() {
        let words: Vec<String> = vec![
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let sk = crate::mnemonic::secret_key_from_mnemonic(&words).unwrap();
        let secret_bytes = sk.inner().to_repr();

        let db = WalletDb::in_memory().unwrap();
        let seed_hash = blake3::hash(b"test-seed").as_bytes().to_vec();
        db.set_meta("seed_hash", &seed_hash).unwrap();
        db.insert_address("addr0", secret_bytes.as_ref()).unwrap();
        db.set_default_address("addr0").unwrap();

        let wallet = Wallet {
            name: "test".to_string(),
            db,
        };

        let dk = wallet.derive_unifomr_detection_key("testnet").unwrap();
        assert!(!dk.is_empty(), "UnifOMR detection key must be non-empty");
        let pay = wallet.default_pubkey_bytes().unwrap();
        let pk = wallet.unifomr_clue_public_key("testnet", &pay).unwrap();
        assert!(!pk.is_empty(), "UnifOMR clue public key must be non-empty");
        // Another address gets a different, unlinkable clue key.
        let other = wallet
            .unifomr_clue_public_key("testnet", &[7u8; 32])
            .unwrap();
        assert_ne!(pk, other);
    }

    #[test]
    fn test_multi_pubkey_omr_order() {
        use darkfi_sdk::crypto::PublicKey;

        let words: Vec<String> = vec![
            "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
            "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
            "acoustic", "acquire", "across", "act", "action", "actor",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let sk0 = crate::mnemonic::secret_key_from_mnemonic(&words).unwrap();
        let secret0 = sk0.inner().to_repr();

        let db = WalletDb::in_memory().unwrap();
        let seed_hash = blake3::hash(b"test-seed-multi").as_bytes().to_vec();
        db.set_meta("seed_hash", &seed_hash).unwrap();
        let derivation_seed = crate::mnemonic::derivation_seed_from_mnemonic(&words);
        db.set_wrapped_meta("derivation_seed", &derivation_seed)
            .unwrap();
        db.insert_address("addr0", secret0.as_ref()).unwrap();
        db.set_default_address("addr0").unwrap();

        let wallet = Wallet {
            name: "test-multi".to_string(),
            db,
        };
        let _addr1 = wallet.generate_address().unwrap();

        let pubkeys = wallet.recipient_pubkeys_for_omr().unwrap();
        assert!(
            pubkeys.len() >= 2,
            "expected default + generated address, got {}",
            pubkeys.len()
        );
        assert_eq!(
            pubkeys[0],
            PublicKey::from_secret(sk0).to_bytes(),
            "default pubkey must be first"
        );
    }

    #[test]
    fn test_network_byte_mapping() {
        assert_eq!(Wallet::network_byte("mainnet"), 0x00);
        assert_eq!(Wallet::network_byte("Mainnet"), 0x00);
        assert_eq!(Wallet::network_byte("testnet"), 0x01);
        assert_eq!(Wallet::network_byte("other"), 0x01);
    }

    #[test]
    fn test_master_secret_missing_fails() {
        let db = WalletDb::in_memory().unwrap();
        let wallet = Wallet {
            name: "nosseed".to_string(),
            db,
        };
        assert!(wallet.master_secret().is_err());
    }

    #[test]
    fn test_clue_registration_session_cache() {
        let pk = [0x11u8; 32];
        let clue = vec![0x22u8; 8];
        let url_a = "https://lwd-a.example/";
        let url_a_norm = "https://lwd-a.example";
        let url_b = "https://lwd-b.example";
        assert!(!clue_already_registered(url_a, 1, &pk, &clue));
        mark_clue_registered(url_a, 1, &pk, &clue);
        assert!(clue_already_registered(url_a_norm, 1, &pk, &clue));
        assert!(
            !clue_already_registered(url_b, 1, &pk, &clue),
            "different server_url must not collide"
        );
        assert!(
            !clue_already_registered(url_a, 0, &pk, &clue),
            "different network must not collide"
        );
    }

    #[test]
    fn test_clue_registration_persists_in_wallet_meta() {
        let db = WalletDb::in_memory().unwrap();
        let pk = [0x33u8; 32];
        let clue = vec![0x44u8; 8];
        let url = "https://lwd-meta.example";
        assert!(!clue_already_registered_db(&db, url, 1, &pk, &clue));
        mark_clue_registered_db(&db, url, 1, &pk, &clue);
        assert!(clue_already_registered_db(&db, url, 1, &pk, &clue));
        assert!(!clue_already_registered_db(
            &db,
            "https://lwd-other.example",
            1,
            &pk,
            &clue
        ));
        let key = clue_reg_meta_key(url, 1, &pk, &clue);
        assert!(db.get_meta(&key).unwrap().is_some());
    }

    #[test]
    fn wallet_list_skips_block_caches_and_sidecar_files() {
        let files = [
            "main.db",
            "main.db.blocks.db",
            "main.db.blocks.db-wal",
            "main.db-shm",
            "main.db.last-tx.hex",
            "alice.db",
            "notes.db.db",
            ".db",
        ];
        assert_eq!(
            wallet_names_from_files(files.into_iter()),
            vec!["alice", "main", "notes.db"]
        );
    }

    #[test]
    fn wallet_name_rejects_path_traversal() {
        assert!(Wallet::validate_wallet_name("main").is_ok());
        assert!(Wallet::validate_wallet_name("alice_wallet-1.0").is_ok());
        assert!(Wallet::validate_wallet_name("../evil").is_err());
        assert!(Wallet::validate_wallet_name("a/b").is_err());
        assert!(Wallet::validate_wallet_name("a\\b").is_err());
        assert!(Wallet::validate_wallet_name(".").is_err());
        assert!(Wallet::validate_wallet_name("..").is_err());
        assert!(Wallet::validate_wallet_name("").is_err());
        assert!(Wallet::validate_wallet_name("bad name").is_err());
        assert!(Wallet::validate_wallet_name("main.db.blocks").is_err());
        assert!(Wallet::validate_wallet_name("main.DB.Blocks").is_err());
        assert!(Wallet::validate_wallet_name("main.blocks").is_ok());
        assert!(Wallet::validate_wallet_name("main.db").is_ok());
        assert!(Wallet::open("../evil").is_err());
        assert!(Wallet::delete("../evil").is_err());
    }

    #[test]
    fn bounded_id_set_fifo_evicts_oldest_insert() {
        let mut cache = BoundedIdSet::with_capacity(2);
        let a = [0x01u8; 32];
        let b = [0x02u8; 32];
        let c = [0x03u8; 32];
        cache.insert(a);
        cache.insert(b);
        cache.insert(a); // update must not refresh FIFO position
        cache.insert(c);
        assert_eq!(cache.len(), 2);
        assert!(
            !cache.contains(&a),
            "oldest insert was a, even after update"
        );
        assert!(cache.contains(&b));
        assert!(cache.contains(&c));
    }

    #[test]
    fn test_generate_address_unique() {
        let db = WalletDb::in_memory().unwrap();
        let seed_hash = blake3::hash(b"test-seed").as_bytes().to_vec();
        db.set_meta("seed_hash", &seed_hash).unwrap();
        let derivation_seed = blake3::hash(b"test-derivation-seed");
        db.set_wrapped_meta("derivation_seed", derivation_seed.as_bytes())
            .unwrap();
        db.insert_address("addr0", &[0]).unwrap();

        let wallet = Wallet {
            name: "test".to_string(),
            db,
        };

        let addr1 = wallet.generate_address().unwrap();
        let addr2 = wallet.generate_address().unwrap();
        assert_ne!(addr1, addr2, "Addresses must be unique");
    }

    #[test]
    fn directory_attest_pin_is_tofu_per_server() {
        let db = WalletDb::in_memory().unwrap();
        let url = "https://lwd.example";
        let first = [1u8; 32];
        let second = [2u8; 32];
        check_directory_attest_pin(&db, url, &first).unwrap();
        check_directory_attest_pin(&db, url, &first).unwrap();
        let err = check_directory_attest_pin(&db, url, &second).unwrap_err();
        assert!(err.contains("changed"), "{err}");
        assert!(err.contains("reset-attest-pin"), "{err}");
        check_directory_attest_pin(&db, "https://other.example", &second).unwrap();
        reset_directory_attest_pin(&db, url).unwrap();
        check_directory_attest_pin(&db, url, &second).unwrap();
    }
}
