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

//! At-rest wrapping for wallet secrets stored in SQLite (S14).
//!
//! The whole database is SQLCipher-encrypted under `MOONSHINE_WALLET_PASS`.
//! Spend secrets (`addresses.secret_key`, `notes.owner_secret`,
//! `wallet_meta['derivation_seed']`, `token_mints`, `deploy_auths.secret_key`,
//! `dao_records.params_toml`) are additionally AEAD-wrapped with
//! `XChaCha20Poly1305`: `MSK2 || 24-byte random nonce || ciphertext+tag`, with
//! `MSK2` bound as AAD.
//!
//! The 32-byte wrap key lives in `wallet_meta['wrap_key']`, itself wrapped
//! under an Argon2id key derived from the passphrase and a per-wallet random
//! 16-byte salt (`wallet_meta['pass_salt']`). Every read fails closed: there
//! is no plaintext or legacy format.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{OsRng, RngCore};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Secret wrap format: `MSK2 || 24B XNonce || XChaCha20Poly1305(pt, aad="MSK2")`.
pub const MAGIC_V2: &[u8; 4] = b"MSK2";
const XNONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Prefix for wrapped UTF-8 text columns (e.g. `dao_records.params_toml`).
pub const TEXT_PREFIX_V2: &str = "MSK2:";

/// `wallet_meta` key for the passphrase-wrapped wrap key.
pub const META_WRAP_KEY: &str = "wrap_key";
/// `wallet_meta` key for the per-wallet random 16-byte KDF salt.
pub const META_PASS_SALT: &str = "pass_salt";
/// Byte length of the per-wallet random KDF salt.
pub const PASS_SALT_LEN: usize = 16;

/// Environment variable holding the wallet passphrase.
pub const PASSPHRASE_ENV: &str = "MOONSHINE_WALLET_PASS";

/// Wrap plaintext secret bytes for at-rest storage using `XChaCha20Poly1305` (`MSK2`).
pub fn wrap_secret(plaintext: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut nonce = [0u8; XNONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: MAGIC_V2,
            },
        )
        .expect("XChaCha20Poly1305 encrypt");

    let mut out = Vec::with_capacity(MAGIC_V2.len() + XNONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC_V2);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Unwrap an `MSK2`-wrapped secret. Fail-closed: rejects anything that is not
/// `MSK2`, truncated buffers, wrong keys, and tampered ciphertext or tags.
pub fn unwrap_secret(stored: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
    if stored.len() < MAGIC_V2.len() + XNONCE_LEN + TAG_LEN {
        return Err("Wrapped secret missing MSK2 header or truncated".into());
    }
    if &stored[..4] != MAGIC_V2 {
        return Err("Wrapped secret does not have the MSK2 header (corrupted)".into());
    }
    let nonce = &stored[4..4 + XNONCE_LEN];
    let ct = &stored[4 + XNONCE_LEN..];
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: MAGIC_V2,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "Wrapped secret AEAD authentication failed".into())
}

/// Wrap UTF-8 text (e.g. `dao_records.params_toml`) into an `MSK2:<hex>` string.
pub fn wrap_secret_text(plaintext: &str, key: &[u8; 32]) -> String {
    let wrapped = wrap_secret(plaintext.as_bytes(), key);
    format!("{TEXT_PREFIX_V2}{}", hex::encode(wrapped))
}

/// Unwrap an `MSK2:<hex>` text secret. Fail-closed: rejects plaintext or tampered rows.
pub fn unwrap_secret_text(stored: &str, key: &[u8; 32]) -> Result<Zeroizing<String>, String> {
    let hex_body = stored
        .strip_prefix(TEXT_PREFIX_V2)
        .ok_or_else(|| "Wrapped text secret missing MSK2: prefix".to_string())?;
    let bytes = hex::decode(hex_body).map_err(|e| format!("Wrapped text secret bad hex: {e}"))?;
    let plain = unwrap_secret(&bytes, key)?;
    String::from_utf8(plain.to_vec())
        .map(Zeroizing::new)
        .map_err(|e| format!("Wrapped text secret invalid UTF-8: {e}"))
}

/// Generate a fresh per-wallet random 16-byte KDF salt.
pub fn random_pass_salt() -> [u8; PASS_SALT_LEN] {
    let mut salt = [0u8; PASS_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// A fresh random 32-byte wrap key.
pub fn random_wrap_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    key
}

/// Argon2id (64 MiB, 3 passes, 1 lane) key from the passphrase and salt.
pub fn meta_key_from_passphrase(pass: &str, salt: &[u8; PASS_SALT_LEN]) -> Zeroizing<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("valid Argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(pass.as_bytes(), salt, &mut *key)
        .expect("Argon2id hash");
    key
}

/// The wallet passphrase from [`PASSPHRASE_ENV`]. It is never written to disk.
pub fn load_passphrase() -> Result<Zeroizing<String>, String> {
    match std::env::var(PASSPHRASE_ENV) {
        Ok(pass) if !pass.is_empty() => Ok(Zeroizing::new(pass)),
        _ => Err(format!(
            "No wallet passphrase. Set {PASSPHRASE_ENV} to unlock or create a wallet."
        )),
    }
}

/// Recover the wrap key stored in `wallet_meta` under the passphrase.
pub fn unwrap_meta_wrap_key(
    stored: &[u8],
    passphrase: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let salt: &[u8; PASS_SALT_LEN] = salt.try_into().map_err(|_| {
        format!(
            "wallet_meta pass_salt has invalid length {} (expected {PASS_SALT_LEN})",
            salt.len()
        )
    })?;
    let meta_key = meta_key_from_passphrase(passphrase, salt);
    let raw = unwrap_secret(stored, &meta_key)
        .map_err(|_| "wrong wallet passphrase (wrap key did not unwrap)".to_string())?;
    let key: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "wallet_meta wrap key has the wrong length".to_string())?;
    Ok(Zeroizing::new(key))
}

/// Persist the per-wallet salt and the `MSK2`-wrapped wrap key into `wallet_meta`.
pub fn store_wrap_key_in_meta(
    mut set_meta: impl FnMut(&str, &[u8]) -> Result<(), String>,
    wrap_key: &[u8; 32],
    passphrase: &str,
    salt: &[u8; PASS_SALT_LEN],
) -> Result<(), String> {
    let meta_key = meta_key_from_passphrase(passphrase, salt);
    let wrapped = wrap_secret(wrap_key, &meta_key);
    // The salt lands first: a crash before the wrap row leaves no wrap key,
    // so the next open creates a fresh one.
    set_meta(META_PASS_SALT, salt)?;
    set_meta(META_WRAP_KEY, &wrapped)
}

/// Create `dir` (and parents) and restrict `dir` to mode 0700 (owner only).
pub fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let perms = fs::Permissions::from_mode(0o700);
    fs::set_permissions(dir, perms).map_err(|e| e.to_string())?;
    Ok(())
}

/// Restrict an existing file to mode 0600 (owner read/write only).
pub fn set_file_mode_0600(path: &Path) -> Result<(), String> {
    if path.exists() {
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn parent_dir(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Removes `path` when dropped, unless [`SecretTempFile::persist`] disarmed it.
struct SecretTempFile {
    path: PathBuf,
    armed: bool,
}

impl SecretTempFile {
    fn create(dir: &Path, label: &str) -> Result<Self, String> {
        let mut rand = [0u8; 8];
        OsRng.fill_bytes(&mut rand);
        let path = dir.join(format!(".{label}.tmp-{}", hex::encode(rand)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        let file = match opts.open(&path) {
            Ok(file) => file,
            Err(e) => return Err(e.to_string()),
        };
        drop(file);
        if let Err(e) = set_file_mode_0600(&path) {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        Ok(Self { path, armed: true })
    }

    fn write_synced(&self, data: &[u8]) -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).truncate(true);
        let mut file = opts.open(&self.path).map_err(|e| e.to_string())?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn persist(mut self, dest: &Path) -> Result<(), String> {
        fs::rename(&self.path, dest).map_err(|e| e.to_string())?;
        self.armed = false;
        set_file_mode_0600(dest)
    }
}

impl Drop for SecretTempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Write bytes to a file with mode 0600, replacing any previous contents.
///
/// The bytes go to a temporary file in the same directory, that file is
/// fsynced, then it is renamed over `path`. A failure removes the temporary
/// file.
pub fn write_mode_0600_overwrite(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_0700(parent)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("path has no file name: {}", path.display()))?;
    let tmp = SecretTempFile::create(&parent_dir(path), &file_name.to_string_lossy())?;
    tmp.write_synced(data)?;
    tmp.persist(path)
}

/// Create the missing folders of a user-chosen path as mode 0700, leaving any
/// folder that already exists untouched. Unlike [`ensure_dir_0700`] this never
/// chmods an existing folder such as `~/Documents` or a root-owned `/tmp`.
fn create_missing_dirs_0700(dir: &Path) -> Result<(), String> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))
}

/// Create a new mode-0600 file at a user-chosen path. Refuses to replace an
/// existing path. Missing parent folders are created owner-only; existing ones
/// keep their permissions. A write or fsync failure removes the partial file.
pub fn write_mode_0600_create_new(path: &Path, data: &[u8]) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("output path is empty".into());
    }
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing file {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_missing_dirs_0700(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let mut created = false;
    let result = (|| -> Result<(), String> {
        let mut file = opts.open(path).map_err(|e| e.to_string())?;
        created = true;
        set_file_mode_0600(path)?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(path);
    }
    result
}

/// Fixed key for in-memory unit tests.
#[cfg(test)]
pub fn test_wrap_key() -> [u8; 32] {
    *blake3::hash(b"moonshine-test-wrap-key").as_bytes()
}

/// Fixed passphrase for in-memory SQLCipher unit tests.
#[cfg(test)]
pub fn test_passphrase() -> &'static str {
    "moonshine-test-sqlcipher-pass"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The passphrase key of existing wallets. Expected value from `openssl kdf`
    /// (ARGON2ID, 64 MiB, 3 passes, 1 lane).
    #[test]
    fn passphrase_key_matches_another_implementation() {
        let salt: [u8; PASS_SALT_LEN] = std::array::from_fn(|i| i as u8);
        assert_eq!(
            hex::encode(*meta_key_from_passphrase("correct horse", &salt)),
            "e3c889ca40ed01e6b6771fc8a5bf16e35ad60b41c9bd5d7e6d63adf51e50b0fd"
        );
    }

    #[test]
    fn wrap_v2_roundtrip() {
        let key = test_wrap_key();
        let pt = [0xABu8; 32];
        let wrapped = wrap_secret(&pt, &key);
        assert!(wrapped.starts_with(MAGIC_V2));
        assert_eq!(wrapped.len(), 4 + XNONCE_LEN + pt.len() + TAG_LEN);
        assert_ne!(&wrapped[4 + XNONCE_LEN..4 + XNONCE_LEN + 32], &pt);
        assert_eq!(unwrap_secret(&wrapped, &key).unwrap().as_slice(), &pt);
    }

    #[test]
    fn unwrap_fails_closed_on_plaintext() {
        let key = test_wrap_key();
        assert!(unwrap_secret(&[1u8, 2, 3, 4, 5, 6, 7, 8], &key).is_err());
        let mut not_msk2 = wrap_secret(&[7u8; 32], &key);
        not_msk2[..4].copy_from_slice(b"MSK1");
        assert!(unwrap_secret(&not_msk2, &key).is_err());
    }

    #[test]
    fn wrap_text_roundtrip_and_fail_closed() {
        let key = test_wrap_key();
        let toml = "name = \"DAO\"\nnotes_secret_key = \"secret\"";
        let wrapped = wrap_secret_text(toml, &key);
        assert!(wrapped.starts_with(TEXT_PREFIX_V2));
        assert!(!wrapped.contains("notes_secret_key"));
        assert_eq!(unwrap_secret_text(&wrapped, &key).unwrap().as_str(), toml);
        assert!(unwrap_secret_text(toml, &key).is_err());
    }

    #[test]
    fn meta_wrap_key_roundtrips_and_rejects_wrong_passphrase() {
        let wrap_key = [0x5Au8; 32];
        let salt = random_pass_salt();
        let mut meta = std::collections::HashMap::new();
        store_wrap_key_in_meta(
            |k, v| {
                meta.insert(k.to_string(), v.to_vec());
                Ok(())
            },
            &wrap_key,
            "correct horse",
            &salt,
        )
        .unwrap();
        let stored = &meta[META_WRAP_KEY];
        let stored_salt = &meta[META_PASS_SALT];
        assert_eq!(
            *unwrap_meta_wrap_key(stored, "correct horse", stored_salt).unwrap(),
            wrap_key
        );
        assert!(unwrap_meta_wrap_key(stored, "wrong", stored_salt).is_err());
        assert!(unwrap_meta_wrap_key(stored, "correct horse", &stored_salt[..8]).is_err());
        // A different salt gives a different key.
        let other = random_pass_salt();
        assert_ne!(
            *meta_key_from_passphrase("correct horse", &salt),
            *meta_key_from_passphrase("correct horse", &other)
        );
    }

    #[test]
    fn overwrite_0600_replaces_and_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("moonshine-last-tx-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("last-tx.hex");
        write_mode_0600_overwrite(&path, b"aaa").unwrap();
        // Pre-existing permissive mode must be tightened back to 0600.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_mode_0600_overwrite(&path, b"bbb").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"bbb");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|ent| ent.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "successful replace must not leave a temp file"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_0600_removes_temp_when_rename_fails() {
        let dir = std::env::temp_dir().join(format!(
            "moonshine-atomic-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let blocked = dir.join("not-a-file");
        fs::create_dir(&blocked).unwrap();
        let err = write_mode_0600_overwrite(&blocked, b"secret").unwrap_err();
        assert!(!err.is_empty());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|ent| ent.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed replace must not leave a temp file"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_new_0600_refuses_existing_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "moonshine-create-new-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("detection-key.hex");
        write_mode_0600_create_new(&path, b"aabbcc").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"aabbcc");
        assert!(write_mode_0600_create_new(&path, b"ffff").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"aabbcc");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_new_0600_keeps_existing_folder_mode_and_locks_new_ones() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "moonshine-export-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        // An export into an existing folder (e.g. ~/Documents) must not chmod it.
        write_mode_0600_create_new(&dir.join("dk.hex"), b"aa").unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        // Folders the export creates are owner-only.
        let nested = dir.join("new").join("deeper");
        write_mode_0600_create_new(&nested.join("dk.hex"), b"bb").unwrap();
        for created in [dir.join("new"), nested] {
            let mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", created.display());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_tag_and_wrong_key_rejected() {
        let key = test_wrap_key();
        let mut wrapped = wrap_secret(&[9u8; 32], &key);
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0xFF;
        assert!(unwrap_secret(&wrapped, &key).is_err());

        let valid = wrap_secret(&[9u8; 32], &key);
        let mut wrong_key = key;
        wrong_key[0] ^= 0x01;
        assert!(unwrap_secret(&valid, &wrong_key).is_err());
    }
}
