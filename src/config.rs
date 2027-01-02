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

use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

/// Configuration options for Moonshine CLI.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    /// Remote lightwalletd server gRPC endpoint.
    pub server_url: String,
    /// Blockchain network configuration (mainnet or testnet).
    pub network: String,
    /// Optional TLS certificate pin (SHA-256 hex of leaf cert DER).
    /// Required for non-localhost server_url. Computed with:
    ///   openssl x509 -in lightwalletd.crt -outform DER | openssl dgst -sha256
    #[serde(default)]
    pub tls_pin_sha256: Option<String>,
    /// Route remote lightwalletd traffic through the embedded Tor client
    /// (arti). Default ON — hides the wallet's IP from the server operator.
    /// Localhost endpoints always connect directly.
    #[serde(default = "default_use_tor")]
    pub use_tor: bool,
    /// Block explorer base URL (no trailing slash). Empty = network default.
    #[serde(default)]
    pub explorer_url: Option<String>,
    /// UnifOMR v4 (opt-in, default false). Built for busy chains: uploads ~31.1 MiB
    /// of session keys daily over Tor (quiet chains cost more total traffic than
    /// normal sync), returns up to 20 matches per window and halts visibly on
    /// overflow (recover with `moonshine sync --force-trial`), and uses a
    /// temporary 512-entry directory limit (exchange keys offline with
    /// `moonshine clue-key`). Default false uses padded trial decryption.
    /// DarkFi payments are not post-quantum.
    #[serde(default)]
    pub unifomr_v4: bool,
}

fn default_use_tor() -> bool {
    true
}

/// Public testnet lightwalletd (Cloudflare Tunnel in front of Mac Studio).
pub const DEFAULT_TESTNET_LWD: &str = "https://testnet.lightwalletd.com";
/// SHA-256 of the Cloudflare edge leaf certificate DER (current pin), followed
/// by the retired leaf pin as a backup, so a rollback to the previous
/// certificate still connects. Moonshine accepts 1 to 4 concatenated pins.
pub const DEFAULT_TESTNET_TLS_PIN: &str = "83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";

/// Retired single testnet pins. A saved config that still pins exactly one of
/// them for the default public testnet server is moved to the current default.
pub const RETIRED_TESTNET_TLS_PINS: [&str; 2] = [
    "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2",
    "d8163009e3bb0bac39adbbfeb227827a91a590b96ec33f72576278c492be628e",
];

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_TESTNET_LWD.to_string(),
            network: "testnet".to_string(),
            tls_pin_sha256: Some(DEFAULT_TESTNET_TLS_PIN.to_string()),
            use_tor: default_use_tor(),
            explorer_url: None,
            unifomr_v4: false,
        }
    }
}

impl Config {
    /// Moonshine's data folder, `~/.config/moonshine`: config, wallets and Tor state.
    pub fn data_dir() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        Path::new(&home).join(".config").join("moonshine")
    }

    /// Get the path of the config file.
    pub fn config_path() -> PathBuf {
        Self::data_dir().join("config.toml")
    }

    /// Move a saved single retired testnet pin to the current default pin list.
    /// Only the default public testnet server is touched; a custom server keeps its pin.
    /// Returns true when the pin was changed.
    pub fn migrate_retired_testnet_pin(&mut self) -> bool {
        let Some(pin) = self.tls_pin_sha256.as_deref() else {
            return false;
        };
        let pin = pin.trim();
        if !RETIRED_TESTNET_TLS_PINS
            .iter()
            .any(|retired| pin.eq_ignore_ascii_case(retired))
        {
            return false;
        }
        let url = self
            .server_url
            .trim()
            .trim_end_matches('/')
            .trim_end_matches(":443");
        if !url.eq_ignore_ascii_case(DEFAULT_TESTNET_LWD) {
            return false;
        }
        self.tls_pin_sha256 = Some(DEFAULT_TESTNET_TLS_PIN.to_string());
        true
    }

    /// Load the configuration file, creating a default one if it doesn't exist.
    ///
    /// Fails when the file exists but cannot be read or parsed. The defaults would
    /// send the wallet's requests to another server than the one the user chose.
    pub fn load() -> Result<Self, Box<dyn Error>> {
        if !Self::config_path().exists() {
            let default_config = Self::default();
            if let Err(e) = default_config.save() {
                eprintln!("Warning: Failed to save default config: {}", e);
            }
            return Ok(default_config);
        }
        Self::load_for_update()
    }

    /// The saved configuration, for a command that changes and saves it.
    ///
    /// Reads the file itself rather than taking the run's merged settings, so a
    /// one-off `--server` override is not written back. Fails when the file
    /// exists but cannot be read or parsed.
    pub fn load_for_update() -> Result<Self, Box<dyn Error>> {
        Self::load_from(&Self::config_path())
    }

    fn load_from(path: &Path) -> Result<Self, Box<dyn Error>> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let mut config = Self::read_existing(path).map_err(|e| -> Box<dyn Error> {
            format!("{e}. Fix or remove {}.", path.display()).into()
        })?;
        if config.migrate_retired_testnet_pin() {
            // Save the migrated pin; if the file cannot be written, still use it for this run.
            if let Err(e) = config.save_to(path) {
                eprintln!("Warning: could not save the migrated tls_pin_sha256: {e}");
            }
        }
        Ok(config)
    }

    /// Parse an existing config file.
    fn read_existing(path: &Path) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read config file: {e}"))?;
        Self::parse(&content)
    }

    fn parse(content: &str) -> Result<Self, String> {
        toml::from_str::<Config>(content).map_err(|e| format!("Failed to parse config file: {e}"))
    }

    /// Explorer origin used for printed tx links.
    pub fn explorer_base_url(&self) -> &str {
        if let Some(url) = self.explorer_url.as_deref() {
            let t = url.trim().trim_end_matches('/');
            if !t.is_empty() {
                return t;
            }
        }
        if self.network.eq_ignore_ascii_case("mainnet") {
            "https://explorer.dark.fi"
        } else {
            "https://explorer.testnet.dark.fi"
        }
    }

    /// Save the configuration to the config path atomically with mode 0600.
    pub fn save(&self) -> Result<(), Box<dyn Error>> {
        self.save_to(&Self::config_path())
    }

    fn save_to(&self, path: &Path) -> Result<(), Box<dyn Error>> {
        let serialized = toml::to_string_pretty(self)?;
        crate::secret_wrap::write_mode_0600_overwrite(path, serialized.as_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The defaults name the public server, which a user of another one must not reach.
    #[test]
    fn a_damaged_config_is_an_error_and_not_the_defaults() {
        let dir = std::env::temp_dir().join(format!("moonshine-config-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        assert_eq!(
            Config::load_from(&path).unwrap().server_url,
            DEFAULT_TESTNET_LWD
        );
        fs::write(&path, "server_url = \"https://own.example").unwrap();
        let error = Config::load_from(&path).unwrap_err().to_string();
        assert!(error.contains("config.toml"), "{error}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migrates_retired_single_testnet_pin_only_for_default_server() {
        let dir =
            std::env::temp_dir().join(format!("moonshine-pin-migrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        for retired in RETIRED_TESTNET_TLS_PINS {
            fs::write(
                &path,
                format!(
                    "server_url = \"https://testnet.lightwalletd.com:443\"\nnetwork = \"testnet\"\ntls_pin_sha256 = \"{retired}\"\n"
                ),
            )
            .unwrap();
            let cfg = Config::load_from(&path).unwrap();
            assert_eq!(cfg.tls_pin_sha256.as_deref(), Some(DEFAULT_TESTNET_TLS_PIN));
            // The migrated pin list is saved.
            let saved = fs::read_to_string(&path).unwrap();
            assert!(saved.contains(DEFAULT_TESTNET_TLS_PIN), "{saved}");
        }
        // A custom server that happens to carry a retired pin is left alone.
        fs::write(
            &path,
            format!(
                "server_url = \"https://own.example:9067\"\nnetwork = \"testnet\"\ntls_pin_sha256 = \"{}\"\n",
                RETIRED_TESTNET_TLS_PINS[0]
            ),
        )
        .unwrap();
        let cfg = Config::load_from(&path).unwrap();
        assert_eq!(
            cfg.tls_pin_sha256.as_deref(),
            Some(RETIRED_TESTNET_TLS_PINS[0])
        );
        // A custom pin on the default server is left alone.
        let custom = "ab".repeat(32);
        fs::write(
            &path,
            format!(
                "server_url = \"https://testnet.lightwalletd.com\"\nnetwork = \"testnet\"\ntls_pin_sha256 = \"{custom}\"\n"
            ),
        )
        .unwrap();
        let cfg = Config::load_from(&path).unwrap();
        assert_eq!(cfg.tls_pin_sha256.as_deref(), Some(custom.as_str()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn default_testnet_pin_lists_current_then_backup() {
        assert_eq!(DEFAULT_TESTNET_TLS_PIN.len(), 128);
        assert!(
            DEFAULT_TESTNET_TLS_PIN
                .starts_with("83d425ec954124cfc9e52e4d81068f63a696c817e591cae7361ef8d07f3513b1")
        );
        assert!(DEFAULT_TESTNET_TLS_PIN.ends_with(RETIRED_TESTNET_TLS_PINS[0]));
    }

    #[test]
    fn default_config_routes_remote_traffic_through_tor() {
        let cfg = Config::default();
        assert!(cfg.use_tor);
        assert_eq!(cfg.network, "testnet");
        assert_eq!(cfg.server_url, DEFAULT_TESTNET_LWD);
        assert_eq!(cfg.tls_pin_sha256.as_deref(), Some(DEFAULT_TESTNET_TLS_PIN));
    }

    #[test]
    fn unparsable_config_is_an_error_not_defaults() {
        assert!(Config::parse("server_url = \"https://x\"\nnetwork = ").is_err());
        let saved = Config::parse(
            "server_url = \"https://lwd.example:9067\"\nnetwork = \"testnet\"\nuse_tor = false\n",
        )
        .unwrap();
        assert_eq!(saved.server_url, "https://lwd.example:9067");
        assert!(!saved.use_tor);
    }

    #[test]
    fn legacy_experimental_unifomr_key_is_ignored_and_defaults_false() {
        let cfg = Config::parse(
            "server_url = \"https://lwd.example:9067\"\nnetwork = \"testnet\"\nexperimental_unifomr = true\n",
        )
        .unwrap();
        assert!(!cfg.unifomr_v4);
    }
}
