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
/// SHA-256 of the Cloudflare edge leaf certificate DER.
pub const DEFAULT_TESTNET_TLS_PIN: &str =
    "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";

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
        Self::read_existing(path)
            .map_err(|e| format!("{e}. Fix or remove {}.", path.display()).into())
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
        let path = Self::config_path();
        let serialized = toml::to_string_pretty(self)?;
        crate::secret_wrap::write_mode_0600_overwrite(&path, serialized.as_bytes())?;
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
