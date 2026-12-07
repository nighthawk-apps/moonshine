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
    /// Experimental UnifOMR. Off uses padded trial decryption, which finds
    /// payments that have no clue. On requires both wallets to register on
    /// this lightwalletd; unregistered or cross-server payments stay invisible.
    #[serde(default)]
    pub experimental_unifomr: bool,
}

fn default_use_tor() -> bool {
    true
}

/// Public testnet lightwalletd (Cloudflare Tunnel in front of Mac Studio).
pub const DEFAULT_TESTNET_LWD: &str = "https://testnet.lightwalletd.com";
/// SHA-256 of the Cloudflare edge leaf certificate DER.
pub const DEFAULT_TESTNET_TLS_PIN: &str =
    "929013608829dd48731021e49e08c09dfe8dbfed1d9022a14d4548799b6b2ff2";
const RETIRED_NGROK_LWD: &str = "https://epidermis-sandbox-marshland.ngrok-free.dev";

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_TESTNET_LWD.to_string(),
            network: "testnet".to_string(),
            tls_pin_sha256: Some(DEFAULT_TESTNET_TLS_PIN.to_string()),
            use_tor: default_use_tor(),
            explorer_url: None,
            experimental_unifomr: false,
        }
    }
}

impl Config {
    /// Get the path of the config file.
    pub fn config_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        Path::new(&home)
            .join(".config")
            .join("moonshine")
            .join("config.toml")
    }

    /// Load the configuration file, creating a default one if it doesn't exist.
    /// An unreadable or unparsable file falls back to defaults for this run
    /// only; [`Self::load_for_update`] refuses it so the file is not overwritten.
    pub fn load() -> Self {
        let path = Self::config_path();
        if !path.exists() {
            let default_config = Self::default();
            if let Err(e) = default_config.save() {
                eprintln!("Warning: Failed to save default config: {}", e);
            }
            return default_config;
        }
        match Self::read_existing(&path) {
            Ok(config) => config,
            Err(e) => {
                eprintln!("Warning: {e}. Using defaults.");
                Self::default()
            }
        }
    }

    /// The saved configuration, for a command that changes and saves it.
    ///
    /// Reads the file itself rather than taking the run's merged settings, so a
    /// one-off `--server` override is not written back. Fails when the file
    /// exists but cannot be read or parsed: saving defaults over it would
    /// silently replace the user's server and TLS pin.
    pub fn load_for_update() -> Result<Self, Box<dyn Error>> {
        let path = Self::config_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::read_existing(&path).map_err(|e| {
            format!(
                "{e}. Fix or remove {} before changing settings.",
                path.display()
            )
            .into()
        })
    }

    /// Parse an existing config file, applying and saving endpoint migrations.
    fn read_existing(path: &Path) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read config file: {e}"))?;
        let mut config = Self::parse(&content)?;
        if config.migrate_retired_endpoint() {
            if let Err(e) = config.save() {
                eprintln!("Warning: Failed to save migrated config: {}", e);
            }
        }
        Ok(config)
    }

    fn parse(content: &str) -> Result<Self, String> {
        toml::from_str::<Config>(content).map_err(|e| format!("Failed to parse config file: {e}"))
    }

    /// Rewrite a saved ngrok Studio URL to the Cloudflare testnet endpoint.
    fn migrate_retired_endpoint(&mut self) -> bool {
        let trimmed = self.server_url.trim().trim_end_matches('/');
        let current = trimmed.strip_suffix(":443").unwrap_or(trimmed);
        if !current.eq_ignore_ascii_case(RETIRED_NGROK_LWD) {
            return false;
        }
        self.server_url = DEFAULT_TESTNET_LWD.to_string();
        self.tls_pin_sha256 = Some(DEFAULT_TESTNET_TLS_PIN.to_string());
        true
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
    fn retired_ngrok_endpoint_migrates_to_cloudflare_testnet() {
        for raw in [
            format!("{RETIRED_NGROK_LWD}/"),
            "HTTPS://EPIDERMIS-SANDBOX-MARSHLAND.NGROK-FREE.DEV:443/".to_string(),
        ] {
            let mut cfg = Config {
                server_url: raw,
                tls_pin_sha256: Some(
                    "d8163009e3bb0bac39adbbfeb227827a91a590b96ec33f72576278c492be628e".into(),
                ),
                ..Default::default()
            };
            assert!(cfg.migrate_retired_endpoint());
            assert_eq!(cfg.server_url, DEFAULT_TESTNET_LWD);
            assert_eq!(cfg.tls_pin_sha256.as_deref(), Some(DEFAULT_TESTNET_TLS_PIN));
        }
        let mut custom = Config {
            server_url: "https://example.test:9067".into(),
            ..Default::default()
        };
        assert!(!custom.migrate_retired_endpoint());
        assert_eq!(custom.server_url, "https://example.test:9067");
    }
}
