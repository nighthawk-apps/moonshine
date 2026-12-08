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

use clap::{Parser, Subcommand};
use std::error::Error;
use std::io::IsTerminal;
use std::str::FromStr;

mod amount;
mod block_cache;
mod client;
mod config;
mod contract_ops;
mod dao_ops;
mod db;
mod fee_attach;
mod memo;
mod mnemonic;
mod ops_dispatch;
mod payment_uri;
mod pruning;
mod secret_wrap;
mod sync;
mod token;
mod tor;
mod tx_builder;
mod tx_status;
mod wallet;

#[derive(Parser, Debug)]
#[command(
    name = "moonshine",
    about = "Moonshine: DarkFi light wallet CLI — compact blocks from darkfi-lightwalletd, local trial decrypt"
)]
struct Cli {
    #[arg(short, long, default_value = "main")]
    wallet_name: String,

    #[arg(
        short = 's',
        long = "server",
        help = "gRPC lightwalletd server endpoint override"
    )]
    server: Option<String>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Manage wallet lifecycle
    Wallet {
        #[command(subcommand)]
        sub: WalletSubcommand,
    },

    /// Manage payment addresses
    Address {
        #[command(subcommand)]
        sub: AddressSubcommand,
    },

    /// Show account balances
    Balance,

    /// Manage coins and unspent notes
    Coins {
        #[command(subcommand)]
        sub: CoinsSubcommand,
    },

    /// Transaction operations
    Tx {
        #[command(subcommand)]
        sub: TxSubcommand,
    },

    /// Synchronize wallet with lightwalletd
    Sync {
        #[arg(
            long,
            help = "Force a full trial-decrypt pass even if already caught up"
        )]
        force_trial: bool,
        #[arg(
            long,
            help = "Experimental UnifOMR. Both wallets must already be registered \
                    on this lightwalletd. Unregistered or cross-server payments \
                    stay invisible. Default is padded trial decryption."
        )]
        unifomr: bool,
        /// Rebuild the Money Merkle tree from LWD `GetNoteCommitments` (height 0..=tip).
        /// Sync/spend also do this automatically when a birthday rescan skipped
        /// earlier commitments (Money Custom(5) / TransferMerkleRootNotFound).
        #[arg(long)]
        rebuild_merkle: bool,
    },

    /// Rescan chain from birthday height
    Rescan,

    /// Display synchronization status
    Status,

    /// Run diagnostic checks
    Doctor,

    /// Manually trigger block data pruning
    Prune,

    /// Manage wallet server configuration
    Config {
        #[arg(long, help = "Set lightwalletd server URL")]
        server_url: Option<String>,
        #[arg(long, help = "Set network (mainnet/testnet)")]
        network: Option<String>,
        #[arg(long, help = "Toggle Tor routing (true/false)")]
        use_tor: Option<bool>,
        #[arg(long, help = "Set leaf certificate SHA-256 pin hex")]
        tls_pin: Option<String>,
        #[arg(long, help = "Toggle experimental UnifOMR feature flag (true/false)")]
        experimental_unifomr: Option<bool>,
    },

    /// Show version info
    Version,

    /// Forget the pinned directory attestation key for the configured server.
    ResetAttestPin,

    /// Mint / freeze custom Money tokens
    Token {
        #[command(subcommand)]
        sub: ops_dispatch::TokenSubcommand,
    },

    /// Create / mint DAOs and list synced DAO calls
    Dao {
        #[command(subcommand)]
        sub: ops_dispatch::DaoSubcommand,
    },

    /// Deployooor authorities + WASM deploy / lock
    Contract {
        #[command(subcommand)]
        sub: ops_dispatch::ContractSubcommand,
    },
}

#[derive(Subcommand, Debug)]
enum WalletSubcommand {
    Create {
        name: String,
        /// Wallet birthday height. Sync starts here instead of genesis.
        /// Defaults to the last multiple of 1000 below the lightwalletd tip.
        #[arg(long)]
        birthday: Option<u32>,
    },
    Import {
        name: String,
        /// Optional 21-22 mnemonic words on the CLI.
        /// Prefer `--stdin` or interactive TTY paste to avoid shell history / `ps`.
        #[arg(num_args = 0..=22, value_name = "WORD")]
        words: Vec<String>,
        /// Read mnemonic words from stdin (safe for scripts without exposing words in argv).
        #[arg(long)]
        stdin: bool,
        /// Wallet birthday height. Sync/rescan start here instead of genesis,
        /// avoiding a full-chain scan for a freshly restored wallet.
        #[arg(long)]
        birthday: Option<u32>,
    },
    /// Export the UnifOMR detection key.
    ///
    /// The key is not printed unless `--show-secret` is set and stdout is a TTY.
    /// `--out` writes the hex to a new mode-0600 file and prints only that path.
    Export {
        /// Print the detection key to a TTY. Refused when stdout is not a terminal.
        #[arg(
            long,
            help = "Print the detection key to a TTY. Refused when stdout is not a terminal."
        )]
        show_secret: bool,
        /// Write the detection key hex to a new mode-0600 file and print only the path.
        #[arg(
            long,
            value_name = "PATH",
            help = "Write the detection key hex to a new mode-0600 file and print only the path."
        )]
        out: Option<std::path::PathBuf>,
    },
    Delete,
    List,
    Info,
}

#[derive(Subcommand, Debug)]
enum AddressSubcommand {
    /// List all wallet addresses
    List,
    /// Generate a new address
    New,
    /// Show default address
    Default,
    /// Display the default address for receiving payments
    Receive,
    /// Print a `drk:` invoice for the default address (amount and memo optional)
    Invoice {
        #[arg(long)]
        amount: Option<String>,
        #[arg(long)]
        memo: Option<String>,
    },
    /// Validate a DarkFi address
    Validate { address: String },
}

#[derive(Subcommand, Debug)]
enum CoinsSubcommand {
    List,
}

#[derive(Subcommand, Debug)]
enum TxSubcommand {
    Send {
        #[arg(long)]
        to: String,
        /// Amount in DRK (decimal string, 8 places). Parsed without floating point.
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "DRK")]
        token: String,
        #[arg(long)]
        memo: Option<String>,
        /// Fee in atomic units (1 DRK = 1e8). Must cover gas (`compute_fee`);
        /// overpay is accepted. Default is a conservative testnet overpay.
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
        /// Split the recipient output into two equal coins (value + fee reserve).
        #[arg(long)]
        half_split: bool,
        /// Omit UnifOMR clue so the recipient must trial-decrypt (normal note).
        #[arg(long)]
        no_omr: bool,
        /// Build and reserve inputs but do not broadcast (hex for `tx broadcast`).
        #[arg(long)]
        no_broadcast: bool,
        /// Spend hook function ID (e.g. for DAO deposit or contract call)
        #[arg(long)]
        spend_hook: Option<String>,
        /// User data for the recipient note (u64, base58 bulla, or hex)
        #[arg(long)]
        user_data: Option<String>,
    },
    List,
    Show {
        hash: String,
    },
    Broadcast {
        hex: String,
        /// Recipient DarkFi address (when broadcasting under experimental UnifOMR with clue).
        #[arg(long)]
        to: Option<String>,
    },
    /// Decode a serialized tx (hex file or `$TMPDIR/moonshine-last-tx.hex`).
    Inspect {
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Fetch zkas from lightwalletd and verify ZK proofs + signatures.
        #[arg(long)]
        verify: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        tx_status::emit_fail(&e.to_string());
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args = Cli::parse();
    wallet::Wallet::validate_wallet_name(&args.wallet_name)?;
    let mut config = config::Config::load();
    if let Some(ref s) = args.server {
        config.server_url = s.clone();
    }

    println!("Moonshine CLI Wallet v{}", env!("CARGO_PKG_VERSION"));

    match args.cmd {
        Command::Wallet { sub } => match sub {
            WalletSubcommand::Create { name, birthday } => {
                wallet::Wallet::precheck_create(&name)?;
                // Resolve the birthday before generating a seed so an unreachable
                // lightwalletd never leaves a new wallet that rescans from genesis.
                let height = match birthday {
                    Some(height) => height,
                    None => {
                        let mut client = client::LightwalletClient::new(
                            &config.server_url,
                            config.tls_pin_sha256.clone(),
                        )
                        .with_tor(config.use_tor);
                        let tip = client.get_chain_tip().await.map_err(|e| {
                            format!(
                                "Could not read the chain tip from {} to set the wallet birthday: {e}. \
                                 No wallet was created. Retry, or pass --birthday <height>.",
                                config.server_url
                            )
                        })?;
                        u32::try_from(wallet::checkpoint_birthday(u64::from(tip.height)))?
                    }
                };
                wallet::Wallet::create(&name, &config.network)?;
                let w = wallet::Wallet::open(&name)?;
                w.db.set_birthday_height(height)?;
                // Keep last_synced_height = 0 so initial sync installs a checkpoint <= birthday.
                println!("Set wallet birthday to height {}.", height);
            }
            WalletSubcommand::Import {
                name,
                words: arg_words,
                stdin,
                birthday,
            } => {
                let words = if stdin {
                    use std::io::Read;
                    use zeroize::Zeroizing;
                    let mut input = Zeroizing::new(String::new());
                    std::io::stdin().read_to_string(&mut input)?;
                    input
                        .split_whitespace()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                } else if !arg_words.is_empty() {
                    arg_words
                } else {
                    // Interactive paste: require a TTY unless `--stdin` is explicitly passed.
                    if !std::io::stdin().is_terminal() {
                        return Err("Refusing non-interactive mnemonic import from stdin without `--stdin`. \
                             Pass `--stdin`, pass words as arguments, or run in a TTY."
                            .into());
                    }
                    println!(
                        "Import wallet '{}' — enter your 21-22 word DarkFi mnemonic:",
                        name
                    );
                    println!("(Paste all words on one line, separated by spaces)");
                    let mut input = zeroize::Zeroizing::new(String::new());
                    std::io::stdin().read_line(&mut input)?;
                    input.split_whitespace().map(|s| s.to_string()).collect()
                };
                if !(21..=22).contains(&words.len()) {
                    return Err(format!(
                        "Expected 21-22 word DarkFi mnemonic, got {}.",
                        words.len()
                    )
                    .into());
                }
                wallet::Wallet::import(&name, &words, &config.network)?;
                if let Some(height) = birthday {
                    let w = wallet::Wallet::open(&name)?;
                    w.db.set_birthday_height(height)?;
                    // Keep last_synced_height = 0 so initial sync installs a checkpoint <= birthday.
                    println!("Set wallet birthday to height {}.", height);
                }
            }
            WalletSubcommand::Export { show_secret, out } => {
                let plan =
                    plan_detection_key_export(show_secret, std::io::stdout().is_terminal(), out)?;
                let w = wallet::Wallet::open(&args.wallet_name)?;
                let dk = w.derive_unifomr_detection_key(&config.network)?;
                match plan {
                    DetectionKeyExport::PrintToTty => {
                        println!("UnifOMR detection key (hex): {}", hex::encode(&dk));
                    }
                    DetectionKeyExport::WriteFile(path) => {
                        let encoded = hex::encode(&dk);
                        crate::secret_wrap::write_mode_0600_create_new(&path, encoded.as_bytes())?;
                        println!("{}", path.display());
                    }
                }
                println!("⚠️  Full seed export requires manual backup.");
            }
            WalletSubcommand::Delete => {
                wallet::Wallet::delete(&args.wallet_name)?;
            }
            WalletSubcommand::List => {
                let wallets = wallet::Wallet::list_wallets()?;
                if wallets.is_empty() {
                    println!(
                        "No wallets found. Use `moonshine wallet create <name>` to create one."
                    );
                } else {
                    println!("Local wallets:");
                    for name in wallets {
                        let marker = if name == args.wallet_name {
                            " (active)"
                        } else {
                            ""
                        };
                        println!("  • {}{}", name, marker);
                    }
                }
            }
            WalletSubcommand::Info => {
                let w = wallet::Wallet::open(&args.wallet_name)?;
                let (sync_h, birthday) = w.db.get_sync_state()?;
                let addrs = w.db.list_addresses()?;
                println!("Wallet: {}", w.name);
                println!("  Addresses: {}", addrs.len());
                println!("  Synced to: {}", sync_h);
                println!("  Birthday:  {}", birthday);
            }
        },
        Command::Address { sub } => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            match sub {
                AddressSubcommand::List => {
                    let addrs = w.db.list_addresses()?;
                    println!("Payment Addresses:");
                    for (pk, is_default) in addrs {
                        let marker = if is_default { " ★" } else { "" };
                        println!("  {}{}", pk, marker);
                    }
                }
                AddressSubcommand::New => {
                    w.ensure_network_matches(&config.network)?;
                    w.generate_address()?;
                }
                AddressSubcommand::Default => match w.db.get_default_address()? {
                    Some(addr) => println!("Default address: {}", addr),
                    None => println!("No default address set."),
                },
                AddressSubcommand::Validate { address } => {
                    match darkfi_sdk::crypto::keypair::Address::from_str(&address) {
                        Ok(addr) => {
                            let net = match addr.network() {
                                darkfi_sdk::crypto::keypair::Network::Mainnet => "mainnet",
                                darkfi_sdk::crypto::keypair::Network::Testnet => "testnet",
                            };
                            println!("✓ Valid DarkFi address ({net})");
                        }
                        Err(e) => println!("✗ Invalid address: {e}"),
                    }
                }
                AddressSubcommand::Invoice { amount, memo } => match w.db.get_default_address()? {
                    Some(addr) => {
                        let uri = payment_uri::build_payment_uri(
                            &addr,
                            amount.as_deref(),
                            memo.as_deref(),
                        )?;
                        println!("{uri}");
                    }
                    None => println!("No default address set. Run: moonshine address new"),
                },
                AddressSubcommand::Receive => match w.db.get_default_address()? {
                    Some(addr) => {
                        println!("\n  ╔══════════════════════════════════════════════════════════════════════╗");
                        println!("  ║  Your DarkFi Receive Address                                      ║");
                        println!("  ╠══════════════════════════════════════════════════════════════════════╣");
                        println!("  ║  {}  ║", addr);
                        println!("  ╚══════════════════════════════════════════════════════════════════════╝");
                        println!("\n  Share this address to receive DRK payments.");
                        println!("  All DarkFi addresses are fully shielded by default.");
                    }
                    None => println!("No default address set. Run: moonshine address new"),
                },
            }
        }
        Command::Balance => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            let balances = w.db.list_token_balances()?;
            if balances.is_empty() {
                println!("Balance: 0 DRK (0 atomic units)");
            } else {
                println!("Confirmed Balances:");
                for (token_id, alias, amount) in balances {
                    let is_drk = crate::db::WalletDb::is_drk_token(&token_id);
                    if is_drk {
                        println!(
                            "  DRK:   {} DRK ({} atomic units)",
                            crate::amount::format_drk_atomic(amount as u64),
                            amount
                        );
                    } else {
                        let name = alias.unwrap_or_else(|| {
                            if token_id.len() >= 12 {
                                format!("{}..{}", &token_id[..6], &token_id[token_id.len() - 4..])
                            } else {
                                token_id.clone()
                            }
                        });
                        println!("  {name:5}: {} atomic units (token: {token_id})", amount);
                    }
                }
            }
        }
        Command::Coins { sub } => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            match sub {
                CoinsSubcommand::List => {
                    let unspent = w.db.list_unspent()?;
                    if unspent.is_empty() {
                        println!("No unspent coins.");
                    } else {
                        println!("Unspent coins:");
                        for (tx_hash, idx, value, token) in unspent {
                            let short = if tx_hash.len() >= 8 {
                                &tx_hash[..8]
                            } else {
                                tx_hash.as_str()
                            };
                            println!("  {short}:{idx} — {value} {token}");
                        }
                    }
                }
            }
        }
        Command::Tx { sub } => match sub {
            TxSubcommand::Send {
                to,
                amount,
                token,
                memo,
                fee,
                half_split,
                no_omr,
                no_broadcast,
                spend_hook,
                user_data,
            } => {
                tx_status::begin("send", "build");
                let w = wallet::Wallet::open(&args.wallet_name)?;
                w.ensure_network_matches(&config.network)?;

                // Validate recipient as a DarkFi Address (base58 with checksum) and check network.
                let recipient_addr = match darkfi_sdk::crypto::keypair::Address::from_str(&to) {
                    Ok(addr) => addr,
                    Err(e) => {
                        return Err(format!("Invalid DarkFi address '{to}': {e}").into());
                    }
                };
                let expected_net = wallet::Wallet::sdk_network(&config.network);
                if recipient_addr.network() != expected_net {
                    return Err(format!(
                        "Recipient address network ({:?}) does not match configured network '{}' ({:?}).",
                        recipient_addr.network(),
                        config.network,
                        expected_net
                    )
                    .into());
                }
                let to_bytes = recipient_addr.public_key().to_bytes().to_vec();

                // Enforce MAX_PAYMENT_MEMO_BYTES up-front on default tx send --memo.
                let payment_memo = match memo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(s) => {
                        if s.len() > crate::memo::MAX_PAYMENT_MEMO_BYTES {
                            return Err(format!(
                                "Memo exceeds {} bytes (UTF-8 length {}).",
                                crate::memo::MAX_PAYMENT_MEMO_BYTES,
                                s.len()
                            )
                            .into());
                        }
                        Some(s.as_bytes().to_vec())
                    }
                    None => None,
                };

                let amount_atomic = match crate::amount::parse_drk_atomic(&amount) {
                    Ok(v) if v > 0 => v,
                    Ok(_) => {
                        return Err("Amount must be greater than 0.".into());
                    }
                    Err(e) => {
                        return Err(e.into());
                    }
                };
                let fee_atomic = fee;

                let parsed_spend_hook = match spend_hook {
                    Some(ref s) => Some(crate::ops_dispatch::parse_func_id(s)?),
                    None => None,
                };
                let parsed_user_data = match user_data {
                    Some(ref s) => Some(crate::ops_dispatch::parse_user_data(s)?),
                    None => None,
                };

                let resolved_token_hex = w.db.resolve_token_id(&token)?;
                let token_hex = crate::db::WalletDb::token_id_hex(&resolved_token_hex)
                    .unwrap_or_else(|| resolved_token_hex.clone());
                let is_drk = crate::db::WalletDb::is_drk_token(&resolved_token_hex);

                // Check balances
                let drk_total_needed = amount_atomic.checked_add(fee_atomic).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "amount+fee overflow")
                })?;
                if is_drk {
                    let balance = u64::try_from(w.db.confirmed_balance("DRK")?).unwrap_or(0);
                    if balance < drk_total_needed {
                        return Err(format!(
                            "Insufficient funds. Have {} atomic DRK, need {} ({} + {} fee).",
                            balance, drk_total_needed, amount_atomic, fee_atomic
                        )
                        .into());
                    }
                } else {
                    let token_bal =
                        u64::try_from(w.db.confirmed_balance(&resolved_token_hex)?).unwrap_or(0);
                    if token_bal < amount_atomic {
                        return Err(format!(
                            "Insufficient token funds for {token}. Have {} atomic, need {}.",
                            token_bal, amount_atomic
                        )
                        .into());
                    }
                    if fee_atomic > 0 {
                        let drk_bal = u64::try_from(w.db.confirmed_balance("DRK")?).unwrap_or(0);
                        if drk_bal < fee_atomic {
                            return Err(format!(
                                "Insufficient DRK for transaction fee. Have {} atomic DRK, need {}.",
                                drk_bal, fee_atomic
                            )
                            .into());
                        }
                    }
                }

                // Coin selection preview (unhooked coins only, multi-input supported).
                let mut unspent = w.db.list_unspent()?;
                unspent.sort_by(|a, b| {
                    b.2.cmp(&a.2)
                        .then_with(|| a.0.cmp(&b.0))
                        .then_with(|| a.1.cmp(&b.1))
                });
                let mut selected_inputs = Vec::new();
                let mut input_total = 0u64;

                if is_drk {
                    let drk_coins: Vec<_> = unspent
                        .iter()
                        .filter_map(|(tx_hash, idx, value, tok_id)| {
                            let val_u64 = u64::try_from(*value).ok()?;
                            crate::db::WalletDb::is_drk_token(tok_id).then_some((
                                tx_hash.clone(),
                                *idx,
                                *value,
                                val_u64,
                            ))
                        })
                        .collect();
                    if let Some((tx_hash, idx, value, val_u64)) = drk_coins
                        .iter()
                        .filter(|(_, _, _, v)| *v >= drk_total_needed)
                        .min_by_key(|(_, _, _, v)| *v)
                    {
                        selected_inputs.push((tx_hash.clone(), *idx, *value));
                        input_total = *val_u64;
                    } else {
                        for (tx_hash, idx, value, val_u64) in &drk_coins {
                            selected_inputs.push((tx_hash.clone(), *idx, *value));
                            input_total = input_total
                                .checked_add(*val_u64)
                                .ok_or("input total overflow")?;
                            if input_total >= drk_total_needed {
                                break;
                            }
                        }
                    }
                    if input_total < drk_total_needed {
                        return Err(format!(
                            "Insufficient spendable DRK coins: have {input_total} atomic, \
                             need {drk_total_needed} ({amount_atomic} + {fee_atomic} fee)."
                        )
                        .into());
                    }
                } else {
                    let tok_coins: Vec<_> = unspent
                        .iter()
                        .filter_map(|(tx_hash, idx, value, tok_id)| {
                            let val_u64 = u64::try_from(*value).ok()?;
                            let matches = tok_id == &resolved_token_hex
                                || tok_id == &token
                                || tok_id == &token_hex;
                            matches.then_some((tx_hash.clone(), *idx, *value, val_u64))
                        })
                        .collect();
                    if let Some((tx_hash, idx, value, val_u64)) = tok_coins
                        .iter()
                        .filter(|(_, _, _, v)| *v >= amount_atomic)
                        .min_by_key(|(_, _, _, v)| *v)
                    {
                        selected_inputs.push((tx_hash.clone(), *idx, *value));
                        input_total = *val_u64;
                    } else {
                        for (tx_hash, idx, value, val_u64) in &tok_coins {
                            selected_inputs.push((tx_hash.clone(), *idx, *value));
                            input_total = input_total
                                .checked_add(*val_u64)
                                .ok_or("input total overflow")?;
                            if input_total >= amount_atomic {
                                break;
                            }
                        }
                    }
                    if input_total < amount_atomic {
                        return Err(format!(
                            "Insufficient spendable coins for token {token}: have {input_total} atomic, need {amount_atomic}."
                        )
                        .into());
                    }
                    if fee_atomic > 0 {
                        let drk_ok = unspent.iter().any(|(_, _, val, tok_id)| {
                            u64::try_from(*val).is_ok_and(|v| {
                                crate::db::WalletDb::is_drk_token(tok_id) && v > fee_atomic
                            })
                        });
                        if !drk_ok {
                            return Err(format!(
                                "No single DRK coin covers fee of {fee_atomic} atomic units \
                                 (FeeV1 takes 1 input; consolidate DRK coins or lower --fee)."
                            )
                            .into());
                        }
                    }
                }

                let change = if is_drk {
                    input_total.saturating_sub(drk_total_needed)
                } else {
                    input_total.saturating_sub(amount_atomic)
                };

                // UnifOMR clue from directory PK (GetCluePublicKey → build_omr_clue_from_pk).
                // `--no-omr` skips the clue so the recipient discovers via trial decrypt.
                let recipient_pk: [u8; 32] = to_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "recipient public key must be 32 bytes")?;

                // Preflight lightwalletd (proto major version, TOFU attest pin, chain/network).
                let mut client = crate::client::LightwalletClient::new(
                    &config.server_url,
                    config.tls_pin_sha256.clone(),
                )
                .with_tor(config.use_tor);
                let preflight_info =
                    sync::preflight_server(&mut client, &w.db, &config.server_url, &config.network)
                        .await
                        .map_err(|e| {
                            format!(
                                "Lightwalletd preflight failed: {}",
                                sync::redact_sync_error(&e.to_string())
                            )
                        })?;

                let network_byte = wallet::Wallet::network_byte(&config.network);
                let omr_clue = if no_omr || !config.experimental_unifomr {
                    if config.experimental_unifomr {
                        println!("Sending without UnifOMR clue (recipient must trial-decrypt).");
                    }
                    Vec::new()
                } else {
                    // Strict UnifOMR: fail closed unless GetClue ownership verifies
                    // (decoys look like valid PKs without this check).
                    let mut lookup = crate::client::LightwalletClient::new(
                        &config.server_url,
                        config.tls_pin_sha256.clone(),
                    )
                    .with_tor(config.use_tor);
                    match lookup.get_clue_public_key(recipient_pk.to_vec()).await {
                        Ok(resp) => match verified_unifomr_clue(
                            network_byte,
                            &recipient_pk,
                            &resp,
                            &preflight_info.directory_attest_pubkey,
                        ) {
                            Ok(clue) => clue,
                            Err(e) => {
                                return Err(format!(
                                    "UnifOMR clue rejected ({e}). \
                                     Recipient may be unregistered — moonshine \
                                     is strict UnifOMR (no trial-decrypt send). \
                                     Ask the recipient to register, use \
                                     `tx send --no-omr`, or they can \
                                     `moonshine sync --force-trial`."
                                )
                                .into());
                            }
                        },
                        Err(e) => {
                            return Err(format!(
                                "UnifOMR clue PK lookup failed: {}",
                                sync::redact_sync_error(&e.to_string())
                            )
                            .into());
                        }
                    }
                };

                println!("╔════════════════════════════════════════════════╗");
                println!("║         TRANSACTION SUMMARY                   ║");
                println!("╠════════════════════════════════════════════════╣");
                println!(
                    "║  To:      {}...  ║",
                    to.chars().take(24).collect::<String>()
                );
                println!(
                    "║  Amount:  {} {} ({} atomic)           ║",
                    crate::amount::format_drk_atomic(amount_atomic),
                    token,
                    amount_atomic
                );
                println!(
                    "║  Fee:     {} DRK ({} atomic)              ║",
                    crate::amount::format_drk_atomic(fee_atomic),
                    fee_atomic
                );
                println!(
                    "║  Inputs:  {} UTXOs ({} atomic)                ║",
                    selected_inputs.len(),
                    input_total
                );
                if change > 0 {
                    println!("║  Change:  {} atomic                           ║", change);
                }
                if let Some(ref m) = memo {
                    println!(
                        "║  Memo:    {}                               ║",
                        m.chars().take(32).collect::<String>()
                    );
                }
                if no_omr || !config.experimental_unifomr {
                    println!("║  OMR:     none (trial-decrypt receive)        ║");
                } else {
                    println!("║  OMR:     UnifOMR (0x05) ✓                    ║");
                }
                println!("╠════════════════════════════════════════════════╣");
                println!("╚════════════════════════════════════════════════╝");

                println!("\nGenerating Halo2 Zero-Knowledge Proofs...");
                println!("This may take up to 60 seconds on mobile devices.");

                // 1. Fetch ZK circuits from lightwalletd (using preflighted client)
                let zkas_bins = client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?
                    .bincodes;

                // Birthday rescan used to build a dummy-leaf + post-birthday tree whose
                // root is not in the contract's coin_roots (Money Custom(5)). Rebuild
                // before proving if this wallet never recorded a genesis-complete tree.
                if !w.db.merkle_from_genesis() {
                    println!(
                        "Money Merkle tree is missing pre-birthday leaves; \
                         rebuilding from genesis so the spend root is on-chain..."
                    );
                    let w_rebuild = wallet::Wallet::open(&args.wallet_name)?;
                    let secret_keys = w_rebuild.db.get_all_trial_decrypt_secrets()?;
                    let engine = sync::SyncEngine::new(
                        w_rebuild.db,
                        &config.server_url,
                        secret_keys,
                        config.tls_pin_sha256.clone(),
                        network_byte,
                        false,
                        true,
                        None,
                        config.use_tor,
                    )
                    .with_network(&config.network);
                    engine
                        .rebuild_money_tree_from_genesis()
                        .await
                        .map_err(|e| {
                            format!(
                                "Merkle rebuild failed: {}",
                                sync::redact_sync_error(&e.to_string())
                            )
                        })?;
                }

                // 2. Fetch local Merkle Tree
                let tree_bytes =
                    w.db.get_meta("tree_state")?
                        .ok_or("Merkle tree not found. Sync first.")?;
                let tree: darkfi_sdk::crypto::MerkleTree =
                    darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(&tree_bytes))
                        .map_err(|e| format!("Failed to decode MerkleTree: {}", e))?;

                // 3. Build OwnCoin list from full unspent list
                let unspent_full = w.db.list_unspent_full()?;
                let mut all_coins = Vec::new();
                for (
                    _,
                    _,
                    val,
                    tok_id,
                    coin_b,
                    val_b,
                    tok_b,
                    hook,
                    udata,
                    lpos,
                    commitment,
                    owner_secret,
                ) in unspent_full
                {
                    use darkfi_sdk::pasta::pallas;
                    use darkfi_serial::Decodable;
                    let Ok(val_u64) = u64::try_from(val) else {
                        continue;
                    };
                    if coin_b.len() != 32
                        || val_b.len() != 32
                        || tok_b.len() != 32
                        || udata.len() != 32
                        || commitment.len() != 32
                        || owner_secret.len() < 32
                    {
                        continue;
                    }
                    let Ok(coin_blind) =
                        pallas::Base::decode(&mut std::io::Cursor::new(coin_b.as_slice()))
                    else {
                        continue;
                    };
                    let Ok(value_blind) =
                        pallas::Scalar::decode(&mut std::io::Cursor::new(val_b.as_slice()))
                    else {
                        continue;
                    };
                    let Ok(token_blind) =
                        pallas::Base::decode(&mut std::io::Cursor::new(tok_b.as_slice()))
                    else {
                        continue;
                    };
                    let Ok(user_data) =
                        pallas::Base::decode(&mut std::io::Cursor::new(udata.as_slice()))
                    else {
                        continue;
                    };
                    let note_token_id = if crate::db::WalletDb::is_drk_token(&tok_id) {
                        *darkfi_money_contract::model::DARK_TOKEN_ID
                    } else {
                        let Ok(tok_raw) = hex::decode(&tok_id) else {
                            continue;
                        };
                        let Ok(tok_arr) = <[u8; 32]>::try_from(tok_raw.as_slice()) else {
                            continue;
                        };
                        let Ok(tid) = darkfi_money_contract::model::TokenId::from_bytes(tok_arr)
                        else {
                            continue;
                        };
                        tid
                    };
                    let mut hook_bytes = [0u8; 32];
                    if hook.len() == 32 {
                        hook_bytes.copy_from_slice(&hook);
                    } else if !hook.is_empty() {
                        hook_bytes[0] = hook[0];
                    }
                    let Ok(note_spend_hook) = darkfi_sdk::crypto::FuncId::from_bytes(hook_bytes)
                    else {
                        continue;
                    };
                    if note_spend_hook != darkfi_sdk::crypto::FuncId::none() {
                        continue;
                    }
                    let mut sk_arr = [0u8; 32];
                    sk_arr.copy_from_slice(&owner_secret[..32]);
                    let secret = darkfi_sdk::crypto::SecretKey::from_bytes(sk_arr)
                        .map_err(|e| format!("Invalid note owner secret: {e:?}"))?;

                    let note = darkfi_money_contract::client::MoneyNote {
                        value: val_u64,
                        token_id: note_token_id,
                        coin_blind: darkfi_sdk::crypto::Blind(coin_blind),
                        value_blind: darkfi_sdk::crypto::Blind(value_blind),
                        token_blind: darkfi_sdk::crypto::Blind(token_blind),
                        spend_hook: note_spend_hook,
                        user_data,
                        memo: Vec::new(),
                    };

                    // OwnCoin.coin must equal CoinAttributes::to_coin() AND the
                    // on-chain compact-block coin (Merkle leaf). Mismatch ⇒
                    // burn proof publishes a root that is not on chain (-32110).
                    let derived = darkfi_money_contract::model::CoinAttributes {
                        public_key: darkfi_sdk::crypto::PublicKey::from_secret(secret),
                        value: val_u64,
                        token_id: note_token_id,
                        spend_hook: note_spend_hook,
                        user_data,
                        blind: darkfi_sdk::crypto::Blind(coin_blind),
                    }
                    .to_coin();
                    if derived.to_bytes().as_slice() != commitment.as_slice() {
                        eprintln!(
                            "Skipping coin at leaf {lpos}: attributes do not hash to on-chain commitment"
                        );
                        continue;
                    }
                    let coin = derived;

                    all_coins.push(darkfi_money_contract::client::OwnCoin {
                        coin,
                        note,
                        secret,
                        leaf_position: (lpos as u64).into(),
                    });
                }
                // Deterministic ordering before passing to multi-input coin selection.
                all_coins.sort_by(|a, b| {
                    b.note
                        .value
                        .cmp(&a.note.value)
                        .then_with(|| u64::from(a.leaf_position).cmp(&u64::from(b.leaf_position)))
                        .then_with(|| a.coin.to_bytes().cmp(&b.coin.to_bytes()))
                });

                // Filter to requested token (and native DRK for fee when custom token)
                let want_drk = is_drk;
                let token_id = if is_drk {
                    *darkfi_money_contract::model::DARK_TOKEN_ID
                } else {
                    {
                        let raw = hex::decode(&token_hex)
                            .map_err(|e| format!("Invalid token_id '{resolved_token_hex}': {e}"))?;
                        let arr: [u8; 32] = raw
                            .try_into()
                            .map_err(|_| format!("Invalid token_id '{resolved_token_hex}'"))?;
                        darkfi_money_contract::model::TokenId::from_bytes(arr)
                            .map_err(|e| format!("Invalid token_id '{resolved_token_hex}': {e}"))?
                    }
                };
                let all_coins: Vec<_> = all_coins
                    .into_iter()
                    .filter(|c| {
                        if c.note.spend_hook != darkfi_sdk::crypto::FuncId::none() {
                            return false;
                        }
                        let hex = hex::encode(c.note.token_id.to_bytes());
                        let is_c_drk = crate::db::WalletDb::is_drk_token(&hex);
                        if want_drk {
                            is_c_drk
                        } else {
                            hex == token_hex || is_c_drk
                        }
                    })
                    .collect();
                if all_coins.is_empty() {
                    return Err(format!(
                        "no spendable coins for token '{token}'. \
                         Unspent rows exist but lack owner_secret/leaf_position/commitment. \
                         Run: moonshine -w {} --server {} sync --rebuild-merkle",
                        args.wallet_name, config.server_url
                    )
                    .into());
                }

                let recipient_pubkey = darkfi_sdk::crypto::PublicKey::from_bytes(recipient_pk)
                    .map_err(|e| format!("Invalid recipient public key: {e:?}"))?;
                // Change/output signing key: default address secret (not seed_hash).
                let wallet_secret =
                    darkfi_sdk::crypto::SecretKey::from_bytes(w.wallet_secret_bytes()?)
                        .map_err(|e| format!("Invalid wallet secret: {e:?}"))?;

                // Build OMR metadata (plaintext) and encrypt for the recipient.
                let omr_metadata_enc = if no_omr || !config.experimental_unifomr {
                    Vec::new()
                } else {
                    use darkfi_sdk::crypto::pasta_prelude::PrimeField;
                    let secret_bytes: [u8; 32] = wallet_secret.inner().to_repr();
                    let recipient_pk_bytes = recipient_pubkey.to_bytes();
                    let metadata = crate::memo::build_omr_memo(
                        &secret_bytes,
                        &recipient_pk_bytes,
                        memo.as_deref(),
                        Some(crate::memo::SCHEME_UNIFOMR),
                    )?;
                    crate::memo::encrypt_omr_metadata(&metadata, &recipient_pubkey)?
                };

                let built = crate::tx_builder::build_transaction_extended(
                    amount_atomic,
                    fee_atomic,
                    token_id,
                    recipient_pubkey,
                    wallet_secret,
                    all_coins,
                    tree,
                    zkas_bins
                        .into_iter()
                        .map(|kv| (kv.namespace, kv.bincode))
                        .collect(),
                    payment_memo,
                    half_split,
                    parsed_spend_hook,
                    parsed_user_data,
                )
                .await?;
                let tx = built.tx;

                use darkfi_serial::Encodable;
                let mut tx_data = Vec::new();
                tx.encode(&mut tx_data)?;
                let last_tx_path = wallet::Wallet::write_last_tx(&args.wallet_name, &tx_data);

                tx_status::phase("sign");
                println!("\n✅ ZK Transaction Generated!");
                println!("TX size: {} bytes", tx_data.len());
                let signed_hash = format!("{}", tx.hash());
                tx_status::emit(
                    "send",
                    "sign",
                    "success",
                    "waiting",
                    &signed_hash,
                    None,
                    &token,
                    Some(amount_atomic),
                    "",
                    "",
                );

                if omr_clue.is_empty() {
                    println!("(No OMR clue — recipient will trial-decrypt)");
                } else {
                    println!(
                        "UnifOMR clue built from directory PK ({} bytes)",
                        omr_clue.len()
                    );
                }

                let tx_hash = format!("{}", tx.hash());
                if no_broadcast {
                    // Stamp at the newest tip seen, not a lagging sync cursor, so the
                    // hold outlasts a manual broadcast of the saved tx.
                    let reserved_at = w.db.reservation_height(None);
                    let mut marked = 0usize;
                    for nf in &built.spent_nullifiers {
                        marked += w.db.reserve_note(nf, reserved_at).unwrap_or(0);
                    }
                    for commit in &built.spent_commitments {
                        marked +=
                            w.db.reserve_note_by_commitment(commit, reserved_at)
                                .unwrap_or(0);
                    }
                    println!("Skipping broadcast (--no-broadcast).");
                    println!(
                        "Reserved {marked} local note update(s); hex at {}",
                        last_tx_path.display()
                    );
                } else {
                    // Auto-broadcast via lightwalletd
                    tx_status::phase("broadcast");
                    println!("\nBroadcasting transaction...");
                    let mut broadcast_client = crate::client::LightwalletClient::new(
                        &config.server_url,
                        config.tls_pin_sha256.clone(),
                    )
                    .with_tor(config.use_tor);
                    let payment_index =
                        payment_index_from_self(&built.self_output_indices, built.total_outputs);
                    let extra_omr_clues = self_change_clues(
                        &config.network,
                        &w,
                        &omr_clue,
                        payment_index,
                        &built.self_output_indices,
                    );
                    match broadcast_client
                        .send_transaction(
                            tx_data.clone(),
                            omr_clue.clone(),
                            omr_metadata_enc,
                            extra_omr_clues,
                            payment_index,
                        )
                        .await
                    {
                        Ok(resp) => {
                            if !resp.error.is_empty() && resp.error != "0" {
                                eprintln!("TX hex written to {}", last_tx_path.display());
                                let hint_note = if !omr_clue.is_empty() {
                                    " Refusing manual/darkfid fallback so the UnifOMR clue hint stays live."
                                } else {
                                    ""
                                };
                                return Err(format!(
                                    "lightwalletd SendTransaction error: {}.{hint_note}",
                                    resp.error
                                )
                                .into());
                            }
                            // Transaction was accepted by darkfid; reserve inputs and record history
                            // immediately so a clue warning or slow mempool poll cannot double-spend.
                            let chain_tip = broadcast_client
                                .get_chain_tip()
                                .await
                                .ok()
                                .map(|t| t.height);
                            let reserved_at = w.db.reservation_height(chain_tip);
                            let mut marked = 0usize;
                            for nf in &built.spent_nullifiers {
                                marked += w.db.reserve_note(nf, reserved_at).unwrap_or(0);
                            }
                            for commit in &built.spent_commitments {
                                marked +=
                                    w.db.reserve_note_by_commitment(commit, reserved_at)
                                        .unwrap_or(0);
                            }
                            if marked == 0 {
                                eprintln!(
                                    "Warning: broadcast OK but no local notes marked spent — \
                                     refuse a second send until sync marks nullifiers."
                                );
                            } else {
                                println!(
                                    "Reserved {marked} local note update(s) so the next send cannot double-spend."
                                );
                            }
                            if let Err(e) = w.db.insert_transaction(
                                &tx_hash,
                                0, // block height unknown until confirmed
                                "outgoing",
                                amount_atomic as i64,
                                &token,
                                Some(&to), // counterparty = recipient
                                memo.as_deref(),
                            ) {
                                eprintln!("Warning: failed to record transaction locally: {}", e);
                            }
                            if !omr_clue.is_empty() && !resp.clue_accepted {
                                eprintln!("TX hex written to {}", last_tx_path.display());
                                return Err(
                                    "lightwalletd accepted the tx but rejected the UnifOMR clue \
                                     (clue_accepted=false). Refusing to treat this as success."
                                        .into(),
                                );
                            }
                            let confirm_hash: [u8; 32] = if resp.tx_hash.len() == 32 {
                                resp.tx_hash
                                    .clone()
                                    .try_into()
                                    .unwrap_or(*tx.hash().inner())
                            } else {
                                *tx.hash().inner()
                            };
                            if let Err(e) = broadcast_client
                                .confirm_transaction_in_mempool(&confirm_hash)
                                .await
                            {
                                eprintln!("TX hex written to {}", last_tx_path.display());
                                return Err(format!(
                                    "Transaction not confirmed in lightwalletd mempool ({e}). Refusing to mark as Broadcasted."
                                )
                                .into());
                            }
                            println!(
                                "Broadcasted (confirmed in lightwalletd mempool; awaiting block confirmation)."
                            );
                            tx_status::emit(
                                "send",
                                "broadcast",
                                "success",
                                "confirming",
                                &tx_hash,
                                Some(0),
                                &token,
                                Some(amount_atomic),
                                "",
                                "",
                            );
                            if resp.clue_accepted {
                                println!(
                                    "UnifOMR clue hint stored (24h TTL) — confirm while LWD indexes."
                                );
                            }
                        }
                        Err(e) => {
                            eprintln!("TX hex written to {}", last_tx_path.display());
                            let hint_note = if !omr_clue.is_empty() {
                                " UnifOMR requires SendTransaction so the clue hint is stored (24h TTL)."
                            } else {
                                ""
                            };
                            return Err(format!(
                                "Broadcast via lightwalletd failed: {}.{hint_note}",
                                sync::redact_sync_error(&e.to_string())
                            )
                            .into());
                        }
                    }
                }

                println!("TX hash: {}", tx_hash);
                println!("Explorer: {}/tx/{}", config.explorer_base_url(), tx_hash);
                println!("Last tx hex: {}", last_tx_path.display());
            }
            TxSubcommand::List => {
                let w = wallet::Wallet::open(&args.wallet_name)?;
                let txs = w.db.list_transactions(100)?;
                if txs.is_empty() {
                    println!("No transactions found.");
                    println!("  Sync first with: moonshine sync");
                } else {
                    println!("Transaction History ({} transactions):", txs.len());
                    println!(
                        "{:<10} {:<12} {:<16} {:>16} {:<8} {:<20} Hash",
                        "Height", "State", "Kind", "Amount", "Token", "Time"
                    );
                    println!("{}", "-".repeat(90));
                    for tx in &txs {
                        let drk_amount = crate::amount::format_drk_atomic(tx.value_raw as u64);
                        let hash_short = if tx.hash.len() > 12 {
                            &tx.hash[..12]
                        } else {
                            &tx.hash
                        };
                        let kind = display_kind(&tx.kind, &tx.direction);
                        println!(
                            "{:<10} {:<12} {:<16} {:>16} {:<8} {:<20} {}…",
                            tx.block_height,
                            tx_status::stored_state(tx.block_height),
                            kind,
                            drk_amount,
                            tx.token_id,
                            tx.timestamp,
                            hash_short
                        );
                        if let Some(memo) = &tx.memo {
                            if !memo.is_empty() {
                                println!("           memo: {}", memo);
                            }
                        }
                    }
                }
            }
            TxSubcommand::Show { hash } => {
                let w = wallet::Wallet::open(&args.wallet_name)?;
                match w.db.get_transaction(&hash)? {
                    Some(tx) => {
                        println!("Transaction Details");
                        println!("  Hash:         {}", tx.hash);
                        println!("  Block Height: {}", tx.block_height);
                        println!(
                            "  State:        {}",
                            tx_status::stored_state(tx.block_height)
                        );
                        println!("  Kind:         {}", display_kind(&tx.kind, &tx.direction));
                        println!("  Direction:    {}", tx.direction);
                        println!(
                            "  Amount:       {} {} ({} atomic)",
                            crate::amount::format_drk_atomic(tx.value_raw as u64),
                            tx.token_id,
                            tx.value_raw
                        );
                        println!("  Time:         {}", tx.timestamp);
                        if let Some(cp) = &tx.counterparty {
                            println!("  Counterparty: {}", cp);
                        }
                        if let Some(memo) = &tx.memo {
                            if !memo.is_empty() {
                                println!("  Memo:         {}", memo);
                            }
                        }
                        println!(
                            "  Explorer:     {}/tx/{}",
                            config.explorer_base_url(),
                            tx.hash
                        );
                    }
                    None => {
                        println!("Transaction not found: {}", hash);
                    }
                }
            }
            TxSubcommand::Broadcast { hex, to } => {
                tx_status::begin("broadcast", "build");
                let mut client = client::LightwalletClient::new(
                    &config.server_url,
                    config.tls_pin_sha256.clone(),
                )
                .with_tor(config.use_tor);
                let raw_tx = match hex::decode(&hex) {
                    Ok(raw) => raw,
                    Err(e) => {
                        let reason = format!("Invalid hex: {e}");
                        tx_status::emit(
                            "broadcast",
                            "build",
                            "fail",
                            "failed",
                            "",
                            None,
                            "",
                            None,
                            "",
                            &reason,
                        );
                        return Err(reason.into());
                    }
                };
                let maybe_wallet =
                    if std::path::Path::new(&wallet::Wallet::db_path(&args.wallet_name)).exists() {
                        let w = wallet::Wallet::open(&args.wallet_name)?;
                        w.ensure_network_matches(&config.network)?;
                        Some(w)
                    } else {
                        None
                    };
                let preflight_info = match sync::preflight_server_opt(
                    &mut client,
                    maybe_wallet.as_ref().map(|w| &w.db),
                    &config.server_url,
                    &config.network,
                )
                .await
                {
                    Ok(info) => info,
                    Err(e) => {
                        let reason = format!(
                            "Lightwalletd preflight failed: {}",
                            sync::redact_sync_error(&e.to_string())
                        );
                        tx_status::phase("broadcast");
                        tx_status::emit(
                            "broadcast",
                            "broadcast",
                            "fail",
                            "failed",
                            "",
                            None,
                            "",
                            None,
                            "",
                            &reason,
                        );
                        return Err(reason.into());
                    }
                };
                let omr_clue = if !config.experimental_unifomr {
                    Vec::new()
                } else if let Some(ref to_addr) = to {
                    let recipient_addr = darkfi_sdk::crypto::keypair::Address::from_str(to_addr)
                        .map_err(|e| format!("Invalid DarkFi address '{to_addr}': {e}"))?;
                    let expected_net = wallet::Wallet::sdk_network(&config.network);
                    if recipient_addr.network() != expected_net {
                        return Err(format!(
                            "Recipient address network ({:?}) does not match configured network '{}' ({:?}).",
                            recipient_addr.network(),
                            config.network,
                            expected_net
                        )
                        .into());
                    }
                    let recipient_pk: [u8; 32] = recipient_addr
                        .public_key()
                        .to_bytes()
                        .as_slice()
                        .try_into()
                        .map_err(|_| "recipient public key must be 32 bytes")?;
                    // Isolate Tor circuit between GetCluePublicKey and SendTransaction.
                    let mut clue_client = client::LightwalletClient::new(
                        &config.server_url,
                        config.tls_pin_sha256.clone(),
                    )
                    .with_tor(config.use_tor);
                    match clue_client.get_clue_public_key(recipient_pk.to_vec()).await {
                        Ok(resp) => {
                            let network_byte = wallet::Wallet::network_byte(&config.network);
                            match verified_unifomr_clue(
                                network_byte,
                                &recipient_pk,
                                &resp,
                                &preflight_info.directory_attest_pubkey,
                            ) {
                                Ok(clue) => {
                                    println!(
                                        "UnifOMR clue from verified directory PK ({} bytes)",
                                        clue.len()
                                    );
                                    clue
                                }
                                Err(e) => {
                                    tx_status::phase("broadcast");
                                    tx_status::emit(
                                        "broadcast",
                                        "broadcast",
                                        "fail",
                                        "failed",
                                        "",
                                        None,
                                        "",
                                        None,
                                        "",
                                        &e,
                                    );
                                    return Err(format!("UnifOMR clue rejected ({e}).").into());
                                }
                            }
                        }
                        Err(e) => {
                            let reason = sync::redact_sync_error(&e.to_string());
                            tx_status::phase("broadcast");
                            tx_status::emit(
                                "broadcast",
                                "broadcast",
                                "fail",
                                "failed",
                                "",
                                None,
                                "",
                                None,
                                "",
                                &reason,
                            );
                            return Err(format!("UnifOMR clue PK lookup failed: {reason}").into());
                        }
                    }
                } else {
                    println!("Broadcasting raw transaction without UnifOMR clue (pass --to <addr> to attach clue).");
                    Vec::new()
                };
                tx_status::phase("broadcast");
                let tx_hash = tx_hash_hex(&raw_tx);
                let fallback_hash_bytes = tx_hash_bytes(&raw_tx);
                match client
                    .send_transaction(raw_tx, omr_clue.clone(), vec![], vec![], 0)
                    .await
                {
                    Ok(resp) => {
                        if !resp.error.is_empty() && resp.error != "0" {
                            tx_status::emit(
                                "broadcast",
                                "broadcast",
                                "fail",
                                "failed",
                                &tx_hash,
                                None,
                                "",
                                None,
                                "",
                                &resp.error,
                            );
                            return Err(format!("Broadcast error: {}", resp.error).into());
                        } else if !omr_clue.is_empty() && !resp.clue_accepted {
                            let reason = "lightwalletd accepted the tx but rejected the UnifOMR clue (clue_accepted=false)";
                            tx_status::emit(
                                "broadcast",
                                "broadcast",
                                "fail",
                                "failed",
                                &tx_hash,
                                None,
                                "",
                                None,
                                "",
                                reason,
                            );
                            return Err(format!("Broadcast error: {reason}").into());
                        } else {
                            let hash_bytes = if resp.tx_hash.len() == 32 {
                                resp.tx_hash.clone()
                            } else {
                                fallback_hash_bytes.unwrap_or_default()
                            };
                            match client.confirm_transaction_in_mempool(&hash_bytes).await {
                                Ok(()) => {
                                    if resp.clue_accepted {
                                        println!(
                                            "Broadcasted via lightwalletd (confirmed in mempool; UnifOMR clue hint stored, 24h TTL)"
                                        );
                                    } else {
                                        println!(
                                            "Broadcasted via lightwalletd (confirmed in mempool; awaiting block confirmation)."
                                        );
                                    }
                                    tx_status::emit(
                                        "broadcast",
                                        "broadcast",
                                        "success",
                                        "confirming",
                                        &tx_hash,
                                        Some(0),
                                        "",
                                        None,
                                        "",
                                        "",
                                    );
                                }
                                Err(e) => {
                                    let reason =
                                        format!("not confirmed in lightwalletd mempool: {e}");
                                    tx_status::emit(
                                        "broadcast",
                                        "broadcast",
                                        "fail",
                                        "failed",
                                        &tx_hash,
                                        None,
                                        "",
                                        None,
                                        "",
                                        &reason,
                                    );
                                    return Err(format!("Broadcast error: {reason}").into());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let reason = sync::redact_sync_error(&e.to_string());
                        tx_status::emit(
                            "broadcast",
                            "broadcast",
                            "fail",
                            "failed",
                            &tx_hash,
                            None,
                            "",
                            None,
                            "",
                            &reason,
                        );
                        return Err(format!("Broadcast failed: {reason}").into());
                    }
                }
            }
            TxSubcommand::Inspect { file, verify } => {
                let path = file.unwrap_or_else(|| {
                    let scoped = wallet::Wallet::last_tx_path(&args.wallet_name);
                    if scoped.exists() {
                        scoped
                    } else {
                        std::env::temp_dir().join("moonshine-last-tx.hex")
                    }
                });
                let hex_str = std::fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let raw = hex::decode(hex_str.trim()).map_err(|e| format!("hex decode: {e}"))?;
                inspect_serialized_tx(&raw, &config)?;
                if verify {
                    verify_serialized_tx(&raw, &config).await?;
                }
            }
        },
        Command::Sync {
            force_trial,
            unifomr,
            rebuild_merkle,
        } => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            let secret_keys = w.db.get_all_trial_decrypt_secrets()?;
            let network_byte = wallet::Wallet::network_byte(&config.network);

            let strict_omr = (unifomr || config.experimental_unifomr) && !force_trial;
            if !strict_omr {
                println!("Syncing with padded trial decryption...");
            } else {
                println!(
                    "Experimental UnifOMR. Funds are visible only when both wallets \
                     are registered on this lightwalletd."
                );
            }
            println!("Syncing with lightwalletd at {}...", config.server_url);

            // Always verify server proto, attestation pin, and network before
            // publishing UnifOMR clue public keys.
            let mut preflight_client = crate::client::LightwalletClient::new(
                &config.server_url,
                config.tls_pin_sha256.clone(),
            )
            .with_tor(config.use_tor);
            sync::preflight_server(
                &mut preflight_client,
                &w.db,
                &config.server_url,
                &config.network,
            )
            .await
            .map_err(|e| {
                format!(
                    "Lightwalletd preflight failed: {}",
                    sync::redact_sync_error(&e.to_string())
                )
            })?;

            if strict_omr {
                // Publish UnifOMR clue PK for every payment address (wallet-level sk_clue).
                // Fail closed: if registration fails for any address, senders would GetClue decoys.
                let clue_pk = w
                    .unifomr_clue_public_key(&config.network)
                    .map_err(|e| format!("UnifOMR clue keypair required before sync: {e}"))?;
                let pay_pks = w.recipient_pubkeys_for_omr().map_err(|e| {
                    format!("payment pubkeys required for RegisterCluePublicKey: {e}")
                })?;
                // Map each payment pubkey → owning SecretKey for ownership proofs.
                let addr_keys = w.db.get_all_address_keys()?;
                let mut sk_by_pk: std::collections::HashMap<
                    [u8; 32],
                    darkfi_sdk::crypto::SecretKey,
                > = std::collections::HashMap::new();
                for (_addr, secret_bytes, _default) in addr_keys {
                    if secret_bytes.len() < 32 {
                        continue;
                    }
                    let mut sk_arr = [0u8; 32];
                    sk_arr.copy_from_slice(&secret_bytes[..32]);
                    let Ok(sk) = darkfi_sdk::crypto::SecretKey::from_bytes(sk_arr) else {
                        continue;
                    };
                    let pk = darkfi_sdk::crypto::PublicKey::from_secret(sk).to_bytes();
                    sk_by_pk.insert(pk, sk);
                }
                let mut reg = preflight_client;
                let mut ok = 0usize;
                let mut last_err: Option<String> = None;
                let key_version = wallet::CLUE_KEY_VERSION;
                for pk_pay in pay_pks {
                    if wallet::clue_already_registered_db(
                        &w.db,
                        &config.server_url,
                        network_byte,
                        &pk_pay,
                        &clue_pk,
                    ) {
                        ok += 1;
                        continue;
                    }
                    let Some(sk) = sk_by_pk.get(&pk_pay) else {
                        last_err = Some("missing payment SecretKey for ownership proof".into());
                        continue;
                    };
                    let ownership_proof = wallet::sign_clue_pk_ownership(
                        sk,
                        network_byte,
                        key_version,
                        &pk_pay,
                        &clue_pk,
                    );
                    match reg
                        .register_clue_public_key(
                            pk_pay.to_vec(),
                            clue_pk.clone(),
                            ownership_proof,
                            key_version,
                        )
                        .await
                    {
                        Ok(()) => {
                            wallet::mark_clue_registered_db(
                                &w.db,
                                &config.server_url,
                                network_byte,
                                &pk_pay,
                                &clue_pk,
                            );
                            ok += 1;
                        }
                        Err(e) => {
                            last_err = Some(sync::redact_sync_error(&e.to_string()));
                        }
                    }
                }
                if ok == 0 || last_err.is_some() {
                    return Err(format!(
                        "RegisterCluePublicKey failed for payment address ({}). \
                     Ensure darkfi-lightwalletd with UnifOMR is reachable at {}.",
                        last_err.unwrap_or_else(|| "unknown".into()),
                        config.server_url
                    )
                    .into());
                }
                println!("Registered UnifOMR clue public key for {ok} payment address(es).");
            }

            let block_cache = {
                let cache_path = wallet::Wallet::block_cache_path(&args.wallet_name);
                match w
                    .db
                    .block_cache_key()
                    .and_then(|key| crate::block_cache::BlockCache::open(&cache_path, key))
                {
                    Ok(c) => Some(c),
                    Err(e) => {
                        tracing::warn!("block cache open failed ({e}); continuing without cache");
                        None
                    }
                }
            };

            let engine = sync::SyncEngine::new(
                w.db,
                &config.server_url,
                secret_keys,
                config.tls_pin_sha256.clone(),
                network_byte,
                force_trial,
                strict_omr,
                block_cache,
                config.use_tor,
            )
            .with_network(&config.network);

            if rebuild_merkle {
                println!("Rebuilding Money Merkle tree from LWD GetNoteCommitments (0..=tip)...");
                match engine.rebuild_money_tree_from_genesis().await {
                    Ok((appended, marked, tip)) => {
                        println!(
                            "  Merkle rebuild complete: appended={appended} marked={marked} tip={tip}"
                        );
                    }
                    Err(e) => {
                        return Err(format!(
                            "Merkle rebuild failed: {}",
                            sync::redact_sync_error(&e.to_string())
                        )
                        .into());
                    }
                }
            }

            // Multi-pass: each cycle covers ≤4096 blocks (padded OMR window);
            // loop until the wallet reaches the chain tip so a wallet far
            // behind (or freshly restored) catches up in one `sync` command.
            let mut total_scanned = 0u64;
            let mut total_found = 0u32;
            let mut total_spent = 0u32;
            let mut rate_limit_pauses = 0u32;
            let mut block_range_pauses = 0u32;
            let mut reorg_rewinds = 0u32;
            let mut warned_stale_tip = false;
            loop {
                match engine.sync_once().await {
                    Ok(result) => {
                        rate_limit_pauses = 0;
                        block_range_pauses = 0;
                        total_scanned += u64::from(result.blocks_scanned);
                        total_found += result.notes_found;
                        total_spent += result.notes_spent;
                        if result.tip_stale && !warned_stale_tip {
                            warned_stale_tip = true;
                            eprintln!(
                                "Served tip may be frozen: lightwalletd has not reached darkfid recently"
                            );
                        }
                        if result.rewound {
                            reorg_rewinds += 1;
                            if reorg_rewinds < 4 {
                                continue;
                            }
                            return Err(
                                "Repeated chain reorg rewinds during sync; aborting to avoid loop."
                                    .into(),
                            );
                        }
                        let (last_synced, _) =
                            engine.db.get_sync_state().unwrap_or((result.tip_height, 0));
                        // force-trial backfill keeps last_synced at the tip on purpose.
                        // Stop only when a cycle finds nothing left to decrypt.
                        let caught_up = if force_trial {
                            result.blocks_scanned == 0
                        } else {
                            result.blocks_scanned == 0 || last_synced >= result.tip_height
                        };
                        if caught_up {
                            println!("Sync complete:");
                            println!("  Blocks scanned: {}", total_scanned);
                            println!("  Notes found:    {}", total_found);
                            println!("  Notes spent:    {}", total_spent);
                            println!("  Chain tip:      {}", result.tip_height);
                            break;
                        }
                        println!(
                            "  ...synced to {} of {} (found {} notes so far)",
                            last_synced, result.tip_height, total_found
                        );
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let limited =
                            msg.contains("rate limit") || msg.contains("ResourceExhausted");
                        if limited && rate_limit_pauses < 24 {
                            rate_limit_pauses += 1;
                            eprintln!(
                                "Sync paused on rate limit ({rate_limit_pauses}/24): {}",
                                sync::redact_sync_error(&msg)
                            );
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            continue;
                        }
                        let block_range_full = msg.contains("too many block-range streams")
                            || msg.contains("block-range limiter closed");
                        if block_range_full && block_range_pauses < 6 {
                            block_range_pauses += 1;
                            eprintln!(
                                "Sync paused, lightwalletd block-range capacity full ({block_range_pauses}/6): {}",
                                sync::redact_sync_error(&msg)
                            );
                            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                            continue;
                        }
                        return Err(
                            format!("Sync failed: {}", sync::redact_sync_error(&msg)).into()
                        );
                    }
                }
            }
        }
        Command::Rescan => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            let (_synced, birthday) = w.db.get_sync_state()?;
            // Rescan from the wallet birthday: clear notes + Merkle tree and reset
            // last_synced_height to 0 so initial sync installs a checkpoint <= birthday.
            w.db.reset_for_rescan(0)?;
            println!(
                "Wallet state cleared and sync reset for birthday height {}. \
                 Run `moonshine sync` to rescan notes and restore the Money Merkle tree.",
                birthday
            );
        }
        Command::Status => {
            let mut client =
                client::LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            match client.get_chain_tip().await {
                Ok(tip) => {
                    println!("Connected to lightwalletd: {}", config.server_url);
                    println!("Current tip height: {}", tip.height);
                    let hex_hash = hex::encode(&tip.hash);
                    println!("Current tip hash:   {}", hex_hash);
                    match client.get_light_info().await {
                        Ok(info) if info.tip_fetched_unix > 0 => {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let age = now.saturating_sub(info.tip_fetched_unix);
                            if age > 120 {
                                println!("Tip freshness: stale (last darkfid poll {age}s ago)");
                            } else {
                                println!("Tip freshness: {age}s ago");
                            }
                        }
                        Ok(_) => {}
                        Err(e) => eprintln!(
                            "Tip freshness: unknown ({})",
                            sync::redact_sync_error(&e.to_string())
                        ),
                    }
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to get server status: {}",
                        sync::redact_sync_error(&e.to_string())
                    )
                    .into());
                }
            }
        }
        Command::Doctor => {
            println!("Running diagnostic checks...");

            // Check wallet DB
            match wallet::Wallet::open(&args.wallet_name) {
                Ok(w) => {
                    let (h, _) = w.db.get_sync_state().unwrap_or((0, 0));
                    let unspent = w.db.list_unspent().unwrap_or_default();
                    let spendable = w.db.list_unspent_full().unwrap_or_default();
                    println!("  Wallet DB:       OK (synced to {})", h);
                    println!(
                        "  Unspent notes:   {} (spendable with Merkle leaf: {})",
                        unspent.len(),
                        spendable.len()
                    );
                    let mut coin_ok = 0u32;
                    for (
                        _,
                        _,
                        val,
                        tok_id,
                        coin_b,
                        _,
                        _,
                        hook,
                        udata,
                        lpos,
                        commitment,
                        owner_secret,
                    ) in &spendable
                    {
                        use darkfi_sdk::pasta::pallas;
                        use darkfi_serial::Decodable;
                        if owner_secret.len() < 32
                            || coin_b.len() != 32
                            || udata.len() != 32
                            || commitment.len() != 32
                        {
                            continue;
                        }
                        let Ok(tok_bytes) = hex::decode(tok_id) else {
                            continue;
                        };
                        if tok_bytes.len() != 32 {
                            continue;
                        }
                        let mut tok_arr = [0u8; 32];
                        tok_arr.copy_from_slice(&tok_bytes);
                        let Ok(token_id) =
                            darkfi_money_contract::model::TokenId::from_bytes(tok_arr)
                        else {
                            continue;
                        };
                        let mut sk_arr = [0u8; 32];
                        sk_arr.copy_from_slice(&owner_secret[..32]);
                        let Ok(sk) = darkfi_sdk::crypto::SecretKey::from_bytes(sk_arr) else {
                            continue;
                        };
                        let Ok(coin_blind) =
                            pallas::Base::decode(&mut std::io::Cursor::new(coin_b))
                        else {
                            continue;
                        };
                        let Ok(user_data) = pallas::Base::decode(&mut std::io::Cursor::new(udata))
                        else {
                            continue;
                        };
                        let mut hook_bytes = [0u8; 32];
                        if hook.len() == 32 {
                            hook_bytes.copy_from_slice(hook);
                        } else if !hook.is_empty() {
                            hook_bytes[0] = hook[0];
                        }
                        let Ok(spend_hook) = darkfi_sdk::crypto::FuncId::from_bytes(hook_bytes)
                        else {
                            continue;
                        };
                        let derived = darkfi_money_contract::model::CoinAttributes {
                            public_key: darkfi_sdk::crypto::PublicKey::from_secret(sk),
                            value: *val as u64,
                            token_id,
                            spend_hook,
                            user_data,
                            blind: darkfi_sdk::crypto::Blind(coin_blind),
                        }
                        .to_coin();
                        if derived.to_bytes().as_slice() == commitment.as_slice() {
                            coin_ok += 1;
                        }
                        let hook_zero = hook.iter().all(|b| *b == 0);
                        println!(
                            "  note leaf={} value={} hook={}{}",
                            lpos,
                            val,
                            hex::encode(hook),
                            if hook_zero { " (none)" } else { " (NONZERO)" }
                        );
                    }
                    println!(
                        "  Coin soundness:  {coin_ok}/{} attributes hash to on-chain coin",
                        spendable.len()
                    );
                    if let Ok(locs) = w.db.list_unspent_note_locs() {
                        for (tx, idx, h) in locs.iter().take(8) {
                            println!(
                                "  unspent loc:     {}:{} height={}",
                                &tx[..tx.len().min(8)],
                                idx,
                                h
                            );
                        }
                    }
                    if !unspent.is_empty() {
                        let tok = &unspent[0].3;
                        println!(
                            "  Native DRK id:   {}",
                            crate::db::WalletDb::dark_token_id_hex()
                        );
                        println!("  First note tok:  {}", tok);
                    }
                    match w.db.list_owned_commitments() {
                        Ok(cs) => {
                            let lens: Vec<usize> = cs.iter().map(|c| c.len()).take(8).collect();
                            println!("  Commitments:     {} (sample lens {:?})", cs.len(), lens);
                            if let Some(c) = cs.first() {
                                println!("  First coin hex:  {}", hex::encode(c));
                            }
                        }
                        Err(e) => println!("  Commitments:     ERROR ({e})"),
                    }
                    match (w.db.get_meta("tree_state"), w.db.list_unspent_full()) {
                        (Ok(Some(tree_bytes)), Ok(rows)) => {
                            match darkfi_serial::Decodable::decode(&mut std::io::Cursor::new(
                                &tree_bytes,
                            )) {
                                Ok(tree) => {
                                    let tree: darkfi_sdk::crypto::MerkleTree = tree;
                                    let tip = tree.root(0).map(|r| hex::encode(r.to_bytes()));
                                    println!(
                                        "  Merkle tip:      {}",
                                        tip.as_deref().unwrap_or("-")
                                    );
                                    let mut ok = 0u32;
                                    let mut bad = 0u32;
                                    for row in &rows {
                                        let lpos = row.9;
                                        let commitment = &row.10;
                                        if commitment.len() != 32 {
                                            bad += 1;
                                            continue;
                                        }
                                        let mut arr = [0u8; 32];
                                        arr.copy_from_slice(commitment);
                                        let Some(node) =
                                            darkfi_sdk::crypto::MerkleNode::from_bytes(arr)
                                        else {
                                            bad += 1;
                                            continue;
                                        };
                                        let pos: darkfi_sdk::bridgetree::Position =
                                            (lpos as u64).into();
                                        match crate::tx_builder::assert_witness_at_tip(
                                            &tree, node, pos,
                                        ) {
                                            Ok(_) => ok += 1,
                                            Err(e) => {
                                                bad += 1;
                                                eprintln!("  Merkle witness leaf {lpos}: {e}");
                                            }
                                        }
                                    }
                                    println!(
                                        "  Merkle witnesses:{ok}/{} hash to tip (bad={bad})",
                                        rows.len()
                                    );
                                }
                                Err(e) => println!("  Merkle tree:     decode failed ({e})"),
                            }
                        }
                        _ => println!("  Merkle tree:     missing (sync --rebuild-merkle)"),
                    }
                }
                Err(_) => println!("  Wallet DB:       NOT FOUND"),
            }

            // Check server connectivity
            let mut client =
                client::LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            match client.get_status().await {
                Ok(_) => println!("  RPC Connection:  OK"),
                Err(e) => eprintln!(
                    "  RPC Connection:  FAILED ({})",
                    sync::redact_sync_error(&e.to_string())
                ),
            }

            // Check TLS / pin policy
            let local = client::host_is_loopback(&config.server_url);
            if config.server_url.starts_with("https://") {
                if config.tls_pin_sha256.is_some() || local {
                    println!("  TLS/Security:    OK (pin configured or localhost)");
                } else {
                    println!("  TLS/Security:    FAIL — remote HTTPS needs tls_pin_sha256");
                }
            } else if local {
                println!("  TLS/Security:    OK (localhost cleartext allowed)");
            } else {
                println!("  TLS/Security:    FAIL — remote cleartext refused (use https:// + tls_pin_sha256)");
            }

            let sync_scheme = if config.experimental_unifomr {
                "UnifOMR (0x05) [experimental feature flag active]"
            } else {
                "Padded trial decryption (default; UnifOMR available via --unifomr)"
            };
            println!("  Sync Scheme:     {sync_scheme}");
        }
        Command::Prune => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            let result = pruning::prune_wallet(&w.db)?;
            println!("Pruning complete: {} notes removed", result.notes_pruned);
        }
        Command::Config {
            server_url,
            network,
            use_tor,
            tls_pin,
            experimental_unifomr,
        } => {
            if server_url.is_none()
                && network.is_none()
                && use_tor.is_none()
                && tls_pin.is_none()
                && experimental_unifomr.is_none()
            {
                println!("Configuration:");
                println!("  Server URL:           {}", config.server_url);
                println!("  Network:              {}", config.network);
                println!("  Use Tor:              {}", config.use_tor);
                println!(
                    "  TLS Pin SHA-256:      {}",
                    config.tls_pin_sha256.as_deref().unwrap_or("(none)")
                );
                println!(
                    "  Experimental UnifOMR: {} (default: false, trial decrypt)",
                    config.experimental_unifomr
                );
                println!(
                    "  Config Path:          {}",
                    config::Config::config_path().display()
                );
            } else {
                // Start from the saved file, not this run's settings: a one-off
                // `--server` must not be written back, and an unparsable file must
                // not be replaced with defaults.
                let mut config = config::Config::load_for_update()?;
                if let Some(s) = server_url {
                    // Fail-closed: refuse remote cleartext (match mobile / client connect).
                    let loopback = client::host_is_loopback(&s);
                    let is_https = s.trim().to_ascii_lowercase().starts_with("https://");
                    if !is_https && !loopback {
                        return Err(
                            "remote cleartext server URL refused. \
                             Use https:// for remote lightwalletd, or http://127.0.0.1 / localhost."
                                .into(),
                        );
                    }
                    config.server_url = s;
                }
                if let Some(n) = network {
                    config.network = wallet::Wallet::validate_network_name(&n)?;
                }
                if let Some(t) = use_tor {
                    config.use_tor = t;
                }
                if let Some(pin) = tls_pin {
                    config.tls_pin_sha256 = if pin.is_empty() || pin == "none" {
                        None
                    } else {
                        Some(pin)
                    };
                }
                if let Some(u) = experimental_unifomr {
                    config.experimental_unifomr = u;
                }
                config.save()?;
                println!("Configuration updated successfully.");
            }
        }
        Command::Version => {
            println!("Moonshine CLI version {}", env!("CARGO_PKG_VERSION"));
            println!(
                "  Sync Scheme:  Padded trial decryption (default) / UnifOMR (0x05, experimental)"
            );
            println!("  Privacy:      Block range padding, jitter, error redaction, ephemeral block cache");
        }
        Command::ResetAttestPin => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            wallet::reset_directory_attest_pin(&w.db, &config.server_url)?;
            println!(
                "Cleared the directory attestation pin for {}.",
                config.server_url
            );
        }
        Command::Token { sub } => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            ops_dispatch::run_token(&w, &config, sub).await?;
        }
        Command::Dao { sub } => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            ops_dispatch::run_dao(&w, &config, sub).await?;
        }
        Command::Contract { sub } => {
            let w = wallet::Wallet::open(&args.wallet_name)?;
            w.ensure_network_matches(&config.network)?;
            ops_dispatch::run_contract(&w, &config, sub).await?;
        }
    }
    Ok(())
}

fn inspect_serialized_tx(raw: &[u8], config: &config::Config) -> Result<(), Box<dyn Error>> {
    use darkfi::tx::Transaction;
    use darkfi_money_contract::{
        model::{MoneyFeeParamsV1, MoneyTransferParamsV1},
        MoneyFunction,
    };
    use darkfi_serial::{deserialize, Decodable};

    let tx: Transaction = Decodable::decode(&mut std::io::Cursor::new(raw))?;
    println!("TX hash:     {}", tx.hash());
    println!("TX size:     {} bytes", raw.len());
    println!(
        "calls={} proofs={} signatures={}",
        tx.calls.len(),
        tx.proofs.len(),
        tx.signatures.len()
    );
    for (i, call) in tx.calls.iter().enumerate() {
        let n_proofs = tx.proofs.get(i).map(|p| p.len()).unwrap_or(0);
        let n_sigs = tx.signatures.get(i).map(|s| s.len()).unwrap_or(0);
        println!(
            "call[{i}] cid={} parent={:?} children={:?} data={} proofs={n_proofs} sigs={n_sigs}",
            call.data.contract_id,
            call.parent_index,
            call.children_indexes,
            call.data.data.len()
        );
        if call.data.data.is_empty() {
            continue;
        }
        let func = match MoneyFunction::try_from(call.data.data[0]) {
            Ok(f) => f,
            Err(_) => {
                println!("  func=0x{:02x} (unknown)", call.data.data[0]);
                continue;
            }
        };
        println!("  func={func:?}");
        match func {
            MoneyFunction::TransferV1 => {
                let params: MoneyTransferParamsV1 = deserialize(&call.data.data[1..])?;
                println!(
                    "  inputs={} outputs={}",
                    params.inputs.len(),
                    params.outputs.len()
                );
                for (j, inp) in params.inputs.iter().enumerate() {
                    println!(
                        "  in[{j}] merkle_root={} nullifier={} tx_local={}",
                        hex::encode(inp.merkle_root.to_bytes()),
                        hex::encode(inp.nullifier.to_bytes()),
                        inp.tx_local
                    );
                }
                for (j, out) in params.outputs.iter().enumerate() {
                    println!(
                        "  out[{j}] coin={} tx_local={}",
                        hex::encode(out.coin.to_bytes()),
                        out.tx_local
                    );
                }
            }
            MoneyFunction::FeeV1 => {
                if call.data.data.len() < 9 {
                    println!("  fee call too short");
                    continue;
                }
                let fee: u64 = deserialize(&call.data.data[1..9])?;
                let params: MoneyFeeParamsV1 = deserialize(&call.data.data[9..])?;
                println!("  paid_fee={fee}");
                println!(
                    "  in merkle_root={} nullifier={} tx_local={}",
                    hex::encode(params.input.merkle_root.to_bytes()),
                    hex::encode(params.input.nullifier.to_bytes()),
                    params.input.tx_local
                );
                println!(
                    "  out coin={} tx_local={}",
                    hex::encode(params.output.coin.to_bytes()),
                    params.output.tx_local
                );
            }
            _ => {}
        }
    }
    println!("TX hash: {}", tx.hash());
    println!("Explorer: {}/tx/{}", config.explorer_base_url(), tx.hash());
    Ok(())
}

fn commit_xy(
    point: darkfi_sdk::pasta::pallas::Point,
) -> Result<
    (
        darkfi_sdk::pasta::pallas::Base,
        darkfi_sdk::pasta::pallas::Base,
    ),
    Box<dyn Error>,
> {
    use darkfi_sdk::crypto::pasta_prelude::{Curve, CurveAffine};
    let coords = point.to_affine().coordinates();
    if bool::from(coords.is_none()) {
        return Err("value commitment is the identity".into());
    }
    let coords = coords.unwrap();
    Ok((*coords.x(), *coords.y()))
}

async fn verify_serialized_tx(raw: &[u8], config: &config::Config) -> Result<(), Box<dyn Error>> {
    use darkfi::tx::Transaction;
    use darkfi::zk::{proof::VerifyingKey, vm::ZkCircuit, vm_heap::empty_witnesses};
    use darkfi::zkas::ZkBinary;
    use darkfi_money_contract::{
        model::{MoneyFeeParamsV1, MoneyTransferParamsV1},
        MoneyFunction, MONEY_CONTRACT_ZKAS_BURN_NS_V1, MONEY_CONTRACT_ZKAS_FEE_NS_V1,
        MONEY_CONTRACT_ZKAS_MINT_NS_V1,
    };
    use darkfi_sdk::crypto::{FuncId, PublicKey};
    use darkfi_serial::{deserialize, Decodable};
    use std::collections::HashMap;

    let tx: Transaction = Decodable::decode(&mut std::io::Cursor::new(raw))?;
    println!("\nVerifying ZK proofs and signatures (lightwalletd zkas)...");

    let mut client =
        client::LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
            .with_tor(config.use_tor);
    let zkas = client
        .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
        .await?
        .bincodes;
    for kv in &zkas {
        println!(
            "  zkas {} len={} sha256={}",
            kv.namespace,
            kv.bincode.len(),
            hex::encode(&sha2_256(&kv.bincode)[..8])
        );
    }

    let mut vk_ns: HashMap<String, VerifyingKey> = HashMap::new();
    for kv in &zkas {
        if ![
            MONEY_CONTRACT_ZKAS_BURN_NS_V1,
            MONEY_CONTRACT_ZKAS_MINT_NS_V1,
            MONEY_CONTRACT_ZKAS_FEE_NS_V1,
        ]
        .contains(&kv.namespace.as_str())
        {
            continue;
        }
        println!("  building VK {}...", kv.namespace);
        let zkbin = ZkBinary::decode(&kv.bincode, false)?;
        let circuit = ZkCircuit::new(empty_witnesses(&zkbin)?, &zkbin);
        vk_ns.insert(kv.namespace.clone(), VerifyingKey::build(zkbin.k, &circuit));
    }

    let mut zkp_table = Vec::new();
    let mut sig_table = Vec::new();
    for call in &tx.calls {
        if call.data.data.is_empty() {
            zkp_table.push(vec![]);
            sig_table.push(vec![]);
            continue;
        }
        let func =
            MoneyFunction::try_from(call.data.data[0]).map_err(|_| "unknown money function")?;
        let spend_hook = match call.parent_index {
            Some(_) => {
                return Err("inspect verify does not yet handle parent spend_hook".into());
            }
            None => FuncId::none(),
        };
        match func {
            MoneyFunction::TransferV1 => {
                let params: MoneyTransferParamsV1 = deserialize(&call.data.data[1..])?;
                let mut zkp = Vec::new();
                let mut sigs: Vec<PublicKey> = Vec::new();
                for input in &params.inputs {
                    let value_coords = commit_xy(input.value_commit)?;
                    let (sig_x, sig_y) = input.signature_public.xy();
                    zkp.push((
                        MONEY_CONTRACT_ZKAS_BURN_NS_V1.to_string(),
                        vec![
                            input.nullifier.inner(),
                            value_coords.0,
                            value_coords.1,
                            input.token_commit,
                            input.merkle_root.inner(),
                            input.user_data_enc,
                            spend_hook.inner(),
                            sig_x,
                            sig_y,
                        ],
                    ));
                    sigs.push(input.signature_public);
                }
                for output in &params.outputs {
                    let value_coords = commit_xy(output.value_commit)?;
                    zkp.push((
                        MONEY_CONTRACT_ZKAS_MINT_NS_V1.to_string(),
                        vec![
                            output.coin.inner(),
                            value_coords.0,
                            value_coords.1,
                            output.token_commit,
                        ],
                    ));
                }
                zkp_table.push(zkp);
                sig_table.push(sigs);
            }
            MoneyFunction::FeeV1 => {
                if call.data.data.len() < 9 {
                    return Err("FeeV1 call data shorter than 9 bytes".into());
                }
                let params: MoneyFeeParamsV1 = deserialize(&call.data.data[9..])?;
                let input_value_coords = commit_xy(params.input.value_commit)?;
                let output_value_coords = commit_xy(params.output.value_commit)?;
                let (sig_x, sig_y) = params.input.signature_public.xy();
                zkp_table.push(vec![(
                    MONEY_CONTRACT_ZKAS_FEE_NS_V1.to_string(),
                    vec![
                        params.input.nullifier.inner(),
                        input_value_coords.0,
                        input_value_coords.1,
                        params.input.token_commit,
                        params.input.merkle_root.inner(),
                        params.input.user_data_enc,
                        sig_x,
                        sig_y,
                        params.output.coin.inner(),
                        output_value_coords.0,
                        output_value_coords.1,
                    ],
                )]);
                sig_table.push(vec![params.input.signature_public]);
            }
            _ => {
                zkp_table.push(vec![]);
                sig_table.push(vec![]);
            }
        }
    }

    match tx.verify_sigs(sig_table) {
        Ok(()) => println!("  signatures: OK"),
        Err(e) => println!("  signatures: FAIL ({e})"),
    }

    let mut vks: HashMap<[u8; 32], HashMap<String, VerifyingKey>> = HashMap::new();
    vks.insert(
        darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_bytes(),
        vk_ns,
    );
    match tx.verify_zkps(&vks, zkp_table).await {
        Ok(()) => println!("  zk proofs:   OK"),
        Err(e) => println!("  zk proofs:   FAIL ({e})"),
    }

    use darkfi_money_contract::model::DARK_TOKEN_ID;
    use darkfi_sdk::crypto::poseidon_hash;
    use darkfi_sdk::pasta::group::Group;
    use darkfi_sdk::pasta::pallas;
    use futures::StreamExt;
    let mut nf_watch: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for (i, call) in tx.calls.iter().enumerate() {
        if call.data.data.is_empty() {
            continue;
        }
        match MoneyFunction::try_from(call.data.data[0]) {
            Ok(MoneyFunction::TransferV1) => {
                let params: MoneyTransferParamsV1 = deserialize(&call.data.data[1..])?;
                let mut acc = pallas::Point::identity();
                for inp in &params.inputs {
                    acc += inp.value_commit;
                    nf_watch.insert(inp.nullifier.to_bytes().to_vec());
                }
                for out in &params.outputs {
                    acc -= out.value_commit;
                }
                println!(
                    "  transfer[{i}] value-commit identity: {}",
                    acc == pallas::Point::identity()
                );
            }
            Ok(MoneyFunction::FeeV1) => {
                if call.data.data.len() < 9 {
                    return Err("FeeV1 call data shorter than 9 bytes".into());
                }
                let fee: u64 = deserialize(&call.data.data[1..9])?;
                let params: MoneyFeeParamsV1 = deserialize(&call.data.data[9..])?;
                nf_watch.insert(params.input.nullifier.to_bytes().to_vec());
                let native = poseidon_hash([DARK_TOKEN_ID.inner(), params.token_blind.inner()]);
                println!(
                    "  fee[{i}] native token_commit match: {}",
                    params.input.token_commit == native && params.output.token_commit == native
                );
                let mut acc = params.input.value_commit;
                acc -= params.output.value_commit;
                acc -= darkfi_sdk::crypto::pedersen_commitment_u64(fee, params.fee_value_blind);
                println!(
                    "  fee[{i}] value-commit identity: {}",
                    acc == pallas::Point::identity()
                );
            }
            _ => {}
        }
    }

    println!(
        "  scanning LWD nullifiers for {} input(s)...",
        nf_watch.len()
    );
    let tip = client.get_chain_tip().await?.height;
    let mut start = 0u32;
    let mut seen = 0u32;
    let mut found = 0u32;
    while start <= tip {
        let end = start
            .saturating_add(sync::MAX_BLOCKS_PER_REQUEST - 1)
            .min(tip);
        let (pad_start, pad_end) = sync::require_padded_range(start, end, tip)?;
        let mut stream = client.get_nullifiers(pad_start, pad_end).await?;
        while let Some(item) = stream.next().await {
            let upd = item?;
            if !sync::height_in_scan_window(upd.height, start, end) {
                continue;
            }
            seen += upd.nullifiers.len() as u32;
            for n in upd.nullifiers {
                if nf_watch.contains(&n) {
                    found += 1;
                    println!(
                        "  NULLIFIER ALREADY ON CHAIN at height {} nf={}",
                        upd.height,
                        hex::encode(&n)
                    );
                }
            }
        }
        start = end.saturating_add(1);
        if start == 0 {
            break;
        }
    }
    println!(
        "  nullifier scan: {seen} revealed, on-chain matches={found} (0 means unspent on LWD)"
    );
    Ok(())
}

fn tx_hash_hex(raw: &[u8]) -> String {
    use darkfi::tx::Transaction;
    use darkfi_serial::Decodable;
    match Transaction::decode(&mut std::io::Cursor::new(raw)) {
        Ok(tx) => format!("{}", tx.hash()),
        Err(_) => "-".into(),
    }
}

fn tx_hash_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    use darkfi::tx::Transaction;
    use darkfi_serial::Decodable;
    Transaction::decode(&mut std::io::Cursor::new(raw))
        .ok()
        .map(|tx| tx.hash().inner().to_vec())
}

fn display_kind<'a>(kind: &'a str, direction: &'a str) -> &'a str {
    match kind {
        "" | "transfer" => {
            if direction == "incoming" {
                "receive"
            } else {
                "send"
            }
        }
        other => other,
    }
}

fn sha2_256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// Verify GetCluePublicKey directory attestation, then build a UnifOMR clue.
/// Clues for the sender's change outputs. Output 0 keeps the recipient clue.
/// Compact index of the payment. Own change and fee indexes are `self_indexes`
/// across `total_outputs` non-tx-local outputs. Returns the first non-self output
/// index when present (external send), or `0` when all outputs belong to self.
fn payment_index_from_self(self_indexes: &[u32], total_outputs: u32) -> u32 {
    (0..total_outputs)
        .find(|idx| !self_indexes.contains(idx))
        .unwrap_or(0)
}

fn self_change_clues(
    network: &str,
    w: &wallet::Wallet,
    payment_clue: &[u8],
    payment_index: u32,
    indices: &[u32],
) -> Vec<crate::client::proto::OutputOmrClue> {
    if payment_clue.is_empty() {
        return Vec::new();
    }
    let Ok(secret) = w.wallet_secret_bytes() else {
        return Vec::new();
    };
    let net = wallet::Wallet::network_byte(network);
    let Ok((_sk, pk)) = darkfi_lightwalletd::unifomr::clue_keypair_from_wallet(&secret, net) else {
        return Vec::new();
    };
    // A fresh ciphertext per output. Lightwalletd used to keep only the first
    // copy of identical clue bytes, which left the fee output out of the digest.
    indices
        .iter()
        .copied()
        .filter(|idx| *idx != payment_index)
        .map(|output_index| crate::client::proto::OutputOmrClue {
            output_index,
            omr_clue: darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(&pk),
        })
        .collect()
}

fn verified_unifomr_clue(
    network_byte: u8,
    recipient_pk: &[u8; 32],
    resp: &client::proto::CluePublicKey,
    attest_pk: &[u8],
) -> Result<Vec<u8>, String> {
    if resp.clue_public_key.is_empty() {
        return Err("empty clue public key".into());
    }
    if attest_pk.len() != 32 {
        return Err("GetLightInfo missing directory_attest_pubkey; upgrade lightwalletd".into());
    }
    darkfi_lightwalletd::unifomr::verify_directory_attestation(
        attest_pk,
        network_byte,
        resp.key_version,
        recipient_pk,
        &resp.clue_public_key,
        &resp.ownership_proof,
    )?;
    let pk = darkfi_lightwalletd::unifomr::deserialize_public_key(&resp.clue_public_key)
        .map_err(|e| format!("invalid UnifOMR clue public key: {e}"))?;
    Ok(darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(&pk))
}

/// Where `wallet export` may place the UnifOMR detection key.
#[derive(Debug, PartialEq, Eq)]
enum DetectionKeyExport {
    /// Print the hex on a terminal. Never chosen for a pipe or file redirect.
    PrintToTty,
    /// Write the hex to a new file. The key itself is not printed.
    WriteFile(std::path::PathBuf),
}

/// Refuse to print the detection key unless `--show-secret` is set on a TTY.
/// `--out` writes a new file and does not print the key, even if `--show-secret`
/// is also set.
fn plan_detection_key_export(
    show_secret: bool,
    stdout_is_tty: bool,
    out: Option<std::path::PathBuf>,
) -> Result<DetectionKeyExport, String> {
    if let Some(path) = out {
        if path.as_os_str().is_empty() {
            return Err("detection key output path is empty".into());
        }
        return Ok(DetectionKeyExport::WriteFile(path));
    }
    if show_secret && stdout_is_tty {
        return Ok(DetectionKeyExport::PrintToTty);
    }
    if show_secret {
        return Err(
            "Refusing to print the UnifOMR detection key: stdout is not a TTY. \
             Re-run in a terminal with --show-secret, or pass --out <path>."
                .into(),
        );
    }
    Err(
        "Refusing to print the UnifOMR detection key. \
         Pass --show-secret to print it on a TTY, or --out <path> to write it to a new mode-0600 file."
            .into(),
    )
}

#[cfg(test)]
mod broadcast_helper_tests {
    use super::*;

    #[test]
    fn test_payment_index_from_self() {
        // Payment at 0, change at 1.
        assert_eq!(payment_index_from_self(&[1], 2), 0);
        // Change at 0, payment at 1 (previously buggy!).
        assert_eq!(payment_index_from_self(&[0], 2), 1);
        // Self-transfer: all outputs belong to self -> payment at 0.
        assert_eq!(payment_index_from_self(&[0, 1], 2), 0);
        // No self outputs -> payment at 0.
        assert_eq!(payment_index_from_self(&[], 1), 0);
    }
}

#[cfg(test)]
mod detection_key_export_tests {
    use super::{plan_detection_key_export, DetectionKeyExport};

    #[test]
    fn export_refuses_to_print_without_show_secret() {
        let err = plan_detection_key_export(false, true, None).unwrap_err();
        assert!(err.contains("--show-secret"));
        assert!(plan_detection_key_export(false, false, None).is_err());
    }

    #[test]
    fn export_prints_only_on_a_tty_with_show_secret() {
        assert_eq!(
            plan_detection_key_export(true, true, None).unwrap(),
            DetectionKeyExport::PrintToTty
        );
        let err = plan_detection_key_export(true, false, None).unwrap_err();
        assert!(err.contains("not a TTY"));
        assert!(err.contains("--out"));
    }

    #[test]
    fn export_out_writes_a_file_and_does_not_print_the_key() {
        let path = std::path::PathBuf::from("/tmp/moonshine-detection-key.hex");
        assert_eq!(
            plan_detection_key_export(false, true, Some(path.clone())).unwrap(),
            DetectionKeyExport::WriteFile(path.clone())
        );
        assert_eq!(
            plan_detection_key_export(true, true, Some(path.clone())).unwrap(),
            DetectionKeyExport::WriteFile(path)
        );
        assert!(plan_detection_key_export(false, false, Some(std::path::PathBuf::new())).is_err());
    }
}
