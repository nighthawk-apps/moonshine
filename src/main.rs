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
mod client;
mod coins;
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
mod send;
mod sync;
mod token;
mod tor;
mod tx_builder;
mod tx_inspect;
mod tx_status;
mod wallet;

#[derive(Parser, Debug)]
#[command(
    name = "moonshine",
    version,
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
    /// Delete the active wallet's database and sidecar files. Funds stay
    /// recoverable only from the mnemonic.
    Delete {
        /// Skip the confirmation prompt (required when stdin is not a terminal).
        #[arg(long)]
        yes: bool,
    },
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
    /// Build, prove and broadcast a transfer.
    Send(send::SendArgs),
    List,
    Show {
        hash: String,
    },
    Broadcast {
        hex: String,
        /// Recipient DarkFi address (when broadcasting under experimental UnifOMR with clue).
        #[arg(long)]
        to: Option<String>,
        /// Compact output index for the recipient's UnifOMR clue
        /// (required with --to when no local wallet is open).
        #[arg(long)]
        clue_output_index: Option<u32>,
    },
    /// Decode a serialized tx hex file, or this wallet's last-tx hex.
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

    // Banner on stderr so stdout carries only command output (invoices, paths).
    eprintln!("Moonshine CLI Wallet v{}", env!("CARGO_PKG_VERSION"));

    match args.cmd {
        Command::Wallet { sub } => match sub {
            WalletSubcommand::Create { name, birthday } => {
                wallet::Wallet::precheck_create(&name)?;
                // Resolve the birthday before generating a seed so an unreachable
                // lightwalletd never leaves a new wallet that rescans from genesis.
                // Preflight (proto + chain) runs before the tip read.
                let height = match birthday {
                    Some(height) => height,
                    None => {
                        let mut client = client::LightwalletClient::new(
                            &config.server_url,
                            config.tls_pin_sha256.clone(),
                        )
                        .with_tor(config.use_tor);
                        sync::preflight_server(&mut client, &config.network)
                            .await
                            .map_err(|e| {
                                format!(
                                    "Lightwalletd preflight failed: {}. No wallet was created.",
                                    sync::redact_sync_error(&e.to_string())
                                )
                            })?;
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
                wallet::Wallet::create(&name, &config.network, height)?;
                println!("Set wallet birthday to height {}.", height);
            }
            WalletSubcommand::Import {
                name,
                words: arg_words,
                stdin,
                birthday,
            } => {
                let words = {
                    use zeroize::Zeroizing;
                    Zeroizing::new(if stdin {
                        use std::io::Read;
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
                        let mut input = Zeroizing::new(String::new());
                        std::io::stdin().read_line(&mut input)?;
                        input
                            .split_whitespace()
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()
                    })
                };
                if !(21..=22).contains(&words.len()) {
                    return Err(format!(
                        "Expected 21-22 word DarkFi mnemonic, got {}.",
                        words.len()
                    )
                    .into());
                }
                wallet::Wallet::import(&name, &words, &config.network, birthday)?;
                if let Some(height) = birthday {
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
            WalletSubcommand::Delete { yes } => {
                if !yes {
                    confirm_wallet_delete(&args.wallet_name)?;
                }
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
                        println!(
                            "\n  ╔══════════════════════════════════════════════════════════════════════╗"
                        );
                        println!(
                            "  ║  Your DarkFi Receive Address                                      ║"
                        );
                        println!(
                            "  ╠══════════════════════════════════════════════════════════════════════╣"
                        );
                        println!("  ║  {}  ║", addr);
                        println!(
                            "  ╚══════════════════════════════════════════════════════════════════════╝"
                        );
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
            TxSubcommand::Send(send_args) => {
                send::run(&args.wallet_name, &config, send_args).await?;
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
                        if let Some(memo) = &tx.memo
                            && !memo.is_empty()
                        {
                            println!("           memo: {}", memo);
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
                        if let Some(memo) = &tx.memo
                            && !memo.is_empty()
                        {
                            println!("  Memo:         {}", memo);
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
            TxSubcommand::Broadcast {
                hex,
                to,
                clue_output_index,
            } => {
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
                        tx_status::emit_failure("broadcast", "build", "", &reason);
                        return Err(reason.into());
                    }
                };
                if clue_output_index.is_some() && to.is_none() {
                    let reason = "--clue-output-index requires --to";
                    tx_status::emit_failure("broadcast", "build", "", reason);
                    return Err(reason.into());
                }
                let maybe_wallet =
                    if std::path::Path::new(&wallet::Wallet::db_path(&args.wallet_name)).exists() {
                        let w = wallet::Wallet::open(&args.wallet_name)?;
                        w.ensure_network_matches(&config.network)?;
                        Some(w)
                    } else {
                        None
                    };
                if config.experimental_unifomr
                    && to.is_some()
                    && maybe_wallet.is_none()
                    && clue_output_index.is_none()
                {
                    let reason = "Walletless `tx broadcast --to` requires `--clue-output-index <index>` because transaction outputs are shuffled.";
                    tx_status::emit_failure("broadcast", "build", "", reason);
                    return Err(reason.into());
                }
                let decoded_outputs = if config.experimental_unifomr && to.is_some() {
                    let tx = {
                        use darkfi::tx::Transaction;
                        use darkfi_serial::Decodable;
                        Transaction::decode(&mut std::io::Cursor::new(&raw_tx)).map_err(|e| {
                            let reason = format!("Invalid DarkFi transaction: {e}");
                            tx_status::emit_failure("broadcast", "build", "", &reason);
                            reason
                        })?
                    };
                    Some(
                        ops_dispatch::visible_money_output_notes(&tx)
                            .await
                            .map_err(|e| {
                                let reason = format!("Failed to parse Money outputs: {e}");
                                tx_status::emit_failure("broadcast", "build", "", &reason);
                                reason
                            })?,
                    )
                } else {
                    None
                };
                match sync::preflight_server(&mut client, &config.network).await {
                    Ok(_) => {}
                    Err(e) => {
                        let reason = format!(
                            "Lightwalletd preflight failed: {}",
                            sync::redact_sync_error(&e.to_string())
                        );
                        tx_status::phase("broadcast");
                        tx_status::emit_failure("broadcast", "broadcast", "", &reason);
                        return Err(reason.into());
                    }
                };
                let (omr_clue_output_index, omr_clue, extra_omr_clues) = if !config
                    .experimental_unifomr
                {
                    (0u32, Vec::new(), Vec::new())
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
                    // Isolate the Tor circuit between the bucket lookup and SendTransaction.
                    let mut clue_client = client::LightwalletClient::new(
                        &config.server_url,
                        config.tls_pin_sha256.clone(),
                    )
                    .with_tor(config.use_tor);
                    let recipient_clue_pk = match clue_client.lookup_clue_key(&recipient_pk).await {
                        Ok(None) => {
                            println!(
                                "Recipient has no UnifOMR clue key on this server; \
                                     broadcasting without a recipient clue (trial decryption finds it)."
                            );
                            None
                        }
                        Ok(Some(entry)) => {
                            let network_byte = wallet::Wallet::network_byte(&config.network);
                            match send::verified_unifomr_clue_pk(
                                network_byte,
                                &recipient_pk,
                                &entry,
                            ) {
                                Ok(pk) => Some(pk),
                                Err(e) => {
                                    tx_status::phase("broadcast");
                                    tx_status::emit_failure("broadcast", "broadcast", "", &e);
                                    return Err(format!("UnifOMR clue rejected ({e}).").into());
                                }
                            }
                        }
                        Err(e) => {
                            let reason = sync::redact_sync_error(&e.to_string());
                            tx_status::phase("broadcast");
                            tx_status::emit_failure("broadcast", "broadcast", "", &reason);
                            return Err(format!("UnifOMR clue PK lookup failed: {reason}").into());
                        }
                    };
                    let wallet_secrets = maybe_wallet
                        .as_ref()
                        .map(ops_dispatch::collect_wallet_secrets)
                        .transpose()?;
                    let own_clue_pk = maybe_wallet
                        .as_ref()
                        .and_then(|w| w.own_clue_public_key(&config.network).ok());
                    let outputs = decoded_outputs.as_deref().unwrap_or(&[]);
                    let planned = plan_broadcast_omr_clues(
                        outputs,
                        wallet_secrets.as_deref(),
                        own_clue_pk.as_ref(),
                        recipient_clue_pk.as_ref(),
                        true,
                        clue_output_index,
                    )
                    .inspect_err(|reason| {
                        tx_status::phase("broadcast");
                        tx_status::emit_failure("broadcast", "broadcast", "", reason);
                    })?;
                    if !planned.1.is_empty() {
                        println!(
                            "UnifOMR clue to the recipient-signed key at output {} ({} bytes, {} extra clue(s))",
                            planned.0,
                            planned.1.len(),
                            planned.2.len()
                        );
                    }
                    planned
                } else {
                    println!(
                        "Broadcasting raw transaction without UnifOMR clue (pass --to <addr> to attach clue)."
                    );
                    (0u32, Vec::new(), Vec::new())
                };
                tx_status::phase("broadcast");
                let tx_hash = tx_hash_hex(&raw_tx);
                let fallback_hash_bytes = tx_hash_bytes(&raw_tx);
                match client
                    .send_transaction(
                        raw_tx,
                        omr_clue.clone(),
                        vec![],
                        extra_omr_clues.clone(),
                        omr_clue_output_index,
                    )
                    .await
                {
                    Ok(resp) => {
                        if let Err(rpc_err) = client::check_send_response_error(&resp) {
                            tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &rpc_err);
                            return Err(format!("Broadcast error: {rpc_err}").into());
                        } else if let Err(clue_err) =
                            client::check_send_clue_accepted(&resp, &omr_clue, &extra_omr_clues)
                        {
                            tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &clue_err);
                            return Err(format!("Broadcast error: {clue_err}").into());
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
                                    tx_status::emit_failure(
                                        "broadcast",
                                        "broadcast",
                                        &tx_hash,
                                        &reason,
                                    );
                                    return Err(format!("Broadcast error: {reason}").into());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let mut reason = sync::redact_sync_error(&e.to_string());
                        if e.may_have_landed() {
                            reason.push_str(" (the transaction may have been sent)");
                        }
                        tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &reason);
                        return Err(format!("Broadcast failed: {reason}").into());
                    }
                }
            }
            TxSubcommand::Inspect { file, verify } => {
                let path = file.unwrap_or_else(|| wallet::Wallet::last_tx_path(&args.wallet_name));
                let hex_str = std::fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let raw = hex::decode(hex_str.trim()).map_err(|e| format!("hex decode: {e}"))?;
                tx_inspect::inspect_serialized_tx(&raw, &config)?;
                if verify {
                    tx_inspect::verify_serialized_tx(&raw, &config).await?;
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

            // Always verify the server proto and network before publishing
            // UnifOMR clue public keys.
            let mut preflight_client = crate::client::LightwalletClient::new(
                &config.server_url,
                config.tls_pin_sha256.clone(),
            )
            .with_tor(config.use_tor);
            sync::preflight_server(&mut preflight_client, &config.network)
                .await
                .map_err(|e| {
                    format!(
                        "Lightwalletd preflight failed: {}",
                        sync::redact_sync_error(&e.to_string())
                    )
                })?;

            if strict_omr {
                // Publish a per-address UnifOMR clue PK for every payment address
                // (one wallet clue secret, unlinkable public keys).
                // Each address is registered on its own client. With Tor, every
                // dial uses `isolated_client()`, so the sub-addresses do not
                // share a circuit. Fail closed if any registration fails.
                let mut pay_pks = w.recipient_pubkeys_for_omr().map_err(|e| {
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
                let mut ok = 0usize;
                let mut last_err: Option<String> = None;
                let key_version = wallet::CLUE_KEY_VERSION;
                // Fixed order and back-to-back RPCs let lightwalletd group
                // sub-addresses from one wallet. Shuffle, then wait between
                // the isolated-circuit registrations that actually hit the wire.
                shuffle_payment_pubkeys(&mut pay_pks, &mut rand::rng());
                let mut paced = false;
                for pk_pay in pay_pks {
                    let clue_pk = w
                        .unifomr_clue_public_key(&config.network, &pk_pay)
                        .map_err(|e| format!("UnifOMR clue keypair required before sync: {e}"))?;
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
                    if paced {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            clue_registration_gap_ms(&mut rand::rng()),
                        ))
                        .await;
                    }
                    paced = true;
                    // Fresh client → fresh Tor dial (`tor::connect` isolates the circuit).
                    let mut reg = client::LightwalletClient::new(
                        &config.server_url,
                        config.tls_pin_sha256.clone(),
                    )
                    .with_tor(config.use_tor);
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

            let engine = sync::SyncEngine::new(
                w.db,
                &config.server_url,
                secret_keys,
                config.tls_pin_sha256.clone(),
                network_byte,
                force_trial,
                strict_omr,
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
                    for note in &spendable {
                        if let coins::NoteCoin::Spendable(_) = coins::decode_note(note) {
                            coin_ok += 1;
                        }
                        let hook_zero = note.spend_hook.iter().all(|b| *b == 0);
                        println!(
                            "  note leaf={} value={} hook={}{}",
                            note.leaf_position,
                            note.value,
                            hex::encode(&note.spend_hook),
                            if hook_zero { " (none)" } else { " (NONZERO)" }
                        );
                    }
                    println!(
                        "  Coin soundness:  {coin_ok}/{} attributes hash to on-chain coin",
                        spendable.len()
                    );
                    if let Ok(locs) = w.db.list_unspent_note_locs() {
                        for (tx, idx, h, _) in locs.iter().take(8) {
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
                                        let lpos = row.leaf_position;
                                        let commitment = &row.commitment;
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
            if config
                .server_url
                .trim()
                .to_ascii_lowercase()
                .starts_with("https://")
            {
                if config.tls_pin_sha256.is_some() || local {
                    println!("  TLS/Security:    OK (pin configured or localhost)");
                } else {
                    println!("  TLS/Security:    FAIL — remote HTTPS needs tls_pin_sha256");
                }
            } else if local {
                println!("  TLS/Security:    OK (localhost cleartext allowed)");
            } else {
                println!(
                    "  TLS/Security:    FAIL — remote cleartext refused (use https:// + tls_pin_sha256)"
                );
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
                let server_changed = server_url.is_some();
                if let Some(s) = server_url {
                    // Fail-closed: refuse remote cleartext (match mobile / client connect).
                    let loopback = client::host_is_loopback(&s);
                    let is_https = s.trim().to_ascii_lowercase().starts_with("https://");
                    if !is_https && !loopback {
                        return Err("remote cleartext server URL refused. \
                             Use https:// for remote lightwalletd, or http://127.0.0.1 / localhost."
                            .into());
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
                        // Reject a malformed pin now, not at the next TLS handshake.
                        Some(hex::encode(client::parse_tls_pin_hex(&pin)?))
                    };
                } else if server_changed && config.tls_pin_sha256.is_some() {
                    eprintln!(
                        "Note: kept the existing tls_pin_sha256. If the new server has a \
                         different certificate, also pass --tls-pin."
                    );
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
            println!("  Privacy:      Block range padding, jitter, error redaction");
            let backend = match blackhawk_scan::backend() {
                blackhawk_scan::Backend::Zakura => "Zakura batch-affine (blackhawk-scan)",
                blackhawk_scan::Backend::Glv => {
                    "pasta_curves GLV fallback (Zakura self-check failed)"
                }
            };
            println!("  Trial decrypt: {backend}");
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

/// Ask the user to type the wallet name before deleting it.
fn confirm_wallet_delete(name: &str) -> Result<(), Box<dyn Error>> {
    if !std::io::stdin().is_terminal() {
        return Err(format!(
            "Refusing to delete wallet '{name}' without confirmation: stdin is not a terminal. \
             Pass --yes to delete it."
        )
        .into());
    }
    eprintln!(
        "Delete wallet '{name}'? Its keys and history are removed; funds can only be \
         restored from the mnemonic. Type the wallet name to confirm:"
    );
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != name {
        return Err("Wallet not deleted.".into());
    }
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

/// Plan primary `(omr_clue_output_index, omr_clue)` and `extra_omr_clues` for
/// `tx broadcast --to` from decoded visible Money outputs.
///
/// - When a local wallet is open, decrypts outputs to identify self vs recipient
///   output indices (handling shuffled change and `--half-split` outputs), and
///   attaches fresh recipient clue(s) plus `extra_omr_clues` for self outputs.
/// - When the open wallet owns none of several outputs, it did not build this
///   transaction and cannot tell payment from change. That needs an explicit
///   `--clue-output-index`, and only that output gets a clue.
/// - An explicit index must not name an output this wallet owns.
/// - When walletless and `--to` is set, requires explicit `--clue-output-index`
///   within bounds of the transaction's visible Money outputs.
fn plan_broadcast_omr_clues(
    outputs: &[(u32, darkfi_sdk::crypto::note::AeadEncryptedNote)],
    wallet_secrets: Option<&[darkfi_sdk::crypto::SecretKey]>,
    own_clue_pk: Option<&darkfi_lightwalletd::unifomr::RlwePublicKey>,
    recipient_clue_pk: Option<&darkfi_lightwalletd::unifomr::RlwePublicKey>,
    to_requested: bool,
    explicit_clue_output_index: Option<u32>,
) -> Result<(u32, Vec<u8>, Vec<client::proto::OutputOmrClue>), String> {
    if !to_requested {
        if explicit_clue_output_index.is_some() {
            return Err("--clue-output-index requires --to".into());
        }
        return Ok((0, Vec::new(), Vec::new()));
    }

    let total_outputs = u32::try_from(outputs.len())
        .map_err(|_| "transaction has too many Money outputs".to_string())?;

    if let Some(secrets) = wallet_secrets {
        let self_indices: Vec<u32> = outputs
            .iter()
            .filter(|(_idx, note)| {
                secrets.iter().any(|sk| {
                    note.decrypt::<darkfi_money_contract::client::MoneyNote>(sk)
                        .is_ok()
                })
            })
            .map(|(idx, _)| *idx)
            .collect();
        if recipient_clue_pk.is_some() && total_outputs == 0 {
            return Err("transaction has no visible Money outputs for UnifOMR clue".into());
        }
        if let Some(explicit_idx) = explicit_clue_output_index {
            if explicit_idx >= total_outputs {
                return Err(format!(
                    "--clue-output-index {explicit_idx} is out of bounds for transaction with {total_outputs} visible Money output(s)"
                ));
            }
            if self_indices.contains(&explicit_idx) {
                return Err(format!(
                    "--clue-output-index {explicit_idx} is an output of this wallet, not the payment. \
                     Omit the option to pick the payment output automatically."
                ));
            }
            let primary_clue = recipient_clue_pk
                .map(darkfi_lightwalletd::unifomr::build_omr_clue_from_pk)
                .unwrap_or_default();
            if self_indices.is_empty() {
                return Ok((explicit_idx, primary_clue, Vec::new()));
            }
            let payment_indices = send::payment_indices_from_self(&self_indices, total_outputs);
            let mut extra = Vec::new();
            if let Some(rpk) = recipient_clue_pk {
                for &idx in &payment_indices {
                    if idx != explicit_idx {
                        extra.push(client::proto::OutputOmrClue {
                            output_index: idx,
                            omr_clue: darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(rpk),
                        });
                    }
                }
            }
            if let Some(opk) = own_clue_pk {
                for &idx in &self_indices {
                    extra.push(client::proto::OutputOmrClue {
                        output_index: idx,
                        omr_clue: darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(opk),
                    });
                }
            }
            return Ok((explicit_idx, primary_clue, extra));
        }
        if self_indices.is_empty() && total_outputs > 1 && recipient_clue_pk.is_some() {
            return Err(format!(
                "None of the {total_outputs} outputs belong to this wallet, so it cannot tell the \
                 payment from the change. Pass `--clue-output-index <index>` for the payment output."
            ));
        }
        return Ok(send::build_omr_clues(
            recipient_clue_pk,
            own_clue_pk,
            &self_indices,
            total_outputs,
        ));
    }

    let Some(idx) = explicit_clue_output_index else {
        return Err(
            "Walletless `tx broadcast --to` requires `--clue-output-index <index>` \
             because transaction outputs are shuffled."
                .into(),
        );
    };
    if idx >= total_outputs {
        return Err(format!(
            "--clue-output-index {idx} is out of bounds for transaction with {total_outputs} visible Money output(s)"
        ));
    }
    let primary_clue = recipient_clue_pk
        .map(darkfi_lightwalletd::unifomr::build_omr_clue_from_pk)
        .unwrap_or_default();
    Ok((idx, primary_clue, Vec::new()))
}

/// Random pause between isolated-circuit clue registrations.
///
/// 150–600 ms, so lightwalletd cannot group sub-addresses by a fixed gap
/// or by back-to-back bursts. The address list is shuffled separately.
fn clue_registration_gap_ms(rng: &mut impl rand::Rng) -> u64 {
    rng.random_range(150..=600)
}

fn shuffle_payment_pubkeys(keys: &mut [[u8; 32]], rng: &mut impl rand::Rng) {
    use rand::seq::SliceRandom;
    keys.shuffle(rng);
}

#[cfg(test)]
mod detection_key_export_tests {
    use super::{DetectionKeyExport, plan_detection_key_export};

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

#[cfg(test)]
mod clue_registration_order_tests {
    use super::{clue_registration_gap_ms, shuffle_payment_pubkeys};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn registration_gap_stays_inside_150_to_600_ms() {
        let mut rng = StdRng::seed_from_u64(7);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..40 {
            let ms = clue_registration_gap_ms(&mut rng);
            assert!((150..=600).contains(&ms), "{ms}");
            seen.insert(ms);
        }
        assert!(seen.len() > 1, "the gap must not be a fixed delay");
    }

    #[test]
    fn shuffle_keeps_every_payment_key_and_can_reorder() {
        let original: Vec<[u8; 32]> = (0..8u8).map(|i| [i; 32]).collect();
        let mut keys = original.clone();
        shuffle_payment_pubkeys(&mut keys, &mut StdRng::seed_from_u64(1));
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        let mut expect = original.clone();
        expect.sort_unstable();
        assert_eq!(sorted, expect);
        assert_ne!(keys, original);
    }
}

#[cfg(test)]
mod broadcast_clue_plan_tests {
    use super::plan_broadcast_omr_clues;
    use darkfi::tx::{ContractCallLeaf, TransactionBuilder};
    use darkfi_lightwalletd::unifomr::{
        CLUE_ERROR_BOUND, clue_keypair_for_address, parse_and_validate_clue,
    };
    use darkfi_money_contract::MoneyFunction;
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{Coin, DARK_TOKEN_ID, MoneyTransferParamsV1, Output};
    use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
    use darkfi_sdk::crypto::note::AeadEncryptedNote;
    use darkfi_sdk::crypto::pasta_prelude::{Field, Group, PrimeField};
    use darkfi_sdk::crypto::{Blind, FuncId, Keypair, PublicKey};
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::AsyncEncodable;

    fn make_output(to: &PublicKey, value: u64) -> Output {
        let note = MoneyNote {
            value,
            token_id: *DARK_TOKEN_ID,
            coin_blind: Blind::random(&mut rand_core::OsRng),
            value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            memo: Vec::new(),
        };
        let enc = AeadEncryptedNote::encrypt(&note, to, &mut rand_core::OsRng).unwrap();
        Output {
            coin: Coin::from(pallas::Base::from(value)),
            value_commit: pallas::Point::identity(),
            token_commit: pallas::Base::ZERO,
            note: enc,
            tx_local: false,
        }
    }

    async fn build_transfer_outputs(outputs: Vec<Output>) -> Vec<(u32, AeadEncryptedNote)> {
        let params = MoneyTransferParamsV1 {
            inputs: Vec::new(),
            outputs,
        };
        let mut data = vec![MoneyFunction::TransferV1 as u8];
        params.encode_async(&mut data).await.unwrap();
        let call = darkfi_sdk::tx::ContractCall {
            contract_id: *MONEY_CONTRACT_ID,
            data,
        };
        let tx = TransactionBuilder::new(ContractCallLeaf::new(call, vec![], vec![]), vec![])
            .unwrap()
            .build()
            .unwrap();
        crate::ops_dispatch::visible_money_output_notes(&tx)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn broadcast_clue_plan_handles_shuffled_change_at_0_payment_at_1() {
        let sender = Keypair::random(&mut rand_core::OsRng);
        let recipient = Keypair::random(&mut rand_core::OsRng);
        let (sender_sk, sender_pk) = clue_keypair_for_address(
            sender.secret.inner().to_repr().as_ref(),
            0x01,
            &sender.public.to_bytes(),
        )
        .unwrap();
        let (recipient_sk, recipient_pk) = clue_keypair_for_address(
            recipient.secret.inner().to_repr().as_ref(),
            0x01,
            &recipient.public.to_bytes(),
        )
        .unwrap();

        // Shuffled transfer: change at output 0, payment at output 1.
        let outputs = build_transfer_outputs(vec![
            make_output(&sender.public, 700),
            make_output(&recipient.public, 300),
        ])
        .await;

        let (idx, primary, extra) = plan_broadcast_omr_clues(
            &outputs,
            Some(&[sender.secret]),
            Some(&sender_pk),
            Some(&recipient_pk),
            true,
            None,
        )
        .unwrap();
        assert_eq!(
            idx, 1,
            "payment output at index 1 must get the primary clue"
        );
        assert_eq!(extra.len(), 1);
        assert_eq!(
            extra[0].output_index, 0,
            "change output at index 0 must get a self clue in extra_omr_clues"
        );
        assert_ne!(primary, extra[0].omr_clue);

        let is_pertinent = |sk: &darkfi_lightwalletd::unifomr::RlweSecretKey, bytes: &[u8]| {
            let ct = parse_and_validate_clue(bytes).unwrap();
            sk.decrypt_error(&ct)
                .into_iter()
                .all(|e| e.abs() <= CLUE_ERROR_BOUND)
        };
        assert!(is_pertinent(&recipient_sk, &primary));
        assert!(is_pertinent(&sender_sk, &extra[0].omr_clue));

        // Walletless with --to MUST require --clue-output-index.
        let err = plan_broadcast_omr_clues(&outputs, None, None, Some(&recipient_pk), true, None)
            .unwrap_err();
        assert!(err.contains("--clue-output-index"), "{err}");

        // Walletless with out-of-bounds --clue-output-index is rejected.
        let err =
            plan_broadcast_omr_clues(&outputs, None, None, Some(&recipient_pk), true, Some(2))
                .unwrap_err();
        assert!(err.contains("out of bounds"), "{err}");

        // Walletless with explicit --clue-output-index 1 attaches recipient clue at 1.
        let (idx, primary, extra) =
            plan_broadcast_omr_clues(&outputs, None, None, Some(&recipient_pk), true, Some(1))
                .unwrap();
        assert_eq!(idx, 1);
        assert!(extra.is_empty());
        assert!(is_pertinent(&recipient_sk, &primary));

        // Our own change output is never the payment.
        let err = plan_broadcast_omr_clues(
            &outputs,
            Some(&[sender.secret]),
            Some(&sender_pk),
            Some(&recipient_pk),
            true,
            Some(0),
        )
        .unwrap_err();
        assert!(err.contains("output of this wallet"), "{err}");

        // An open wallet that did not build the transaction owns no output.
        // Clueing every output would tell the recipient the change is theirs.
        let stranger = Keypair::random(&mut rand_core::OsRng);
        let plan_as_stranger = |index| {
            plan_broadcast_omr_clues(
                &outputs,
                Some(&[stranger.secret]),
                None,
                Some(&recipient_pk),
                true,
                index,
            )
        };
        let err = plan_as_stranger(None).unwrap_err();
        assert!(err.contains("--clue-output-index"), "{err}");
        let (idx, primary, extra) = plan_as_stranger(Some(1)).unwrap();
        assert_eq!(idx, 1);
        assert!(extra.is_empty(), "only the named output gets a clue");
        assert!(is_pertinent(&recipient_sk, &primary));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Splits a documented shell line into arguments. Handles quotes, comments
    /// and `$( … )`, which is all the docs use.
    fn split(line: &str) -> Vec<String> {
        let (mut args, mut arg, mut quote, mut depth) = (vec![], String::new(), None, 0);
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '$' if chars.peek() == Some(&'(') => {
                    chars.next();
                    depth += 1;
                    arg.push('X');
                }
                ')' if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                '"' | '\'' if quote.is_none() => quote = Some(c),
                _ if quote == Some(c) => quote = None,
                '#' if quote.is_none() && arg.is_empty() => break,
                ' ' if quote.is_none() => {
                    if !arg.is_empty() {
                        args.push(std::mem::take(&mut arg));
                    }
                }
                _ => arg.push(c),
            }
        }
        if !arg.is_empty() {
            args.push(arg);
        }
        args
    }

    #[test]
    fn every_documented_command_parses() {
        let docs = [
            include_str!("../README.md"),
            include_str!("../docs/readme-extended.md"),
            include_str!("../docs/deploy-a-dao.md"),
        ];
        let mut checked = 0;
        for line in docs.iter().flat_map(|doc| doc.lines()) {
            let line = line.trim_start_matches("# ").trim();
            // The command tree writes `moonshine` alone and uses `|` for choices.
            if !line.starts_with("moonshine ") || line.contains(" | ") {
                continue;
            }
            if let Err(e) = Cli::try_parse_from(split(line)) {
                panic!("the docs name a command that does not exist: {line}\n{e}");
            }
            checked += 1;
        }
        assert!(checked > 30, "only {checked} documented commands found");
    }

    #[test]
    fn early_execution_flag_takes_an_optional_value() {
        let early = |extra: &[&str]| {
            let args = ["moonshine", "dao", "exec", "GuideDAO", "bulla"];
            let cli = Cli::try_parse_from(args.iter().chain(extra)).unwrap();
            let Command::Dao {
                sub: ops_dispatch::DaoSubcommand::Exec { early, .. },
            } = cli.cmd
            else {
                panic!("not dao exec")
            };
            early
        };
        assert_eq!(early(&[]), None);
        assert_eq!(early(&["--early"]), Some(true));
        assert_eq!(early(&["--early", "false"]), Some(false));
    }
}
