//! CLI dispatch for token / DAO / contract / synced-event views.

use crate::amount;
use crate::client::LightwalletClient;
use crate::config::Config;
use crate::fee_attach;
use crate::send::SpentInputs;
use crate::tx_status;
use crate::wallet::Wallet;
use crate::{contract_ops, dao_ops, token};
use clap::Subcommand;
use darkfi_money_contract::client::{MoneyNote, OwnCoin};
use darkfi_money_contract::model::{Coin, CoinAttributes};
use darkfi_sdk::crypto::keypair::Address;
use darkfi_sdk::crypto::note::AeadEncryptedNote;
use darkfi_sdk::crypto::{FuncId, PublicKey, SecretKey, pasta_prelude::PrimeField};
use darkfi_sdk::pasta::pallas;
use darkfi_serial::Decodable;
use std::error::Error;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Subcommand, Debug)]
pub enum TokenSubcommand {
    /// Create a mint authority (Money contract — not a WASM deploy)
    GenerateMint {
        #[arg(long)]
        alias: Option<String>,
    },
    Import {
        secret: String,
        token_blind: String,
        #[arg(long)]
        alias: Option<String>,
    },
    List,
    Mint {
        token: String,
        amount: String,
        recipient: String,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
        #[arg(long)]
        spend_hook: Option<String>,
        #[arg(long)]
        user_data: Option<String>,
    },
    Freeze {
        token: String,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum DaoSubcommand {
    /// Create DAO params and store them in the wallet
    Create {
        name: String,
        proposer_limit: String,
        quorum: String,
        early_exec_quorum: String,
        approval_ratio: f64,
        gov_token: String,
        /// Print full DAO role secret keys TOML on a TTY.
        #[arg(long)]
        show_secret: bool,
        /// Write DAO params TOML (including role keys) to a new mode-0600 file.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    Import {
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    List,
    /// Print standard DAO execution spend hook (Dao::Exec)
    SpendHook,
    /// Check unspent treasury balance for a stored DAO
    Balance {
        name: String,
    },
    /// List compact DAO calls observed during sync
    Calls {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// View stored DAO details, bulla, and treasury payment address
    View {
        name: String,
        /// Print full DAO role secret keys TOML on a TTY.
        #[arg(long)]
        show_secret: bool,
        /// Write DAO params TOML (including role keys) to a new mode-0600 file.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// List synced DAO calls and proposals
    Proposals {
        name: Option<String>,
    },
    Mint {
        name: String,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
    /// Create and broadcast a DAO treasury transfer proposal
    Propose {
        name: String,
        recipient: String,
        amount: String,
        #[arg(long, default_value = "DRK")]
        token: String,
        #[arg(long, default_value_t = 1)]
        duration_blockwindows: u64,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
    /// Vote yes or no on a DAO proposal
    Vote {
        name: String,
        proposal_bulla: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        no: bool,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
    /// Execute an approved DAO transfer proposal
    Exec {
        name: String,
        proposal_bulla: String,
        /// Run before the voting window ends. Decided from the window when omitted
        #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        early: Option<bool>,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum ContractSubcommand {
    GenerateDeploy,
    List,
    /// List synced Money/DAO/deploy function markers
    Events {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    Deploy {
        deploy_auth: String,
        wasm: PathBuf,
        #[arg(long)]
        deploy_ix: Option<PathBuf>,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
    Lock {
        deploy_auth: String,
        #[arg(long, default_value_t = 5_000_000)]
        fee: u64,
    },
}

pub async fn run_token(
    w: &Wallet,
    config: &Config,
    sub: TokenSubcommand,
) -> Result<(), Box<dyn Error>> {
    match sub {
        TokenSubcommand::GenerateMint { alias } => {
            tx_status::begin("asset-create", "local");
            let tid = token::generate_mint(&w.db, alias.as_deref())?;
            tx_status::emit(
                "asset-create",
                "local",
                "success",
                "local",
                "",
                None,
                &tid.to_string(),
                None,
                "mint-authority",
                "",
            );
            println!("Mint authority stored.");
            println!("Token ID: {tid}");
            if let Some(a) = alias {
                println!("Alias:   {a}");
            }
        }
        TokenSubcommand::Import {
            secret,
            token_blind,
            alias,
        } => {
            tx_status::begin("asset-create", "import");
            let tid = token::import_mint(&w.db, &secret, &token_blind, alias.as_deref())?;
            tx_status::emit(
                "asset-create",
                "import",
                "success",
                "local",
                "",
                None,
                &tid.to_string(),
                None,
                "mint-authority",
                "",
            );
            println!("Imported mint authority for {tid}");
        }
        TokenSubcommand::List => {
            let rows = w.db.list_token_mints()?;
            if rows.is_empty() {
                println!(
                    "No token mint authorities. Try: moonshine token generate-mint --alias ANON"
                );
                return Ok(());
            }
            for (tid, _, _, alias, frozen, fh) in rows {
                let a = alias.unwrap_or_else(|| "-".into());
                let st = if frozen {
                    format!("frozen{}", fh.map(|h| format!("@{h}")).unwrap_or_default())
                } else {
                    "mintable".into()
                };
                println!("{a:16} {tid}  ({st})");
            }
        }
        TokenSubcommand::Mint {
            token: tok,
            amount,
            recipient,
            fee,
            spend_hook,
            user_data,
        } => {
            tx_status::begin("token-mint", "build");
            let atomic = amount::parse_drk_atomic(&amount).map_err(|e| e.to_string())?;
            let recipient_pk = parse_address_pubkey_for_network(&recipient, &config.network)?;
            let hook = spend_hook.as_deref().map(parse_func_id).transpose()?;
            let ud = user_data.as_deref().map(parse_user_data).transpose()?;
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            let (builder, tid) =
                token::build_mint_builder(&w.db, &tok, atomic, recipient_pk, hook, ud, &zkas)
                    .await?;
            let sent = broadcast_builder(
                w,
                config,
                builder,
                fee,
                &zkas,
                "token-mint",
                &tid.to_string(),
                atomic,
                "",
                Some(recipient_pk),
                &[],
            )
            .await?;
            println!("Minted token id: {tid}");
            sent.finish()?;
        }
        TokenSubcommand::Freeze { token: tok, fee } => {
            tx_status::begin("burn", "build");
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            let (builder, tid) = token::build_freeze_builder(&w.db, &tok, &zkas).await?;
            let sent = broadcast_builder(
                w,
                config,
                builder,
                fee,
                &zkas,
                "burn",
                &tid.to_string(),
                0,
                "freeze-mint-authority",
                None,
                &[],
            )
            .await?;
            w.db.set_token_frozen(&tid.to_string(), None)?;
            println!("Marked {tid} frozen in wallet (confirm on-chain with sync).");
            tx_status::emit(
                "burn",
                "local",
                "success",
                "confirming",
                "",
                None,
                &tid.to_string(),
                None,
                "freeze-marked-locally",
                "",
            );
            sent.finish()?;
        }
    }
    Ok(())
}

pub async fn run_dao(
    w: &Wallet,
    config: &Config,
    sub: DaoSubcommand,
) -> Result<(), Box<dyn Error>> {
    match sub {
        DaoSubcommand::Create {
            name,
            proposer_limit,
            quorum,
            early_exec_quorum,
            approval_ratio,
            gov_token,
            show_secret,
            out,
        } => {
            tx_status::begin("dao-create", "sign");
            let parse_amount = |s: &str| -> Result<u64, Box<dyn Error>> {
                if let Ok(a) = amount::parse_drk_atomic(s) {
                    return Ok(a);
                }
                if let Ok(n) = s.parse::<u64>() {
                    return Ok(n);
                }
                Err(format!("invalid amount or atomic integer '{s}'").into())
            };
            let p_limit = parse_amount(&proposer_limit)?;
            let q = parse_amount(&quorum)?;
            let eq = parse_amount(&early_exec_quorum)?;
            let toml =
                dao_ops::create_dao(&w.db, &name, p_limit, q, eq, approval_ratio, &gov_token)?;
            export_secret_dao_toml(&toml, show_secret, out, true)?;
            println!("Stored DAO '{name}' in wallet.");
            tx_status::emit(
                "dao-create",
                "sign",
                "success",
                "local",
                "",
                None,
                &gov_token,
                None,
                "signing-keys",
                "",
            );
            tx_status::emit(
                "dao-sign",
                "sign",
                "success",
                "local",
                "",
                None,
                &gov_token,
                None,
                &format!("dao={name}"),
                "",
            );
        }
        DaoSubcommand::Import { name, file } => {
            tx_status::begin("dao-create", "import");
            let toml = std::fs::read_to_string(&file)?;
            w.db.upsert_dao_record(&name, &toml, None, None)?;
            println!("Imported DAO '{name}' from {}", file.display());
            tx_status::emit(
                "dao-create",
                "import",
                "success",
                "local",
                "",
                None,
                "",
                None,
                &format!("dao={name}"),
                "",
            );
        }
        DaoSubcommand::List => {
            let rows = w.db.list_dao_records()?;
            if rows.is_empty() {
                println!("No DAOs stored. Try: moonshine dao create …");
                return Ok(());
            }
            for (name, bulla, tx) in rows {
                println!(
                    "{name:16} bulla={} tx={}",
                    bulla.unwrap_or_else(|| "-".into()),
                    tx.unwrap_or_else(|| "-".into())
                );
            }
        }
        DaoSubcommand::SpendHook => {
            let hook = dao_ops::dao_spend_hook();
            println!("DAO Exec Spend Hook: {hook}");
        }
        DaoSubcommand::Balance { name } => {
            let Some(toml_str) = w.db.get_dao_toml(&name)? else {
                return Err(format!("DAO '{name}' not found").into());
            };
            let dao = dao_ops::parse_dao_params(&toml_str, &w.db)?;
            let dao_bulla = dao.to_bulla();
            let dao_spend_hook = dao_ops::dao_spend_hook();
            let coins = w
                .db
                .list_unspent_for_dao(&dao_spend_hook.to_bytes(), &dao_bulla.inner().to_repr())?;
            if coins.is_empty() {
                println!("DAO '{name}' treasury has no unspent coins recorded.");
                println!("Bulla: {dao_bulla}");
                println!("Spend Hook: {dao_spend_hook}");
                let network = Wallet::sdk_network(&config.network);
                let std_addr = darkfi_sdk::crypto::keypair::Address::from(
                    darkfi_sdk::crypto::keypair::StandardAddress::from_public(
                        network,
                        dao.notes_public_key,
                    ),
                );
                println!("Treasury Address: {std_addr}");
                return Ok(());
            }
            println!("DAO '{name}' Treasury Balance (Bulla: {dao_bulla}):");
            let mut by_token: std::collections::HashMap<String, u64> =
                std::collections::HashMap::new();
            for (_tx, _idx, val, tok) in coins {
                let val_u64 = u64::try_from(val).unwrap_or(0);
                let entry = by_token.entry(tok).or_insert(0);
                *entry = entry.saturating_add(val_u64);
            }
            for (tok, total) in by_token {
                let is_drk = crate::db::WalletDb::is_drk_token(&tok);
                if is_drk {
                    println!(
                        "  DRK:   {} DRK ({total} atomic)",
                        amount::format_drk_atomic(total)
                    );
                } else {
                    println!("  {tok}: {total} atomic units");
                }
            }
        }
        DaoSubcommand::Calls { limit } => {
            let rows = w.db.list_dao_calls(limit)?;
            if rows.is_empty() {
                println!("No compact DAO calls stored yet. Sync first.");
                return Ok(());
            }
            for (h, tx, kind, bulla) in rows {
                println!(
                    "h={h} kind={kind} bulla={} tx={}",
                    bs58::encode(&bulla).into_string(),
                    hex::encode(&tx)
                );
            }
        }
        DaoSubcommand::View {
            name,
            show_secret,
            out,
        } => {
            let Some(toml_str) = w.db.get_dao_toml(&name)? else {
                return Err(format!("DAO '{name}' not found").into());
            };
            match dao_ops::parse_dao_params(&toml_str, &w.db) {
                Ok(dao) => {
                    let dao_bulla = dao.to_bulla();
                    let dao_spend_hook = dao_ops::dao_spend_hook();
                    let network = Wallet::sdk_network(&config.network);
                    let std_addr = darkfi_sdk::crypto::keypair::Address::from(
                        darkfi_sdk::crypto::keypair::StandardAddress::from_public(
                            network,
                            dao.notes_public_key,
                        ),
                    );
                    println!("DAO: {name}");
                    println!("  Bulla:             {dao_bulla}");
                    println!("  Spend Hook:        {dao_spend_hook}");
                    println!("  Treasury Address:  {std_addr}");
                    println!("  Gov Token:         {}", dao.gov_token_id);
                    println!("  Proposer Limit:    {} atomic", dao.proposer_limit);
                    println!("  Quorum:            {} atomic", dao.quorum);
                    println!("  Early Exec Quorum: {} atomic", dao.early_exec_quorum);
                    println!(
                        "  Approval Ratio:    {:.2}% ({}/{})",
                        (dao.approval_ratio_quot as f64 / dao.approval_ratio_base as f64) * 100.0,
                        dao.approval_ratio_quot,
                        dao.approval_ratio_base
                    );
                }
                _ => {
                    println!(
                        "DAO '{name}' is stored in wallet (metadata could not be parsed cleanly)."
                    );
                }
            }
            export_secret_dao_toml(&toml_str, show_secret, out, false)?;
        }
        DaoSubcommand::Proposals { name } => {
            let filter_bulla: Option<([u8; 32], String)> = if let Some(ref dao_name) = name {
                let Some(toml_str) = w.db.get_dao_toml(dao_name)? else {
                    return Err(format!("DAO '{dao_name}' not found").into());
                };
                let dao = dao_ops::parse_dao_params(&toml_str, &w.db)?;
                let bulla = dao.to_bulla();
                Some((bulla.inner().to_repr(), bulla.to_string()))
            } else {
                None
            };
            let mut calls = w.db.list_dao_calls_full(100)?;
            if let Some((ref target_bytes, ref target_b58)) = filter_bulla {
                calls.retain(|(_, _, _, bulla, _)| {
                    bulla.as_slice() == target_bytes.as_slice()
                        || bs58::encode(bulla).into_string() == *target_b58
                });
            }
            if calls.is_empty() {
                if let Some(dao_name) = name {
                    println!(
                        "No compact DAO calls observed for '{dao_name}'. Run `moonshine sync` first."
                    );
                } else {
                    println!("No compact DAO calls observed yet. Run `moonshine sync` first.");
                }
                return Ok(());
            }
            println!(
                "Observed DAO Calls & Proposals ({} total synced calls):",
                calls.len()
            );
            for (h, tx, kind, bulla, payload) in calls {
                let kind_str = match kind {
                    0 => "Mint",
                    1 => "Propose",
                    2 => "Vote",
                    3 => "Exec",
                    4 => "AuthMoneyTransfer",
                    _ => "Unknown",
                };
                let bulla_b58 = bs58::encode(&bulla).into_string();
                let tx_hex = hex::encode(&tx);
                println!(
                    "  [Block {h}] Kind: {kind_str:17} | Bulla: {bulla_b58} | TX: {tx_hex} (payload: {} bytes)",
                    payload.len()
                );
            }
        }
        DaoSubcommand::Mint { name, fee } => {
            tx_status::begin("dao-mint", "build");
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::DAO_CONTRACT_ID.to_string())
                    .await?,
            );
            let (builder, bulla) = dao_ops::build_mint_builder(&w.db, &name, &zkas).await?;
            let money_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            let sent = broadcast_builder(
                w,
                config,
                builder,
                fee,
                &money_zkas,
                "dao-mint",
                "",
                0,
                &format!("dao={name}"),
                None,
                &[],
            )
            .await?;
            if let Some(toml) = w.db.get_dao_toml(&name)? {
                w.db.upsert_dao_record(&name, &toml, Some(&bulla), Some(&sent.tx_hash))?;
            }
            println!("DAO bulla: {bulla}");
            sent.finish()?;
        }
        DaoSubcommand::Propose {
            name,
            recipient,
            amount: amount_str,
            token,
            duration_blockwindows,
            fee,
        } => {
            tx_status::begin("dao-propose", "build");
            let recipient_pk = parse_address_pubkey_for_network(&recipient, &config.network)?;
            let atomic = amount::parse_drk_atomic(&amount_str).map_err(|e| e.to_string())?;
            let token_id = dao_ops::normalize_token_id(&w.db, &token)?;
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let dao_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::DAO_CONTRACT_ID.to_string())
                    .await?,
            );
            let (builder, bulla, dao_bulla, proposal, coin_attrs) = dao_ops::build_propose_builder(
                &w.db,
                &mut client,
                &name,
                recipient_pk,
                atomic,
                token_id,
                duration_blockwindows,
                &dao_zkas,
            )
            .await?;
            let money_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            let draft = ProposalDraft {
                bulla,
                dao_bulla,
                proposal,
                coin_attrs,
            };
            let token = token_id.to_string();
            let detail = format!("dao={name}");
            let broadcast = broadcast_builder(
                w,
                config,
                builder,
                fee,
                &money_zkas,
                "dao-propose",
                &token,
                atomic,
                &detail,
                None,
                &[],
            );
            broadcast_proposal(&w.db, &draft, broadcast).await?;
        }
        DaoSubcommand::Vote {
            name,
            proposal_bulla,
            yes,
            no,
            fee,
        } => {
            if yes == no {
                return Err("Specify exactly one of --yes or --no".into());
            }
            tx_status::begin("dao-vote", "build");
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let dao_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::DAO_CONTRACT_ID.to_string())
                    .await?,
            );
            let builder = dao_ops::build_vote_builder(
                &w.db,
                &mut client,
                &name,
                &proposal_bulla,
                yes,
                &dao_zkas,
            )
            .await?;
            let money_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            broadcast_builder(
                w,
                config,
                builder,
                fee,
                &money_zkas,
                "dao-vote",
                "",
                0,
                &format!("dao={name},vote={}", if yes { "yes" } else { "no" }),
                None,
                &[],
            )
            .await?
            .finish()?;
        }
        DaoSubcommand::Exec {
            name,
            proposal_bulla,
            early,
            fee,
        } => {
            tx_status::begin("dao-exec", "build");
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let dao_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::DAO_CONTRACT_ID.to_string())
                    .await?,
            );
            let money_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            let (builder, spent_treasury_nfs, recipient_pk) = dao_ops::build_exec_builder(
                &w.db,
                &mut client,
                &name,
                &proposal_bulla,
                early,
                &dao_zkas,
                &money_zkas,
            )
            .await?;
            let sent = broadcast_builder(
                w,
                config,
                builder,
                fee,
                &money_zkas,
                "dao-exec",
                "",
                0,
                &format!("dao={name}"),
                Some(recipient_pk),
                &spent_treasury_nfs,
            )
            .await?;
            w.db.set_dao_proposal_executed(proposal_bulla.trim(), None, Some(&sent.tx_hash))?;
            println!("Executed DAO proposal: {proposal_bulla}");
            sent.finish()?;
        }
    }
    Ok(())
}

pub async fn run_contract(
    w: &Wallet,
    config: &Config,
    sub: ContractSubcommand,
) -> Result<(), Box<dyn Error>> {
    match sub {
        ContractSubcommand::GenerateDeploy => {
            tx_status::begin("asset-create", "local");
            let id = contract_ops::generate_deploy(&w.db)?;
            tx_status::emit(
                "asset-create",
                "local",
                "success",
                "local",
                "",
                None,
                &id.to_string(),
                None,
                "deploy-authority",
                "",
            );
            println!("Deploy authority created.");
            println!("Contract ID: {id}");
        }
        ContractSubcommand::List => {
            let rows = w.db.list_deploy_auths()?;
            if rows.is_empty() {
                println!("No deploy authorities. Try: moonshine contract generate-deploy");
                return Ok(());
            }
            for (id, locked, h) in rows {
                let st = if locked {
                    format!("locked{}", h.map(|x| format!("@{x}")).unwrap_or_default())
                } else {
                    "unlocked".into()
                };
                println!("{id}  ({st})");
            }
        }
        ContractSubcommand::Events { limit } => {
            let rows = w.db.list_func_events(limit)?;
            if rows.is_empty() {
                println!("No func events stored yet. Sync first.");
                return Ok(());
            }
            for (h, tx, code) in rows {
                println!("h={h} func={code} tx={}", hex::encode(&tx));
            }
        }
        ContractSubcommand::Deploy {
            deploy_auth,
            wasm,
            deploy_ix,
            fee,
        } => {
            tx_status::begin("contract-deploy", "build");
            let builder = contract_ops::build_deploy_builder(
                &w.db,
                &deploy_auth,
                &wasm,
                deploy_ix.as_deref(),
            )
            .await?;
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let money_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            broadcast_builder(
                w,
                config,
                builder,
                fee,
                &money_zkas,
                "contract-deploy",
                &deploy_auth,
                0,
                "",
                None,
                &[],
            )
            .await?
            .finish()?;
        }
        ContractSubcommand::Lock { deploy_auth, fee } => {
            tx_status::begin("contract-lock", "build");
            let builder = contract_ops::build_lock_builder(&w.db, &deploy_auth).await?;
            let mut client =
                LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
                    .with_tor(config.use_tor);
            crate::sync::preflight_server(&mut client, &config.network).await?;
            let money_zkas = zkas_pairs(
                client
                    .lookup_zkas(&darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID.to_string())
                    .await?,
            );
            let sent = broadcast_builder(
                w,
                config,
                builder,
                fee,
                &money_zkas,
                "contract-lock",
                &deploy_auth,
                0,
                "",
                None,
                &[],
            )
            .await?;
            w.db.set_deploy_locked(&deploy_auth, None)?;
            println!("Marked {deploy_auth} locked in wallet (confirm on-chain with sync).");
            sent.finish()?;
        }
    }
    Ok(())
}

/// Address secrets plus DAO treasury notes_secret keys, so an output this
/// wallet can trial-decrypt is treated as own when clues are attached.
pub(crate) fn collect_clue_secrets(w: &Wallet) -> Result<Vec<SecretKey>, Box<dyn Error>> {
    let mut secrets = collect_wallet_secrets(w)?;
    for raw in w.db.get_all_dao_notes_secrets()? {
        let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) else {
            continue;
        };
        let Ok(sk) = SecretKey::from_bytes(arr) else {
            continue;
        };
        if !secrets.iter().any(|known| known.inner() == sk.inner()) {
            secrets.push(sk);
        }
    }
    Ok(secrets)
}

pub(crate) fn collect_wallet_secrets(w: &Wallet) -> Result<Vec<SecretKey>, Box<dyn Error>> {
    let mut secrets = Vec::new();
    for raw in w.db.get_all_secrets()? {
        if raw.len() >= 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw[..32]);
            if let Ok(sk) = SecretKey::from_bytes(arr) {
                secrets.push(sk);
            }
        }
    }
    if secrets.is_empty() {
        let primary_bytes = w.wallet_secret_bytes()?;
        let primary = SecretKey::from_bytes(*primary_bytes)
            .map_err(|e| format!("Invalid wallet secret: {e:?}"))?;
        secrets.push(primary);
    }
    Ok(secrets)
}

/// Open the note of an output if it describes `coin`. The sender writes the
/// note and the chain does not compare the two, so it can claim any amount.
pub(crate) fn decrypt_verified_money_note(
    coin: &Coin,
    sealed: &AeadEncryptedNote,
    secret: &SecretKey,
) -> Option<MoneyNote> {
    let note = sealed.decrypt::<MoneyNote>(secret).ok()?;
    let attrs = CoinAttributes {
        public_key: PublicKey::from_secret(*secret),
        value: note.value,
        token_id: note.token_id,
        spend_hook: note.spend_hook,
        user_data: note.user_data,
        blind: note.coin_blind,
    };
    (attrs.to_coin() == *coin).then_some(note)
}

pub(crate) async fn visible_money_output_notes(
    tx: &darkfi::tx::Transaction,
) -> Result<Vec<(u32, Coin, AeadEncryptedNote)>, Box<dyn Error>> {
    use darkfi_money_contract::{
        MoneyFunction,
        model::{MoneyFeeParamsV1, MoneyTokenMintParamsV1, MoneyTransferParamsV1},
    };
    use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
    use darkfi_serial::deserialize_async;

    let mut out = Vec::new();
    let mut idx = 0u32;
    for call in &tx.calls {
        if call.data.contract_id != *MONEY_CONTRACT_ID || call.data.data.is_empty() {
            continue;
        }
        let data = &call.data.data;
        let notes = match MoneyFunction::try_from(data[0]) {
            Ok(MoneyFunction::TransferV1) => {
                let p = deserialize_async::<MoneyTransferParamsV1>(&data[1..]).await?;
                p.outputs
                    .into_iter()
                    .filter(|o| !o.tx_local)
                    .map(|o| (o.coin, o.note))
                    .collect()
            }
            Ok(MoneyFunction::FeeV1) => {
                if data.len() < 10 {
                    Vec::new()
                } else {
                    let p = deserialize_async::<MoneyFeeParamsV1>(&data[9..]).await?;
                    if p.output.tx_local {
                        Vec::new()
                    } else {
                        vec![(p.output.coin, p.output.note)]
                    }
                }
            }
            Ok(MoneyFunction::TokenMintV1) => {
                let p = deserialize_async::<MoneyTokenMintParamsV1>(&data[1..]).await?;
                vec![(p.coin, p.enc_note)]
            }
            _ => Vec::new(),
        };
        for (coin, note) in notes {
            out.push((idx, coin, note));
            idx = idx.saturating_add(1);
        }
    }
    Ok(out)
}

/// A transaction lightwalletd accepted.
#[must_use = "save local state, then call `finish` to report a rejected clue"]
struct Broadcast {
    tx_hash: String,
    /// Set when lightwalletd took the transaction but refused a UnifOMR clue.
    clue_warning: Option<String>,
}

impl Broadcast {
    /// Report a rejected clue. Call this last: the transaction is on its way, so
    /// everything the wallet must remember about it has to be saved first.
    fn finish(self) -> Result<(), Box<dyn Error>> {
        match self.clue_warning {
            Some(warning) => Err(format!("{warning} TX hash: {}", self.tx_hash).into()),
            None => Ok(()),
        }
    }
}

/// A DAO proposal this wallet built and is about to broadcast.
struct ProposalDraft {
    bulla: String,
    dao_bulla: String,
    proposal: Vec<u8>,
    /// Holds the random coin blind. It is not on chain, and `dao exec` cannot
    /// run without it.
    coin_attrs: Vec<u8>,
}

/// Save `draft`, broadcast it, then record its transaction hash.
///
/// The draft is saved first because no later step is certain to run: once the
/// transaction is sent, a rejected clue or a failed mempool poll must not cost
/// the wallet the only copy of the coin blind.
async fn broadcast_proposal(
    db: &crate::db::WalletDb,
    draft: &ProposalDraft,
    broadcast: impl Future<Output = Result<Broadcast, Box<dyn Error>>>,
) -> Result<(), Box<dyn Error>> {
    let save = |tx_hash: Option<&str>| {
        db.upsert_dao_proposal(
            &draft.bulla,
            &draft.dao_bulla,
            &draft.proposal,
            Some(&draft.coin_attrs),
            None,
            tx_hash,
        )
    };
    save(None)?;
    println!("Proposal bulla: {}", draft.bulla);
    let sent = broadcast.await?;
    save(Some(&sent.tx_hash))?;
    sent.finish()
}

#[allow(clippy::too_many_arguments)]
async fn broadcast_builder(
    w: &Wallet,
    config: &Config,
    builder: darkfi::tx::TransactionBuilder,
    fee: u64,
    money_zkas: &[(String, Vec<u8>)],
    kind: &str,
    token: &str,
    amount: u64,
    detail: &str,
    recipient_pk: Option<PublicKey>,
    extra_spent_nullifiers: &[Vec<u8>],
) -> Result<Broadcast, Box<dyn Error>> {
    tx_status::phase("sign");
    let wallet_secrets = collect_wallet_secrets(w)?;
    let (tx, nf) = if fee == 0 {
        let mut builder = builder;
        (builder.build_signed()?, Vec::new())
    } else {
        // Prefer tx-local TransferV1 change (drk/0f985c7cf); only pick a wallet
        // DRK coin when that path cannot cover the fee.
        let fallback = pick_fee_coin(w, fee).ok();
        let (fee_coin, tree) = match &fallback {
            Some((c, t)) => (Some(c.clone()), Some(t)),
            None => (None, None),
        };
        let (tx, _cm, nf) = fee_attach::finish_with_native_fee(
            builder,
            fee,
            fee_coin,
            tree,
            money_zkas,
            &wallet_secrets,
            // Callers that shuffled a transfer tag the change index and spend it
            // in the transfer builder. This path has no such tag, so fee selection
            // must not treat a tail output as change.
            None,
        )
        .await?;
        (tx, nf)
    };
    let tx_hash = format!("{}", tx.hash());
    tx_status::emit(
        kind,
        "sign",
        "success",
        "waiting",
        &tx_hash,
        None,
        token,
        Some(amount),
        detail,
        "",
    );
    let mut raw = Vec::new();
    darkfi_serial::Encodable::encode(&tx, &mut raw)?;
    let last_tx_path = Wallet::write_last_tx(&w.name, &raw);
    tx_status::phase("broadcast");
    let mut client = LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
        .with_tor(config.use_tor);

    // Attach uniform UnifOMR v4 clues in `extra_omr_clues` (ascending index,
    // empty `omr_clue`) with directory lookup performed before the own-output
    // check so RPC sequence and wire shape do not distinguish own vs external.
    let mut lookup_client =
        LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
            .with_tor(config.use_tor);
    let (primary_clue, extra_clues, payment_index) = if config.unifomr_v4 {
        let outputs = visible_money_output_notes(&tx).await?;
        let own_clue_pk = w.own_clue_public_key(&config.network).ok();
        let clue_secrets = collect_clue_secrets(w)?;
        build_v4_ops_clues(
            &w.db,
            &config.network,
            &clue_secrets,
            own_clue_pk.as_ref(),
            &outputs,
            recipient_pk,
            &mut lookup_client,
            true,
        )
        .await?
    } else {
        (Vec::new(), Vec::new(), 0)
    };

    // Reserve inputs and record the pending outgoing row *before* calling
    // send_transaction so a crash or lost answer cannot double-spend.
    // Stamp at the live tip: a hold from an old sync lapses on the next one.
    let chain_tip = client.get_chain_tip().await.ok().map(|t| t.height);
    let reserved_at = w.db.reservation_height(chain_tip);
    let mut spent = vec![nf];
    spent.extend_from_slice(extra_spent_nullifiers);
    spent.retain(|nf| !nf.is_empty());
    let inputs = SpentInputs {
        nullifiers: &spent,
        commitments: &[],
    };
    let amount_i64 = i64::try_from(amount)
        .map_err(|_| format!("Transaction amount {amount} exceeds i64::MAX"))?;
    w.db.with_immediate_tx::<_, Box<dyn Error>>(|| {
        inputs.reserve(&w.db, reserved_at)?;
        w.db.insert_typed(&tx_hash, 0, "outgoing", kind, amount_i64, token, None, None)?;
        Ok(())
    })?;

    let answer = client
        .send_transaction(
            raw,
            primary_clue.clone(),
            Vec::new(),
            extra_clues.clone(),
            payment_index,
        )
        .await;
    match &answer {
        Ok(resp) => {
            if let Err(rpc_err) = crate::client::check_send_response_error(resp) {
                inputs.release(&w.db, reserved_at, &tx_hash);
                return Err(format!(
                    "SendTransaction error: {}",
                    crate::sync::redact_sync_error(&rpc_err)
                )
                .into());
            }
        }
        Err(e) if !e.may_have_landed() => {
            inputs.release(&w.db, reserved_at, &tx_hash);
            return Err(crate::sync::redact_sync_error(&e.to_string()).into());
        }
        Err(_) => {}
    }
    let clue_check = answer.as_ref().map_or(Ok(()), |resp| {
        crate::client::check_send_clue_accepted(resp, &primary_clue, &extra_clues)
    });
    let sent = Broadcast {
        tx_hash: tx_hash.clone(),
        clue_warning: clue_check.err(),
    };
    answer.map_err(|e| {
        eprintln!("TX hex written to {}", last_tx_path.display());
        let reason = crate::sync::redact_sync_error(&e.to_string());
        crate::client::lost_answer_message(&tx_hash, &reason)
    })?;
    // Not `resp.tx_hash`: the server could name another transaction there.
    client
        .confirm_transaction_in_mempool(tx.hash().inner())
        .await
        .map_err(|e| {
            eprintln!("TX hex written to {}", last_tx_path.display());
            format!(
                "Transaction not confirmed in lightwalletd mempool ({}). Refusing to mark as Broadcasted.",
                crate::sync::redact_sync_error(&e.to_string())
            )
        })?;
    println!("Broadcasted (confirmed in lightwalletd mempool; awaiting block confirmation).");
    println!("TX hash: {tx_hash}");
    tx_status::emit(
        kind,
        "broadcast",
        "success",
        "confirming",
        &tx_hash,
        Some(0),
        token,
        Some(amount),
        detail,
        "",
    );
    println!("Explorer: {}/tx/{tx_hash}", config.explorer_base_url());
    println!("Last tx hex: {}", last_tx_path.display());
    Ok(sent)
}

fn export_secret_dao_toml(
    toml_str: &str,
    show_secret: bool,
    out: Option<PathBuf>,
    quiet_when_omitted: bool,
) -> Result<(), Box<dyn Error>> {
    use std::io::IsTerminal;
    if let Some(path) = out {
        crate::secret_wrap::write_mode_0600_create_new(&path, toml_str.as_bytes())?;
        println!("Wrote DAO params TOML (mode 0600) to {}", path.display());
        return Ok(());
    }
    if show_secret {
        if !std::io::stdout().is_terminal() {
            return Err(
                "Refusing to print DAO secret keys TOML: stdout is not a TTY. \
                 Re-run in a terminal with --show-secret or pass --out <path>."
                    .into(),
            );
        }
        println!("\nStored TOML:\n{toml_str}");
        return Ok(());
    }
    if !quiet_when_omitted {
        println!(
            "  Role secret keys omitted (pass --show-secret on a TTY or --out <path> to export)."
        );
    }
    Ok(())
}

fn pick_fee_coin(
    w: &Wallet,
    fee: u64,
) -> Result<(OwnCoin, darkfi_sdk::crypto::MerkleTree), Box<dyn Error>> {
    let tree_bytes =
        w.db.get_meta("tree_state")?
            .ok_or("Money Merkle tree missing — run: moonshine sync --rebuild-merkle")?;
    let tree: darkfi_sdk::crypto::MerkleTree =
        Decodable::decode(&mut std::io::Cursor::new(&tree_bytes))?;
    let mut best: Option<OwnCoin> = None;
    let drk = Some(*darkfi_money_contract::model::DARK_TOKEN_ID);
    for coin in crate::coins::spendable_coins(&w.db.list_unspent_full()?, drk, true) {
        if coin.note.value < fee {
            continue;
        }
        if crate::tx_builder::assert_witness_at_tip(
            &tree,
            darkfi_sdk::crypto::MerkleNode::from(coin.coin.inner()),
            coin.leaf_position,
        )
        .is_err()
        {
            continue;
        }
        if best.as_ref().is_none_or(|c| c.note.value < coin.note.value) {
            best = Some(coin);
        }
    }
    let coin = best.ok_or_else(|| {
        format!("no DRK coin covering fee {fee}. Sync/rebuild-merkle, or lower --fee")
    })?;
    Ok((coin, tree))
}

fn zkas_pairs(resp: crate::client::proto::ZkasResponse) -> Vec<(String, Vec<u8>)> {
    resp.bincodes
        .into_iter()
        .map(|kv| (kv.namespace, kv.bincode))
        .collect()
}

fn parse_address_pubkey_for_network(s: &str, network: &str) -> Result<PublicKey, Box<dyn Error>> {
    let addr = Address::from_str(s).map_err(|e| format!("address: {e}"))?;
    let expected = Wallet::sdk_network(network);
    if addr.network() != expected {
        return Err(format!(
            "Recipient address network ({:?}) does not match configured network '{}' ({:?})",
            addr.network(),
            network,
            expected
        )
        .into());
    }
    Ok(*addr.public_key())
}

pub fn parse_func_id(s: &str) -> Result<FuncId, Box<dyn Error>> {
    FuncId::from_str(s).map_err(|e| format!("spend_hook: {e}").into())
}

pub fn parse_user_data(s: &str) -> Result<pallas::Base, Box<dyn Error>> {
    if let Ok(n) = s.parse::<u64>() {
        return Ok(pallas::Base::from(n));
    }
    // Try base58 (standard encoding for Bullas in drk and deploy-a-dao guide)
    if let Ok(bytes) = bs58::decode(s).into_vec()
        && bytes.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        if let Some(f) = pallas::Base::from_repr(arr).into_option() {
            return Ok(f);
        }
    }
    // Try hex (with or without 0x prefix)
    let clean_hex = s.trim_start_matches("0x");
    if let Ok(bytes) = hex::decode(clean_hex)
        && bytes.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        if let Some(f) = pallas::Base::from_repr(arr).into_option() {
            return Ok(f);
        }
    }
    Err("user_data must be u64 integer, 32-byte base58 bulla, or 32-byte hex".into())
}

/// Build UnifOMR v4 clues for token/DAO operations.
///
/// With UnifOMR v4 enabled, `omr_clue` stays empty (`output_index = 0`), every
/// visible output carries a valid v4 clue in `extra_omr_clues` in ascending
/// `output_index` order, and when `recipient_pk` is present the directory
/// lookup runs before checking whether outputs belong to this wallet so RPC
/// traffic and wire shape do not reveal own vs external payouts.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_v4_ops_clues(
    db: &crate::db::WalletDb,
    network: &str,
    wallet_secrets: &[SecretKey],
    own_clue_pk: Option<&blackhawk_unifomr::RlwePublicKey>,
    outputs: &[(
        u32,
        darkfi_money_contract::model::Coin,
        darkfi_sdk::crypto::note::AeadEncryptedNote,
    )],
    recipient_pk: Option<PublicKey>,
    lookup_client: &mut LightwalletClient,
    unifomr_v4: bool,
) -> Result<(Vec<u8>, Vec<crate::client::proto::OutputOmrClue>, u32), String> {
    if !unifomr_v4 {
        return Ok((Vec::new(), Vec::new(), 0));
    }
    let net_byte = Wallet::network_byte(network);
    let recipient_key = match recipient_pk {
        Some(rpk) => {
            crate::clue_keys::resolve_clue_key(Some(db), net_byte, &rpk.to_bytes(), lookup_client)
                .await?
        }
        None => None,
    };
    let mut extra = Vec::with_capacity(outputs.len());
    for (output_index, coin, note) in outputs {
        let is_own = wallet_secrets
            .iter()
            .any(|s| decrypt_verified_money_note(coin, note, s).is_some());
        let clue = if is_own {
            crate::clue_keys::clue_for(own_clue_pk)?
        } else {
            crate::clue_keys::clue_for(recipient_key.as_ref())?
        };
        extra.push(crate::client::proto::OutputOmrClue {
            output_index: *output_index,
            omr_clue: clue,
        });
    }
    extra.sort_by_key(|c| c.output_index);
    Ok((Vec::new(), extra, 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::WalletDb;
    use crate::wallet::Wallet;
    use darkfi_sdk::crypto::Keypair;
    use darkfi_sdk::crypto::pasta_prelude::{Field, PrimeField};

    #[test]
    fn collect_wallet_secrets_returns_all_derived_addresses() {
        let db = WalletDb::in_memory().unwrap();
        let kp1 = Keypair::random(&mut rand_core::OsRng);
        let kp2 = Keypair::random(&mut rand_core::OsRng);
        db.set_meta("seed_hash", &[1u8; 32]).unwrap();
        db.insert_address("addr1", &kp1.secret.inner().to_repr())
            .unwrap();
        db.insert_address("addr2", &kp2.secret.inner().to_repr())
            .unwrap();
        let w = Wallet {
            name: "test".into(),
            db,
        };
        let secrets = collect_wallet_secrets(&w).unwrap();
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets[0].inner().to_repr(), kp1.secret.inner().to_repr());
        assert_eq!(secrets[1].inner().to_repr(), kp2.secret.inner().to_repr());
    }

    /// A lightwalletd built without `unifomr` accepts the transaction and
    /// rejects every clue. The proposal's coin blind must survive that.
    #[tokio::test]
    async fn a_rejected_clue_or_failed_poll_keeps_the_dao_proposal_blind() {
        let db = WalletDb::in_memory().unwrap();
        let draft = |bulla: &str| ProposalDraft {
            bulla: bulla.into(),
            dao_bulla: "dao".into(),
            proposal: vec![1, 2, 3],
            coin_attrs: vec![0xB1; 32],
        };
        let accepted_without_clue = crate::client::proto::SendResponse {
            clue_accepted: false,
            ..Default::default()
        };

        let rejected = draft("rejected-clue");
        let err = broadcast_proposal(&db, &rejected, async {
            Ok(Broadcast {
                tx_hash: "txhash1".into(),
                clue_warning: crate::client::check_send_clue_accepted(
                    &accepted_without_clue,
                    &[0xAA],
                    &[],
                )
                .err(),
            })
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("clue_accepted=false"), "{err}");
        assert!(err.contains("txhash1"), "the hash must be reported: {err}");
        let row = db.get_dao_proposal("rejected-clue").unwrap().unwrap();
        assert_eq!(row.3.as_deref(), Some([0xB1u8; 32].as_slice()));
        assert_eq!(row.5.as_deref(), Some("txhash1"));

        // The mempool poll fails after the transaction was sent.
        let unconfirmed = draft("unconfirmed");
        broadcast_proposal(&db, &unconfirmed, async { Err("not in mempool".into()) })
            .await
            .unwrap_err();
        let row = db.get_dao_proposal("unconfirmed").unwrap().unwrap();
        assert_eq!(row.3.as_deref(), Some([0xB1u8; 32].as_slice()));
        assert_eq!(row.5, None);
    }

    #[tokio::test]
    async fn visible_money_output_notes_counts_token_mint_outputs() {
        use darkfi::tx::{ContractCallLeaf, Transaction, TransactionBuilder};
        use darkfi_money_contract::MoneyFunction;
        use darkfi_money_contract::client::MoneyNote;
        use darkfi_money_contract::model::{Coin, DARK_TOKEN_ID, MoneyTokenMintParamsV1};
        use darkfi_sdk::crypto::Blind;
        use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
        use darkfi_sdk::crypto::note::AeadEncryptedNote;
        use darkfi_sdk::pasta::pallas;
        use darkfi_serial::AsyncEncodable;

        let empty = Transaction {
            calls: vec![],
            proofs: vec![],
            signatures: vec![],
        };
        assert!(visible_money_output_notes(&empty).await.unwrap().is_empty());

        let kp = Keypair::random(&mut rand_core::OsRng);
        let coin_blind = Blind::random(&mut rand_core::OsRng);
        let note = MoneyNote {
            value: 42,
            token_id: *DARK_TOKEN_ID,
            coin_blind,
            value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
            spend_hook: darkfi_sdk::crypto::FuncId::none(),
            user_data: pallas::Base::ZERO,
            memo: Vec::new(),
        };
        let coin = darkfi_money_contract::model::CoinAttributes {
            public_key: kp.public,
            value: 42,
            token_id: *DARK_TOKEN_ID,
            spend_hook: darkfi_sdk::crypto::FuncId::none(),
            user_data: pallas::Base::ZERO,
            blind: coin_blind,
        }
        .to_coin();
        let enc_note =
            AeadEncryptedNote::encrypt(&note, &kp.public, &mut rand_core::OsRng).unwrap();
        let params = MoneyTokenMintParamsV1 { coin, enc_note };
        let mut data = vec![MoneyFunction::TokenMintV1 as u8];
        params.encode_async(&mut data).await.unwrap();
        let call = darkfi_sdk::tx::ContractCall {
            contract_id: *MONEY_CONTRACT_ID,
            data,
        };
        let tx = TransactionBuilder::new(ContractCallLeaf::new(call, vec![], vec![]), vec![])
            .unwrap()
            .build()
            .unwrap();
        let visible = visible_money_output_notes(&tx).await.unwrap();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].0, 0);
        let decrypted =
            decrypt_verified_money_note(&visible[0].1, &visible[0].2, &kp.secret).unwrap();
        assert_eq!(decrypted.value, 42);
        let wrong_coin = Coin::from(pallas::Base::from(7u64));
        assert!(decrypt_verified_money_note(&wrong_coin, &visible[0].2, &kp.secret).is_none());
    }
}
