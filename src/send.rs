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

//! `moonshine tx send`: pick coins, build the Halo2 proofs, broadcast through
//! lightwalletd and reserve the spent notes.

use std::error::Error;
use std::str::FromStr;

use crate::config::Config;
use crate::{client, coins, sync, tx_status, wallet};

#[derive(clap::Args, Debug)]
pub struct SendArgs {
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
}

pub async fn run(wallet_name: &str, config: &Config, args: SendArgs) -> Result<(), Box<dyn Error>> {
    let SendArgs {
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
    } = args;
    tx_status::begin("send", "build");
    let w = wallet::Wallet::open(wallet_name)?;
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
        let token_bal = u64::try_from(w.db.confirmed_balance(&resolved_token_hex)?).unwrap_or(0);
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
                let matches =
                    tok_id == &resolved_token_hex || tok_id == &token || tok_id == &token_hex;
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
                u64::try_from(*val)
                    .is_ok_and(|v| crate::db::WalletDb::is_drk_token(tok_id) && v > fee_atomic)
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

    // UnifOMR clue from the recipient-signed directory entry (GetClueKeyBucket → build_omr_clue_from_pk).
    // `--no-omr` skips the clue so the recipient discovers via trial decrypt.
    let recipient_pk: [u8; 32] = to_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "recipient public key must be 32 bytes")?;

    // Preflight lightwalletd (proto major version, chain/network).
    let mut client =
        crate::client::LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
            .with_tor(config.use_tor);
    sync::preflight_server(&mut client, &config.network)
        .await
        .map_err(|e| {
            format!(
                "Lightwalletd preflight failed: {}",
                sync::redact_sync_error(&e.to_string())
            )
        })?;

    let network_byte = wallet::Wallet::network_byte(&config.network);
    let recipient_clue_pk = if no_omr || !config.experimental_unifomr {
        if config.experimental_unifomr {
            println!("Sending without UnifOMR clue (recipient must trial-decrypt).");
        }
        None
    } else {
        // UnifOMR: look the recipient up by directory bucket (the server
        // learns only the bucket) and accept only a key the recipient signed
        // with their payment key. A separate circuit from SendTransaction.
        let mut lookup = crate::client::LightwalletClient::new(
            &config.server_url,
            config.tls_pin_sha256.clone(),
        )
        .with_tor(config.use_tor);
        match lookup.lookup_clue_key(&recipient_pk).await {
            Ok(Some(entry)) => {
                match verified_unifomr_clue_pk(network_byte, &recipient_pk, &entry) {
                    Ok(pk) => Some(pk),
                    Err(e) => {
                        return Err(format!(
                            "UnifOMR clue key rejected ({e}). \
                             Use `tx send --no-omr`; the recipient receives \
                             it through trial decryption."
                        )
                        .into());
                    }
                }
            }
            Ok(None) => {
                println!(
                    "Recipient has no UnifOMR clue key on this server; sending without a clue \
                     (they receive it through trial decryption)."
                );
                None
            }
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
    if recipient_clue_pk.is_none() {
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
        let w_rebuild = wallet::Wallet::open(wallet_name)?;
        let secret_keys = w_rebuild.db.get_all_trial_decrypt_secrets()?;
        let engine = sync::SyncEngine::new(
            w_rebuild.db,
            &config.server_url,
            secret_keys,
            config.tls_pin_sha256.clone(),
            network_byte,
            false,
            true,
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

    // 3. Spendable coins: fields decode and hash to the on-chain coin.
    let mut all_coins = coins::spendable_coins(&w.db.list_unspent_full()?, None, true);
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
            wallet_name, config.server_url
        )
        .into());
    }

    let recipient_pubkey = darkfi_sdk::crypto::PublicKey::from_bytes(recipient_pk)
        .map_err(|e| format!("Invalid recipient public key: {e:?}"))?;
    // Change/output signing key: default address secret (not seed_hash).
    let wallet_secret_bytes = w.wallet_secret_bytes()?;
    let wallet_secret = darkfi_sdk::crypto::SecretKey::from_bytes(*wallet_secret_bytes)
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
    let last_tx_path = wallet::Wallet::write_last_tx(wallet_name, &tx_data);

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

    // Change, fee, and any split recipient outputs each get a fresh clue ciphertext.
    // `--no-omr` and a wallet that is not on UnifOMR attach nothing.
    let (payment_index, omr_clue, extra_omr_clues) = if config.experimental_unifomr && !no_omr {
        let own_pk = w.own_clue_public_key(&config.network).ok();
        build_omr_clues(
            recipient_clue_pk.as_ref(),
            own_pk.as_ref(),
            &built.self_output_indices,
            built.total_outputs,
        )
    } else {
        (0, Vec::new(), Vec::new())
    };
    let has_omr_clues = !omr_clue.is_empty() || !extra_omr_clues.is_empty();

    if omr_clue.is_empty() {
        println!("(No OMR clue — recipient will trial-decrypt)");
    } else {
        println!(
            "UnifOMR clue built from directory PK ({} bytes)",
            omr_clue.len()
        );
    }

    let tx_hash = format!("{}", tx.hash());
    let inputs = SpentInputs {
        nullifiers: &built.spent_nullifiers,
        commitments: &built.spent_commitments,
    };
    if no_broadcast {
        // Stamp at the newest tip seen, not a lagging sync cursor, so the
        // hold outlasts a manual broadcast of the saved tx.
        let height = w.db.reservation_height(None);
        let marked = w.db.with_immediate_tx(|| inputs.reserve(&w.db, height))?;
        println!("Skipping broadcast (--no-broadcast).");
        println!(
            "Reserved {marked} local note update(s); hex at {}",
            last_tx_path.display()
        );
    } else {
        // Auto-broadcast via lightwalletd.
        // Reserve input notes and record the pending outgoing row *before*
        // sending so a crash, clue warning, or lost response cannot double-spend.
        // Stamp at the live tip: a hold from an old sync lapses on the next one.
        let mut broadcast_client = crate::client::LightwalletClient::new(
            &config.server_url,
            config.tls_pin_sha256.clone(),
        )
        .with_tor(config.use_tor);
        let chain_tip = broadcast_client
            .get_chain_tip()
            .await
            .ok()
            .map(|t| t.height);
        let reserved_at = w.db.reservation_height(chain_tip);
        let amount_i64 = i64::try_from(amount_atomic)
            .map_err(|_| format!("Send amount {amount_atomic} exceeds i64::MAX"))?;
        let marked = w.db.with_immediate_tx::<_, Box<dyn Error>>(|| {
            let marked = inputs.reserve(&w.db, reserved_at)?;
            w.db.insert_transaction(
                &tx_hash,
                0, // block height unknown until confirmed
                "outgoing",
                amount_i64,
                &token,
                Some(&to), // counterparty = recipient
                memo.as_deref(),
            )?;
            Ok(marked)
        })?;
        if marked == 0 {
            eprintln!(
                "Warning: no local notes marked spent before broadcast — \
                 refuse a second send until sync marks nullifiers."
            );
        } else {
            println!(
                "Reserved {marked} local note update(s) so the next send cannot double-spend."
            );
        }
        tx_status::phase("broadcast");
        println!("\nBroadcasting transaction...");
        match broadcast_client
            .send_transaction(
                tx_data.clone(),
                omr_clue.clone(),
                omr_metadata_enc,
                extra_omr_clues.clone(),
                payment_index,
            )
            .await
        {
            Ok(resp) => {
                if let Err(rpc_err) = client::check_send_response_error(&resp) {
                    inputs.release(&w.db, reserved_at, &tx_hash);
                    eprintln!("TX hex written to {}", last_tx_path.display());
                    let hint_note = if has_omr_clues {
                        " Refusing manual/darkfid fallback so the UnifOMR clue hint stays live."
                    } else {
                        ""
                    };
                    return Err(format!(
                        "lightwalletd SendTransaction error: {}.{hint_note}",
                        sync::redact_sync_error(&rpc_err)
                    )
                    .into());
                }
                if let Err(clue_err) =
                    client::check_send_clue_accepted(&resp, &omr_clue, &extra_omr_clues)
                {
                    eprintln!("TX hex written to {}", last_tx_path.display());
                    return Err(clue_err.into());
                }
                // Not `resp.tx_hash`: the server could name another transaction there.
                if let Err(e) = broadcast_client
                    .confirm_transaction_in_mempool(tx.hash().inner())
                    .await
                {
                    eprintln!("TX hex written to {}", last_tx_path.display());
                    return Err(format!(
                        "Transaction not confirmed in lightwalletd mempool ({}). Refusing to mark as Broadcasted.",
                        sync::redact_sync_error(&e.to_string())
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
                    println!("UnifOMR clue hint stored (24h TTL) — confirm while LWD indexes.");
                }
            }
            Err(e) if e.may_have_landed() => {
                eprintln!("TX hex written to {}", last_tx_path.display());
                return Err(client::lost_answer_message(
                    &tx_hash,
                    &sync::redact_sync_error(&e.to_string()),
                )
                .into());
            }
            Err(e) => {
                inputs.release(&w.db, reserved_at, &tx_hash);
                eprintln!("TX hex written to {}", last_tx_path.display());
                let hint_note = if has_omr_clues {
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
    Ok(())
}

/// The coins a transfer spends.
pub(crate) struct SpentInputs<'a> {
    pub(crate) nullifiers: &'a [Vec<u8>],
    pub(crate) commitments: &'a [Vec<u8>],
}

impl SpentInputs<'_> {
    /// Keep the coins of a transaction this wallet just built out of the next
    /// one. Returns how many rows changed. Fails when another transaction took
    /// one of them in the meantime. Call it inside `with_immediate_tx`.
    pub(crate) fn reserve(
        &self,
        db: &crate::db::WalletDb,
        height: u32,
    ) -> Result<usize, Box<dyn Error>> {
        let mut marked = 0;
        for nullifier in self.nullifiers {
            match db.note_hold_state(nullifier)? {
                Some(Some(_)) => {
                    return Err("another pending transaction already spends this coin".into());
                }
                Some(None) => marked += db.reserve_note(nullifier, height)?,
                None => {}
            }
        }
        for commitment in self.commitments {
            marked += db.reserve_note_by_commitment(commitment, height)?;
        }
        Ok(marked)
    }

    /// Undo [`Self::reserve`] and the history row for a transaction that the
    /// server refused.
    pub(crate) fn release(&self, db: &crate::db::WalletDb, height: u32, tx_hash: &str) {
        let undone = db.with_immediate_tx::<_, rusqlite::Error>(|| {
            for nullifier in self.nullifiers {
                db.restore_note_hold(nullifier, None, height)?;
            }
            for commitment in self.commitments {
                db.release_reservation_by_commitment(commitment, height)?;
            }
            db.delete_unconfirmed_transaction(tx_hash)
        });
        if let Err(e) = undone {
            eprintln!("Warning: failed to free the coins of the refused transaction: {e}");
        }
    }
}

/// Compact indices of all non-self payment outputs across `total_outputs`
/// non-tx-local outputs. Empty when every output belongs to self.
pub(crate) fn payment_indices_from_self(self_indexes: &[u32], total_outputs: u32) -> Vec<u32> {
    (0..total_outputs)
        .filter(|idx| !self_indexes.contains(idx))
        .collect()
}

/// Build primary `(payment_index, omr_clue)` and `extra_omr_clues` for a send.
///
/// The first non-self output gets the primary recipient clue (`omr_clue`).
/// Any additional non-self outputs (e.g. `--half-split`) each receive a fresh
/// recipient clue ciphertext in `extra_omr_clues`. Self outputs (change / fee)
/// other than `primary_index` each receive a fresh self clue ciphertext in
/// `extra_omr_clues`, even when the recipient has no directory entry.
///
/// When every output belongs to self (a self-send), output 0 is the primary and
/// falls back to the sender's own clue key if the recipient has no entry.
pub(crate) fn build_omr_clues(
    recipient_clue_pk: Option<&darkfi_lightwalletd::unifomr::RlwePublicKey>,
    own_clue_pk: Option<&darkfi_lightwalletd::unifomr::RlwePublicKey>,
    self_indices: &[u32],
    total_outputs: u32,
) -> (u32, Vec<u8>, Vec<crate::client::proto::OutputOmrClue>) {
    let payment_indices = payment_indices_from_self(self_indices, total_outputs);
    let primary_index = payment_indices.first().copied().unwrap_or(0);
    let primary_clue_pk = if self_indices.contains(&primary_index) {
        recipient_clue_pk.or(own_clue_pk)
    } else {
        recipient_clue_pk
    };
    let primary_clue = primary_clue_pk
        .map(darkfi_lightwalletd::unifomr::build_omr_clue_from_pk)
        .unwrap_or_default();

    let mut extra = Vec::new();
    // Fresh recipient ciphertext per extra split output.
    if let Some(rpk) = recipient_clue_pk {
        for &output_index in payment_indices.iter().skip(1) {
            extra.push(crate::client::proto::OutputOmrClue {
                output_index,
                omr_clue: darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(rpk),
            });
        }
    }
    // Fresh sender ciphertext per change / fee output.
    if let Some(opk) = own_clue_pk {
        for &output_index in self_indices {
            if output_index != primary_index {
                extra.push(crate::client::proto::OutputOmrClue {
                    output_index,
                    omr_clue: darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(opk),
                });
            }
        }
    }
    (primary_index, primary_clue, extra)
}

/// Verify the recipient's own ownership proof on a directory entry (their
/// payment key signed this clue key) and deserialize their UnifOMR clue key.
pub(crate) fn verified_unifomr_clue_pk(
    network_byte: u8,
    recipient_pk: &[u8; 32],
    entry: &client::proto::ClueKeyEntry,
) -> Result<darkfi_lightwalletd::unifomr::RlwePublicKey, String> {
    darkfi_lightwalletd::unifomr::verify_clue_pk_ownership(
        network_byte,
        entry.key_version,
        recipient_pk,
        &entry.clue_public_key,
        &entry.ownership_proof,
    )?;
    darkfi_lightwalletd::unifomr::deserialize_public_key(&entry.clue_public_key)
        .map_err(|e| format!("invalid UnifOMR clue public key: {e}"))
}

/// Verify the recipient's own ownership proof on a directory entry (their
/// payment key signed this clue key), then build a UnifOMR clue to it.
pub(crate) fn verified_unifomr_clue(
    network_byte: u8,
    recipient_pk: &[u8; 32],
    entry: &client::proto::ClueKeyEntry,
) -> Result<Vec<u8>, String> {
    let pk = verified_unifomr_clue_pk(network_byte, recipient_pk, entry)?;
    Ok(darkfi_lightwalletd::unifomr::build_omr_clue_from_pk(&pk))
}

#[cfg(test)]
mod broadcast_helper_tests {
    use darkfi_sdk::crypto::pasta_prelude::PrimeField;

    use super::*;

    #[test]
    fn reserved_inputs_cannot_be_spent_again() {
        let db = crate::db::WalletDb::in_memory().unwrap();
        for (id, value) in [(1u8, 5), (2, 7), (3, 11)] {
            db.insert_note(
                &format!("tx{id}"),
                0,
                value,
                "DRK",
                &[id],
                10,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&[id; 32]),
                Some(&[id]),
                None,
            )
            .unwrap();
        }
        let inputs = SpentInputs {
            nullifiers: &[vec![1]],
            commitments: &[vec![2; 32]],
        };
        assert_eq!(inputs.reserve(&db, 100).unwrap(), 2);
        assert_eq!(db.confirmed_balance("DRK").unwrap(), 11);
        // A transaction that never landed gives its coins back.
        let grace = crate::db::WalletDb::RESERVATION_GRACE_BLOCKS;
        let released = db.release_stale_reservations(101 + grace, grace);
        assert_eq!(released.unwrap(), 2);
        assert_eq!(db.confirmed_balance("DRK").unwrap(), 23);
    }

    /// Two `moonshine` processes can pick the same coin. The second must not send
    /// a transaction with it, nor free it when it gives up.
    #[test]
    fn a_coin_that_another_process_reserved_stops_the_send() {
        let dir = std::env::temp_dir().join(format!("moonshine-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("wallet.db");
        let open =
            || crate::db::WalletDb::open_with_passphrase(path.to_str().unwrap(), "test").unwrap();
        let (first, second) = (open(), open());
        for id in [1u8, 2] {
            first
                .insert_note(
                    &format!("tx{id}"),
                    0,
                    10,
                    "DRK",
                    &[id],
                    10,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&[id; 32]),
                    Some(&[id]),
                    None,
                )
                .unwrap();
        }
        let reserve = |db: &crate::db::WalletDb, coins: &[Vec<u8>], height| {
            let inputs = SpentInputs {
                nullifiers: coins,
                commitments: &[],
            };
            db.with_immediate_tx(|| inputs.reserve(db, height)).is_ok()
        };
        assert!(reserve(&first, &[vec![1]], 100));
        assert!(!reserve(&second, &[vec![2], vec![1]], 100));
        // Coin 2 was reserved before the send found coin 1 taken.
        assert_eq!(second.confirmed_balance("DRK").unwrap(), 10);

        let inputs = SpentInputs {
            nullifiers: &[vec![1]],
            commitments: &[],
        };
        inputs.release(&second, 90, "none");
        assert_eq!(second.confirmed_balance("DRK").unwrap(), 10);
        inputs.release(&first, 100, "none");
        assert_eq!(second.confirmed_balance("DRK").unwrap(), 20);
        drop((first, second));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_payment_indices_from_self() {
        // Payment at 0, change at 1.
        assert_eq!(payment_indices_from_self(&[1], 2), vec![0]);
        // Change at 0, payment at 1 (shuffled).
        assert_eq!(payment_indices_from_self(&[0], 2), vec![1]);
        // 3-output half-split: change at 1, recipient payments at 0 and 2.
        assert_eq!(payment_indices_from_self(&[1], 3), vec![0, 2]);
        // Self-transfer: all outputs belong to self -> no non-self payments.
        assert!(payment_indices_from_self(&[0, 1], 2).is_empty());
        // No self outputs -> every output is a payment.
        assert_eq!(payment_indices_from_self(&[], 1), vec![0]);
        assert_eq!(payment_indices_from_self(&[], 2), vec![0, 1]);
    }

    #[test]
    fn half_split_3_outputs_attaches_fresh_clues_to_all_recipient_and_self_outputs() {
        use darkfi_lightwalletd::unifomr::{
            CLUE_ERROR_BOUND, clue_keypair_for_address, parse_and_validate_clue,
        };
        use darkfi_sdk::crypto::{Keypair, PublicKey};

        let sender_kp = Keypair::random(&mut rand_core::OsRng);
        let sender_pay = PublicKey::from_secret(sender_kp.secret).to_bytes();
        let (sender_sk, sender_pk) = clue_keypair_for_address(
            sender_kp.secret.inner().to_repr().as_ref(),
            0x01,
            &sender_pay,
        )
        .unwrap();

        let recipient_kp = Keypair::random(&mut rand_core::OsRng);
        let recipient_pay = PublicKey::from_secret(recipient_kp.secret).to_bytes();
        let (recipient_sk, recipient_pk) = clue_keypair_for_address(
            recipient_kp.secret.inner().to_repr().as_ref(),
            0x01,
            &recipient_pay,
        )
        .unwrap();

        // 3-output half-split: self change at 1, recipient outputs at 0 and 2.
        let (primary_idx, primary_clue, extra) =
            build_omr_clues(Some(&recipient_pk), Some(&sender_pk), &[1], 3);
        assert_eq!(primary_idx, 0);
        assert!(!primary_clue.is_empty());
        assert_eq!(extra.len(), 2);

        let split_clue = extra
            .iter()
            .find(|c| c.output_index == 2)
            .expect("second recipient output must get a clue in extra_omr_clues");
        let change_clue = extra
            .iter()
            .find(|c| c.output_index == 1)
            .expect("self change output must get a clue in extra_omr_clues");

        // Fresh ciphertext per output (never identical bytes).
        assert_ne!(primary_clue, split_clue.omr_clue);
        assert_ne!(primary_clue, change_clue.omr_clue);
        assert_ne!(split_clue.omr_clue, change_clue.omr_clue);

        let is_pertinent = |sk: &darkfi_lightwalletd::unifomr::RlweSecretKey, bytes: &[u8]| {
            let ct = parse_and_validate_clue(bytes).unwrap();
            sk.decrypt_error(&ct)
                .into_iter()
                .all(|e| e.abs() <= CLUE_ERROR_BOUND)
        };
        assert!(is_pertinent(&recipient_sk, &primary_clue));
        assert!(is_pertinent(&recipient_sk, &split_clue.omr_clue));
        assert!(is_pertinent(&sender_sk, &change_clue.omr_clue));
    }

    #[test]
    fn verified_unifomr_clue_rejects_forged_and_malformed() {
        use darkfi_sdk::crypto::{Keypair, PublicKey};
        let kp = Keypair::random(&mut rand_core::OsRng);
        let pay = PublicKey::from_secret(kp.secret).to_bytes();
        let network = 0x01u8;
        let secret = kp.secret.inner().to_repr();
        let (_sk, pk) =
            darkfi_lightwalletd::unifomr::clue_keypair_for_address(secret.as_ref(), network, &pay)
                .unwrap();
        let clue_pk = darkfi_lightwalletd::unifomr::serialize_public_key(&pk);
        let proof = crate::wallet::sign_clue_pk_ownership(&kp.secret, network, 1, &pay, &clue_pk);
        let entry = crate::client::proto::ClueKeyEntry {
            payment_pubkey: pay.to_vec(),
            clue_public_key: clue_pk,
            key_version: 1,
            ownership_proof: proof,
        };
        assert!(
            !verified_unifomr_clue(network, &pay, &entry)
                .unwrap()
                .is_empty()
        );

        let mut forged = entry.clone();
        forged.ownership_proof[8] ^= 0x5a;
        assert!(verified_unifomr_clue(network, &pay, &forged).is_err());
        assert!(verified_unifomr_clue(0x00, &pay, &entry).is_err());

        let other = Keypair::random(&mut rand_core::OsRng);
        let other_pay = PublicKey::from_secret(other.secret).to_bytes();
        assert!(verified_unifomr_clue(network, &other_pay, &entry).is_err());

        let garbage = vec![1u8, 2, 3, 4];
        let garbage_proof =
            crate::wallet::sign_clue_pk_ownership(&kp.secret, network, 1, &pay, &garbage);
        let malformed = crate::client::proto::ClueKeyEntry {
            payment_pubkey: pay.to_vec(),
            clue_public_key: garbage,
            key_version: 1,
            ownership_proof: garbage_proof,
        };
        let err = verified_unifomr_clue(network, &pay, &malformed).unwrap_err();
        assert!(err.contains("clue public key"), "{err}");
    }

    #[test]
    fn self_change_clues_attach_when_recipient_is_unregistered() {
        use darkfi_sdk::crypto::Keypair;
        let kp = Keypair::random(&mut rand_core::OsRng);
        let secret = kp.secret.inner().to_repr();
        let db = crate::db::WalletDb::in_memory().unwrap();
        db.insert_address("addr", secret.as_ref()).unwrap();
        let w = crate::wallet::Wallet {
            name: "change-clue".into(),
            db,
        };
        let own_pk = w.own_clue_public_key("testnet").unwrap();
        // Recipient has no directory entry (`None`); change sits at output 1,
        // payment sits at output 0 (not given a self clue).
        let (primary_idx, primary_clue, clues) = build_omr_clues(None, Some(&own_pk), &[1], 2);
        assert_eq!(primary_idx, 0);
        assert!(primary_clue.is_empty());
        assert_eq!(clues.len(), 1);
        assert_eq!(clues[0].output_index, 1);
        assert!(!clues[0].omr_clue.is_empty());

        // Self-send with no directory entry: both outputs are ours, so output 0
        // needs our own clue too, or strict sync never finds it.
        let (primary_idx, primary_clue, clues) = build_omr_clues(None, Some(&own_pk), &[0, 1], 2);
        assert_eq!(primary_idx, 0);
        assert!(!primary_clue.is_empty());
        assert_eq!(clues.len(), 1);
        assert_eq!(clues[0].output_index, 1);
    }
}
