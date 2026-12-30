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

    // UnifOMR v4 clue key from local imported keys (zero RPCs) or the full
    // directory snapshot (`GetClueDirectoryInfo`/`GetClueDirectorySnapshot`).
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
    let recipient_clue_pk = if !config.unifomr_v4 {
        None
    } else {
        // Separate client so Tor isolates the lookup circuit from SendTransaction.
        let mut lookup = crate::client::LightwalletClient::new(
            &config.server_url,
            config.tls_pin_sha256.clone(),
        )
        .with_tor(config.use_tor);
        let key = crate::clue_keys::resolve_clue_key(
            Some(&w.db),
            network_byte,
            &recipient_pk,
            &mut lookup,
        )
        .await?;
        if key.is_none() {
            println!(
                "No UnifOMR v4 clue key known for recipient; attaching a nobody clue \
                 (they receive it through trial decryption or an NHPAY1: notice)."
            );
        }
        key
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
    if !config.unifomr_v4 {
        println!("║  OMR:     none (trial-decrypt receive)        ║");
    } else if recipient_clue_pk.is_some() {
        println!("║  OMR:     UnifOMR v4 (0x06) ✓                 ║");
    } else {
        println!("║  OMR:     UnifOMR v4 (nobody clue)            ║");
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
            config.unifomr_v4,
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

    // Persist outgoing NHPAY1: notice(s) before broadcast so `moonshine notice export <tx_hash>`
    // works even when `--no-broadcast` is set or a post-broadcast check fails.
    let (hint_height, _) = w.db.get_sync_state().unwrap_or((0, 0));
    let now = sync::unix_now();
    let tx_hash_str = format!("{}", tx.hash());
    for (out_idx, mut notice) in built.recipient_notices {
        notice.network = network_byte;
        notice.tx_hash = tx.hash().0;
        notice.hint_height = hint_height;
        if let Err(e) =
            w.db.save_sent_notice(&tx_hash_str, out_idx, &notice.to_bytes(), now)
        {
            eprintln!("Warning: failed to save payment notice metadata: {e}");
        }
    }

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

    // With UnifOMR v4 on, every visible output carries a valid v4 clue (using a
    // random nobody-clue when a recipient key is unavailable). With v4 off,
    // zero clues are attached.
    let (payment_index, omr_clue, extra_omr_clues) = if config.unifomr_v4 {
        let own_pk = w.own_clue_public_key(&config.network).ok();
        // Outputs this wallet can open with a DAO notes key, including a
        // treasury deposit, get this wallet's clue. Other members do not
        // detect that clue.
        let mut self_indices = built.self_output_indices.clone();
        let clue_secrets = crate::ops_dispatch::collect_clue_secrets(&w)?;
        for (idx, coin, note) in crate::ops_dispatch::visible_money_output_notes(&tx).await? {
            if !self_indices.contains(&idx)
                && clue_secrets.iter().any(|secret| {
                    crate::ops_dispatch::decrypt_verified_money_note(&coin, &note, secret).is_some()
                })
            {
                self_indices.push(idx);
            }
        }
        build_omr_clues(
            recipient_clue_pk.as_ref(),
            own_pk.as_ref(),
            &self_indices,
            built.total_outputs,
        )?
    } else {
        (0, Vec::new(), Vec::new())
    };
    let has_omr_clues = !omr_clue.is_empty() || !extra_omr_clues.is_empty();

    // Build encrypted OMR metadata binding the primary clue hash.
    let omr_metadata_enc = if !config.unifomr_v4 {
        Vec::new()
    } else {
        use darkfi_sdk::crypto::pasta_prelude::PrimeField;
        let secret_bytes: [u8; 32] = wallet_secret.inner().to_repr();
        let recipient_pk_bytes = recipient_pubkey.to_bytes();
        let mut metadata = crate::memo::build_omr_memo(
            &secret_bytes,
            &recipient_pk_bytes,
            memo.as_deref(),
            Some(crate::memo::SCHEME_UNIFOMR),
        )?;
        metadata.extend_from_slice(b"|CLUE|");
        metadata.extend_from_slice(blake3::hash(&omr_clue).as_bytes());
        crate::memo::encrypt_omr_metadata(&metadata, &recipient_pubkey)?
    };

    if omr_clue.is_empty() {
        println!("(No OMR clue — recipient will trial-decrypt)");
    } else {
        println!(
            "UnifOMR v4 clue attached at output {} ({} bytes, {} extra clue(s))",
            payment_index,
            omr_clue.len(),
            extra_omr_clues.len()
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

/// Build primary `(payment_index, omr_clue)` and sorted `extra_omr_clues`
/// for a UnifOMR v4 transfer.
///
/// Every visible output receives a valid v4 clue ciphertext so lightwalletd
/// cannot distinguish payments from change or listed from unlisted recipients:
/// when a recipient key is absent (`None`), a fresh nobody-clue is attached.
pub(crate) fn build_omr_clues(
    recipient_clue_pk: Option<&blackhawk_unifomr::RlwePublicKey>,
    own_clue_pk: Option<&blackhawk_unifomr::RlwePublicKey>,
    self_indices: &[u32],
    total_outputs: u32,
) -> Result<(u32, Vec<u8>, Vec<crate::client::proto::OutputOmrClue>), String> {
    let payment_indices = payment_indices_from_self(self_indices, total_outputs);
    let primary_index = payment_indices.first().copied().unwrap_or(0);
    let primary_clue_pk = if self_indices.contains(&primary_index) {
        own_clue_pk
    } else {
        recipient_clue_pk
    };
    let primary_clue = crate::clue_keys::clue_for(primary_clue_pk)?;

    let mut extra = Vec::new();
    for &output_index in payment_indices.iter().skip(1) {
        extra.push(crate::client::proto::OutputOmrClue {
            output_index,
            omr_clue: crate::clue_keys::clue_for(recipient_clue_pk)?,
        });
    }
    for &output_index in self_indices {
        if output_index != primary_index {
            extra.push(crate::client::proto::OutputOmrClue {
                output_index,
                omr_clue: crate::clue_keys::clue_for(own_clue_pk)?,
            });
        }
    }
    extra.sort_by_key(|c| c.output_index);
    Ok((primary_index, primary_clue, extra))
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
        use blackhawk_unifomr::{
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
            build_omr_clues(Some(&recipient_pk), Some(&sender_pk), &[1], 3).unwrap();
        assert_eq!(primary_idx, 0);
        assert!(!primary_clue.is_empty());
        assert_eq!(extra.len(), 2);
        assert_eq!(
            extra.iter().map(|c| c.output_index).collect::<Vec<_>>(),
            vec![1, 2]
        );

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

        let is_pertinent = |sk: &blackhawk_unifomr::RlweSecretKey, bytes: &[u8]| {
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
    fn treasury_deposit_with_listed_key_still_uses_own_clue() {
        let (own_sk, own_pk) =
            blackhawk_unifomr::clue_keypair_for_address(&[0x31; 32], 1, &[0x41; 32]).unwrap();
        let (listed_sk, listed_pk) =
            blackhawk_unifomr::clue_keypair_for_address(&[0x32; 32], 1, &[0x42; 32]).unwrap();

        // When every output is marked self (e.g. a DAO treasury deposit this
        // wallet can open plus change), output 0 must still get this wallet's
        // own clue even if the destination address has a listed clue key.
        let (idx, primary, extra) =
            build_omr_clues(Some(&listed_pk), Some(&own_pk), &[0, 1], 2).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].output_index, 1);

        let ct0 = blackhawk_unifomr::parse_and_validate_clue(&primary).unwrap();
        assert!(
            own_sk
                .decrypt_error(&ct0)
                .into_iter()
                .all(|e| e.abs() <= blackhawk_unifomr::CLUE_ERROR_BOUND)
        );
        assert!(
            !listed_sk
                .decrypt_error(&ct0)
                .into_iter()
                .all(|e| e.abs() <= blackhawk_unifomr::CLUE_ERROR_BOUND)
        );

        let ct1 = blackhawk_unifomr::parse_and_validate_clue(&extra[0].omr_clue).unwrap();
        assert!(
            own_sk
                .decrypt_error(&ct1)
                .into_iter()
                .all(|e| e.abs() <= blackhawk_unifomr::CLUE_ERROR_BOUND)
        );
    }

    #[test]
    fn unlisted_recipient_gets_nobody_clue_and_self_change_gets_own_clue() {
        use blackhawk_unifomr::parse_and_validate_clue;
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
        // Recipient has no known key (`None`): output 0 gets a valid nobody-clue
        // so the server cannot distinguish unlisted from listed recipients.
        let (primary_idx, primary_clue, clues) =
            build_omr_clues(None, Some(&own_pk), &[1], 2).unwrap();
        assert_eq!(primary_idx, 0);
        assert!(parse_and_validate_clue(&primary_clue).is_ok());
        assert_eq!(clues.len(), 1);
        assert_eq!(clues[0].output_index, 1);
        assert!(parse_and_validate_clue(&clues[0].omr_clue).is_ok());

        // Self-send with no known recipient key: output 0 uses own_pk.
        let (primary_idx, primary_clue, clues) =
            build_omr_clues(None, Some(&own_pk), &[0, 1], 2).unwrap();
        assert_eq!(primary_idx, 0);
        assert!(parse_and_validate_clue(&primary_clue).is_ok());
        assert_eq!(clues.len(), 1);
        assert_eq!(clues[0].output_index, 1);
    }
}
