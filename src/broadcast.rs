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

//! `tx broadcast`: hand a raw transaction to lightwalletd and remember it.

use std::collections::BTreeMap;
use std::error::Error;

use darkfi::tx::Transaction;
use darkfi_money_contract::MoneyFunction;
use darkfi_money_contract::model::{
    Input, MoneyBurnParamsV1, MoneyFeeParamsV1, MoneyTransferParamsV1,
};
use darkfi_sdk::crypto::SecretKey;
use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
use darkfi_serial::{Decodable, deserialize};

use crate::db::WalletDb;
use crate::{client, ops_dispatch, sync, tx_status, wallet};

type Nullifiers = Vec<[u8; 32]>;

/// Confirmed coins `tx` spends, by nullifier, and the fee it pays.
fn inputs_and_fee(tx: &Transaction) -> Result<(Nullifiers, u64), Box<dyn Error>> {
    let mut nullifiers = Vec::new();
    let mut fee = 0u64;
    // A transaction-local input spends an output of this same transaction.
    let mut spend = |inputs: &[Input]| {
        let confirmed = inputs.iter().filter(|input| !input.tx_local);
        nullifiers.extend(confirmed.map(|input| input.nullifier.to_bytes()));
    };
    for call in &tx.calls {
        let data = &call.data.data;
        if call.data.contract_id != *MONEY_CONTRACT_ID || data.is_empty() {
            continue;
        }
        match MoneyFunction::try_from(data[0]) {
            Ok(MoneyFunction::TransferV1) => {
                spend(&deserialize::<MoneyTransferParamsV1>(&data[1..])?.inputs);
            }
            Ok(MoneyFunction::BurnV1) => {
                spend(&deserialize::<MoneyBurnParamsV1>(&data[1..])?.inputs);
            }
            Ok(MoneyFunction::FeeV1) => {
                let (paid, params) = data[1..]
                    .split_at_checked(8)
                    .ok_or("FeeV1 call data is too short")?;
                fee = fee.saturating_add(deserialize(paid)?);
                spend(&[deserialize::<MoneyFeeParamsV1>(params)?.input]);
            }
            _ => {}
        }
    }
    Ok((nullifiers, fee))
}

/// Hold the wallet's coins that `tx` spends and add it to the history, as `send`
/// does. Returns how many coins are held, 0 if the wallet has none in it, and
/// what to undo when the server refuses the transaction.
///
/// The amount is what leaves the wallet: its coins spent, minus the outputs it
/// can open, minus the fee. The recipient and the memo are sealed for the
/// recipient, so they stay empty. A row that `send` already wrote is kept.
async fn capture_and_remember_broadcast(
    w: &wallet::Wallet,
    tx: &Transaction,
    chain_tip: Option<u32>,
) -> Result<(usize, PreBroadcastSnapshot), Box<dyn Error>> {
    let (nullifiers, fee) = inputs_and_fee(tx)?;
    let visible_outputs = ops_dispatch::visible_money_output_notes(tx).await?;
    let tx_hash = tx.hash().to_string();
    let reserved_at = w.db.reservation_height(chain_tip);
    let native = WalletDb::dark_token_id_hex();
    let (held, had_tx, prior_holds) = w.db.with_immediate_tx::<_, Box<dyn Error>>(|| {
        let had_tx = w.db.get_transaction(&tx_hash)?.is_some();
        let mut prior_holds = Vec::new();
        let mut held = 0;
        let mut left: BTreeMap<String, i128> = BTreeMap::new();
        for nullifier in &nullifiers {
            let Some(prev) = w.db.note_hold_state(nullifier)? else {
                continue;
            };
            // Another send may hold the coin at this tip. A stamp of its own keeps
            // that one's undo from freeing a coin this transaction spends.
            let stamp = prev.map_or(reserved_at, |held| reserved_at.max(held.saturating_add(1)));
            let Some((value, token)) = w.db.hold_note(nullifier, stamp)? else {
                continue;
            };
            prior_holds.push(PriorHold {
                nullifier: nullifier.to_vec(),
                prev,
                stamp,
            });
            held += 1;
            let token = if WalletDb::is_drk_token(&token) {
                native.clone()
            } else {
                token
            };
            *left.entry(token).or_default() += i128::from(value);
        }
        if held == 0 {
            return Ok((0, had_tx, prior_holds));
        }
        let mut secrets = ops_dispatch::collect_wallet_secrets(w)?;
        for raw in w.db.get_all_dao_notes_secrets()? {
            secrets.extend(SecretKey::from_bytes(raw.as_slice().try_into()?).ok());
        }
        for (_, coin, sealed) in &visible_outputs {
            let Some(note) = secrets
                .iter()
                .find_map(|secret| ops_dispatch::decrypt_verified_money_note(coin, sealed, secret))
            else {
                continue;
            };
            *left
                .entry(hex::encode(note.token_id.to_bytes()))
                .or_default() -= i128::from(note.value);
        }
        let native_left = left.remove(&native).unwrap_or(0) - i128::from(fee);
        // A token payment also spends DRK, for the fee. Name the token.
        let (token, amount) = left
            .into_iter()
            .find(|(_, amount)| *amount > 0)
            .unwrap_or_else(|| ("DRK".into(), native_left.max(0)));
        let amount = i64::try_from(amount)?;
        w.db.insert_transaction(&tx_hash, 0, "outgoing", amount, &token, None, None)?;
        Ok((held, had_tx, prior_holds))
    })?;
    Ok((
        held,
        PreBroadcastSnapshot {
            tx_hash,
            had_tx,
            prior_holds,
        },
    ))
}

/// Snapshot of prior hold states and transaction existence so a definitive
/// pre-broadcast rejection can undo the pre-broadcast reservation cleanly.
struct PreBroadcastSnapshot {
    tx_hash: String,
    had_tx: bool,
    prior_holds: Vec<PriorHold>,
}

/// A coin this broadcast held at `stamp`, and the hold it had before.
struct PriorHold {
    nullifier: Vec<u8>,
    prev: Option<u32>,
    stamp: u32,
}

impl PreBroadcastSnapshot {
    fn undo(self, w: &wallet::Wallet) {
        for hold in self.prior_holds {
            let restored =
                w.db.restore_note_hold(&hold.nullifier, hold.prev, hold.stamp);
            if let Err(e) = restored {
                eprintln!(
                    "Warning: failed to restore note hold {}: {e}",
                    hex::encode(&hold.nullifier)
                );
            }
        }
        if !self.had_tx
            && let Err(e) = w.db.delete_unconfirmed_transaction(&self.tx_hash)
        {
            eprintln!("Warning: failed to remove rejected pending tx locally: {e}");
        }
    }
}

/// Record and reserve spent coins before calling `send_transaction`. Reads the chain tip
/// first: a hold stamped with the tip of an old sync lapses on the next one.
/// Fails closed if the DB reservation cannot be committed.
async fn remember_before_broadcast(
    client: &mut client::LightwalletClient,
    wallet: Option<&wallet::Wallet>,
    tx: Option<&Transaction>,
) -> Result<Option<PreBroadcastSnapshot>, Box<dyn Error>> {
    let (Some(w), Some(tx)) = (wallet, tx) else {
        return Ok(None);
    };
    let chain_tip = client.get_chain_tip().await.ok().map(|t| t.height);
    let (held, snapshot) = capture_and_remember_broadcast(w, tx, chain_tip).await?;
    if held > 0 {
        println!("Reserved {held} coin(s) of this wallet that the transaction spends.");
    }
    Ok(Some(snapshot))
}

/// Send a raw transaction for `tx broadcast` and wait until lightwalletd has it.
pub(crate) async fn broadcast_raw_tx(
    client: &mut client::LightwalletClient,
    wallet: Option<&wallet::Wallet>,
    raw_tx: Vec<u8>,
    omr_clue_output_index: u32,
    omr_clue: Vec<u8>,
    extra_omr_clues: Vec<client::proto::OutputOmrClue>,
) -> Result<(), Box<dyn Error>> {
    tx_status::phase("broadcast");
    let tx = Transaction::decode(&mut std::io::Cursor::new(&raw_tx)).ok();
    let tx_hash = tx
        .as_ref()
        .map_or_else(|| "-".to_string(), |tx| tx.hash().to_string());
    // Reserve inputs and record the pending outgoing row *before* sending so
    // a crash, clue warning, or lost response cannot double-spend.
    let pending = remember_before_broadcast(client, wallet, tx.as_ref()).await?;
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
                if let (Some(w), Some(snap)) = (wallet, pending) {
                    snap.undo(w);
                }
                let redacted = sync::redact_sync_error(&rpc_err);
                tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &redacted);
                return Err(format!("Broadcast error: {redacted}").into());
            }
            if let Err(clue_err) =
                client::check_send_clue_accepted(&resp, &omr_clue, &extra_omr_clues)
            {
                tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &clue_err);
                return Err(format!("Broadcast error: {clue_err}").into());
            } else {
                // The server could name another transaction in its answer.
                let hash_bytes = tx.map_or(resp.tx_hash.clone(), |tx| tx.hash().inner().to_vec());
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
                        let reason = format!(
                            "not confirmed in lightwalletd mempool: {}",
                            sync::redact_sync_error(&e.to_string())
                        );
                        tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &reason);
                        return Err(format!("Broadcast error: {reason}").into());
                    }
                }
            }
        }
        Err(e) => {
            let mut reason = sync::redact_sync_error(&e.to_string());
            if e.may_have_landed() {
                reason.push_str(" (the transaction may have been sent)");
            } else if let (Some(w), Some(snap)) = (wallet, pending) {
                snap.undo(w);
            }
            tx_status::emit_failure("broadcast", "broadcast", &tx_hash, &reason);
            return Err(format!("Broadcast failed: {reason}").into());
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use darkfi::tx::{ContractCallLeaf, TransactionBuilder};
    use darkfi_lightwalletd::cache::Cache;
    use darkfi_lightwalletd::compact_block::CompactBlock;
    use darkfi_lightwalletd::proto::dark_fi_light_wallet_server::DarkFiLightWalletServer;
    use darkfi_lightwalletd::rpc_client::DarkfidRpcClient;
    use darkfi_lightwalletd::server::LightWalletService;
    use darkfi_money_contract::MoneyFunction;
    use darkfi_money_contract::client::MoneyNote;
    use darkfi_money_contract::model::{
        CoinAttributes, DARK_TOKEN_ID, Input, MoneyFeeParamsV1, MoneyTransferParamsV1, Nullifier,
        Output,
    };
    use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
    use darkfi_sdk::crypto::note::AeadEncryptedNote;
    use darkfi_sdk::crypto::pasta_prelude::{Field, Group, PrimeField};
    use darkfi_sdk::crypto::{Blind, FuncId, Keypair, MerkleNode, PublicKey};
    use darkfi_sdk::pasta::pallas;
    use darkfi_serial::Encodable;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    use super::*;
    use crate::db::WalletDb;

    pub(crate) const TIP: u32 = 500;
    const GRACE: u32 = WalletDb::RESERVATION_GRACE_BLOCKS;
    const REJECTED: &str = r#""error":{"code":-32110,"message":"simulation failed"}"#;
    const ABSENT: &str = r#""error":{"code":-32603,"message":"internal error"}"#;
    const BUSY: &str = r#""error":{"code":-32120,"message":"not synced"}"#;

    fn nullifier(id: u64) -> Nullifier {
        Nullifier::from(pallas::Base::from(id))
    }

    fn input(id: u64) -> Input {
        Input {
            value_commit: pallas::Point::identity(),
            token_commit: pallas::Base::ZERO,
            nullifier: nullifier(id),
            merkle_root: MerkleNode::from(pallas::Base::ZERO),
            user_data_enc: pallas::Base::ZERO,
            signature_public: Keypair::random(&mut rand_core::OsRng).public,
            tx_local: false,
        }
    }

    fn output(to: &PublicKey, value: u64) -> Output {
        let coin_blind = Blind::random(&mut rand_core::OsRng);
        let note = MoneyNote {
            value,
            token_id: *DARK_TOKEN_ID,
            coin_blind,
            value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            memo: Vec::new(),
        };
        let coin = CoinAttributes {
            public_key: *to,
            value,
            token_id: *DARK_TOKEN_ID,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            blind: coin_blind,
        }
        .to_coin();
        Output {
            coin,
            value_commit: pallas::Point::identity(),
            token_commit: pallas::Base::ZERO,
            note: AeadEncryptedNote::encrypt(&note, to, &mut rand_core::OsRng).unwrap(),
            tx_local: false,
        }
    }

    /// Spends coins 1 (1000) and 2 (100), pays 300 and a fee of 40, and keeps
    /// 700 + 60. Returns the raw transaction and its hash.
    fn payment(own: &PublicKey) -> (Vec<u8>, String) {
        let recipient = Keypair::random(&mut rand_core::OsRng).public;
        let mut transfer = vec![MoneyFunction::TransferV1 as u8];
        MoneyTransferParamsV1 {
            inputs: vec![input(1)],
            outputs: vec![output(own, 700), output(&recipient, 300)],
        }
        .encode(&mut transfer)
        .unwrap();
        let mut fee = vec![MoneyFunction::FeeV1 as u8];
        40u64.encode(&mut fee).unwrap();
        MoneyFeeParamsV1 {
            input: input(2),
            output: output(own, 60),
            fee_value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
        }
        .encode(&mut fee)
        .unwrap();
        let leaf = |data| {
            let call = darkfi_sdk::tx::ContractCall {
                contract_id: *MONEY_CONTRACT_ID,
                data,
            };
            ContractCallLeaf::new(call, vec![], vec![])
        };
        let mut builder = TransactionBuilder::new(leaf(transfer), vec![]).unwrap();
        builder.append(leaf(fee), vec![]).unwrap();
        let tx = builder.build().unwrap();
        (darkfi_serial::serialize(&tx), tx.hash().to_string())
    }

    /// A wallet that holds coins 1 and 2. Coin 1 was reserved long ago, as
    /// `send --no-broadcast` leaves it.
    fn wallet_with_coins(own: &Keypair) -> wallet::Wallet {
        let db = WalletDb::in_memory().unwrap();
        db.insert_address("own", &own.secret.inner().to_repr())
            .unwrap();
        for (id, value) in [(1u64, 1000), (2, 100)] {
            db.insert_note(
                &format!("funding{id}"),
                0,
                value,
                &WalletDb::dark_token_id_hex(),
                &[id as u8],
                10,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&[id as u8; 32]),
                Some(&nullifier(id).to_bytes()),
                None,
            )
            .unwrap();
        }
        db.reserve_note(&nullifier(1).to_bytes(), 100).unwrap();
        wallet::Wallet {
            name: "test".into(),
            db,
        }
    }

    /// darkfid with fixed answers. `pending` is used in order, then repeats.
    async fn spawn_darkfid(broadcast: String, pending: Vec<String>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut polls = 0;
            while let Ok((stream, _)) = listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut line = String::new();
                let _ = BufReader::new(r).read_line(&mut line).await;
                let answer = if line.contains("\"tx.broadcast\"") {
                    broadcast.as_str()
                } else if line.contains("\"tx.pending\"") {
                    polls += 1;
                    pending[(polls - 1).min(pending.len() - 1)].as_str()
                } else {
                    ABSENT
                };
                let answer = format!("{{\"jsonrpc\":\"2.0\",{answer},\"id\":1}}\n");
                let _ = w.write_all(answer.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    /// Deleted when the runtime of the test drops the server task.
    struct CacheDir(std::path::PathBuf);

    impl Drop for CacheDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The real lightwalletd service at height [`TIP`], in front of `darkfid`.
    /// Returns its URL.
    pub(crate) async fn spawn_lightwalletd(darkfid: &str) -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = CacheDir(std::env::temp_dir().join(format!(
            "moonshine-broadcast-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        )));
        let cache = Cache::new(dir.0.to_str().unwrap()).unwrap();
        cache
            .insert_compact_block(&CompactBlock {
                height: TIP,
                hash: [5; 32],
                prev_hash: [4; 32],
                timestamp: 1_000,
                txs: vec![],
                dao_calls: vec![],
                func_events: vec![],
            })
            .unwrap();
        let (_tip, tip_rx) = tokio::sync::watch::channel(TIP);
        let service = LightWalletService::new(
            Arc::new(cache),
            Arc::new(DarkfidRpcClient::new_simple(darkfid.parse().unwrap())),
            "testnet".into(),
            0x01,
            tip_rx,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            Some((listener.accept().await.map(|(s, _)| s), listener))
        });
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(DarkFiLightWalletServer::new(service))
                .serve_with_incoming(incoming)
                .await;
            drop(dir);
        });
        format!("http://{addr}")
    }

    async fn connect(darkfid: &str) -> client::LightwalletClient {
        client::LightwalletClient::new(&spawn_lightwalletd(darkfid).await, None)
    }

    /// The coins must stay out of the next send for the full grace period from
    /// now, and the payment must be in the history, whatever failed afterwards.
    fn assert_remembered(w: &wallet::Wallet, tx_hash: &str) {
        let row = w.db.get_transaction(tx_hash).unwrap().expect("history row");
        assert_eq!(row.direction, "outgoing");
        assert_eq!(row.block_height, 0);
        assert_eq!((row.value_raw, row.token_id.as_str()), (300, "DRK"));
        assert_eq!((row.counterparty, row.memo), (None, None));
        assert_eq!(w.db.confirmed_balance("DRK").unwrap(), 0);
        let released = |tip| w.db.release_stale_reservations(tip, GRACE).unwrap();
        assert_eq!(released(TIP + GRACE), 0);
        assert_eq!(released(TIP + GRACE + 1), 2);
    }

    #[tokio::test]
    async fn an_accepted_broadcast_is_remembered_before_any_later_failure() {
        let own = Keypair::random(&mut rand_core::OsRng);
        let (raw, hash) = payment(&own.public);
        let accepted = format!(r#""result":"{hash}""#);
        let in_mempool = format!(r#""result":["{hash}"]"#);

        let darkfid = spawn_darkfid(accepted.clone(), vec![in_mempool.clone()]).await;
        let mut client = connect(&darkfid).await;
        let w = wallet_with_coins(&own);
        broadcast_raw_tx(&mut client, Some(&w), raw.clone(), 0, vec![], vec![])
            .await
            .unwrap();
        assert_remembered(&w, &hash);

        // lightwalletd refuses the clue, which is not a valid UnifOMR one.
        let w = wallet_with_coins(&own);
        let err = broadcast_raw_tx(
            &mut client,
            Some(&w),
            raw.clone(),
            0,
            vec![0xAA; 64],
            vec![],
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("clue_accepted=false"), "{err}");
        assert_remembered(&w, &hash);

        // The mempool poll fails after the transaction was accepted.
        let darkfid = spawn_darkfid(accepted, vec![in_mempool, BUSY.into()]).await;
        let mut client = connect(&darkfid).await;
        let w = wallet_with_coins(&own);
        let err = broadcast_raw_tx(&mut client, Some(&w), raw, 0, vec![], vec![])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not confirmed"), "{err}");
        assert_remembered(&w, &hash);
    }

    /// The server names a transaction in its answer. Asking for that one would
    /// confirm a payment that is not in the mempool.
    #[tokio::test]
    async fn a_broadcast_is_confirmed_by_its_own_hash() {
        let own = Keypair::random(&mut rand_core::OsRng);
        let (raw, hash) = payment(&own.public);
        let other = "ab".repeat(32);
        let darkfid = spawn_darkfid(
            format!(r#""result":"{other}""#),
            vec![format!(r#""result":["{other}"]"#)],
        )
        .await;
        let mut client = connect(&darkfid).await;
        let w = wallet_with_coins(&own);
        let err = broadcast_raw_tx(&mut client, Some(&w), raw, 0, vec![], vec![])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not confirmed"), "{err}");
        assert_remembered(&w, &hash);
    }

    #[tokio::test]
    async fn a_broadcast_with_a_lost_answer_is_remembered() {
        let own = Keypair::random(&mut rand_core::OsRng);
        let (raw, hash) = payment(&own.public);
        let darkfid = spawn_darkfid(REJECTED.into(), vec![BUSY.into()]).await;
        let mut client = connect(&darkfid).await;
        let w = wallet_with_coins(&own);
        let err = broadcast_raw_tx(&mut client, Some(&w), raw, 0, vec![], vec![])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("may have been sent"), "{err}");
        assert_remembered(&w, &hash);
    }

    #[tokio::test]
    async fn a_rejected_broadcast_changes_nothing() {
        let own = Keypair::random(&mut rand_core::OsRng);
        let (raw, hash) = payment(&own.public);
        let darkfid = spawn_darkfid(REJECTED.into(), vec![r#""result":[]"#.into()]).await;
        let mut client = connect(&darkfid).await;
        let w = wallet_with_coins(&own);
        broadcast_raw_tx(&mut client, Some(&w), raw, 0, vec![], vec![])
            .await
            .unwrap_err();
        assert!(w.db.get_transaction(&hash).unwrap().is_none());
        assert_eq!(w.db.confirmed_balance("DRK").unwrap(), 100);
        // The hold from `send --no-broadcast` still ends when it would have.
        assert_eq!(
            w.db.release_stale_reservations(100 + GRACE + 1, GRACE)
                .unwrap(),
            1
        );
    }

    /// Two transactions spend the same coins at the same tip. The server refuses
    /// the first after the second was sent.
    #[tokio::test]
    async fn a_refused_broadcast_leaves_the_coins_of_another_one_held() {
        let own = Keypair::random(&mut rand_core::OsRng);
        let w = wallet_with_coins(&own);
        let mut snapshots = Vec::new();
        for _ in 0..2 {
            let (raw, _) = payment(&own.public);
            let tx = Transaction::decode(&mut std::io::Cursor::new(&raw)).unwrap();
            let (held, snapshot) = capture_and_remember_broadcast(&w, &tx, Some(TIP))
                .await
                .unwrap();
            assert_eq!(held, 2);
            snapshots.push(snapshot);
        }
        snapshots.remove(0).undo(&w);
        assert_eq!(w.db.confirmed_balance("DRK").unwrap(), 0);
    }

    #[tokio::test]
    async fn broadcast_works_without_a_wallet_or_with_a_stranger_s() {
        let own = Keypair::random(&mut rand_core::OsRng);
        let (raw, hash) = payment(&own.public);
        let darkfid = spawn_darkfid(
            format!(r#""result":"{hash}""#),
            vec![format!(r#""result":["{hash}"]"#)],
        )
        .await;
        let mut client = connect(&darkfid).await;
        broadcast_raw_tx(&mut client, None, raw.clone(), 0, vec![], vec![])
            .await
            .unwrap();

        // The recipient relays it: none of the inputs are theirs.
        let stranger = wallet::Wallet {
            name: "stranger".into(),
            db: WalletDb::in_memory().unwrap(),
        };
        broadcast_raw_tx(&mut client, Some(&stranger), raw, 0, vec![], vec![])
            .await
            .unwrap();
        assert!(stranger.db.get_transaction(&hash).unwrap().is_none());
    }
}
