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

//! Defect-regression tests (loopback mocks) and real `darkfi-lightwalletd`
//! integration tests for UnifOMR v4, directory lookup, and offline `NHPAY1:`
//! payment notices.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use blackhawk_unifomr::{
    CLUE_ERROR_BOUND, DirectoryEntry, PIR_MATCH_CAP, RANGE_BLOCKS, build_omr_clue_from_pk,
    clue_keypair_for_address, directory_epoch_id, parse_and_validate_clue, serialize_public_key,
};
use clap::Parser;
use darkfi_lightwalletd::cache::Cache;
use darkfi_lightwalletd::compact_block::{
    CompactBlock as LwdBlock, CompactOutput as LwdOutput, CompactTx as LwdTx,
};
use darkfi_lightwalletd::config::Config as LwdConfig;
use darkfi_lightwalletd::proto::dark_fi_light_wallet_server::DarkFiLightWalletServer as RealLwdServer;
use darkfi_lightwalletd::rpc_client::DarkfidRpcClient;
use darkfi_lightwalletd::server::LightWalletService;
use darkfi_money_contract::MoneyFunction;
use darkfi_money_contract::client::MoneyNote;
use darkfi_money_contract::model::{
    CoinAttributes, DARK_TOKEN_ID, MoneyTransferParamsV1, Output as MoneyOutput,
};
use darkfi_sdk::crypto::contract_id::MONEY_CONTRACT_ID;
use darkfi_sdk::crypto::keypair::{Address, Network, StandardAddress};
use darkfi_sdk::crypto::note::AeadEncryptedNote;
use darkfi_sdk::crypto::pasta_prelude::{Field, Group, PrimeField};
use darkfi_sdk::crypto::{Blind, FuncId, Keypair, MerkleNode, PublicKey, poseidon_hash};
use darkfi_sdk::pasta::pallas;
use darkfi_serial::{AsyncEncodable, Decodable, Encodable};
use futures::Stream;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tonic::{Request, Response, Status};

use super::unifomr_v4::{apply_end, check_outputs_are_committed, closed_range_counts, state_owner};
use super::*;
use crate::client::proto as client_proto;
use crate::clue_keys::{self, KeySource};
use crate::coins::{self, NoteCoin};
use crate::db::WalletDb;
use crate::wallet::{self, Wallet};
use darkfi_lightwalletd::proto::dark_fi_light_wallet_server::{
    DarkFiLightWallet, DarkFiLightWalletServer,
};
use darkfi_lightwalletd::proto::{self, BlockHeight, BlockRange, Empty};

const NETWORK_BYTE: u8 = 0x01;
const CHAIN_NAME: &str = "darkfi-testnet";
const MAX_MSG: usize = 64 * 1024 * 1024;

/// Serialize tests that mutate the process-wide `clue_keys::DIRECTORY` cache.
static DIR_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

fn block_hash(height: u32, fork: u8) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&height.to_le_bytes());
    h.update(&[fork]);
    *h.finalize().as_bytes()
}

fn dummy_coin(serial: u64) -> [u8; 32] {
    MerkleNode::from(pallas::Base::from(serial.saturating_add(1))).to_bytes()
}

fn make_real_payment(
    kp: &Keypair,
    value: u64,
    serial_seed: u64,
) -> (CoinAttributes, [u8; 32], Vec<u8>) {
    let blind = Blind(pallas::Base::from(serial_seed.saturating_add(100)));
    let note = MoneyNote {
        value,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        coin_blind: blind,
        value_blind: Blind(pallas::Scalar::from(serial_seed.saturating_add(200))),
        token_blind: Blind(pallas::Base::from(serial_seed.saturating_add(300))),
        memo: Vec::new(),
    };
    let attrs = CoinAttributes {
        public_key: kp.public,
        value,
        token_id: *DARK_TOKEN_ID,
        spend_hook: FuncId::none(),
        user_data: pallas::Base::ZERO,
        blind,
    };
    let coin = attrs.to_coin().to_bytes();
    let enc = AeadEncryptedNote::encrypt(&note, &kp.public, &mut rand_core::OsRng).unwrap();
    let mut enc_bytes = Vec::new();
    enc.encode(&mut enc_bytes).unwrap();
    (attrs, coin, enc_bytes)
}

fn signed_dir_entry(kp: &Keypair, seed: &[u8; 32], version: u64) -> DirectoryEntry {
    let payment_pubkey = kp.public.to_bytes();
    let (_, clue_pk) = clue_keypair_for_address(seed, NETWORK_BYTE, &payment_pubkey).unwrap();
    let clue_public_key = serialize_public_key(&clue_pk);
    let ownership_proof = wallet::sign_clue_pk_ownership(
        &kp.secret,
        NETWORK_BYTE,
        version,
        &payment_pubkey,
        &clue_public_key,
    );
    DirectoryEntry {
        payment_pubkey,
        key_version: version,
        clue_public_key,
        ownership_proof,
    }
}

fn proto_entry(entry: &DirectoryEntry) -> proto::ClueKeyEntry {
    proto::ClueKeyEntry {
        payment_pubkey: entry.payment_pubkey.to_vec(),
        clue_public_key: entry.clue_public_key.clone(),
        key_version: entry.key_version,
        ownership_proof: entry.ownership_proof.clone(),
    }
}

fn wallet_with_keypair(kp: &Keypair) -> Wallet {
    let db = WalletDb::in_memory().unwrap();
    let sk_bytes = kp.secret.inner().to_repr();
    let addr =
        Address::Standard(StandardAddress::from_public(Network::Testnet, kp.public)).to_string();
    db.insert_address(&addr, &sk_bytes).unwrap();
    db.set_default_address(&addr).unwrap();
    db.set_meta("network", b"testnet").unwrap();
    Wallet {
        name: "test".into(),
        db,
    }
}

fn notice_statuses(db: &WalletDb) -> Vec<crate::chat_interop::NoticeStatus> {
    let now = unix_now();
    db.list_payment_notices()
        .unwrap()
        .into_iter()
        .map(|(coin, raw, received_at, scanned_at_import, confirmed)| {
            let notice = blackhawk_chat_frames::PaymentNotice::from_bytes(&raw).unwrap();
            crate::chat_interop::notice_status(
                db,
                &coin,
                &notice,
                received_at,
                scanned_at_import,
                confirmed,
                now,
            )
            .unwrap()
        })
        .collect()
}

fn engine_for(
    db: WalletDb,
    url: &str,
    kp: &Keypair,
    force_trial: bool,
    unifomr_v4: bool,
) -> SyncEngine {
    let sk = kp.secret.inner().to_repr().to_vec();
    SyncEngine::new(
        db,
        url,
        vec![sk.into()],
        None,
        NETWORK_BYTE,
        force_trial,
        unifomr_v4,
        false,
    )
    .with_network("testnet")
}

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn new_temp_cache() -> (TempDirGuard, Arc<Cache>) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "moonshine-v4-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    let cache = Arc::new(Cache::new(path.to_str().unwrap()).unwrap());
    (TempDirGuard(path), cache)
}

async fn spawn_fake_darkfid(broadcast: String, pending: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut polls = 0usize;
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
                "\"result\":null"
            };
            let reply = format!("{{\"jsonrpc\":\"2.0\",{answer},\"id\":1}}\n");
            let _ = w.write_all(reply.as_bytes()).await;
        }
    });
    format!("http://{addr}")
}

async fn spawn_real_lwd(cache: Arc<Cache>, darkfid_url: &str, cfg: &LwdConfig) -> String {
    let (_tip_tx, tip_rx) = tokio::sync::watch::channel(0u32);
    let rpc = Arc::new(DarkfidRpcClient::new_simple(darkfid_url.parse().unwrap()));
    let mut svc = LightWalletService::with_limits(
        cache,
        rpc,
        CHAIN_NAME.into(),
        NETWORK_BYTE,
        0,
        0,
        1024 * 1024,
        tip_rx,
        Vec::new(),
    );
    svc.apply_omr_config(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures::stream::unfold(listener, |l| async move {
        Some((l.accept().await.map(|(s, _)| s), l))
    });
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(
                RealLwdServer::new(svc)
                    .max_decoding_message_size(MAX_MSG)
                    .max_encoding_message_size(MAX_MSG),
            )
            .serve_with_incoming(incoming)
            .await;
    });
    format!("http://{addr}")
}

fn add_lwd_blocks(
    cache: &Cache,
    heights: std::ops::RangeInclusive<u32>,
    fork: u8,
    mut build_txs: impl FnMut(u32) -> Vec<LwdTx>,
) {
    let mut prev_hash = heights
        .start()
        .checked_sub(1)
        .and_then(|h| cache.get_block_hash(h).unwrap())
        .unwrap_or([0u8; 32]);
    for height in heights {
        let hash = block_hash(height, fork);
        cache
            .insert_compact_block(&LwdBlock {
                height,
                hash,
                prev_hash,
                timestamp: 1_700_000_000 + u64::from(height),
                txs: build_txs(height),
                dao_calls: Vec::new(),
                func_events: Vec::new(),
            })
            .unwrap();
        prev_hash = hash;
    }
}

#[derive(Clone, Default)]
struct MockCounters {
    light_info: Arc<AtomicUsize>,
    chain_tip: Arc<AtomicUsize>,
    output_bodies: Arc<AtomicUsize>,
    dir_info: Arc<AtomicUsize>,
    dir_snapshot: Arc<AtomicUsize>,
    dir_rpcs: Arc<Mutex<Vec<&'static str>>>,
    range_counts_calls: Arc<Mutex<Vec<u32>>>,
    digest_calls: Arc<AtomicUsize>,
    tree_state_heights: Arc<Mutex<Vec<u32>>>,
}

type MockOutput = (Vec<u8>, Vec<u8>, Vec<u8>);

#[derive(Clone)]
struct MockBehavior {
    tip_height: u32,
    caps_enabled: bool,
    caps_scheme: String,
    range_counts_error: Option<Status>,
    range_counts_page_size: usize,
    range_counts_total: u32,
    digest_errors: Arc<Mutex<Vec<Status>>>,
    digest_slot_heights_override: Option<Vec<u8>>,
    dir_mode: u32,
    dir_info_error: Option<Status>,
    dir_entries: Vec<DirectoryEntry>,
    corrupt_dir_epoch: bool,
    blocks: HashMap<u32, Vec<MockOutput>>,
    dao_vote_commitments: bool,
}

impl Default for MockBehavior {
    fn default() -> Self {
        Self {
            tip_height: 10,
            caps_enabled: true,
            caps_scheme: "unifomr-v4".into(),
            range_counts_error: None,
            range_counts_page_size: 512,
            range_counts_total: 0,
            digest_errors: Arc::new(Mutex::new(Vec::new())),
            digest_slot_heights_override: None,
            dir_mode: 1,
            dir_info_error: None,
            dir_entries: Vec::new(),
            corrupt_dir_epoch: false,
            blocks: HashMap::new(),
            dao_vote_commitments: true,
        }
    }
}

#[derive(Clone)]
struct MockLwd {
    behavior: MockBehavior,
    counters: MockCounters,
}

#[tonic::async_trait]
impl DarkFiLightWallet for MockLwd {
    type GetBlockRangeStream = BoxStream<proto::CompactBlock>;
    type GetCompactOutputBodiesStream = BoxStream<proto::CompactOutputBody>;
    type GetCompactOutputsByFuncStream = BoxStream<proto::CompactOutputBody>;
    type GetCompactDaoCallsStream = BoxStream<proto::CompactDaoCall>;
    type GetCompactBlocksAtHeightsStream = BoxStream<proto::CompactBlock>;
    type SubscribeBlocksStream = BoxStream<proto::ChainTip>;
    type GetNoteCommitmentsStream = BoxStream<proto::NoteCommitmentUpdate>;
    type GetNullifiersStream = BoxStream<proto::NullifierUpdate>;
    type GetCheckpointSnapshotStream = BoxStream<proto::CheckpointSnapshot>;

    async fn get_light_info(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<proto::LightInfo>, Status> {
        self.counters.light_info.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(proto::LightInfo {
            version: "0.3.27".into(),
            chain_name: CHAIN_NAME.into(),
            block_height: self.behavior.tip_height,
            best_block_hash: block_hash(self.behavior.tip_height, 0).to_vec(),
            proto_version: crate::client::CLIENT_PROTO_VERSION.into(),
            omr_supported: self.behavior.caps_enabled,
            dao_vote_commitments: self.behavior.dao_vote_commitments,
            ..Default::default()
        }))
    }

    async fn get_chain_tip(&self, _: Request<Empty>) -> Result<Response<proto::ChainTip>, Status> {
        self.counters.chain_tip.fetch_add(1, Ordering::SeqCst);
        let h = self.behavior.tip_height;
        Ok(Response::new(proto::ChainTip {
            height: h,
            hash: block_hash(h, 0).to_vec(),
            prev_hash: if h > 0 {
                block_hash(h - 1, 0).to_vec()
            } else {
                vec![0u8; 32]
            },
            timestamp: 1_700_000_000 + u64::from(h),
            block_target: 60,
        }))
    }

    async fn get_block_range(
        &self,
        _: Request<BlockRange>,
    ) -> Result<Response<Self::GetBlockRangeStream>, Status> {
        Ok(Response::new(Box::pin(futures::stream::empty())))
    }

    async fn get_compact_output_bodies(
        &self,
        req: Request<BlockRange>,
    ) -> Result<Response<Self::GetCompactOutputBodiesStream>, Status> {
        self.counters.output_bodies.fetch_add(1, Ordering::SeqCst);
        let r = req.into_inner();
        let mut items = Vec::new();
        for h in r.start_height..=r.end_height.min(self.behavior.tip_height) {
            let Some(outs) = self.behavior.blocks.get(&h) else {
                continue;
            };
            let prev = if h > 0 {
                block_hash(h - 1, 0).to_vec()
            } else {
                vec![0u8; 32]
            };
            for (tx_hash, coin, enc) in outs {
                items.push(Ok(proto::CompactOutputBody {
                    height: h,
                    hash: block_hash(h, 0).to_vec(),
                    prev_hash: prev.clone(),
                    coin: coin.clone(),
                    encrypted_note: enc.clone(),
                    omr_clue: Vec::new(),
                    omr_metadata_enc: Vec::new(),
                    tx_hash: tx_hash.clone(),
                    func_code: 3,
                    timestamp: 1_700_000_000 + u64::from(h),
                }));
            }
        }
        Ok(Response::new(Box::pin(futures::stream::iter(items))))
    }

    async fn get_compact_outputs_by_func(
        &self,
        _: Request<proto::FuncBlockRange>,
    ) -> Result<Response<Self::GetCompactOutputsByFuncStream>, Status> {
        Ok(Response::new(Box::pin(futures::stream::empty())))
    }

    async fn get_compact_dao_calls(
        &self,
        _: Request<BlockRange>,
    ) -> Result<Response<Self::GetCompactDaoCallsStream>, Status> {
        Ok(Response::new(Box::pin(futures::stream::empty())))
    }

    async fn get_block(
        &self,
        _: Request<BlockHeight>,
    ) -> Result<Response<proto::CompactBlock>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_compact_blocks_at_heights(
        &self,
        _: Request<proto::HeightList>,
    ) -> Result<Response<Self::GetCompactBlocksAtHeightsStream>, Status> {
        Ok(Response::new(Box::pin(futures::stream::empty())))
    }

    async fn subscribe_blocks(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<Self::SubscribeBlocksStream>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_transaction(
        &self,
        _: Request<proto::TxHash>,
    ) -> Result<Response<proto::RawTransaction>, Status> {
        Err(Status::not_found("missing"))
    }

    async fn send_transaction(
        &self,
        _: Request<proto::RawTransaction>,
    ) -> Result<Response<proto::SendResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_note_commitments(
        &self,
        req: Request<BlockRange>,
    ) -> Result<Response<Self::GetNoteCommitmentsStream>, Status> {
        let r = req.into_inner();
        let mut items = Vec::new();
        for h in r.start_height..=r.end_height.min(self.behavior.tip_height) {
            if let Some(outs) = self.behavior.blocks.get(&h) {
                items.push(Ok(proto::NoteCommitmentUpdate {
                    height: h,
                    coins: outs.iter().map(|(_, c, _)| c.clone()).collect(),
                }));
            }
        }
        Ok(Response::new(Box::pin(futures::stream::iter(items))))
    }

    async fn get_nullifiers(
        &self,
        _: Request<BlockRange>,
    ) -> Result<Response<Self::GetNullifiersStream>, Status> {
        Ok(Response::new(Box::pin(futures::stream::empty())))
    }

    async fn get_tree_state(
        &self,
        req: Request<BlockHeight>,
    ) -> Result<Response<proto::TreeState>, Status> {
        let h = req.into_inner().height;
        self.counters.tree_state_heights.lock().await.push(h);
        if h > self.behavior.tip_height {
            return Err(Status::failed_precondition("future height"));
        }
        let mut tree = genesis_money_tree();
        let mut heights: Vec<u32> = self
            .behavior
            .blocks
            .keys()
            .copied()
            .filter(|&x| x <= h)
            .collect();
        heights.sort_unstable();
        for bh in heights {
            for (_, coin, _) in &self.behavior.blocks[&bh] {
                let arr: [u8; 32] = coin.as_slice().try_into().unwrap();
                tree.append(MerkleNode::from_bytes(arr).unwrap());
            }
        }
        let mut tree_data = Vec::new();
        tree.encode(&mut tree_data).unwrap();
        Ok(Response::new(proto::TreeState {
            height: h,
            tree_data,
            block_hash: block_hash(h, 0).to_vec(),
            is_checkpoint: true,
            ..Default::default()
        }))
    }

    async fn get_checkpoint_snapshot(
        &self,
        _: Request<proto::CheckpointRequest>,
    ) -> Result<Response<Self::GetCheckpointSnapshotStream>, Status> {
        Err(Status::not_found("no checkpoint"))
    }

    async fn lookup_zkas(
        &self,
        _: Request<proto::ContractId>,
    ) -> Result<Response<proto::ZkasResponse>, Status> {
        Err(Status::unimplemented("not used"))
    }

    async fn get_omr_capabilities(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<proto::OmrCapabilities>, Status> {
        Ok(Response::new(proto::OmrCapabilities {
            enabled: self.behavior.caps_enabled,
            scheme: self.behavior.caps_scheme.clone(),
        }))
    }

    async fn get_omr_range_counts(
        &self,
        req: Request<proto::OmrRangeCountsRequest>,
    ) -> Result<Response<proto::OmrRangeCounts>, Status> {
        let first = req.into_inner().first_range;
        self.counters.range_counts_calls.lock().await.push(first);
        if let Some(err) = &self.behavior.range_counts_error {
            return Err(err.clone());
        }
        let closed = blackhawk_unifomr::closed_range_count(self.behavior.tip_height);
        let remaining = closed.saturating_sub(first) as usize;
        let count = remaining.min(self.behavior.range_counts_page_size);
        let ranges = (0..count)
            .map(|_| proto::OmrRangeCount {
                total: self.behavior.range_counts_total,
                blocks: Vec::new(),
            })
            .collect();
        Ok(Response::new(proto::OmrRangeCounts {
            tip_height: self.behavior.tip_height,
            ranges,
        }))
    }

    async fn register_omr_session(
        &self,
        mut req: Request<tonic::Streaming<proto::OmrSessionKeyChunk>>,
    ) -> Result<Response<proto::OmrSessionHandle>, Status> {
        while let Some(chunk) = req.get_mut().message().await? {
            let _ = chunk;
        }
        Ok(Response::new(proto::OmrSessionHandle {
            handle: vec![0x77u8; 32],
            expires_unix: unix_now().saturating_add(3600),
        }))
    }

    async fn get_omr_digest(
        &self,
        req: Request<proto::OmrDigestRequest>,
    ) -> Result<Response<proto::OmrDigestResponse>, Status> {
        let r = req.into_inner();
        self.counters.digest_calls.fetch_add(1, Ordering::SeqCst);
        let mut errs = self.behavior.digest_errors.lock().await;
        if !errs.is_empty() {
            return Err(errs.remove(0));
        }
        let slot_heights = self
            .behavior
            .digest_slot_heights_override
            .clone()
            .unwrap_or_else(|| {
                let mut bytes = Vec::with_capacity(4 + RANGE_BLOCKS as usize * 2);
                bytes.extend_from_slice(&r.start_height.to_le_bytes());
                // Mismatched count (0 messages) when not overridden.
                bytes.resize(4 + RANGE_BLOCKS as usize * 2, 0);
                bytes
            });
        Ok(Response::new(proto::OmrDigestResponse {
            encrypted_digest: vec![0u8; 16],
            slot_heights,
            window_end_hash: block_hash(r.end_height, 0).to_vec(),
        }))
    }

    async fn fetch_compact_pir(
        &self,
        _: Request<proto::CompactPirRequest>,
    ) -> Result<Response<proto::CompactPirResponse>, Status> {
        Err(Status::unimplemented("not expected"))
    }

    async fn register_clue_public_key(
        &self,
        _: Request<proto::CluePublicKeyRegistration>,
    ) -> Result<Response<Empty>, Status> {
        Ok(Response::new(Empty {}))
    }

    async fn get_clue_directory_info(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<proto::ClueDirectoryInfo>, Status> {
        self.counters.dir_info.fetch_add(1, Ordering::SeqCst);
        self.counters
            .dir_rpcs
            .lock()
            .await
            .push("GetClueDirectoryInfo");
        if let Some(err) = &self.behavior.dir_info_error {
            return Err(err.clone());
        }
        let mut sorted = self.behavior.dir_entries.clone();
        sorted.sort_by_key(|e| e.payment_pubkey);
        let epoch_id = directory_epoch_id(NETWORK_BYTE, &sorted);
        Ok(Response::new(proto::ClueDirectoryInfo {
            mode: self.behavior.dir_mode,
            epoch_id: epoch_id.to_vec(),
            entry_count: sorted.len() as u32,
            max_entries: 512,
        }))
    }

    async fn get_clue_directory_snapshot(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<proto::ClueDirectorySnapshot>, Status> {
        self.counters.dir_snapshot.fetch_add(1, Ordering::SeqCst);
        self.counters
            .dir_rpcs
            .lock()
            .await
            .push("GetClueDirectorySnapshot");
        let mut sorted = self.behavior.dir_entries.clone();
        sorted.sort_by_key(|e| e.payment_pubkey);
        let mut epoch_id = directory_epoch_id(NETWORK_BYTE, &sorted);
        if self.behavior.corrupt_dir_epoch {
            epoch_id[0] ^= 0xFF;
        }
        Ok(Response::new(proto::ClueDirectorySnapshot {
            epoch_id: epoch_id.to_vec(),
            entries: sorted.iter().map(proto_entry).collect(),
        }))
    }
}

async fn spawn_mock_lwd(behavior: MockBehavior) -> (String, MockCounters) {
    let counters = MockCounters::default();
    let svc = MockLwd {
        behavior,
        counters: counters.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures::stream::unfold(listener, |l| async move {
        Some((l.accept().await.map(|(s, _)| s), l))
    });
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(
                DarkFiLightWalletServer::new(svc)
                    .max_decoding_message_size(MAX_MSG)
                    .max_encoding_message_size(MAX_MSG),
            )
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), counters)
}

#[tokio::test]
async fn overflow_at_block_zero_does_not_apply_block_zero() {
    assert_eq!(apply_end(0, 1023, Some(0)), None);
    assert_eq!(apply_end(0, 0, Some(0)), None);
    assert_eq!(apply_end(10, 1023, Some(10)), None);
    assert_eq!(apply_end(10, 1023, Some(9)), None);
    assert_eq!(apply_end(0, 1023, Some(1)), Some(0));
    assert_eq!(apply_end(0, 1023, None), Some(1023));

    let kp = Keypair::random(&mut rand_core::OsRng);
    let (_attrs, coin, enc) = make_real_payment(&kp, 777_000, 1);
    let mut blocks = HashMap::new();
    blocks.insert(0, vec![(vec![0xA0; 32], coin.to_vec(), enc)]);
    let (url, counters) = spawn_mock_lwd(MockBehavior {
        tip_height: 10,
        blocks,
        ..Default::default()
    })
    .await;

    let wallet = wallet_with_keypair(&kp);
    let secret32 = kp.secret.inner().to_repr();
    let owner = state_owner(&url, NETWORK_BYTE, &secret32);
    wallet.db.save_v4_overflow(&owner, 0, 0).unwrap();
    assert_eq!(wallet.db.load_v4_overflow(&owner, 0).unwrap(), Some(0));

    let mut engine = engine_for(wallet.db, &url, &kp, false, true);
    let err = engine.sync_once().await.unwrap_err();
    let overflow = err
        .downcast_ref::<OmrOverflowError>()
        .expect("expected OmrOverflowError");
    assert_eq!(overflow.height, 0);
    assert_eq!(counters.light_info.load(Ordering::SeqCst), 0);
    assert_eq!(counters.chain_tip.load(Ordering::SeqCst), 0);
    assert_eq!(counters.output_bodies.load(Ordering::SeqCst), 0);
    assert_eq!(engine.db.get_sync_state().unwrap().0, 0);
    assert!(!engine.db.merkle_from_genesis());
    assert_eq!(engine.tree_applied_recorded(), None);
    assert!(engine.db.list_unspent().unwrap().is_empty());
    assert!(engine.db.get_synced_block_anchors().unwrap().is_empty());

    // `--force-trial` recovers block 0 and clears the saved overflow marker.
    engine.force_trial = true;
    engine.unifomr_v4 = false;
    let res = engine.sync_once().await.unwrap();
    assert!(!res.rewound);
    assert_eq!(engine.db.get_sync_state().unwrap().0, 10);
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 777_000);
    assert_eq!(engine.db.load_v4_overflow(&owner, 10).unwrap(), None);
    assert!(engine.db.list_v4_overflows().unwrap().is_empty());
}

#[tokio::test]
async fn ops_broadcast_clues_and_directory_rpc_are_uniform_for_own_and_external() {
    let _guard = DIR_TEST_LOCK.lock().await;
    let own = Keypair::random(&mut rand_core::OsRng);
    let external = Keypair::random(&mut rand_core::OsRng);
    let own_entry = signed_dir_entry(&own, &[0x11; 32], 1);
    let ext_entry = signed_dir_entry(&external, &[0x22; 32], 1);
    let (own_clue_sk, own_clue_pk) =
        clue_keypair_for_address(&[0x11; 32], NETWORK_BYTE, &own.public.to_bytes()).unwrap();
    let (ext_clue_sk, _) =
        clue_keypair_for_address(&[0x22; 32], NETWORK_BYTE, &external.public.to_bytes()).unwrap();

    let (url, counters) = spawn_mock_lwd(MockBehavior {
        dir_entries: vec![own_entry, ext_entry],
        ..Default::default()
    })
    .await;

    let own_pub = own.public;
    let build_outputs = |to: PublicKey| async move {
        let mk_out = |pk: &PublicKey, value: u64| {
            let cb = Blind::random(&mut rand_core::OsRng);
            let note = MoneyNote {
                value,
                token_id: *DARK_TOKEN_ID,
                coin_blind: cb,
                value_blind: Blind::random(&mut rand_core::OsRng),
                token_blind: Blind::random(&mut rand_core::OsRng),
                spend_hook: FuncId::none(),
                user_data: pallas::Base::ZERO,
                memo: Vec::new(),
            };
            let coin = CoinAttributes {
                public_key: *pk,
                value,
                token_id: *DARK_TOKEN_ID,
                spend_hook: FuncId::none(),
                user_data: pallas::Base::ZERO,
                blind: cb,
            }
            .to_coin();
            let enc = AeadEncryptedNote::encrypt(&note, pk, &mut rand_core::OsRng).unwrap();
            MoneyOutput {
                coin,
                value_commit: pallas::Point::identity(),
                token_commit: pallas::Base::ZERO,
                note: enc,
                tx_local: false,
            }
        };
        let params = MoneyTransferParamsV1 {
            inputs: Vec::new(),
            outputs: vec![mk_out(&own_pub, 700), mk_out(&to, 300)],
        };
        let mut data = vec![MoneyFunction::TransferV1 as u8];
        params.encode_async(&mut data).await.unwrap();
        let tx = darkfi::tx::TransactionBuilder::new(
            darkfi::tx::ContractCallLeaf::new(
                darkfi_sdk::tx::ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data,
                },
                vec![],
                vec![],
            ),
            vec![],
        )
        .unwrap()
        .build()
        .unwrap();
        crate::ops_dispatch::visible_money_output_notes(&tx)
            .await
            .unwrap()
    };

    let own_outputs = build_outputs(own.public).await;
    let ext_outputs = build_outputs(external.public).await;

    let is_pertinent = |sk: &blackhawk_unifomr::RlweSecretKey, bytes: &[u8]| {
        let ct = parse_and_validate_clue(bytes).unwrap();
        sk.decrypt_error(&ct)
            .into_iter()
            .all(|e| e.abs() <= CLUE_ERROR_BOUND)
    };

    // Call 1: own recipient
    let db1 = WalletDb::in_memory().unwrap();
    clue_keys::clear_directory_cache();
    let mut client = LightwalletClient::new(&url, None);
    let (primary1, extra1, idx1) = crate::ops_dispatch::build_v4_ops_clues(
        &db1,
        "testnet",
        &[own.secret],
        Some(&own_clue_pk),
        &own_outputs,
        Some(own.public),
        &mut client,
        true,
    )
    .await
    .unwrap();
    assert!(primary1.is_empty());
    assert_eq!(idx1, 0);
    assert_eq!(extra1.len(), 2);
    assert!(extra1[0].output_index < extra1[1].output_index);
    assert!(
        extra1
            .iter()
            .all(|c| is_pertinent(&own_clue_sk, &c.omr_clue))
    );
    assert_eq!(counters.dir_info.load(Ordering::SeqCst), 1);
    assert_eq!(counters.dir_snapshot.load(Ordering::SeqCst), 1);

    // Call 2: external recipient (identical RPC shape and layout)
    let db2 = WalletDb::in_memory().unwrap();
    clue_keys::clear_directory_cache();
    let (primary2, extra2, idx2) = crate::ops_dispatch::build_v4_ops_clues(
        &db2,
        "testnet",
        &[own.secret],
        Some(&own_clue_pk),
        &ext_outputs,
        Some(external.public),
        &mut client,
        true,
    )
    .await
    .unwrap();
    assert!(primary2.is_empty());
    assert_eq!(idx2, 0);
    assert_eq!(extra2.len(), 2);
    assert!(extra2[0].output_index < extra2[1].output_index);
    assert!(is_pertinent(&own_clue_sk, &extra2[0].omr_clue));
    assert!(is_pertinent(&ext_clue_sk, &extra2[1].omr_clue));
    assert_eq!(counters.dir_info.load(Ordering::SeqCst), 2);
    assert_eq!(counters.dir_snapshot.load(Ordering::SeqCst), 2);

    // Call 3: v4 disabled issues 0 directory RPCs and returns empty clues.
    let (primary3, extra3, idx3) = crate::ops_dispatch::build_v4_ops_clues(
        &db2,
        "testnet",
        &[own.secret],
        Some(&own_clue_pk),
        &ext_outputs,
        Some(external.public),
        &mut client,
        false,
    )
    .await
    .unwrap();
    assert!(primary3.is_empty() && extra3.is_empty() && idx3 == 0);
    assert_eq!(counters.dir_info.load(Ordering::SeqCst), 2);
    assert_eq!(counters.dir_snapshot.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn dao_exec_external_listed_recipient_clue_and_uniform_directory_rpcs() {
    use darkfi_dao_contract::DaoFunction;
    use darkfi_dao_contract::model::DaoProposal;
    use darkfi_sdk::crypto::contract_id::DAO_CONTRACT_ID;

    let _guard = DIR_TEST_LOCK.lock().await;
    let own = Keypair::random(&mut rand_core::OsRng);
    let external = Keypair::random(&mut rand_core::OsRng);
    let own_entry = signed_dir_entry(&own, &[0x11; 32], 1);
    let ext_entry = signed_dir_entry(&external, &[0x22; 32], 1);
    let (own_clue_sk, own_clue_pk) =
        clue_keypair_for_address(&[0x11; 32], NETWORK_BYTE, &own.public.to_bytes()).unwrap();
    let (ext_clue_sk, _) =
        clue_keypair_for_address(&[0x22; 32], NETWORK_BYTE, &external.public.to_bytes()).unwrap();

    let (url, counters) = spawn_mock_lwd(MockBehavior {
        dir_entries: vec![own_entry, ext_entry],
        ..Default::default()
    })
    .await;

    let db = WalletDb::in_memory().unwrap();
    let toml = crate::dao_ops::create_dao(&db, "ExecClueDAO", 10, 20, 30, 0.5, "DRK").unwrap();
    let parsed = crate::dao_ops::parse_dao_with_roles(&toml, &db).unwrap();
    let dao = parsed.dao.clone();
    let dao_bulla = dao.to_bulla();
    let dao_hook = crate::dao_ops::dao_spend_hook();

    let mk_out = |pk: &PublicKey, value: u64, spend_hook: FuncId, user_data: pallas::Base| {
        let cb = Blind::random(&mut rand_core::OsRng);
        let note = MoneyNote {
            value,
            token_id: *DARK_TOKEN_ID,
            coin_blind: cb,
            value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
            spend_hook,
            user_data,
            memo: Vec::new(),
        };
        let attrs = CoinAttributes {
            public_key: *pk,
            value,
            token_id: *DARK_TOKEN_ID,
            spend_hook,
            user_data,
            blind: cb,
        };
        let enc = AeadEncryptedNote::encrypt(&note, pk, &mut rand_core::OsRng).unwrap();
        let output = MoneyOutput {
            coin: attrs.to_coin(),
            value_commit: pallas::Point::identity(),
            token_commit: pallas::Base::ZERO,
            note: enc,
            tx_local: false,
        };
        (attrs, output)
    };

    let build_exec_tx = |payout: CoinAttributes, tx_seed: u8| {
        let dao_clone = dao.clone();
        let db_ref = &db;
        let parsed_ref = &parsed;
        async move {
            let proposal = DaoProposal {
                auth_calls: vec![],
                creation_blockwindow: 1,
                duration_blockwindows: 5,
                user_data: pallas::Base::ZERO,
                dao_bulla,
                blind: Blind::random(&mut rand_core::OsRng),
            };
            let bulla = proposal.to_bulla();
            let prop_note = AeadEncryptedNote::encrypt(
                &proposal,
                &dao_clone.proposals_public_key,
                &mut rand_core::OsRng,
            )
            .unwrap();
            let prop_payload = darkfi_serial::serialize(&(pallas::Base::ZERO, prop_note));
            db_ref
                .insert_dao_call(
                    10,
                    &[tx_seed; 32],
                    1,
                    &bulla.inner().to_repr(),
                    &prop_payload,
                )
                .unwrap();
            let mut prop_bytes = Vec::new();
            proposal.encode(&mut prop_bytes).unwrap();
            let mut attrs_bytes = Vec::new();
            payout.encode(&mut attrs_bytes).unwrap();
            db_ref
                .upsert_dao_proposal(
                    &bulla.to_string(),
                    &dao_bulla.to_string(),
                    &prop_bytes,
                    Some(&attrs_bytes),
                    None,
                    Some("prop-tx"),
                )
                .unwrap();

            // Verify resolve_proposal yields the same recipient_pk passed by dao_ops.rs:751.
            let (_, resolved_attrs, _, _) =
                crate::dao_ops::resolve_proposal(db_ref, parsed_ref, &dao_bulla, &bulla).unwrap();
            let recipient_pk = resolved_attrs.expect("proposal coin attrs").public_key;
            assert_eq!(recipient_pk, payout.public_key);

            let payout_note = MoneyNote {
                value: payout.value,
                token_id: payout.token_id,
                coin_blind: payout.blind,
                value_blind: Blind::random(&mut rand_core::OsRng),
                token_blind: Blind::random(&mut rand_core::OsRng),
                spend_hook: payout.spend_hook,
                user_data: payout.user_data,
                memo: Vec::new(),
            };
            let payout_out = MoneyOutput {
                coin: payout.to_coin(),
                value_commit: pallas::Point::identity(),
                token_commit: pallas::Base::ZERO,
                note: AeadEncryptedNote::encrypt(
                    &payout_note,
                    &payout.public_key,
                    &mut rand_core::OsRng,
                )
                .unwrap(),
                tx_local: false,
            };
            // Matches dao_ops::build_exec_builder output order: payout first, DAO treasury change second.
            let (_, change_out) = mk_out(
                &dao_clone.notes_public_key,
                200,
                dao_hook,
                dao_bulla.inner(),
            );
            let params = MoneyTransferParamsV1 {
                inputs: Vec::new(),
                outputs: vec![payout_out, change_out],
            };
            let mut transfer_data = vec![MoneyFunction::TransferV1 as u8];
            params.encode_async(&mut transfer_data).await.unwrap();
            let exec_leaf = darkfi::tx::ContractCallLeaf::new(
                darkfi_sdk::tx::ContractCall {
                    contract_id: *DAO_CONTRACT_ID,
                    data: vec![DaoFunction::Exec as u8],
                },
                vec![],
                vec![],
            );
            let auth_leaf = darkfi::tx::ContractCallLeaf::new(
                darkfi_sdk::tx::ContractCall {
                    contract_id: *DAO_CONTRACT_ID,
                    data: vec![DaoFunction::AuthMoneyTransfer as u8],
                },
                vec![],
                vec![],
            );
            let transfer_leaf = darkfi::tx::ContractCallLeaf::new(
                darkfi_sdk::tx::ContractCall {
                    contract_id: *MONEY_CONTRACT_ID,
                    data: transfer_data,
                },
                vec![],
                vec![],
            );
            let tx = darkfi::tx::TransactionBuilder::new(
                exec_leaf,
                vec![
                    darkfi_sdk::dark_tree::DarkTree::new(auth_leaf, vec![], None, None),
                    darkfi_sdk::dark_tree::DarkTree::new(transfer_leaf, vec![], None, None),
                ],
            )
            .unwrap()
            .build()
            .unwrap();
            let outputs = crate::ops_dispatch::visible_money_output_notes(&tx)
                .await
                .unwrap();
            (recipient_pk, outputs)
        }
    };

    let is_pertinent = |sk: &blackhawk_unifomr::RlweSecretKey, bytes: &[u8]| {
        let ct = parse_and_validate_clue(bytes).unwrap();
        sk.decrypt_error(&ct)
            .into_iter()
            .all(|e| e.abs() <= CLUE_ERROR_BOUND)
    };

    let (ext_attrs, _) = mk_out(&external.public, 500, FuncId::none(), pallas::Base::ZERO);
    let (ext_recipient_pk, ext_outputs) = build_exec_tx(ext_attrs, 0xE1).await;
    let (own_attrs, _) = mk_out(&own.public, 500, FuncId::none(), pallas::Base::ZERO);
    let (own_recipient_pk, own_outputs) = build_exec_tx(own_attrs, 0xE2).await;

    // External listed recipient.
    let db_ext = WalletDb::in_memory().unwrap();
    clue_keys::clear_directory_cache();
    counters.dir_rpcs.lock().await.clear();
    let mut client = LightwalletClient::new(&url, None);
    let notes_sk = parsed.notes_sk.expect("dao notes secret");
    let (primary_ext, extra_ext, idx_ext) = crate::ops_dispatch::build_v4_ops_clues(
        &db_ext,
        "testnet",
        &[own.secret, notes_sk],
        Some(&own_clue_pk),
        &ext_outputs,
        Some(ext_recipient_pk),
        &mut client,
        true,
    )
    .await
    .unwrap();
    let ext_rpcs = counters.dir_rpcs.lock().await.clone();
    assert!(primary_ext.is_empty());
    assert_eq!(idx_ext, 0);
    assert_eq!(extra_ext.len(), 2);
    assert_eq!(extra_ext[0].output_index, 0);
    assert_eq!(extra_ext[1].output_index, 1);
    assert!(is_pertinent(&ext_clue_sk, &extra_ext[0].omr_clue));
    assert!(!is_pertinent(&own_clue_sk, &extra_ext[0].omr_clue));
    // Treasury change stays detectable by the executing wallet, not the payout recipient.
    assert!(is_pertinent(&own_clue_sk, &extra_ext[1].omr_clue));
    assert!(!is_pertinent(&ext_clue_sk, &extra_ext[1].omr_clue));
    assert_eq!(
        ext_rpcs,
        vec!["GetClueDirectoryInfo", "GetClueDirectorySnapshot"]
    );

    // Own payout.
    let db_own = WalletDb::in_memory().unwrap();
    clue_keys::clear_directory_cache();
    counters.dir_rpcs.lock().await.clear();
    let (primary_own, extra_own, idx_own) = crate::ops_dispatch::build_v4_ops_clues(
        &db_own,
        "testnet",
        &[own.secret, notes_sk],
        Some(&own_clue_pk),
        &own_outputs,
        Some(own_recipient_pk),
        &mut client,
        true,
    )
    .await
    .unwrap();
    let own_rpcs = counters.dir_rpcs.lock().await.clone();
    assert!(primary_own.is_empty());
    assert_eq!(idx_own, 0);
    assert_eq!(extra_own.len(), 2);
    assert_eq!(extra_own[0].output_index, 0);
    assert_eq!(extra_own[1].output_index, 1);
    assert!(is_pertinent(&own_clue_sk, &extra_own[0].omr_clue));
    assert!(is_pertinent(&own_clue_sk, &extra_own[1].omr_clue));
    assert_eq!(own_rpcs, ext_rpcs);
}

#[tokio::test]
async fn uncached_recipient_rejects_unknown_directory_mode_and_bad_snapshot() {
    let _guard = DIR_TEST_LOCK.lock().await;
    let recipient = Keypair::random(&mut rand_core::OsRng);
    let recipient_pk = recipient.public.to_bytes();
    let entry = signed_dir_entry(&recipient, &[0x33; 32], 1);

    // Unknown modes 0 and 2 fail closed for uncached recipients.
    for mode in [0u32, 2u32] {
        clue_keys::clear_directory_cache();
        let (url, _) = spawn_mock_lwd(MockBehavior {
            dir_mode: mode,
            dir_entries: vec![entry.clone()],
            ..Default::default()
        })
        .await;
        let db = WalletDb::in_memory().unwrap();
        let mut client = LightwalletClient::new(&url, None);
        assert!(
            clue_keys::resolve_clue_key(Some(&db), NETWORK_BYTE, &recipient_pk, &mut client)
                .await
                .is_err(),
            "mode {mode} must fail closed for uncached recipient"
        );
    }

    // Corrupted epoch_id fails closed for uncached recipient.
    {
        clue_keys::clear_directory_cache();
        let (url, _) = spawn_mock_lwd(MockBehavior {
            dir_entries: vec![entry.clone()],
            corrupt_dir_epoch: true,
            ..Default::default()
        })
        .await;
        let db = WalletDb::in_memory().unwrap();
        let mut client = LightwalletClient::new(&url, None);
        assert!(
            clue_keys::resolve_clue_key(Some(&db), NETWORK_BYTE, &recipient_pk, &mut client)
                .await
                .is_err()
        );
    }

    // Forged signature fails closed for uncached recipient.
    {
        clue_keys::clear_directory_cache();
        let mut bad = entry.clone();
        bad.ownership_proof[0] ^= 0x5A;
        let (url, _) = spawn_mock_lwd(MockBehavior {
            dir_entries: vec![bad],
            ..Default::default()
        })
        .await;
        let db = WalletDb::in_memory().unwrap();
        let mut client = LightwalletClient::new(&url, None);
        assert!(
            clue_keys::resolve_clue_key(Some(&db), NETWORK_BYTE, &recipient_pk, &mut client)
                .await
                .is_err()
        );
    }

    // Transient Unavailable returns Ok(None) (unlisted fallback).
    {
        clue_keys::clear_directory_cache();
        let (url, _) = spawn_mock_lwd(MockBehavior {
            dir_info_error: Some(Status::unavailable("temp down")),
            ..Default::default()
        })
        .await;
        let db = WalletDb::in_memory().unwrap();
        let mut client = LightwalletClient::new(&url, None);
        assert!(
            clue_keys::resolve_clue_key(Some(&db), NETWORK_BYTE, &recipient_pk, &mut client)
                .await
                .unwrap()
                .is_none()
        );
    }

    // Remembered directory key survives mode=2, corrupted snapshot, and Unavailable.
    {
        let db = WalletDb::in_memory().unwrap();
        clue_keys::accept_clue_key(&db, NETWORK_BYTE, &entry, KeySource::Directory).unwrap();
        for behavior in [
            MockBehavior {
                dir_mode: 2,
                dir_entries: vec![entry.clone()],
                ..Default::default()
            },
            MockBehavior {
                corrupt_dir_epoch: true,
                dir_entries: vec![entry.clone()],
                ..Default::default()
            },
            MockBehavior {
                dir_info_error: Some(Status::unavailable("offline")),
                ..Default::default()
            },
        ] {
            clue_keys::clear_directory_cache();
            let (url, _) = spawn_mock_lwd(behavior).await;
            let mut client = LightwalletClient::new(&url, None);
            assert!(
                clue_keys::resolve_clue_key(Some(&db), NETWORK_BYTE, &recipient_pk, &mut client)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
    }

    // Offline-imported key returns immediately with zero directory RPCs.
    {
        clue_keys::clear_directory_cache();
        let db = WalletDb::in_memory().unwrap();
        clue_keys::accept_clue_key(&db, NETWORK_BYTE, &entry, KeySource::Imported).unwrap();
        let (url, counters) = spawn_mock_lwd(MockBehavior {
            dir_mode: 2,
            ..Default::default()
        })
        .await;
        let mut client = LightwalletClient::new(&url, None);
        assert!(
            clue_keys::resolve_clue_key(Some(&db), NETWORK_BYTE, &recipient_pk, &mut client)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(counters.dir_info.load(Ordering::SeqCst), 0);
        assert_eq!(counters.dir_snapshot.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn closed_range_counts_caps_ranges_per_cycle_on_huge_tip() {
    // Huge tip from 0 -> capped at 512 ranges.
    {
        let (url, counters) = spawn_mock_lwd(MockBehavior {
            tip_height: u32::MAX,
            range_counts_page_size: 512,
            ..Default::default()
        })
        .await;
        let mut client = LightwalletClient::new(&url, None);
        let (plan_tip, counts, more) = closed_range_counts(&mut client, 0, u32::MAX).await.unwrap();
        assert_eq!(plan_tip, 512 * RANGE_BLOCKS - 1);
        assert_eq!(counts.len(), 512);
        assert!(more);
        assert_eq!(*counters.range_counts_calls.lock().await, vec![0]);
    }

    // Huge tip from 5_000 -> starts at group_first_range(5_000) == 4.
    {
        let (url, counters) = spawn_mock_lwd(MockBehavior {
            tip_height: u32::MAX,
            range_counts_page_size: 512,
            ..Default::default()
        })
        .await;
        let mut client = LightwalletClient::new(&url, None);
        let (plan_tip, counts, more) = closed_range_counts(&mut client, 5_000, u32::MAX)
            .await
            .unwrap();
        assert_eq!(plan_tip, 516 * RANGE_BLOCKS - 1);
        assert_eq!(counts.len(), 512);
        assert!(more);
        assert_eq!(*counters.range_counts_calls.lock().await, vec![4]);
    }

    // Page size 200 on tip 600_000 -> paginates 0, 200, 400 and truncates to 512.
    {
        let (url, counters) = spawn_mock_lwd(MockBehavior {
            tip_height: 600_000,
            range_counts_page_size: 200,
            ..Default::default()
        })
        .await;
        let mut client = LightwalletClient::new(&url, None);
        let (plan_tip, counts, more) = closed_range_counts(&mut client, 0, 600_000).await.unwrap();
        assert_eq!(plan_tip, 512 * RANGE_BLOCKS - 1);
        assert_eq!(counts.len(), 512);
        assert!(more);
        assert_eq!(*counters.range_counts_calls.lock().await, vec![0, 200, 400]);
    }

    // Near u32::MAX does not overflow.
    {
        let (url, _) = spawn_mock_lwd(MockBehavior {
            tip_height: u32::MAX,
            range_counts_page_size: 512,
            ..Default::default()
        })
        .await;
        let mut client = LightwalletClient::new(&url, None);
        let (plan_tip, counts, more) = closed_range_counts(&mut client, u32::MAX - 2048, u32::MAX)
            .await
            .unwrap();
        assert_eq!(plan_tip, u32::MAX);
        assert_eq!(counts.len(), 4);
        assert!(!more);
    }
}

#[tokio::test]
async fn unifomr_v4_errors_never_fall_back_to_output_bodies() {
    let kp = Keypair::random(&mut rand_core::OsRng);

    // Build a valid slot_heights payload encoding 1 message while the window expects 2560.
    let mut bad_slot_heights = Vec::with_capacity(4 + RANGE_BLOCKS as usize * 2);
    bad_slot_heights.extend_from_slice(&0u32.to_le_bytes());
    bad_slot_heights.extend_from_slice(&1u16.to_le_bytes());
    bad_slot_heights.resize(4 + RANGE_BLOCKS as usize * 2, 0);

    let cases = vec![
        MockBehavior {
            caps_enabled: false,
            ..Default::default()
        },
        MockBehavior {
            caps_scheme: "unifomr-v2".into(),
            ..Default::default()
        },
        MockBehavior {
            tip_height: 1023,
            range_counts_error: Some(Status::failed_precondition("pruned")),
            ..Default::default()
        },
        MockBehavior {
            tip_height: 1023,
            range_counts_total: 2560,
            digest_errors: Arc::new(Mutex::new(vec![Status::failed_precondition(
                "not a window",
            )])),
            ..Default::default()
        },
        MockBehavior {
            tip_height: 1023,
            range_counts_total: 2560,
            digest_errors: Arc::new(Mutex::new(vec![
                Status::aborted("reorg 1"),
                Status::aborted("reorg 2"),
            ])),
            ..Default::default()
        },
        MockBehavior {
            tip_height: 1023,
            range_counts_total: 2560,
            digest_errors: Arc::new(Mutex::new(vec![
                Status::not_found("lost 1"),
                Status::not_found("lost 2"),
            ])),
            ..Default::default()
        },
        MockBehavior {
            tip_height: 1023,
            range_counts_total: 2560,
            digest_slot_heights_override: Some(bad_slot_heights),
            ..Default::default()
        },
    ];

    for (idx, behavior) in cases.into_iter().enumerate() {
        let (url, counters) = spawn_mock_lwd(behavior).await;
        let wallet = wallet_with_keypair(&kp);
        let engine = engine_for(wallet.db, &url, &kp, false, true);
        let res = engine.sync_once().await;
        assert!(res.is_err(), "case {idx} must fail");
        assert_eq!(
            counters.output_bodies.load(Ordering::SeqCst),
            0,
            "case {idx} must never fall back to GetCompactOutputBodies"
        );
    }

    // Output absent from GetNoteCommitments is rejected.
    let fabricated = vec![client_proto::CompactBlock {
        height: 5,
        hash: block_hash(5, 0).to_vec(),
        txs: vec![client_proto::CompactTx {
            tx_hash: vec![0xAA; 32],
            outputs: vec![client_proto::CompactOutput {
                coin: dummy_coin(99).to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }];
    assert!(
        check_outputs_are_committed(
            &fabricated,
            &[],
            0..=10,
            blackhawk_unifomr::Retrieval::Unifomr,
        )
        .is_err()
    );
}

#[test]
fn cli_parses_v4_and_chat_frame_commands_and_rejects_removed_flags() {
    for argv in [
        &["moonshine", "clue-key", "export"][..],
        &["moonshine", "clue-key", "export", "--address", "foo"][..],
        &["moonshine", "clue-key", "export", "--out", "clue.txt"][..],
        &["moonshine", "clue-key", "import"][..],
        &["moonshine", "clue-key", "import", "--file", "clue.txt"][..],
        &["moonshine", "clue-key", "list"][..],
        &["moonshine", "notice", "export", "deadbeef"][..],
        &[
            "moonshine",
            "notice",
            "export",
            "deadbeef",
            "--out",
            "n.txt",
        ][..],
        &["moonshine", "notice", "import"][..],
        &["moonshine", "notice", "import", "NHPAY1:abc"][..],
        &["moonshine", "notice", "import", "--file", "n.txt"][..],
        &["moonshine", "notice", "list"][..],
        &["moonshine", "sync", "--unifomr-v4"][..],
        &["moonshine", "config", "--unifomr-v4", "true"][..],
    ] {
        assert!(
            crate::Cli::try_parse_from(argv).is_ok(),
            "expected CLI to accept {argv:?}"
        );
    }
    for argv in [
        &["moonshine", "wallet", "export", "--show-secret"][..],
        &["moonshine", "sync", "--unifomr"][..],
        &["moonshine", "config", "--experimental-unifomr", "true"][..],
        &[
            "moonshine",
            "tx",
            "send",
            "--to",
            "addr",
            "--amount",
            "1",
            "--no-omr",
        ][..],
    ] {
        assert!(
            crate::Cli::try_parse_from(argv).is_err(),
            "expected CLI to reject {argv:?}"
        );
    }
}

#[tokio::test]
async fn real_lwd_v4_quiet_chain_and_directory_lifecycle() {
    let _guard = DIR_TEST_LOCK.lock().await;
    clue_keys::clear_directory_cache();

    let (_dir, cache) = new_temp_cache();
    let kp = Keypair::random(&mut rand_core::OsRng);
    let (_attrs, pay_coin, pay_enc) = make_real_payment(&kp, 500_000, 1);
    let tx_hash_bytes = [0x12u8; 32];
    add_lwd_blocks(&cache, 0..=19, 0, |h| {
        if h == 5 {
            vec![LwdTx {
                tx_hash: tx_hash_bytes,
                outputs: vec![LwdOutput {
                    coin: pay_coin,
                    encrypted_note: pay_enc.clone(),
                    value_commit: vec![3; 33],
                    token_commit: [4; 32],
                    omr_clue: Vec::new(),
                    omr_metadata_enc: Vec::new(),
                    func_code: 3,
                }],
                nullifiers: Vec::new(),
                fee: 1,
            }]
        } else {
            Vec::new()
        }
    });

    // Build a minimal real transaction for SendTransaction clue acceptance check.
    let transfer_params = MoneyTransferParamsV1 {
        inputs: Vec::new(),
        outputs: vec![MoneyOutput {
            coin: darkfi_money_contract::model::Coin::from_bytes(pay_coin).unwrap(),
            value_commit: pallas::Point::identity(),
            token_commit: pallas::Base::ZERO,
            note: AeadEncryptedNote::decode(&mut std::io::Cursor::new(&pay_enc)).unwrap(),
            tx_local: false,
        }],
    };
    let mut call_data = vec![MoneyFunction::TransferV1 as u8];
    transfer_params.encode_async(&mut call_data).await.unwrap();
    let raw_tx_obj = darkfi::tx::TransactionBuilder::new(
        darkfi::tx::ContractCallLeaf::new(
            darkfi_sdk::tx::ContractCall {
                contract_id: *MONEY_CONTRACT_ID,
                data: call_data,
            },
            vec![],
            vec![],
        ),
        vec![],
    )
    .unwrap()
    .build()
    .unwrap();
    let raw_tx = darkfi_serial::serialize(&raw_tx_obj);
    let raw_hash = raw_tx_obj.hash().to_string();
    let darkfid = spawn_fake_darkfid(
        format!("\"result\":\"{raw_hash}\""),
        vec![format!("\"result\":[\"{raw_hash}\"]")],
    )
    .await;

    let url = spawn_real_lwd(Arc::clone(&cache), &darkfid, &LwdConfig::default()).await;
    let mut client = LightwalletClient::new(&url, None);
    let caps = client.get_omr_capabilities().await.unwrap();
    assert!(caps.enabled);
    assert_eq!(caps.scheme, "unifomr-v4");

    // Register own clue key, verify snapshot caching, and test KeyConflict version bump.
    let wallet = wallet_with_keypair(&kp);
    let secret = kp.secret.inner().to_repr();
    assert_eq!(
        clue_keys::register_own_clue_keys(&wallet.db, &secret, &url, None, false, NETWORK_BYTE)
            .await,
        clue_keys::ClueKeyStatus::Registered
    );
    let snap1 = clue_keys::read_directory(&mut client, NETWORK_BYTE)
        .await
        .unwrap();
    assert_eq!(snap1.entries.len(), 1);
    let snap2 = clue_keys::read_directory(&mut client, NETWORK_BYTE)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&snap1, &snap2));

    // Seed a conflicting signed key at version 2 on the server, then re-register from a fresh DB.
    let conflict = signed_dir_entry(&kp, &[0x99; 32], 2);
    cache.store_clue_key(&conflict, || true).unwrap();
    let fresh_wallet = wallet_with_keypair(&kp);
    assert_eq!(
        clue_keys::register_own_clue_keys(
            &fresh_wallet.db,
            &secret,
            &url,
            None,
            false,
            NETWORK_BYTE
        )
        .await,
        clue_keys::ClueKeyStatus::Registered
    );
    let (bumped, _) = fresh_wallet
        .db
        .get_known_clue_key(NETWORK_BYTE, &kp.public.to_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(bumped.key_version, 3);

    // SendTransaction with a valid v4 clue is accepted by the real service.
    let (_, clue_pk) =
        clue_keypair_for_address(&secret, NETWORK_BYTE, &kp.public.to_bytes()).unwrap();
    let clue = build_omr_clue_from_pk(&clue_pk);
    let send_resp = client
        .send_transaction(raw_tx, clue, Vec::new(), Vec::new(), 0)
        .await
        .unwrap();
    assert!(send_resp.error.is_empty(), "{}", send_resp.error);
    assert!(send_resp.clue_accepted);

    // Fill the directory to 512 entries; a new wallet gets non-blocking DirectoryFull
    // and quiet-chain v4 sync still succeeds with zero session upload.
    for n in 0..blackhawk_unifomr::MAX_DIRECTORY_ENTRIES as u64 {
        let mut entry = conflict.clone();
        entry.payment_pubkey = *blake3::hash(&n.to_le_bytes()).as_bytes();
        let _ = cache.store_clue_key(&entry, || true);
    }
    let second_kp = Keypair::random(&mut rand_core::OsRng);
    let second_wallet = wallet_with_keypair(&second_kp);
    assert_eq!(
        clue_keys::register_own_clue_keys(
            &second_wallet.db,
            &second_kp.secret.inner().to_repr(),
            &url,
            None,
            false,
            NETWORK_BYTE
        )
        .await,
        clue_keys::ClueKeyStatus::DirectoryFull
    );

    let owner = state_owner(&url, NETWORK_BYTE, &secret);
    let engine = engine_for(fresh_wallet.db, &url, &kp, false, true);
    let res = engine.sync_once().await.unwrap();
    assert_eq!(res.blocks_scanned, 20);
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 500_000);
    assert!(engine.db.load_v4_session(&owner).unwrap().is_none());
}

#[tokio::test]
async fn real_lwd_payment_notice_end_to_end_and_reorg() {
    let (_dir, cache) = new_temp_cache();
    let kp = Keypair::random(&mut rand_core::OsRng);
    let sk_bytes = kp.secret.inner().to_repr();
    let (attrs, coin, _enc) = make_real_payment(&kp, 900_000, 42);
    let nf = poseidon_hash([kp.secret.inner(), attrs.to_coin().inner()]).to_repr();

    // Unreadable encrypted note on chain so only the NHPAY1: notice can discover the coin.
    add_lwd_blocks(&cache, 0..=15, 0, |h| {
        if h == 7 {
            vec![LwdTx {
                tx_hash: [0x22; 32],
                outputs: vec![LwdOutput {
                    coin,
                    encrypted_note: vec![0xDE; 48],
                    value_commit: vec![3; 33],
                    token_commit: [4; 32],
                    omr_clue: Vec::new(),
                    omr_metadata_enc: Vec::new(),
                    func_code: 3,
                }],
                nullifiers: Vec::new(),
                fee: 1,
            }]
        } else {
            Vec::new()
        }
    });

    let url = spawn_real_lwd(
        Arc::clone(&cache),
        "http://127.0.0.1:9",
        &LwdConfig::default(),
    )
    .await;
    let wallet = wallet_with_keypair(&kp);
    let mut notice = crate::chat_interop::describe_output(NETWORK_BYTE, &attrs).unwrap();
    notice.tx_hash = [0xAB; 32];
    notice.hint_height = 7;
    let imported = crate::chat_interop::import_payment_notice(
        &wallet,
        "testnet",
        &notice.to_frame(),
        unix_now(),
    )
    .unwrap();
    assert!(!imported.duplicate);
    assert_eq!(imported.status, crate::chat_interop::NoticeStatus::Pending);

    // Sync discovers the coin once under `notice:<coin>` with valid Spendable decoding and Merkle witness.
    let engine = engine_for(wallet.db, &url, &kp, false, false);
    engine.sync_once().await.unwrap();
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 900_000);
    assert_eq!(
        notice_statuses(&engine.db),
        vec![crate::chat_interop::NoticeStatus::Verified(7)]
    );

    let spendable = engine.db.list_unspent_full().unwrap();
    assert_eq!(spendable.len(), 1);
    assert!(matches!(
        coins::decode_note(&spendable[0]),
        NoteCoin::Spendable(_)
    ));
    let tree_bytes = engine.db.get_meta("tree_state").unwrap().unwrap();
    let tree: darkfi_sdk::crypto::MerkleTree =
        Decodable::decode(&mut std::io::Cursor::new(&tree_bytes)).unwrap();
    let pos = darkfi_sdk::bridgetree::Position::from(u64::from(spendable[0].leaf_position));
    let node = MerkleNode::from_bytes(coin).unwrap();
    crate::tx_builder::assert_witness_at_tip(&tree, node, pos).unwrap();

    // Reveal the nullifier at height 16 and sync -> coin is marked spent.
    add_lwd_blocks(&cache, 16..=16, 0, |_| {
        vec![LwdTx {
            tx_hash: [0x33; 32],
            outputs: Vec::new(),
            nullifiers: vec![nf],
            fee: 1,
        }]
    });
    engine.sync_once().await.unwrap();
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 0);

    // Reorg below height 7 -> coin is invalidated and notice reverts to Pending.
    cache.rewind_to_height(5).unwrap();
    add_lwd_blocks(&cache, 6..=16, 1, |_| Vec::new());
    let reorg_res = engine.sync_once().await.unwrap();
    assert!(reorg_res.rewound);
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 0);
    assert!(engine.db.list_unspent().unwrap().is_empty());
    assert_eq!(
        notice_statuses(&engine.db),
        vec![crate::chat_interop::NoticeStatus::Pending]
    );
    let _ = sk_bytes;
}

#[tokio::test]
async fn real_lwd_notice_and_trial_decrypt_credit_same_coin_once() {
    let (_dir, cache) = new_temp_cache();
    let kp = Keypair::random(&mut rand_core::OsRng);
    let (attrs, coin, enc) = make_real_payment(&kp, 420_000, 99);
    add_lwd_blocks(&cache, 0..=10, 0, |h| {
        if h == 4 {
            vec![LwdTx {
                tx_hash: [0x44; 32],
                outputs: vec![LwdOutput {
                    coin,
                    encrypted_note: enc.clone(),
                    value_commit: vec![3; 33],
                    token_commit: [4; 32],
                    omr_clue: Vec::new(),
                    omr_metadata_enc: Vec::new(),
                    func_code: 3,
                }],
                nullifiers: Vec::new(),
                fee: 1,
            }]
        } else {
            Vec::new()
        }
    });

    let url = spawn_real_lwd(
        Arc::clone(&cache),
        "http://127.0.0.1:9",
        &LwdConfig::default(),
    )
    .await;
    let wallet = wallet_with_keypair(&kp);
    let mut notice = crate::chat_interop::describe_output(NETWORK_BYTE, &attrs).unwrap();
    notice.tx_hash = [0x44; 32];
    notice.hint_height = 4;
    crate::chat_interop::import_payment_notice(&wallet, "testnet", &notice.to_frame(), unix_now())
        .unwrap();

    let engine = engine_for(wallet.db, &url, &kp, false, false);
    engine.sync_once().await.unwrap();
    assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 420_000);
    assert_eq!(engine.db.list_unspent().unwrap().len(), 1);
    assert_eq!(
        notice_statuses(&engine.db),
        vec![crate::chat_interop::NoticeStatus::Verified(4)]
    );
}

#[tokio::test]
#[cfg_attr(
    debug_assertions,
    ignore = "FHE rounds are slow in debug; run with --release"
)]
async fn real_lwd_v4_two_round_sync_session_reuse_and_overflow() {
    let _guard = DIR_TEST_LOCK.lock().await;
    clue_keys::clear_directory_cache();

    let make_out = |coin: [u8; 32], enc: Vec<u8>, clue: &[u8]| LwdOutput {
        coin,
        encrypted_note: enc,
        value_commit: vec![3; 33],
        token_commit: [4; 32],
        omr_clue: clue.to_vec(),
        omr_metadata_enc: Vec::new(),
        func_code: 3,
    };

    // --- Sub-case 1: 2-round FHE + session reuse + mid-window overflow + --force-trial ---
    {
        let (_dir, cache) = new_temp_cache();
        let kp = Keypair::random(&mut rand_core::OsRng);
        let secret = kp.secret.inner().to_repr();
        let (_, own_pk) =
            clue_keypair_for_address(&secret, NETWORK_BYTE, &kp.public.to_bytes()).unwrap();
        let (_, other_pk) =
            clue_keypair_for_address(&[0xEE; 32], NETWORK_BYTE, &[0xDD; 32]).unwrap();
        let own_clue = build_omr_clue_from_pk(&own_pk);
        let dummy_clue = build_omr_clue_from_pk(&other_pk);

        let mut serial = 1u64;
        // Window 0 (0..=1023): 2 real payments (heights 10, 500) + 2,558 dummies = 2,560.
        let mut remaining_dummies = 2558usize;
        add_lwd_blocks(&cache, 0..=1023, 0, |h| {
            let mut outputs = Vec::new();
            if h == 10 {
                let (_, c, e) = make_real_payment(&kp, 1_000_000, 1);
                outputs.push(make_out(c, e, &own_clue));
            } else if h == 500 {
                let (_, c, e) = make_real_payment(&kp, 2_000_000, 2);
                outputs.push(make_out(c, e, &own_clue));
            }
            if h >= 1 && remaining_dummies > 0 {
                let take = remaining_dummies.min(3);
                for _ in 0..take {
                    outputs.push(make_out(dummy_coin(serial), vec![1; 48], &dummy_clue));
                    serial += 1;
                }
                remaining_dummies -= take;
            }
            if outputs.is_empty() {
                Vec::new()
            } else {
                vec![LwdTx {
                    tx_hash: block_hash(h, 9),
                    outputs,
                    nullifiers: Vec::new(),
                    fee: 1,
                }]
            }
        });
        assert_eq!(remaining_dummies, 0);

        let url = spawn_real_lwd(
            Arc::clone(&cache),
            "http://127.0.0.1:9",
            &LwdConfig::default(),
        )
        .await;
        let wallet = wallet_with_keypair(&kp);
        let owner = state_owner(&url, NETWORK_BYTE, &secret);
        let mut engine = engine_for(wallet.db, &url, &kp, false, true);

        let res1 = engine.sync_once().await.unwrap();
        assert_eq!(res1.blocks_scanned, 1024);
        assert_eq!(res1.notes_found, 2);
        assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 3_000_000);
        assert_eq!(engine.db.get_sync_state().unwrap().0, 1023);
        let (handle1, _, _) = engine
            .db
            .load_v4_session(&owner)
            .unwrap()
            .expect("session saved");
        assert_eq!(
            engine
                .db
                .list_unspent_full()
                .unwrap()
                .iter()
                .filter(|n| matches!(coins::decode_note(n), NoteCoin::Spendable(_)))
                .count(),
            2
        );

        // Window 1 (1024..=2047): 21 payments (10 at 1030, 11 at 1031) + 2,539 dummies = 2,560.
        assert_eq!(PIR_MATCH_CAP, 20);
        let mut remaining_dummies = 2539usize;
        add_lwd_blocks(&cache, 1024..=2047, 0, |h| {
            let mut outputs = Vec::new();
            if h == 1030 {
                for i in 0..10u64 {
                    let (_, c, e) = make_real_payment(&kp, 100_000, 100 + i);
                    outputs.push(make_out(c, e, &own_clue));
                }
            } else if h == 1031 {
                for i in 0..11u64 {
                    let (_, c, e) = make_real_payment(&kp, 100_000, 200 + i);
                    outputs.push(make_out(c, e, &own_clue));
                }
            } else if remaining_dummies > 0 {
                let take = remaining_dummies.min(3);
                for _ in 0..take {
                    outputs.push(make_out(dummy_coin(serial), vec![1; 48], &dummy_clue));
                    serial += 1;
                }
                remaining_dummies -= take;
            }
            if outputs.is_empty() {
                Vec::new()
            } else {
                vec![LwdTx {
                    tx_hash: block_hash(h, 8),
                    outputs,
                    nullifiers: Vec::new(),
                    fee: 1,
                }]
            }
        });
        assert_eq!(remaining_dummies, 0);

        let err = engine.sync_once().await.unwrap_err();
        let overflow = err
            .downcast_ref::<OmrOverflowError>()
            .expect("expected OmrOverflowError");
        assert_eq!(overflow.height, 1031);
        let (handle2, _, _) = engine.db.load_v4_session(&owner).unwrap().unwrap();
        assert_eq!(handle1, handle2, "session handle must be reused");
        assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 4_000_000);
        assert_eq!(engine.db.get_sync_state().unwrap().0, 1030);
        assert_eq!(
            engine.db.load_v4_overflow(&owner, 1030).unwrap(),
            Some(1031)
        );

        // Repeated v4 sync stays halted at 1031.
        let err2 = engine.sync_once().await.unwrap_err();
        assert_eq!(
            err2.downcast_ref::<OmrOverflowError>().unwrap().height,
            1031
        );

        // `--force-trial` recovers the remaining 11 notes and clears the overflow.
        engine.force_trial = true;
        engine.unifomr_v4 = false;
        engine.sync_once().await.unwrap();
        assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 5_100_000);
        assert_eq!(engine.db.list_unspent().unwrap().len(), 23);
        assert_eq!(engine.db.get_sync_state().unwrap().0, 2047);
        assert!(engine.db.list_v4_overflows().unwrap().is_empty());
    }

    // --- Sub-case 2: real-server block-0 overflow ---
    {
        let (_dir, cache) = new_temp_cache();
        let kp = Keypair::random(&mut rand_core::OsRng);
        let secret = kp.secret.inner().to_repr();
        let (_, own_pk) =
            clue_keypair_for_address(&secret, NETWORK_BYTE, &kp.public.to_bytes()).unwrap();
        let (_, other_pk) =
            clue_keypair_for_address(&[0xCC; 32], NETWORK_BYTE, &[0xBB; 32]).unwrap();
        let own_clue = build_omr_clue_from_pk(&own_pk);
        let dummy_clue = build_omr_clue_from_pk(&other_pk);

        let mut serial = 50_000u64;
        let mut remaining_dummies = 2539usize;
        add_lwd_blocks(&cache, 0..=1023, 0, |h| {
            let mut outputs = Vec::new();
            if h == 0 {
                for i in 0..21u64 {
                    let (_, c, e) = make_real_payment(&kp, 50_000, 500 + i);
                    outputs.push(make_out(c, e, &own_clue));
                }
            } else if remaining_dummies > 0 {
                let take = remaining_dummies.min(3);
                for _ in 0..take {
                    outputs.push(make_out(dummy_coin(serial), vec![1; 48], &dummy_clue));
                    serial += 1;
                }
                remaining_dummies -= take;
            }
            if outputs.is_empty() {
                Vec::new()
            } else {
                vec![LwdTx {
                    tx_hash: block_hash(h, 7),
                    outputs,
                    nullifiers: Vec::new(),
                    fee: 1,
                }]
            }
        });
        assert_eq!(remaining_dummies, 0);

        let url = spawn_real_lwd(
            Arc::clone(&cache),
            "http://127.0.0.1:9",
            &LwdConfig::default(),
        )
        .await;
        let wallet = wallet_with_keypair(&kp);
        let owner = state_owner(&url, NETWORK_BYTE, &secret);
        let mut engine = engine_for(wallet.db, &url, &kp, false, true);

        let err = engine.sync_once().await.unwrap_err();
        let overflow = err
            .downcast_ref::<OmrOverflowError>()
            .expect("expected OmrOverflowError");
        assert_eq!(overflow.height, 0);
        assert_eq!(engine.db.get_sync_state().unwrap().0, 0);
        assert!(engine.db.get_synced_block_anchors().unwrap().is_empty());
        assert!(engine.db.list_unspent().unwrap().is_empty());
        assert_eq!(engine.db.load_v4_overflow(&owner, 0).unwrap(), Some(0));

        // Repeated v4 sync stays halted at block 0.
        let err2 = engine.sync_once().await.unwrap_err();
        assert_eq!(err2.downcast_ref::<OmrOverflowError>().unwrap().height, 0);

        // `--force-trial` resets the tip snapshot, recovers all 21 block-0 payments
        // with valid spendable fields and Merkle witnesses, and clears overflow.
        engine.force_trial = true;
        engine.unifomr_v4 = false;
        engine.sync_once().await.unwrap();
        assert_eq!(engine.db.confirmed_balance("DRK").unwrap(), 1_050_000);
        assert_eq!(engine.db.list_unspent().unwrap().len(), 21);
        let recovered = engine.db.list_unspent_full().unwrap();
        assert_eq!(recovered.len(), 21);
        let tree_bytes = engine.db.get_meta("tree_state").unwrap().unwrap();
        let tree: darkfi_sdk::crypto::MerkleTree =
            Decodable::decode(&mut std::io::Cursor::new(&tree_bytes)).unwrap();
        for row in &recovered {
            assert!(matches!(coins::decode_note(row), NoteCoin::Spendable(_)));
            let coin_arr: [u8; 32] = row.commitment.as_slice().try_into().unwrap();
            let node = MerkleNode::from_bytes(coin_arr).unwrap();
            let pos = darkfi_sdk::bridgetree::Position::from(u64::from(row.leaf_position));
            crate::tx_builder::assert_witness_at_tip(&tree, node, pos).unwrap();
        }
        assert_eq!(engine.db.get_sync_state().unwrap().0, 1023);
        assert!(engine.db.list_v4_overflows().unwrap().is_empty());
    }
}

/// Quiet UnifOMR v4 `sync_once` on a chain shorter than one snapshot interval
/// stores genesis and window-end anchors, then a later tip advance still
/// passes the strict reorg check.
#[tokio::test]
async fn v4_quiet_sync_records_genesis_anchor_and_survives_strict_reorg_check() {
    let kp = Keypair::random(&mut rand_core::OsRng);
    let (url, counters) = spawn_mock_lwd(MockBehavior {
        tip_height: 10,
        range_counts_total: 0,
        ..Default::default()
    })
    .await;
    let wallet = wallet_with_keypair(&kp);
    let mut engine = engine_for(wallet.db, &url, &kp, false, true);

    let first = engine.sync_once().await.unwrap();
    assert!(!first.rewound);
    assert_eq!(engine.db.get_sync_state().unwrap().0, 10);
    assert_eq!(
        counters.digest_calls.load(Ordering::SeqCst),
        0,
        "quiet tip < 1024 must use Retrieval::Full, not a UnifOMR digest"
    );
    let anchors = engine.db.get_synced_block_anchors().unwrap();
    assert!(
        anchors
            .iter()
            .any(|(height, hash)| *height == 0 && *hash == block_hash(0, 0)),
        "expected genesis snapshot 0 after quiet v4 sync, got {anchors:?}"
    );
    assert!(
        anchors.iter().any(|(height, _)| *height == 10),
        "expected window-end/tip anchor after quiet v4 sync, got {anchors:?}"
    );

    // Tip advances by more than one block, so the next cycle cannot compare
    // the cursor against tip.hash / prev_hash and must use snapshot 0.
    let (url2, _) = spawn_mock_lwd(MockBehavior {
        tip_height: 12,
        range_counts_total: 0,
        ..Default::default()
    })
    .await;
    engine.server_url = url2;
    let second = engine.sync_once().await.unwrap();
    assert!(!second.rewound);
    assert_eq!(engine.db.get_sync_state().unwrap().0, 12);
    let anchors = engine.db.get_synced_block_anchors().unwrap();
    assert!(
        anchors
            .iter()
            .any(|(height, hash)| *height == 0 && *hash == block_hash(0, 0)),
        "genesis snapshot 0 must survive the later strict reorg check, got {anchors:?}"
    );
}

/// An upgraded UnifOMR v4 wallet with `last_synced >= 1024` that stores only
/// genesis snapshot 0, and is missing snapshot 1024, fails closed instead of
/// trusting the live server's `GetTreeState` at 1024. A normal v4 sync from
/// genesis records snapshot 0 and survives a later strict reorg check.
#[tokio::test]
async fn v4_upgrade_without_snapshot_anchor_fails_closed_instead_of_trusting_live_server() {
    let interval = crate::db::MERKLE_SNAPSHOT_INTERVAL;
    assert_eq!(interval, 1024);

    // Normal v4 sync from genesis records snapshot 0, then a tip advance of
    // more than one block still passes the strict reorg check.
    let kp = Keypair::random(&mut rand_core::OsRng);
    let (genesis_url, _) = spawn_mock_lwd(MockBehavior {
        tip_height: 10,
        range_counts_total: 0,
        ..Default::default()
    })
    .await;
    let genesis_wallet = wallet_with_keypair(&kp);
    let mut genesis_engine = engine_for(genesis_wallet.db, &genesis_url, &kp, false, true);
    let first = genesis_engine.sync_once().await.unwrap();
    assert!(!first.rewound);
    assert_eq!(genesis_engine.db.get_sync_state().unwrap().0, 10);
    let genesis_anchors = genesis_engine.db.get_synced_block_anchors().unwrap();
    assert!(
        genesis_anchors
            .iter()
            .any(|(height, hash)| *height == 0 && *hash == block_hash(0, 0)),
        "normal v4 sync from genesis must record snapshot 0, got {genesis_anchors:?}"
    );
    let (genesis_url2, _) = spawn_mock_lwd(MockBehavior {
        tip_height: 12,
        range_counts_total: 0,
        ..Default::default()
    })
    .await;
    genesis_engine.server_url = genesis_url2;
    let second = genesis_engine.sync_once().await.unwrap();
    assert!(!second.rewound);
    assert_eq!(genesis_engine.db.get_sync_state().unwrap().0, 12);
    let genesis_anchors = genesis_engine.db.get_synced_block_anchors().unwrap();
    assert!(
        genesis_anchors
            .iter()
            .any(|(height, hash)| *height == 0 && *hash == block_hash(0, 0)),
        "genesis snapshot 0 must survive the later strict reorg check, got {genesis_anchors:?}"
    );

    // Upgraded wallet: last_synced past the first snapshot, cursor hash and
    // genesis snapshot 0 stored, but snapshot 1024 missing. The mock will
    // answer GetTreeState(1024); the wallet must refuse that live-server hash
    // and fail closed rather than treating genesis 0 as sufficient.
    let last_synced = interval + 476;
    let snap_h = interval;
    let kp = Keypair::random(&mut rand_core::OsRng);
    let (url, counters) = spawn_mock_lwd(MockBehavior {
        tip_height: last_synced + 100,
        range_counts_total: 0,
        ..Default::default()
    })
    .await;
    let wallet = wallet_with_keypair(&kp);
    wallet.db.set_sync_height(last_synced).unwrap();
    wallet
        .db
        .record_synced_block_hash(0, &block_hash(0, 0))
        .unwrap();
    wallet
        .db
        .record_synced_block_hash(last_synced, &block_hash(last_synced, 0))
        .unwrap();
    let start_anchors = wallet.db.get_synced_block_anchors().unwrap();
    assert!(
        start_anchors
            .iter()
            .any(|(height, hash)| *height == 0 && *hash == block_hash(0, 0)),
        "upgrade fixture must store genesis snapshot 0, got {start_anchors:?}"
    );
    assert!(
        start_anchors.iter().all(|(height, _)| *height != snap_h),
        "upgrade fixture must start without snapshot {snap_h}, got {start_anchors:?}"
    );

    let engine = engine_for(wallet.db, &url, &kp, false, true);
    let err = engine.sync_once().await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("no stored snapshot anchor"),
        "expected fail-closed missing-snapshot error, got: {msg}"
    );
    assert!(
        msg.contains("rescan"),
        "fail-closed error must tell the user to rescan, got: {msg}"
    );
    assert_eq!(engine.db.get_sync_state().unwrap().0, last_synced);
    let anchors = engine.db.get_synced_block_anchors().unwrap();
    assert!(
        anchors.iter().all(|(height, _)| *height != snap_h),
        "must not record live-server GetTreeState({snap_h}), got {anchors:?}"
    );
    let tree_state_heights = counters.tree_state_heights.lock().await.clone();
    assert!(
        !tree_state_heights.contains(&snap_h),
        "must not trust live-server GetTreeState({snap_h}) before continuity is verified, got {tree_state_heights:?}"
    );
}

/// A server that omits `dao_vote_commitments` still sends 2-part vote
/// payloads. Sync must fail closed and leave the scan cursor unchanged.
#[tokio::test]
async fn sync_fails_closed_when_server_omits_dao_vote_commitments() {
    let kp = Keypair::random(&mut rand_core::OsRng);
    let (url, _) = spawn_mock_lwd(MockBehavior {
        dao_vote_commitments: false,
        ..Default::default()
    })
    .await;
    let wallet = wallet_with_keypair(&kp);
    let engine = engine_for(wallet.db, &url, &kp, false, true);
    let err = engine.sync_once().await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("DAO vote commitment"),
        "expected fail-closed missing-capability error, got: {msg}"
    );
    assert_eq!(engine.db.get_sync_state().unwrap().0, 0);
}
