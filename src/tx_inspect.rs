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

//! `moonshine tx inspect`: decode a serialized transaction and, with
//! `--verify`, check its proofs, signatures and nullifiers against lightwalletd.

use std::error::Error;

use crate::config::Config;
use crate::sync;

pub(crate) fn inspect_serialized_tx(raw: &[u8], config: &Config) -> Result<(), Box<dyn Error>> {
    use darkfi::tx::Transaction;
    use darkfi_money_contract::{
        MoneyFunction,
        model::{MoneyFeeParamsV1, MoneyTransferParamsV1},
    };
    use darkfi_serial::{Decodable, deserialize};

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

pub(crate) async fn verify_serialized_tx(
    raw: &[u8],
    config: &Config,
) -> Result<(), Box<dyn Error>> {
    use darkfi::tx::Transaction;
    use darkfi::zk::{proof::VerifyingKey, vm::ZkCircuit, vm_heap::empty_witnesses};
    use darkfi::zkas::ZkBinary;
    use darkfi_money_contract::{
        MONEY_CONTRACT_ZKAS_BURN_NS_V1, MONEY_CONTRACT_ZKAS_FEE_NS_V1,
        MONEY_CONTRACT_ZKAS_MINT_NS_V1, MoneyFunction,
        model::{MoneyFeeParamsV1, MoneyTransferParamsV1},
    };
    use darkfi_sdk::crypto::{FuncId, PublicKey};
    use darkfi_serial::{Decodable, deserialize};
    use std::collections::HashMap;

    let tx: Transaction = Decodable::decode(&mut std::io::Cursor::new(raw))?;
    println!("\nVerifying ZK proofs and signatures (lightwalletd zkas)...");

    let mut client =
        crate::client::LightwalletClient::new(&config.server_url, config.tls_pin_sha256.clone())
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

fn sha2_256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}
