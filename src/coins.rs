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

//! Turn stored wallet notes into spendable [`OwnCoin`]s.
//!
//! Every spend path (transfer, fee, token, DAO) and `doctor` use this one
//! decoder, so a note is judged spendable the same way everywhere: its fields
//! must decode, and its attributes must hash to the on-chain coin. A mismatch
//! would make the burn proof publish a Merkle root that is not on chain.

use darkfi_money_contract::client::{MoneyNote, OwnCoin};
use darkfi_money_contract::model::{CoinAttributes, DARK_TOKEN_ID, TokenId};
use darkfi_sdk::crypto::{Blind, FuncId, PublicKey, SecretKey};
use darkfi_sdk::pasta::{group::ff::PrimeField, pallas};

use crate::db::{SpendableNote, WalletDb};

/// What a stored note decodes to.
pub enum NoteCoin {
    /// Fields decode and the attributes hash to the stored commitment.
    Spendable(Box<OwnCoin>),
    /// A field has the wrong length or is not a canonical encoding.
    Malformed,
    /// Fields decode, but the attributes do not hash to the on-chain coin.
    CommitmentMismatch,
}

fn base(bytes: &[u8]) -> Option<pallas::Base> {
    pallas::Base::from_repr(bytes.try_into().ok()?).into_option()
}

fn scalar(bytes: &[u8]) -> Option<pallas::Scalar> {
    pallas::Scalar::from_repr(bytes.try_into().ok()?).into_option()
}

/// The note's token: the native DRK id for `DRK` or its hex, else a 32-byte hex id.
pub fn note_token_id(token_id: &str) -> Option<TokenId> {
    if WalletDb::is_drk_token(token_id) {
        return Some(*DARK_TOKEN_ID);
    }
    let bytes: [u8; 32] = hex::decode(token_id).ok()?.try_into().ok()?;
    TokenId::from_bytes(bytes).ok()
}

/// Decode one stored note and check it against its on-chain commitment.
pub fn decode_note(note: &SpendableNote) -> NoteCoin {
    let decoded = (|| {
        let value = u64::try_from(note.value).ok()?;
        let token_id = note_token_id(&note.token_id)?;
        let coin_blind = base(&note.coin_blind)?;
        let value_blind = scalar(&note.value_blind)?;
        let token_blind = base(&note.token_blind)?;
        let user_data = base(&note.user_data)?;
        let spend_hook = FuncId::from_bytes(note.spend_hook.as_slice().try_into().ok()?).ok()?;
        let secret = SecretKey::from_bytes(note.owner_secret.get(..32)?.try_into().ok()?).ok()?;
        Some((
            value,
            token_id,
            coin_blind,
            value_blind,
            token_blind,
            user_data,
            spend_hook,
            secret,
        ))
    })();
    let Some((
        value,
        token_id,
        coin_blind,
        value_blind,
        token_blind,
        user_data,
        spend_hook,
        secret,
    )) = decoded
    else {
        return NoteCoin::Malformed;
    };

    let coin = CoinAttributes {
        public_key: PublicKey::from_secret(secret),
        value,
        token_id,
        spend_hook,
        user_data,
        blind: Blind(coin_blind),
    }
    .to_coin();
    if coin.to_bytes().as_slice() != note.commitment.as_slice() {
        return NoteCoin::CommitmentMismatch;
    }

    NoteCoin::Spendable(Box::new(OwnCoin {
        coin,
        note: MoneyNote {
            value,
            token_id,
            coin_blind: Blind(coin_blind),
            value_blind: Blind(value_blind),
            token_blind: Blind(token_blind),
            spend_hook,
            user_data,
            memo: Vec::new(),
        },
        secret,
        leaf_position: u64::from(note.leaf_position).into(),
    }))
}

/// Spendable coins among `notes`, skipping notes that do not decode or do
/// not match their commitment (each mismatch is reported on stderr).
///
/// `token` keeps only that token. `require_unhooked` drops notes locked to a
/// contract (DAO treasury coins carry a spend hook).
pub fn spendable_coins(
    notes: &[SpendableNote],
    token: Option<TokenId>,
    require_unhooked: bool,
) -> Vec<OwnCoin> {
    notes
        .iter()
        .filter_map(|note| match decode_note(note) {
            NoteCoin::Spendable(coin) => Some(*coin),
            NoteCoin::Malformed => None,
            NoteCoin::CommitmentMismatch => {
                eprintln!(
                    "Skipping coin at leaf {}: attributes do not hash to on-chain commitment",
                    note.leaf_position
                );
                None
            }
        })
        .filter(|coin| token.is_none_or(|t| coin.note.token_id == t))
        .filter(|coin| !require_unhooked || coin.note.spend_hook == FuncId::none())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi_sdk::crypto::pasta_prelude::Field;

    fn stored(value: u64, token: TokenId) -> (SpendableNote, SecretKey) {
        let secret = SecretKey::random(&mut rand_core::OsRng);
        let coin_blind = pallas::Base::random(&mut rand_core::OsRng);
        let coin = CoinAttributes {
            public_key: PublicKey::from_secret(secret),
            value,
            token_id: token,
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            blind: Blind(coin_blind),
        }
        .to_coin();
        let note = SpendableNote {
            value: value as i64,
            token_id: hex::encode(token.to_bytes()),
            coin_blind: coin_blind.to_repr().to_vec(),
            value_blind: pallas::Scalar::ONE.to_repr().to_vec(),
            token_blind: pallas::Base::ONE.to_repr().to_vec(),
            spend_hook: FuncId::none().to_bytes().to_vec(),
            user_data: pallas::Base::ZERO.to_repr().to_vec(),
            leaf_position: 7,
            commitment: coin.to_bytes().to_vec(),
            owner_secret: zeroize::Zeroizing::new(secret.inner().to_repr().to_vec()),
        };
        (note, secret)
    }

    #[test]
    fn matching_note_is_spendable() {
        let (note, secret) = stored(1_000, *DARK_TOKEN_ID);
        let NoteCoin::Spendable(coin) = decode_note(&note) else {
            panic!("note should be spendable");
        };
        assert_eq!(coin.note.value, 1_000);
        assert_eq!(coin.secret, secret);
        assert_eq!(u64::from(coin.leaf_position), 7);
    }

    #[test]
    fn drk_alias_decodes_like_hex() {
        let (mut note, _) = stored(5, *DARK_TOKEN_ID);
        note.token_id = "DRK".into();
        assert!(matches!(decode_note(&note), NoteCoin::Spendable(_)));
    }

    #[test]
    fn wrong_commitment_and_bad_fields_are_rejected() {
        let (mut note, _) = stored(5, *DARK_TOKEN_ID);
        note.value = 6;
        assert!(matches!(decode_note(&note), NoteCoin::CommitmentMismatch));
        let (mut note, _) = stored(5, *DARK_TOKEN_ID);
        note.coin_blind.pop();
        assert!(matches!(decode_note(&note), NoteCoin::Malformed));
        let (mut note, _) = stored(5, *DARK_TOKEN_ID);
        note.value = -1;
        assert!(matches!(decode_note(&note), NoteCoin::Malformed));
    }

    #[test]
    fn spendable_coins_filters_by_token() {
        let (drk, _) = stored(5, *DARK_TOKEN_ID);
        let other = TokenId::from(pallas::Base::from(42u64));
        let (tok, _) = stored(9, other);
        let notes = [drk, tok];
        assert_eq!(spendable_coins(&notes, None, true).len(), 2);
        let only = spendable_coins(&notes, Some(other), true);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].note.value, 9);
    }

    /// The largest note and OMR metadata Moonshine sends (a 255-byte memo)
    /// fit a Round-2 PIR entry, so a pertinent output is always retrievable.
    #[test]
    fn max_memo_note_and_metadata_fit_a_pir_entry() {
        use darkfi_sdk::crypto::note::AeadEncryptedNote;
        use darkfi_sdk::crypto::{Keypair, PublicKey};
        let kp = Keypair::random(&mut rand_core::OsRng);
        let memo = "m".repeat(crate::memo::MAX_PAYMENT_MEMO_BYTES);
        let note = MoneyNote {
            value: u64::MAX,
            token_id: *DARK_TOKEN_ID,
            coin_blind: Blind::random(&mut rand_core::OsRng),
            value_blind: Blind::random(&mut rand_core::OsRng),
            token_blind: Blind::random(&mut rand_core::OsRng),
            spend_hook: FuncId::none(),
            user_data: pallas::Base::ZERO,
            memo: memo.as_bytes().to_vec(),
        };
        let enc = AeadEncryptedNote::encrypt(&note, &kp.public, &mut rand_core::OsRng).unwrap();
        let note_len = darkfi_serial::serialize(&enc).len();
        assert!(
            note_len <= darkfi_lightwalletd::unifomr::MAX_PIR_NOTE_BYTES,
            "note {note_len} B"
        );
        let metadata = crate::memo::build_omr_memo(
            &[7u8; 32],
            &PublicKey::from_secret(kp.secret).to_bytes(),
            Some(&memo),
            Some(crate::memo::SCHEME_UNIFOMR),
        )
        .unwrap();
        let meta_len = crate::memo::encrypt_omr_metadata(&metadata, &kp.public)
            .unwrap()
            .len();
        assert!(
            meta_len <= darkfi_lightwalletd::unifomr::MAX_PIR_METADATA_BYTES,
            "metadata {meta_len} B"
        );
    }
}
