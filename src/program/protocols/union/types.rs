//! Shared with `rust-bitvmx-client-types` — this file is copied verbatim on release.
//! Node-only code does not belong here; put it in the sibling `mod.rs`.

use bitcoin::{PublicKey, Txid};
use key_manager::musig2::{secp::MaybeScalar, PubNonce};
use protocol_builder::types::OutputType;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::{
    program::{
        participant::ParticipantRole, protocols::union::common::indexed_name,
        variables::PartialUtxo,
    },
    spv_proof::BtcTxSPVProof,
};

// Key names
pub const TAKE_AGGREGATED_KEY: &str = "TAKE_AGGREGATED_KEY";
pub const DISPUTE_AGGREGATED_KEY: &str = "DISPUTE_AGGREGATED_KEY";
pub const REVEAL_IN_PROGRESS: &str = "REVEAL_IN_PROGRESS";
pub const OP_INITIAL_DEPOSIT_FLAG: &str = "OP_INITIAL_DEPOSIT_FLAG";
pub const SPEEDUP_KEY: &str = "SPEEDUP_KEY";
pub const OP_INITIAL_DEPOSIT_TXID: &str = "OP_INITIAL_DEPOSIT_TXID";
pub const OP_INITIAL_DEPOSIT_AMOUNT: &str = "OP_INITIAL_DEPOSIT_AMOUNT";
pub const OP_INITIAL_DEPOSIT_OUT_SCRIPT: &str = "OP_INITIAL_DEPOSIT_OUT_SCRIPT";
pub const WT_START_ENABLER_UTXOS: &str = "WT_START_ENABLER_UTXOS";
pub const WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO: &str =
    "WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO";
pub const OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO: &str =
    "OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO";
pub const WT_INIT_CHALLENGE_UTXOS: &str = "WT_INIT_CHALLENGE_UTXOS";
pub const CLAIM_INIT_UTXOS: &str = "CLAIM_INIT_UTXOS";
pub const INPUT_NOT_REVEALED_ENABLER: &str = "INPUT_NOT_REVEALED_ENABLER";
/// CLAIM_START output (vout 0) of `REVEAL_INPUT_TX_<slot>`, indexed by slot. Its key path is
/// spent by `TWO_DISPUTE_PENALIZATION_TX` and `STOP_OP_WON_TX`.
pub const REVEAL_CLAIM_START_UTXO: &str = "REVEAL_CLAIM_START_UTXO";
/// OP STOPPER output of `REVEAL_INPUT_TX_<slot>` for a watchtower, indexed by slot and watchtower.
pub const REVEAL_OP_STOPPER_UTXO: &str = "REVEAL_OP_STOPPER_UTXO";
/// CHALLENGE SETTLED output of `REVEAL_INPUT_TX_<slot>` for a watchtower, indexed by slot and
/// watchtower.
pub const REVEAL_CHALLENGE_SETTLED_UTXO: &str = "REVEAL_CHALLENGE_SETTLED_UTXO";
/// Output of `WT_INIT_CHALLENGE_TX_<wt>_<op>` spent by `CHALLENGE_SETTLED_TX`, indexed by
/// watchtower and operator.
pub const CHALLENGE_SETTLED_ENABLER_UTXO: &str = "CHALLENGE_SETTLED_ENABLER_UTXO";
/// Output of `OP_CLAIM_GATE_<wt>_<op>_SUCCESS` spent by `OP_WON_CHALLENGE_TX`, indexed by
/// watchtower and operator.
pub const OP_WON_CHALLENGE_ENABLER_UTXO: &str = "OP_WON_CHALLENGE_ENABLER_UTXO";
/// Vout 0 of `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>`, indexed by slot and watchtower. It pays the
/// watchtower's dispute key and is spent by `OP_CLAIM_STOPPED_PENALIZATION_TX`.
pub const REVEAL_CLAIM_STOP_UTXO: &str = "REVEAL_CLAIM_STOP_UTXO";
/// Confirmed block height of `REVEAL_INPUT_TX_<slot>`, indexed by slot, in the operator's dispute
/// core. The reveal claim gate START is valid `challenge_not_settled_timelock` blocks after it.
pub const REVEAL_HEIGHT: &str = "REVEAL_HEIGHT";
/// Set (indexed by slot and watchtower) in the operator's dispute core once the OP STOPPER of that
/// watchtower was consumed for the revealed slot.
pub const REVEAL_OP_STOPPER_CONSUMED: &str = "REVEAL_OP_STOPPER_CONSUMED";
pub const OP_COSIGN_UTXOS: &str = "OP_COSIGN_UTXOS";
pub const PAIRWISE_DISPUTE_KEY: &str = "PAIRWISE_DISPUTE_KEY";
pub const OPERATOR_PENALIZED: &str = "OPERATOR_PENALIZED";
pub const WATCHTOWER_PENALIZED: &str = "WATCHTOWER_PENALIZED";
pub const MY_IDX: &str = "MY_IDX";

// UnionMessage keys
pub const COMMITTEE: &str = "committee";
pub const DISPUTE_CORE_DATA: &str = "dispute_core_data";
pub const INIT_DATA: &str = "init_data";
pub const PEGIN_REQUEST: &str = "pegin_request";
pub const REJECT_PEGIN_DATA: &str = "reject_pegin_data";
pub const PEGOUT_REQUEST: &str = "pegout_request";
pub const PEGOUT_ACCEPTED: &str = "pegout_accepted";
pub const ADVANCE_FUNDS_REQUEST: &str = "advance_funds_request";
pub const FUNDS_ADVANCED: &str = "funds_advanced";
pub const FUNDS_ADVANCE_SPV: &str = "funds_advance_spv";
pub const UNION_SPV_NOTIFICATION: &str = "union_spv_notification";
pub const DISPUTE_TX_NOTIFICATION: &str = "dispute_tx_notification";
pub const FULL_PENALIZATION_DATA: &str = "full_penalization_data";
pub const MERKLE_TREE: &str = "merkle_tree";

// Transaction names
pub const REQUEST_PEGIN_TX: &str = "REQUEST_PEGIN_TX";
pub const REJECT_PEGIN_TX: &str = "REJECT_PEGIN_TX";
pub const ACCEPT_PEGIN_TX: &str = "ACCEPT_PEGIN_TX";
pub const CANCEL_TAKE0_TX: &str = "CANCEL_TAKE0_TX";
pub const USER_TAKE_TX: &str = "USER_TAKE_TX";
pub const ADVANCE_FUNDS_TX: &str = "ADVANCE_FUNDS_TX";
pub const OPERATOR_TAKE_TX: &str = "OPERATOR_TAKE_TX";
pub const OPERATOR_WON_TX: &str = "OPERATOR_WON_TX";
pub const OP_INITIAL_DEPOSIT_TX: &str = "OP_INITIAL_DEPOSIT_TX";
pub const REIMBURSEMENT_KICKOFF_TX: &str = "REIMBURSEMENT_KICKOFF_TX";
/// Confirmed block height of the reimbursement kickoff of a slot, stored (indexed by slot) in the
/// operator's dispute core globals so lazy disablers can be scheduled once the timelock has elapsed.
pub const REIMBURSEMENT_KICKOFF_HEIGHT: &str = "REIMBURSEMENT_KICKOFF_HEIGHT";
pub const TWO_DISPUTE_PENALIZATION_TX: &str = "TWO_DISPUTE_PENALIZATION_TX";
pub const CHALLENGE_TX: &str = "CHALLENGE_TX";
pub const REVEAL_INPUT_TX: &str = "REVEAL_INPUT_TX";
pub const INPUT_NOT_REVEALED_TX: &str = "INPUT_NOT_REVEALED_TX";
pub const OP_SELF_DISABLER_TX: &str = "OP_SELF_DISABLER_TX";
pub const WT_SELF_DISABLER_TX: &str = "WT_SELF_DISABLER_TX";
pub const OP_DISABLER_TX: &str = "OP_DISABLER_TX";
pub const WT_DISABLER_TX: &str = "WT_DISABLER_TX";
pub const WT_COSIGN_DISABLER_TX: &str = "WT_COSIGN_DISABLER_TX";
pub const OP_LAZY_DISABLER_TX: &str = "OP_LAZY_DISABLER_TX";
pub const RECOVER_DISPUTE_FUNDS_TX: &str = "RECOVER_DISPUTE_FUNDS_TX";
pub const OP_DISABLER_DIRECTORY_TX: &str = "OP_DISABLER_DIRECTORY_TX";
pub const WT_DISABLER_DIRECTORY_TX: &str = "WT_DISABLER_DIRECTORY_TX";
pub const FUNDING_TX: &str = "FUNDING_TX";
pub const WT_START_ENABLER_TX: &str = "WT_START_ENABLER_TX";
pub const WT_INIT_CHALLENGE_TX: &str = "WT_INIT_CHALLENGE_TX";
pub const CLAIM_INIT_TX: &str = "CLAIM_INIT_TX";
pub const PROTOCOL_FUNDING_TX: &str = "PROTOCOL_FUNDING_TX";
pub const WT_CLAIM_GATE: &str = "WT_CLAIM_GATE";
pub const WT_CLAIM_GATE_SUCCESS: &str = "WT_CLAIM_GATE_SUCCESS";
pub const OP_CLAIM_GATE: &str = "OP_CLAIM_GATE";
pub const OP_CLAIM_GATE_SUCCESS: &str = "OP_CLAIM_GATE_SUCCESS";
pub const OP_COSIGN_TX: &str = "OP_COSIGN_TX";
pub const OP_NO_COSIGN_TX: &str = "OP_NO_COSIGN_TX";
pub const WT_NO_CHALLENGE_TX: &str = "WT_NO_CHALLENGE_TX";
pub const STOP_OP_WON_TX: &str = "STOP_OP_WON_TX";
/// Claim gate started from `REVEAL_INPUT_TX_<slot>`, indexed by slot. Its SUCCESS transaction
/// enables `OPERATOR_WON_TX`.
pub const REVEAL_CLAIM_GATE: &str = "REVEAL_CLAIM_GATE";
/// Indexed by slot and watchtower inside the operator's dispute core.
pub const CHALLENGE_NO_SETTLED_TX: &str = "CHALLENGE_NO_SETTLED_TX";
/// Indexed by watchtower, challenged operator, and packet slot.
pub const CHALLENGE_SETTLED_TX: &str = "CHALLENGE_SETTLED_TX";
/// Indexed by watchtower, challenged operator, and packet slot.
pub const OP_WON_CHALLENGE_TX: &str = "OP_WON_CHALLENGE_TX";
/// Indexed by watchtower, stopped operator, and packet slot. Follows
/// `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>` and consumes the WT stopper of `CLAIM_INIT_TX_<wt>_<op>`.
pub const OP_CLAIM_STOPPED_PENALIZATION_TX: &str = "OP_CLAIM_STOPPED_PENALIZATION_TX";
/// Indexed by watchtower, challenged operator, and packet slot.
pub const WT_STOPPER_CONSUMER_TX: &str = "WT_STOPPER_CONSUMER_TX";

// Parameters
/// Dust value in satoshis for Union protocol outputs, taken from the protocol builder's generic dust limit.
///
/// Must stay at 540 sats: the Union Bridge contracts require exact amounts derived from it
/// (`Constants.DUST_AMOUNT = 540` and `Constants.ENABLER_AMOUNT = 2 * DUST_AMOUNT` in
/// `bitvmx-union-bridge-contracts/src/libraries/Constants.sol`), and `BitcoinManager` rejects any
/// enabler output whose amount differs from `ENABLER_AMOUNT`.
pub fn dust_value() -> u64 {
    OutputType::generic_dust_limit(None).to_sat()
}

/// Enabler output amount in satoshis: twice the dust value.
///
/// Must match `Constants.ENABLER_AMOUNT = 2 * DUST_AMOUNT` (1080 sats) in
/// `bitvmx-union-bridge-contracts/src/libraries/Constants.sol`; `BitcoinManager` rejects any
/// enabler output whose amount differs.
pub fn enabler_value() -> u64 {
    2 * dust_value()
}

/// Speed-up output amount in satoshis.
///
/// Must stay at 540 sats to match `Constants.SPEED_UP_AMOUNT` in
/// `bitvmx-union-bridge-contracts/src/libraries/Constants.sol`: `BitcoinManager` rejects speed-up
/// outputs below it, and `OperatorTakeManager` computes the user amount as
/// `denomination - 2 * (P2TR_FEE + SPEED_UP_AMOUNT)`, which must equal the amount built here.
pub const SPEEDUP_VALUE: u64 = 540;
// Checked at build time against the literal on purpose, so a change fails to compile.
const _: () = assert!(SPEEDUP_VALUE == 540);
pub const P2TR_FEE: u64 = 335; // This should match the value P2TR_FEE in Union Smart contracts
pub const USER_TAKE_FEE: u64 = 335; // This should match the value USER_TAKE_FEE in Union Smart contracts
pub const OP_DISABLER_FEE: u64 = 240;

// UTXOs
pub const OPERATOR_TAKE_ENABLER: &str = "OPERATOR_TAKE_ENABLER";
pub const OPERATOR_WON_ENABLER: &str = "OPERATOR_WON_ENABLER";
pub const ADVANCE_FUNDS_INPUT: &str = "ADVANCE_FUNDS_INPUT";
pub const LAST_OPERATOR_TAKE_UTXO: &str = "LAST_OPERATOR_TAKE_UTXO";
pub const OP_DISABLER_DIRECTORY_UTXO: &str = "OP_DISABLER_DIRECTORY_UTXO";
pub const WT_DISABLER_DIRECTORY_UTXO: &str = "WT_DISABLER_DIRECTORY_UTXO";

// Roles
pub const OPERATOR: &str = "OP";
pub const WATCHTOWER: &str = "WT";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberData {
    pub role: ParticipantRole,
    pub take_key: PublicKey,
    pub dispute_key: PublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Committee {
    pub members: Vec<MemberData>,
    pub take_aggregated_key: PublicKey,
    pub dispute_aggregated_key: PublicKey,
    pub packet_size: u32,
    pub stream_denomination: u64,
    pub settings: PacketSettings,
}

impl Committee {
    pub fn name() -> String {
        COMMITTEE.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeCoreData {
    pub committee_id: Uuid,
    pub member_index: usize,
    pub funding_utxo: PartialUtxo,
}

impl DisputeCoreData {
    pub fn name() -> String {
        DISPUTE_CORE_DATA.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitData {
    pub committee_id: Uuid,
    pub member_index: usize,
    pub watchtower_utxo: PartialUtxo,
}

impl InitData {
    pub fn name() -> String {
        INIT_DATA.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PegInRequest {
    pub txid: Txid,
    pub amount: u64,
    pub accept_pegin_sighash: Vec<u8>,
    pub take_aggregated_key: PublicKey,
    pub operator_indexes: Vec<usize>,
    pub slot_index: usize,
    pub committee_id: uuid::Uuid,
    pub rootstock_address: String,
    pub reimbursement_pubkey: PublicKey,
}

impl PegInRequest {
    pub fn name() -> String {
        PEGIN_REQUEST.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectPeginData {
    pub txid: Txid,
    pub committee_id: Uuid,
    pub member_index: usize,
}

impl RejectPeginData {
    pub fn name() -> String {
        REJECT_PEGIN_DATA.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PegInAccepted {
    pub committee_id: Uuid,
    pub accept_pegin_txid: Txid,
    pub accept_pegin_sighash: Vec<u8>,
    pub accept_pegin_nonce: PubNonce,
    pub accept_pegin_signature: MaybeScalar,
    pub operator_take_sighash: Option<Vec<u8>>,
    pub operator_won_sighash: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PegOutRequest {
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub amount: u64,
    pub pegout_id: Vec<u8>,
    pub user_pubkey: PublicKey,
    pub pegout_sighash: Vec<u8>,
    pub take_aggregated_key: PublicKey,
}

impl PegOutRequest {
    pub fn name() -> String {
        PEGOUT_REQUEST.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PegOutAccepted {
    pub committee_id: Uuid,
    pub user_take_txid: Txid,
    pub user_take_sighash: Vec<u8>,
    pub user_take_nonce: PubNonce,
    pub user_take_signature: MaybeScalar,
}

impl PegOutAccepted {
    pub fn name() -> String {
        PEGOUT_ACCEPTED.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvanceFundsRequest {
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub pegout_id: Vec<u8>,
    pub fee: u64,
    pub user_pubkey: PublicKey,
    pub my_take_pubkey: PublicKey,
}

impl AdvanceFundsRequest {
    pub fn name() -> String {
        ADVANCE_FUNDS_REQUEST.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FundsAdvanced {
    pub txid: Txid,
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub pegout_id: Vec<u8>,
}

impl FundsAdvanced {
    pub fn name() -> String {
        FUNDS_ADVANCED.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FundsAdvanceSPV {
    pub txid: Txid,
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub pegout_id: Vec<u8>,
    pub spv_proof: Option<BtcTxSPVProof>,
}

impl FundsAdvanceSPV {
    pub fn name() -> String {
        FUNDS_ADVANCE_SPV.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvanceFundsRegistered {
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub txid: Txid,
    pub pegout_id: Vec<u8>,
    pub operator_pubkey: PublicKey,
}

impl AdvanceFundsRegistered {
    pub fn name(slot_id: usize) -> String {
        indexed_name("ADVANCED_FUNDS", slot_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UnionTxType {
    CancelUserTake,
    ReimbursementKickoff,
    OperatorTake,
    WtStartEnabler,
    OpInitialDeposit,
    WtInitChallenge,
    OpCosign,
    WtClaimSuccess,
    OpClaimSuccess,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnionSPVNotification {
    pub txid: Txid,
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub spv_proof: Option<BtcTxSPVProof>,
    pub tx_type: UnionTxType,
}

impl UnionSPVNotification {
    pub fn name() -> String {
        UNION_SPV_NOTIFICATION.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DisputeTxType {
    Challenge,
    InputNotRevealed,
    InputRevealed,
    OperatorWon,
    StopOperatorWon,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeTxNotification {
    pub txid: Txid,
    pub kickoff_txid: Txid,
    pub accept_pegin_txid: Option<Txid>,
    pub committee_id: Uuid,
    pub slot_index: usize,
    pub spv_proof: Option<BtcTxSPVProof>,
    pub tx_type: DisputeTxType,
}

impl DisputeTxNotification {
    pub fn name() -> String {
        DISPUTE_TX_NOTIFICATION.to_string()
    }
}

/// Protocol membership commitment sent to L2 when FullPenalization setup completes.
/// The root and proof siblings are 0x-prefixed, 32-byte EVM hex strings. Txid map
/// keys use Bitcoin display hex (the normal `Txid` serialization, without 0x).
/// Proofs contain siblings from leaf to root, with no direction bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleTree {
    pub committee_id: Uuid,
    pub merkle_root: String,
    pub proofs: BTreeMap<Txid, Vec<String>>,
}

impl MerkleTree {
    pub fn name() -> String {
        MERKLE_TREE.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullPenalizationData {
    pub committee_id: Uuid,
}

impl FullPenalizationData {
    pub fn name() -> String {
        FULL_PENALIZATION_DATA.to_string()
    }
}

#[cfg(test)]
mod dispute_notification_tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn dispute_notification_round_trips_with_both_correlations() {
        let notification = DisputeTxNotification {
            txid: Txid::from_str(
                "0101010101010101010101010101010101010101010101010101010101010101",
            )
            .unwrap(),
            kickoff_txid: Txid::from_str(
                "0202020202020202020202020202020202020202020202020202020202020202",
            )
            .unwrap(),
            accept_pegin_txid: Some(
                Txid::from_str("0303030303030303030303030303030303030303030303030303030303030303")
                    .unwrap(),
            ),
            committee_id: Uuid::new_v4(),
            slot_index: 4,
            spv_proof: None,
            tx_type: DisputeTxType::InputRevealed,
        };

        let encoded = serde_json::to_string(&notification).unwrap();
        let decoded: DisputeTxNotification = serde_json::from_str(&encoded).unwrap();

        assert_eq!(decoded.txid, notification.txid);
        assert_eq!(decoded.kickoff_txid, notification.kickoff_txid);
        assert_eq!(decoded.accept_pegin_txid, notification.accept_pegin_txid);
        assert_eq!(decoded.tx_type, DisputeTxType::InputRevealed);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSettings {
    pub pegin_confirmations: u32,
    pub pegout_confirmations: u32,
    pub reject_pegin_confirmations: u32,
    pub short_timelock: u16,
    pub long_timelock: u16,
    /// Blocks between a claim gate START and its SUCCESS, for the claim gates of `CLAIM_INIT_TX`
    /// and for the claim gate of `REVEAL_INPUT_TX`. 18 blocks in mainnet.
    pub claim_gate_timelock: u16,
    /// Blocks after `REVEAL_INPUT_TX` before the operator can spend a CHALLENGE SETTLED output
    /// with `CHALLENGE_NO_SETTLED_TX` or start the reveal claim gate. A watchtower that challenges
    /// has to confirm `WT_INIT_CHALLENGE_TX` and `CHALLENGE_SETTLED_TX` within it. About 30 blocks
    /// in mainnet.
    pub challenge_not_settled_timelock: u16,
    pub input_not_revealed_timelock: u16,
    /// Blocks after `WT_INIT_CHALLENGE_TX` before `OP_NO_COSIGN_TX` is valid. The operator
    /// dispatches `OP_COSIGN_TX` once `WT_INIT_CHALLENGE_TX` has `pegin_confirmations`, so it has
    /// `op_no_cosign_timelock - pegin_confirmations` blocks to confirm. The contracts require at
    /// least 6 blocks of margin. This is a deployment setting: raise it where fee pressure is
    /// expected. See "Timing assumptions" in `docs/union-protocols.md`.
    pub op_no_cosign_timelock: u16,
    /// Blocks after `OP_COSIGN_TX` before `WT_NO_CHALLENGE_TX` is valid. `START_CH` has to confirm
    /// in the remaining `wt_no_challenge_timelock - pegin_confirmations` blocks; see "Timing
    /// assumptions" in `docs/union-protocols.md`.
    pub wt_no_challenge_timelock: u16,
    pub request_pegin_timelock: u16,
}

impl Default for PacketSettings {
    fn default() -> Self {
        Self {
            pegin_confirmations: 6,
            pegout_confirmations: 6,
            reject_pegin_confirmations: 1,
            short_timelock: 6,
            long_timelock: 12,
            claim_gate_timelock: 18,
            challenge_not_settled_timelock: 30,
            input_not_revealed_timelock: 14,
            op_no_cosign_timelock: 12,
            wt_no_challenge_timelock: 12,
            request_pegin_timelock: 12,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimInitOutputs {
    pub wt_stopper: OutputType,
    pub op_stopper: OutputType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimInitUtxos {
    pub wt_stopper: PartialUtxo,
    pub op_stopper: PartialUtxo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PenalizedMember {
    pub member_index: usize,
    pub role: ParticipantRole,
    pub challenger_index: usize,
}

impl PenalizedMember {
    pub fn storage_name(&self) -> String {
        PenalizedMember::name(self.member_index, &self.role)
    }

    pub fn name(index: usize, role: &ParticipantRole) -> String {
        match role {
            ParticipantRole::Verifier => indexed_name(WATCHTOWER_PENALIZED, index),
            ParticipantRole::Prover => indexed_name(OPERATOR_PENALIZED, index),
        }
    }
}

#[cfg(test)]
mod dust_value_tests {
    use super::*;

    // Compared against the literal on purpose: the Union Bridge contracts require exactly 540 sats
    // (`Constants.DUST_AMOUNT`, and `ENABLER_AMOUNT = 2 * DUST_AMOUNT` checked by `BitcoinManager`).
    // Comparing against the protocol builder would keep passing if its dust limit changed, while the
    // contracts would start rejecting the transactions built with the new value.
    #[test]
    fn dust_value_matches_contract_dust_amount() {
        assert_eq!(dust_value(), 540);
    }

    // Same reasoning: `Constants.ENABLER_AMOUNT` is 1080 sats and is checked exactly by `BitcoinManager`.
    #[test]
    fn enabler_value_matches_contract_enabler_amount() {
        assert_eq!(enabler_value(), 1080);
    }
}
