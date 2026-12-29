use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::types::ResultDisposition;
use core::convert::Into;
use std::{collections::HashMap, vec};

use bitcoin::{PublicKey, ScriptBuf, Transaction, Txid};
use bitcoin_coordinator::{MonitorTarget, TransactionStatus};
use key_manager::winternitz::WinternitzType;
use protocol_builder::{
    graph::graph::GraphOptions,
    scripts::{ProtocolScript, SignMode},
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::SpeedupData,
        OutputType, Utxo,
    },
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    program::{
        participant::{ParticipantKeys, ParticipantRole},
        protocols::{
            claim::{ClaimGate, CLAIM_GATE_STOP},
            protocol_handler::{ProtocolContext, ProtocolHandler},
            union::{
                common::{
                    add_speedups, clear_reveal_in_progress_for_slot, collect_input_signatures,
                    create_transaction_reference, double_indexed_name, extract_double_index,
                    extract_triple_index, first_unspent_reveal_stopper, get_dispute_core_pid,
                    get_initial_deposit_output_type, get_op_disabler_directory_output_value,
                    indexed_name, lazy_disabler_height, load_kickoff_height,
                    reveal_claim_start_height, save_penalized_member, save_reveal_stopper_consumed,
                    send_dispute_tx_notification, triple_indexed_name, InputSigningInfo,
                    WinternitzData, REVEAL_CLAIM_START_VOUT,
                },
                dispute_core::{
                    CHALLENGE_KEY, OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF,
                    WT_INIT_CHALLENGE_TX_COSIGN_DISABLER_LEAF, WT_START_ENABLER_TX_DISABLER_LEAF,
                },
                dispute_core_claim_gate::CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                dispute_transaction_tree::{
                    validate_member_count, DisputeTransactionTree, DISPUTE_TX_MERKLE_TREE,
                },
                types::{
                    dust_value, ClaimInitUtxos, Committee, DisputeTxType, FullPenalizationData,
                    MerkleTree, PacketSettings, PenalizedMember, CHALLENGE_NO_SETTLED_TX,
                    CHALLENGE_SETTLED_ENABLER_UTXO, CHALLENGE_SETTLED_TX, CLAIM_INIT_TX,
                    CLAIM_INIT_UTXOS, DISPUTE_AGGREGATED_KEY, INPUT_NOT_REVEALED_ENABLER,
                    INPUT_NOT_REVEALED_TX, OPERATOR_TAKE_ENABLER, OP_CLAIM_GATE_SUCCESS,
                    OP_CLAIM_STOPPED_PENALIZATION_TX, OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO,
                    OP_COSIGN_UTXOS, OP_DISABLER_DIRECTORY_TX, OP_DISABLER_DIRECTORY_UTXO,
                    OP_DISABLER_TX, OP_INITIAL_DEPOSIT_AMOUNT, OP_INITIAL_DEPOSIT_OUT_SCRIPT,
                    OP_INITIAL_DEPOSIT_TX, OP_INITIAL_DEPOSIT_TXID, OP_LAZY_DISABLER_TX,
                    OP_WON_CHALLENGE_ENABLER_UTXO, OP_WON_CHALLENGE_TX, REIMBURSEMENT_KICKOFF_TX,
                    REVEAL_CHALLENGE_SETTLED_UTXO, REVEAL_CLAIM_GATE, REVEAL_CLAIM_START_UTXO,
                    REVEAL_CLAIM_STOP_UTXO, REVEAL_INPUT_TX, REVEAL_OP_STOPPER_UTXO, SPEEDUP_VALUE,
                    STOP_OP_WON_TX, TAKE_AGGREGATED_KEY, WT_CLAIM_GATE, WT_CLAIM_GATE_SUCCESS,
                    WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO, WT_COSIGN_DISABLER_TX,
                    WT_DISABLER_DIRECTORY_TX, WT_DISABLER_DIRECTORY_UTXO, WT_DISABLER_TX,
                    WT_INIT_CHALLENGE_TX, WT_INIT_CHALLENGE_UTXOS, WT_START_ENABLER_TX,
                    WT_STOPPER_CONSUMER_TX,
                },
            },
        },
        variables::{PartialUtxo, VariableTypes},
    },
    types::{OutgoingBitVMXApiMessages, ProgramContext, PROGRAM_TYPE_DISPUTE_CORE},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct FullPenalizationProtocol {
    ctx: ProtocolContext,
}

type ClaimInitUtxosByWatchtower = Vec<Vec<Option<ClaimInitUtxos>>>;

impl ProtocolHandler for FullPenalizationProtocol {
    fn context(&self) -> &ProtocolContext {
        &self.ctx
    }

    fn context_mut(&mut self) -> &mut ProtocolContext {
        &mut self.ctx
    }

    fn get_pregenerated_aggregated_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Vec<(String, PublicKey)>, BitVMXError> {
        let data = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;

        Ok(vec![
            (
                DISPUTE_AGGREGATED_KEY.to_string(),
                committee.dispute_aggregated_key,
            ),
            (
                TAKE_AGGREGATED_KEY.to_string(),
                committee.take_aggregated_key,
            ),
        ])
    }

    fn build<BC: BitcoinCoordinatorApi>(
        &self,
        _keys: Vec<ParticipantKeys>,
        _computed_aggregated: HashMap<String, PublicKey>,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        info!(
            "Building FullPenalizationProtocol for program {}",
            self.ctx.id
        );

        let data: FullPenalizationData = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;
        let dispute_tree =
            self.build_dispute_transaction_tree(context, &committee, data.committee_id)?;
        self.set_requested_confirmations(context, committee.settings.pegin_confirmations)?;

        let mut protocol = self.load_or_create_protocol();
        let claim_init_utxos =
            self.load_claim_init_utxos(context, &committee, data.committee_id)?;

        // CLAIM_INIT_TX is external to FullPenalization and is consumed by both the watchtower
        // disablers and WT_STOPPER_CONSUMER_TX transactions.
        self.create_claim_init_references(&mut protocol, &committee, &claim_init_utxos)?;

        // Create Operator disabler directory and disablers
        self.create_operator_disablers(&mut protocol, &committee, &data, context)?;

        self.create_watchtower_disablers(
            &mut protocol,
            &committee,
            &data,
            context,
            &claim_init_utxos,
        )?;

        self.create_wt_stopper_consumer_txs(
            &mut protocol,
            &committee,
            &data,
            context,
            &claim_init_utxos,
        )?;

        self.create_challenge_settlement_txs(&mut protocol, &committee, &data, context)?;

        self.create_op_claim_stopped_penalization_txs(
            &mut protocol,
            &committee,
            &data,
            context,
            &claim_init_utxos,
        )?;

        protocol.build(&context.key_manager, &self.ctx.protocol_name)?;
        info!("\n{}", protocol.visualize(GraphOptions::EdgeArrows)?);
        self.save_protocol(protocol)?;
        self.save_dispute_transaction_tree(context, &dispute_tree, data.committee_id)?;
        info!(root = %format_args!("0x{}", hex::encode(dispute_tree.root())), leaves = dispute_tree.txids().len(),
            "Stored dispute transaction Merkle tree");
        Ok(())
    }

    fn get_transaction_by_name<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        if name.starts_with(OP_LAZY_DISABLER_TX) {
            Ok(self.op_lazy_disabler_tx(name, context)?)
        } else if name.starts_with(WT_STOPPER_CONSUMER_TX)
            || name.starts_with(OP_CLAIM_STOPPED_PENALIZATION_TX)
        {
            // Both have the same inputs: the watchtower's own P2WPKH enabler and the WT stopper
            Ok(self.wt_stopper_consumer_tx(name, context)?)
        } else if name.starts_with(OP_DISABLER_TX) {
            Ok(self.op_disabler_tx(name, context)?)
        } else if name.starts_with(WT_DISABLER_TX) {
            Ok(self.wt_disabler_tx(name, context)?)
        } else if name.starts_with(OP_DISABLER_DIRECTORY_TX) {
            Ok(self.disabler_directory_tx(name, context, ParticipantRole::Prover)?)
        } else if name.starts_with(WT_DISABLER_DIRECTORY_TX) {
            Ok(self.disabler_directory_tx(name, context, ParticipantRole::Verifier)?)
        } else if name.starts_with(WT_COSIGN_DISABLER_TX) {
            Ok(self.wt_cosign_disabler_tx(name, context)?)
        } else if name.starts_with(STOP_OP_WON_TX) {
            Ok(self.stop_operator_won_tx(name)?)
        } else if name.starts_with(CHALLENGE_SETTLED_TX) {
            Ok(self.challenge_settled_tx(name, context)?)
        } else if name.starts_with(OP_WON_CHALLENGE_TX) {
            Ok(self.op_won_challenge_tx(name, context)?)
        } else {
            Err(BitVMXError::InvalidTransactionName(name.to_string()))
        }
    }

    fn notify_news<BC: BitcoinCoordinatorApi>(
        &self,
        tx_id: Txid,
        _vout: Option<u32>,
        tx_status: TransactionStatus,
        _context: String,
        program_context: &ProgramContext<BC>,
    ) -> Result<ResultDisposition, BitVMXError> {
        let tx_name = self.get_transaction_name_by_id(tx_id)?;
        info!(
            "FullPenalizationProtocol received news of transaction: {}, txid: {} with {} confirmations",
            tx_name, tx_id, tx_status.confirmations()
        );

        if tx_name.starts_with(OP_DISABLER_DIRECTORY_TX) {
            self.handle_op_disabler_directory_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(WT_DISABLER_DIRECTORY_TX) {
            self.handle_wt_disabler_directory_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(WT_STOPPER_CONSUMER_TX)
            || tx_name.starts_with(OP_CLAIM_STOPPED_PENALIZATION_TX)
        {
            // Both consumed the WT stopper, so the watchtower can start its claim
            self.handle_wt_stopper_consumer_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(CHALLENGE_SETTLED_TX) {
            self.handle_challenge_settled_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(OP_WON_CHALLENGE_TX) {
            self.handle_op_won_challenge_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(STOP_OP_WON_TX) {
            let (_, op_index, slot_index) = extract_triple_index(&tx_name)?;
            let data = self.full_penalization_data(program_context)?;
            let committee = self.committee(program_context, data.committee_id)?;

            let dispute_protocol_id =
                get_dispute_core_pid(data.committee_id, &committee.members[op_index].take_key);
            let dispute_protocol =
                self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, dispute_protocol_id)?;
            let kickoff_txid = dispute_protocol
                .get_transaction_id_by_name(&indexed_name(REIMBURSEMENT_KICKOFF_TX, slot_index))?;

            send_dispute_tx_notification(
                program_context,
                self.ctx.id,
                self.ctx.my_idx,
                tx_id,
                kickoff_txid,
                data.committee_id,
                slot_index,
                DisputeTxType::StopOperatorWon,
            )?;

            // The stop settles this slot's reveal, so its marker is stale. A marker of another
            // slot belongs to a reveal that is still being handled.
            clear_reveal_in_progress_for_slot(program_context, &dispute_protocol_id, slot_index)?;
        }

        Ok(ResultDisposition::Success)
    }

    fn setup_complete<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // This is called after the protocol is built and ready to be used
        info!(
            "FullPenalizationProtocol setup complete for program {}",
            self.ctx.id
        );

        let payload = context
            .globals
            .get_var_or_err(&self.ctx.id, &MerkleTree::name())?;
        let message = OutgoingBitVMXApiMessages::Variable(self.ctx.id, MerkleTree::name(), payload);
        context.broker_channel.send_service(
            &context.components_config.l2,
            serde_json::to_string(&message)?,
        )?;
        Ok(())
    }
}

/// Committee leaf of an OP STOPPER output of REVEAL_INPUT_TX.
const REVEAL_OP_STOPPER_COMMITTEE_LEAF: usize = 0;

impl FullPenalizationProtocol {
    pub fn new(ctx: ProtocolContext) -> Self {
        Self { ctx }
    }

    fn save_dispute_transaction_tree<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tree: &DisputeTransactionTree,
        committee_id: Uuid,
    ) -> Result<(), BitVMXError> {
        context.globals.set_var(
            &self.ctx.id,
            DISPUTE_TX_MERKLE_TREE,
            VariableTypes::String(serde_json::to_string(tree)?),
        )?;
        // Generate every proof from the nodes retained by the initial tree build, then
        // persist the wire payload for setup completion and later GetVar requests.
        context.globals.set_var(
            &self.ctx.id,
            &MerkleTree::name(),
            VariableTypes::String(serde_json::to_string(&tree.to_message(committee_id))?),
        )?;
        Ok(())
    }

    /// Read the persisted commitment and ordered txids, including OpenZeppelin-compatible
    /// inclusion proof generation.
    pub fn dispute_transaction_tree<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<DisputeTransactionTree, BitVMXError> {
        let value = context
            .globals
            .get_var_or_err(&self.ctx.id, DISPUTE_TX_MERKLE_TREE)?
            .string()?;
        Ok(serde_json::from_str(&value)?)
    }

    fn build_dispute_transaction_tree<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee: &Committee,
        committee_id: Uuid,
    ) -> Result<DisputeTransactionTree, BitVMXError> {
        validate_member_count(committee.members.len())?;
        let mut txids = Vec::new();
        for (wt_index, member) in committee.members.iter().enumerate() {
            let pid = get_dispute_core_pid(committee_id, &member.take_key);
            // DisputeCore already persists both final txids in these UTXO arrays after
            // building its graph. Read those records rather than reconstructing transactions.
            let load = |key| -> Result<Vec<Option<PartialUtxo>>, BitVMXError> {
                let value = context.globals.get_var_or_err(&pid, key)?.string()?;
                Ok(serde_json::from_str(&value)?)
            };
            let wt_utxos = load(WT_INIT_CHALLENGE_UTXOS)?;
            let op_utxos = load(OP_COSIGN_UTXOS)?;
            if wt_utxos.len() != committee.members.len()
                || op_utxos.len() != committee.members.len()
            {
                return Err(BitVMXError::InvalidParameter(format!(
                    "DisputeCore {pid} transaction arrays must have one entry per committee member"
                )));
            }
            for (op_index, operator) in committee.members.iter().enumerate() {
                if wt_index == op_index || operator.role != ParticipantRole::Prover {
                    continue;
                }
                let missing = || {
                    BitVMXError::InvalidParameter(format!(
                        "Missing dispute transaction txids for WT {wt_index}, OP {op_index} in {pid}"
                    ))
                };
                txids.push(wt_utxos[op_index].as_ref().ok_or_else(missing)?.0);
                txids.push(op_utxos[op_index].as_ref().ok_or_else(missing)?.0);
                // Per WT/OP pair: WS, OS, WW, OW. Success txids are already persisted
                // by DisputeCore as the output-0 UTXOs consumed by the disablers.
                for key in [
                    WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO,
                    OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO,
                ] {
                    let utxo = context
                        .globals
                        .get_var_or_err(&pid, &double_indexed_name(key, wt_index, op_index))?
                        .utxo()?;
                    txids.push(utxo.0);
                }
            }
        }
        DisputeTransactionTree::new(txids)
    }

    fn full_penalization_data<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<FullPenalizationData, BitVMXError> {
        let request = context
            .globals
            .get_var(&self.ctx.id, &FullPenalizationData::name())?
            .unwrap()
            .string()?;

        let data: FullPenalizationData = serde_json::from_str(&request)?;
        Ok(data)
    }

    fn committee<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
    ) -> Result<Committee, BitVMXError> {
        let committee = context
            .globals
            .get_var(&committee_id, &Committee::name())?
            .unwrap()
            .string()?;

        let committee: Committee = serde_json::from_str(&committee)?;
        Ok(committee)
    }

    fn op_initial_deposit_txid<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
    ) -> Result<Txid, BitVMXError> {
        let txid = context
            .globals
            .get_var(&dispute_core_pid, OP_INITIAL_DEPOSIT_TXID)?
            .unwrap()
            .string()?
            .parse::<Txid>()
            .map_err(|e| {
                BitVMXError::InvalidVariableType(format!("Failed to parse txid from string: {}", e))
            })?;
        Ok(txid)
    }

    fn op_initial_deposit_amount<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
    ) -> Result<u64, BitVMXError> {
        let amount = context
            .globals
            .get_var(&dispute_core_pid, OP_INITIAL_DEPOSIT_AMOUNT)?
            .unwrap()
            .amount()?;
        Ok(amount)
    }

    fn op_initial_deposit_out_scripts<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
        slot_index: usize,
    ) -> Result<Vec<ProtocolScript>, BitVMXError> {
        let data = context
            .globals
            .get_var(
                &dispute_core_pid,
                &indexed_name(OP_INITIAL_DEPOSIT_OUT_SCRIPT, slot_index),
            )?
            .unwrap()
            .string()?;

        let scripts: Vec<ProtocolScript> = serde_json::from_str(&data)?;
        Ok(scripts)
    }

    fn wt_init_challenge_utxos<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
    ) -> Result<Vec<Option<PartialUtxo>>, BitVMXError> {
        let data = context
            .globals
            .get_var(&dispute_core_pid, &WT_INIT_CHALLENGE_UTXOS)?
            .unwrap()
            .string()?;

        let utxos: Vec<Option<PartialUtxo>> = serde_json::from_str(&data)?;
        Ok(utxos)
    }

    fn claim_init_utxos<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
    ) -> Result<Vec<Option<ClaimInitUtxos>>, BitVMXError> {
        let data = context
            .globals
            .get_var(&dispute_core_pid, &CLAIM_INIT_UTXOS)?
            .unwrap()
            .string()?;

        let utxos: Vec<Option<ClaimInitUtxos>> = serde_json::from_str(&data)?;
        Ok(utxos)
    }

    fn load_claim_init_utxos<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee: &Committee,
        committee_id: Uuid,
    ) -> Result<ClaimInitUtxosByWatchtower, BitVMXError> {
        committee
            .members
            .iter()
            .map(|member| {
                self.claim_init_utxos(
                    context,
                    get_dispute_core_pid(committee_id, &member.take_key),
                )
            })
            .collect()
    }

    fn input_not_revealed_enabler<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
        slot_index: usize,
        wt_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(
                &dispute_core_pid,
                &double_indexed_name(INPUT_NOT_REVEALED_ENABLER, slot_index, wt_index),
            )?
            .unwrap()
            .utxo()?)
    }

    fn create_claim_init_references(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        committee: &Committee,
        claim_init_utxos: &ClaimInitUtxosByWatchtower,
    ) -> Result<(), BitVMXError> {
        for wt_index in 0..committee.members.len() {
            for op_index in 0..committee.members.len() {
                if wt_index == op_index
                    || committee.members[op_index].role != ParticipantRole::Prover
                {
                    continue;
                }

                let stoppers = claim_init_utxos[wt_index][op_index].clone().unwrap();
                create_transaction_reference(
                    protocol,
                    &double_indexed_name(CLAIM_INIT_TX, wt_index, op_index),
                    &mut vec![stoppers.wt_stopper, stoppers.op_stopper],
                )?;
            }
        }

        Ok(())
    }

    fn create_wt_stopper_consumer_txs<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        committee: &Committee,
        data: &FullPenalizationData,
        context: &ProgramContext<BC>,
        claim_init_utxos: &ClaimInitUtxosByWatchtower,
    ) -> Result<(), BitVMXError> {
        for op_index in 0..committee.members.len() {
            if committee.members[op_index].role != ParticipantRole::Prover {
                continue;
            }

            let op_dispute_core_pid =
                get_dispute_core_pid(data.committee_id, &committee.members[op_index].take_key);

            for slot_index in 0..committee.packet_size as usize {
                let mut enablers = vec![];
                for wt_index in 0..committee.members.len() {
                    enablers.push(self.input_not_revealed_enabler(
                        context,
                        op_dispute_core_pid,
                        slot_index,
                        wt_index,
                    )?);
                }

                let input_not_revealed_name =
                    double_indexed_name(INPUT_NOT_REVEALED_TX, op_index, slot_index);
                create_transaction_reference(protocol, &input_not_revealed_name, &mut enablers)?;

                for wt_index in 0..committee.members.len() {
                    if wt_index == op_index {
                        continue;
                    }

                    let wt_stopper = claim_init_utxos[wt_index][op_index]
                        .clone()
                        .unwrap()
                        .wt_stopper;
                    let claim_init_name = double_indexed_name(CLAIM_INIT_TX, wt_index, op_index);
                    let consumer_name =
                        triple_indexed_name(WT_STOPPER_CONSUMER_TX, wt_index, op_index, slot_index);

                    let spend_mode = if wt_index == self.ctx.my_idx {
                        SpendMode::Segwit
                    } else {
                        SpendMode::None
                    };

                    protocol.add_connection(
                        "from_input_not_revealed_enabler",
                        &input_not_revealed_name,
                        (enablers[wt_index].1 as usize).into(),
                        &consumer_name,
                        InputSpec::Auto(SighashType::ecdsa_all(), spend_mode),
                        None,
                        Some(enablers[wt_index].0),
                    )?;

                    protocol.add_connection(
                        "from_watchtower_stopper",
                        &claim_init_name,
                        (wt_stopper.1 as usize).into(),
                        &consumer_name,
                        InputSpec::Auto(
                            SighashType::taproot_all(),
                            SpendMode::Script {
                                leaf: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                            },
                        ),
                        None,
                        Some(wt_stopper.0),
                    )?;

                    protocol.add_transaction_output(
                        &consumer_name,
                        &OutputType::segwit_key(
                            SPEEDUP_VALUE,
                            &committee.members[wt_index].dispute_key,
                        )?,
                    )?;
                }
            }
        }

        Ok(())
    }

    /// Builds OP_CLAIM_STOPPED_PENALIZATION_TX_<wt>_<op>_<slot> for every watchtower that can
    /// stop the reveal claim of an operator, and for every slot. It follows
    /// REVEAL_CLAIM_GATE_<slot>_STOP_<wt>: like WT_STOPPER_CONSUMER_TX, it spends an output only
    /// the watchtower controls (vout 0 of STOP, next to its speedup) and the WT stopper of CLAIM_INIT_TX_<wt>_<op>,
    /// so the operator can no longer stop the watchtower's claim and every stopped reveal claim
    /// can end in the full penalization of the operator. Only the watchtower signs input 0. Its
    /// single output holds `SPEEDUP_VALUE` for the watchtower's dispute key.
    fn create_op_claim_stopped_penalization_txs<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        committee: &Committee,
        data: &FullPenalizationData,
        context: &ProgramContext<BC>,
        claim_init_utxos: &ClaimInitUtxosByWatchtower,
    ) -> Result<(), BitVMXError> {
        for op_index in 0..committee.members.len() {
            if committee.members[op_index].role != ParticipantRole::Prover {
                continue;
            }
            let op_dispute_core_pid =
                get_dispute_core_pid(data.committee_id, &committee.members[op_index].take_key);

            for slot_index in 0..committee.packet_size as usize {
                for wt_index in 0..committee.members.len() {
                    if wt_index == op_index {
                        continue;
                    }

                    let stop_output = self.dispute_core_utxo(
                        context,
                        op_dispute_core_pid,
                        &double_indexed_name(REVEAL_CLAIM_STOP_UTXO, slot_index, wt_index),
                    )?;
                    // Reference to REVEAL_CLAIM_GATE_<slot>_STOP_<wt> of the operator's core
                    let stop_name = format!(
                        "{}_{}",
                        triple_indexed_name(REVEAL_CLAIM_GATE, op_index, slot_index, wt_index),
                        CLAIM_GATE_STOP
                    );
                    create_transaction_reference(
                        protocol,
                        &stop_name,
                        &mut vec![stop_output.clone()],
                    )?;

                    let wt_stopper = claim_init_utxos[wt_index][op_index]
                        .clone()
                        .ok_or_else(|| {
                            BitVMXError::InvalidParameter(format!(
                                "Missing CLAIM_INIT_TX stoppers for WT {wt_index}, OP {op_index}"
                            ))
                        })?
                        .wt_stopper;
                    let claim_init_name = double_indexed_name(CLAIM_INIT_TX, wt_index, op_index);
                    let penalization_name = triple_indexed_name(
                        OP_CLAIM_STOPPED_PENALIZATION_TX,
                        wt_index,
                        op_index,
                        slot_index,
                    );

                    let spend_mode = if wt_index == self.ctx.my_idx {
                        SpendMode::Segwit
                    } else {
                        SpendMode::None
                    };

                    protocol.add_connection(
                        "from_reveal_claim_stop",
                        &stop_name,
                        (stop_output.1 as usize).into(),
                        &penalization_name,
                        InputSpec::Auto(SighashType::ecdsa_all(), spend_mode),
                        None,
                        Some(stop_output.0),
                    )?;

                    protocol.add_connection(
                        "from_watchtower_stopper",
                        &claim_init_name,
                        (wt_stopper.1 as usize).into(),
                        &penalization_name,
                        InputSpec::Auto(
                            SighashType::taproot_all(),
                            SpendMode::Script {
                                leaf: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                            },
                        ),
                        None,
                        Some(wt_stopper.0),
                    )?;

                    protocol.add_transaction_output(
                        &penalization_name,
                        &OutputType::segwit_key(
                            SPEEDUP_VALUE,
                            &committee.members[wt_index].dispute_key,
                        )?,
                    )?;
                }
            }
        }

        Ok(())
    }

    fn wt_stopper_consumer_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} tx", name);

        let (wt_index, _, _) = extract_triple_index(name)?;
        let mut protocol = self.load_protocol()?;
        let data = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::Edcsa { input_index: 0 },
                InputSigningInfo::ScriptSpend {
                    input_index: 1,
                    script_index: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                    winternitz_data: None,
                },
            ],
        )?;

        let tx = protocol.transaction_to_send(name, &args)?;
        let txid = tx.compute_txid();

        // Speedup data
        let speedup_utxo = Utxo::new(
            txid,
            0,
            SPEEDUP_VALUE,
            &committee.members[wt_index].dispute_key,
        );

        info!(id = self.ctx.my_idx, "Signed {}, txid: {}", name, txid);
        Ok((tx, Some(speedup_utxo.into())))
    }

    /// CHALLENGE_SETTLED_TX_<wt>_<op>_<slot> spent the CHALLENGE SETTLED output of the reveal, so
    /// the operator's CHALLENGE_NO_SETTLED_TX for that watchtower can never be valid. The operator
    /// cancels its scheduled dispatch; it now has to win the challenge.
    fn handle_challenge_settled_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        let (wt_index, op_index, slot_index) = extract_triple_index(tx_name)?;
        if self.ctx.my_idx != op_index {
            return Ok(());
        }

        let data = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;
        let dispute_core_pid =
            get_dispute_core_pid(data.committee_id, &committee.members[op_index].take_key);
        let no_settled_name = double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot_index, wt_index);
        let txid = self
            .load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, dispute_core_pid)?
            .get_transaction_id_by_name(&no_settled_name)?;

        info!(
            id = self.ctx.my_idx,
            "Watchtower {} settled its challenge of slot {}, cancelling {}",
            wt_index,
            slot_index,
            no_settled_name
        );
        context.bitcoin_coordinator.cancel(
            &[MonitorTarget::Transaction(txid)],
            &Context::ProgramId(dispute_core_pid).to_string()?,
        )?;
        Ok(())
    }

    /// OP_WON_CHALLENGE_TX_<wt>_<op>_<slot> consumed the OP STOPPER of the watchtower. Every
    /// member records it. The operator starts its reveal claim gate once no watchtower can stop
    /// it, targeted at the height where its `challenge_not_settled_timelock` is met.
    fn handle_op_won_challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        let (wt_index, op_index, slot_index) = extract_triple_index(tx_name)?;
        let data = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;
        let dispute_core_pid =
            get_dispute_core_pid(data.committee_id, &committee.members[op_index].take_key);

        save_reveal_stopper_consumed(context, dispute_core_pid, slot_index, wt_index)?;

        if self.ctx.my_idx != op_index {
            return Ok(());
        }
        if let Some(unspent) = first_unspent_reveal_stopper(
            context,
            dispute_core_pid,
            slot_index,
            committee.members.len(),
            op_index,
        )? {
            info!(
                id = self.ctx.my_idx,
                "OP STOPPER of watchtower {} is still unspent for slot {}, not starting the claim",
                unspent,
                slot_index
            );
            return Ok(());
        }

        let block_height = reveal_claim_start_height(
            context,
            dispute_core_pid,
            slot_index,
            committee.settings.challenge_not_settled_timelock,
        )?;
        let start_name = ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, slot_index));
        let protocol = self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, dispute_core_pid)?;
        let (tx, speedup) = protocol.get_transaction_by_name(&start_name, context)?;
        let txid = tx.compute_txid();

        context.bitcoin_coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(dispute_core_pid).to_string()?,
            block_height,
            self.requested_confirmations(context),
        )?;
        info!(
            id = self.ctx.my_idx,
            "Dispatched {} with txid: {}. Block height: {:?}", start_name, txid, block_height
        );
        Ok(())
    }

    fn handle_wt_stopper_consumer_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        let (wt_index, op_index, _) = extract_triple_index(tx_name)?;

        // Only the watchtower that owns this WT_STOPPER_CONSUMER_TX can start its WT claim gate.
        if self.ctx.my_idx != wt_index {
            return Ok(());
        }

        let data = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;
        let dispute_core_pid =
            get_dispute_core_pid(data.committee_id, &committee.members[wt_index].take_key);
        let claim_gate_name =
            ClaimGate::tx_start(&double_indexed_name(WT_CLAIM_GATE, wt_index, op_index));
        let protocol = self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, dispute_core_pid)?;
        let (tx, speedup) = protocol.get_transaction_by_name(&claim_gate_name, context)?;
        let txid = tx.compute_txid();

        context.bitcoin_coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(dispute_core_pid).to_string()?,
            None,
            self.requested_confirmations(context),
        )?;

        info!(
            id = self.ctx.my_idx,
            "Dispatched {} with txid: {}", claim_gate_name, txid
        );

        Ok(())
    }

    fn create_operator_disabler<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
        committee: &Committee,
        op_index: usize,
        wt_index: usize,
        initial_deposit_name: &str,
        disabler_directory_utxo: &PartialUtxo,
        take_enablers: &Vec<PartialUtxo>,
        initial_deposit_utxos: &Vec<PartialUtxo>,
        operator_won_enablers: &Vec<PartialUtxo>,
        settings: &PacketSettings,
    ) -> Result<(), BitVMXError> {
        let packet_size = committee.packet_size;
        let op_disabler_directory_name =
            double_indexed_name(OP_DISABLER_DIRECTORY_TX, wt_index, op_index);

        let wt_claim_success_name = double_indexed_name(WT_CLAIM_GATE_SUCCESS, wt_index, op_index);
        let wt_claim_success_utxo =
            self.wt_claim_success_utxo(context, committee, committee_id, wt_index, op_index)?;

        create_transaction_reference(
            protocol,
            &wt_claim_success_name,
            &mut vec![wt_claim_success_utxo.clone()],
        )?;

        // Input to disabler directory from initial deposit UTXO
        protocol.add_connection(
            "funds",
            &initial_deposit_name,
            (disabler_directory_utxo.1 as usize).into(),
            &op_disabler_directory_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::All {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(disabler_directory_utxo.0),
        )?;

        protocol.add_connection(
            "wt_success",
            &wt_claim_success_name,
            (wt_claim_success_utxo.1 as usize).into(),
            &op_disabler_directory_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::All {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(wt_claim_success_utxo.0),
        )?;

        for slot_index in 0..packet_size as usize {
            // Create operator disabler for each slot
            let op_disabler_name =
                triple_indexed_name(OP_DISABLER_TX, wt_index, op_index, slot_index);

            let initial_deposit_utxo = &initial_deposit_utxos[slot_index];

            // Connect initial deposit to OP_DISABLER
            debug!("{} to {}", initial_deposit_name, op_disabler_name);
            protocol.add_connection(
                "from_initial_deposit",
                &initial_deposit_name,
                (initial_deposit_utxo.1 as usize).into(),
                &op_disabler_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF,
                    },
                ),
                None,
                Some(initial_deposit_utxo.0),
            )?;

            // Connect disabler directory to OP_DISABLER
            debug!("{} to {}", op_disabler_directory_name, op_disabler_name);
            let disabler_directory_output_value =
                get_op_disabler_directory_output_value(committee.members.len());
            protocol.add_connection(
                "from_disabler_directory",
                &op_disabler_directory_name,
                OutputType::taproot(
                    disabler_directory_output_value,
                    &committee.dispute_aggregated_key,
                    &[],
                )?
                .into(),
                &op_disabler_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            // OP DISABLER output
            add_speedups(protocol, &op_disabler_name, committee)?;

            // Create Lazy Operator disablers
            // Operator take transaction data
            let op_lazy_disabler_name =
                triple_indexed_name(OP_LAZY_DISABLER_TX, wt_index, op_index, slot_index);
            let take_enabler = take_enablers[slot_index].clone();

            debug!(
                "take enabler index {} to {}",
                slot_index, op_lazy_disabler_name
            );
            // Connect REIMBURSEMENT KICKOFF to OP LAZY DISABLER
            protocol.add_connection(
                "reimbursement_kickoff_conn",
                &double_indexed_name(REIMBURSEMENT_KICKOFF_TX, op_index, slot_index),
                (take_enabler.1 as usize).into(),
                &op_lazy_disabler_name,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
                Some(settings.short_timelock),
                Some(take_enabler.0),
            )?;

            debug!(
                "{} to {}",
                op_disabler_directory_name, op_lazy_disabler_name
            );

            // Connect disabler directory to OP LAZY DISABLER
            protocol.add_connection(
                "from_disabler_directory",
                &op_disabler_directory_name,
                OutputSpec::Last,
                &op_lazy_disabler_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            // OP LAZY DISABLER output
            add_speedups(protocol, &op_lazy_disabler_name, committee)?;

            // Create STOP OPERATOR WON TX
            let reveal_name = &double_indexed_name(REVEAL_INPUT_TX, op_index, slot_index);
            let stop_op_won_name =
                triple_indexed_name(STOP_OP_WON_TX, wt_index, op_index, slot_index);

            // OP DISABLER DIRECTORY to STOP_OP_WON_TX
            protocol.add_connection(
                "from_dis_directory",
                &op_disabler_directory_name,
                OutputSpec::Last,
                &stop_op_won_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            // Connect REVEAL INPUT TX to STOP_OP_WON_TX
            protocol.add_connection(
                "from_reveal_input",
                &reveal_name,
                (operator_won_enablers[slot_index].1 as usize).into(),
                &stop_op_won_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                Some(operator_won_enablers[slot_index].0),
            )?;

            add_speedups(protocol, &stop_op_won_name, committee)?;
        }

        // OP DISABLER DIRECTORY output
        protocol.add_transaction_output(
            &op_disabler_directory_name,
            &OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[wt_index].dispute_key)?,
        )?;

        Ok(())
    }

    fn operator_take_enabler<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
        slot_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(
                &dispute_core_pid,
                &indexed_name(OPERATOR_TAKE_ENABLER, slot_index),
            )?
            .unwrap()
            .utxo()?)
    }

    /// UTXO that the dispute core `dispute_core_pid` stored under `name` when it was built.
    fn dispute_core_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
        name: &str,
    ) -> Result<PartialUtxo, BitVMXError> {
        context
            .globals
            .get_var_or_err(&dispute_core_pid, name)?
            .utxo()
    }

    /// Builds, for every watchtower, challenged operator and slot, the two transactions that
    /// settle a challenge against a reveal:
    ///
    /// - CHALLENGE_SETTLED_TX_<wt>_<op>_<slot> spends the CHALLENGE SETTLED output of the reveal
    ///   and the enabler output of WT_INIT_CHALLENGE_TX_<wt>_<op>, both by key path. It can only
    ///   exist once the watchtower has started the challenge, and it removes the operator's
    ///   CHALLENGE_NO_SETTLED_TX path. Its single output is a speedup for the watchtower.
    /// - OP_WON_CHALLENGE_TX_<wt>_<op>_<slot> spends the enabler output of
    ///   OP_CLAIM_GATE_<wt>_<op>_SUCCESS and the OP STOPPER of the watchtower in the reveal, so
    ///   an operator that won the challenge can no longer be stopped by that watchtower. Its
    ///   single output is a speedup for the operator.
    ///
    /// WT_INIT_CHALLENGE_TX and the claim gate exist once per watchtower/operator pair, so the
    /// transactions of every slot spend the same enabler output; only the ones of the revealed
    /// slot can be valid.
    fn create_challenge_settlement_txs<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        committee: &Committee,
        data: &FullPenalizationData,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        let key_path = || {
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::KeyOnly {
                    key_path_sign: SignMode::Aggregate,
                },
            )
        };

        for op_index in 0..committee.members.len() {
            if committee.members[op_index].role != ParticipantRole::Prover {
                continue;
            }
            let op_dispute_core_pid =
                get_dispute_core_pid(data.committee_id, &committee.members[op_index].take_key);

            for wt_index in 0..committee.members.len() {
                if wt_index == op_index {
                    continue;
                }
                let wt_dispute_core_pid =
                    get_dispute_core_pid(data.committee_id, &committee.members[wt_index].take_key);

                let init_challenge_name =
                    double_indexed_name(WT_INIT_CHALLENGE_TX, wt_index, op_index);
                let settled_enabler = self.dispute_core_utxo(
                    context,
                    wt_dispute_core_pid,
                    &double_indexed_name(CHALLENGE_SETTLED_ENABLER_UTXO, wt_index, op_index),
                )?;

                let op_claim_success_name =
                    double_indexed_name(OP_CLAIM_GATE_SUCCESS, wt_index, op_index);
                let won_challenge_enabler = self.dispute_core_utxo(
                    context,
                    wt_dispute_core_pid,
                    &double_indexed_name(OP_WON_CHALLENGE_ENABLER_UTXO, wt_index, op_index),
                )?;

                for slot_index in 0..committee.packet_size as usize {
                    let reveal_name = double_indexed_name(REVEAL_INPUT_TX, op_index, slot_index);
                    let challenge_settled = self.dispute_core_utxo(
                        context,
                        op_dispute_core_pid,
                        &double_indexed_name(REVEAL_CHALLENGE_SETTLED_UTXO, slot_index, wt_index),
                    )?;
                    let op_stopper = self.dispute_core_utxo(
                        context,
                        op_dispute_core_pid,
                        &double_indexed_name(REVEAL_OP_STOPPER_UTXO, slot_index, wt_index),
                    )?;

                    // CHALLENGE_SETTLED_TX
                    let settled_name =
                        triple_indexed_name(CHALLENGE_SETTLED_TX, wt_index, op_index, slot_index);
                    protocol.add_connection(
                        "from_reveal_challenge_settled",
                        &reveal_name,
                        (challenge_settled.1 as usize).into(),
                        &settled_name,
                        key_path(),
                        None,
                        Some(challenge_settled.0),
                    )?;
                    protocol.add_connection(
                        "from_wt_init_challenge",
                        &init_challenge_name,
                        (settled_enabler.1 as usize).into(),
                        &settled_name,
                        key_path(),
                        None,
                        Some(settled_enabler.0),
                    )?;
                    protocol.add_transaction_output(
                        &settled_name,
                        &OutputType::segwit_key(
                            SPEEDUP_VALUE,
                            &committee.members[wt_index].dispute_key,
                        )?,
                    )?;

                    // OP_WON_CHALLENGE_TX
                    let won_challenge_name =
                        triple_indexed_name(OP_WON_CHALLENGE_TX, wt_index, op_index, slot_index);
                    protocol.add_connection(
                        "from_op_claim_success",
                        &op_claim_success_name,
                        (won_challenge_enabler.1 as usize).into(),
                        &won_challenge_name,
                        key_path(),
                        None,
                        Some(won_challenge_enabler.0),
                    )?;
                    protocol.add_connection(
                        "from_reveal_op_stopper",
                        &reveal_name,
                        (op_stopper.1 as usize).into(),
                        &won_challenge_name,
                        InputSpec::Auto(
                            SighashType::taproot_all(),
                            SpendMode::Script {
                                leaf: REVEAL_OP_STOPPER_COMMITTEE_LEAF,
                            },
                        ),
                        None,
                        Some(op_stopper.0),
                    )?;
                    protocol.add_transaction_output(
                        &won_challenge_name,
                        &OutputType::segwit_key(
                            SPEEDUP_VALUE,
                            &committee.members[op_index].dispute_key,
                        )?,
                    )?;
                }
            }
        }

        Ok(())
    }

    /// Signed CHALLENGE_SETTLED_TX_<wt>_<op>_<slot>. Both inputs are committee key path spends.
    fn challenge_settled_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let (wt_index, _, _) = extract_triple_index(name)?;
        self.settlement_tx(
            name,
            context,
            wt_index,
            vec![
                InputSigningInfo::KeySpend { input_index: 0 },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )
    }

    /// Signed OP_WON_CHALLENGE_TX_<wt>_<op>_<slot>. Input 0 is a committee key path spend and
    /// input 1 spends the committee leaf of the OP STOPPER.
    fn op_won_challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let (_, op_index, _) = extract_triple_index(name)?;
        self.settlement_tx(
            name,
            context,
            op_index,
            vec![
                InputSigningInfo::KeySpend { input_index: 0 },
                InputSigningInfo::ScriptSpend {
                    input_index: 1,
                    script_index: REVEAL_OP_STOPPER_COMMITTEE_LEAF,
                    winternitz_data: None,
                },
            ],
        )
    }

    /// Collects the presigned inputs of a settlement transaction. Its only output is a speedup
    /// for the dispute key of `speedup_owner`, and speedup data is returned only to that member.
    fn settlement_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
        speedup_owner: usize,
        signing_infos: Vec<InputSigningInfo>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;
        let data = self.full_penalization_data(context)?;
        let committee = self.committee(context, data.committee_id)?;

        let args = collect_input_signatures(&mut protocol, name, &signing_infos)?;
        let tx = protocol.transaction_to_send(name, &args)?;
        let txid = tx.compute_txid();

        let speedup = (speedup_owner == self.ctx.my_idx).then(|| {
            Utxo::new(
                txid,
                0,
                SPEEDUP_VALUE,
                &committee.members[speedup_owner].dispute_key,
            )
            .into()
        });

        info!(id = self.ctx.my_idx, "Signed {}, txid: {}", name, txid);
        Ok((tx, speedup))
    }

    fn op_disabler_directory_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(&dispute_core_pid, &OP_DISABLER_DIRECTORY_UTXO)?
            .unwrap()
            .utxo()?)
    }

    fn wt_disabler_directory_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_core_pid: Uuid,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(&dispute_core_pid, &WT_DISABLER_DIRECTORY_UTXO)?
            .unwrap()
            .utxo()?)
    }

    pub(super) fn stop_operator_won_tx(
        &self,
        name: &str,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::KeySpend { input_index: 0 },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        let txid = tx.compute_txid();

        info!(id = self.ctx.my_idx, "Signed {}, txid: {}", name, txid);

        Ok((tx, None))
    }

    fn op_lazy_disabler_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        // NOTE: OP_LAZY_DISABLER_TX_<WT>_<OP>_<SLOT> it's tied to:
        // - Watchtower index
        // - Operator index
        // - Slot
        // Here watchtower index it's ignored and it dispatch the TX corresponding to
        // current member, due to it should sign the output script leaf in the reimbursement kickoff.
        info!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::ScriptSpend {
                    input_index: 0,
                    script_index: self.ctx.my_idx,
                    winternitz_data: Some(WinternitzData {
                        data: vec![1u8],
                        key_type: WinternitzType::HASH160,
                        key_name: CHALLENGE_KEY.to_string(),
                        key_manager: &context.key_manager,
                    }),
                },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        let txid = tx.compute_txid();

        info!(id = self.ctx.my_idx, "Signed {}, txid: {}", name, txid);

        Ok((tx, None))
    }

    fn op_disabler_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        _context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::ScriptSpend {
                    input_index: 0,
                    script_index: OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF,
                    winternitz_data: None,
                },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        let txid = tx.compute_txid();

        info!(id = self.ctx.my_idx, "Signed {}, txid: {}.", name, txid);

        Ok((tx, None))
    }

    fn wt_disabler_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        debug!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::ScriptSpend {
                    input_index: 0,
                    script_index: WT_START_ENABLER_TX_DISABLER_LEAF,
                    winternitz_data: None,
                },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        let txid = tx.compute_txid();

        let (_wt_index, op_index, _member_index) = extract_triple_index(name)?;
        let committee =
            self.committee(context, self.full_penalization_data(context)?.committee_id)?;

        // Only the challenged operator owns the speedup output.
        let operator_key = committee
            .members
            .get(op_index)
            .ok_or_else(|| {
                BitVMXError::InvalidParameter(format!("Operator index {op_index} out of range"))
            })?
            .dispute_key;
        let speedup_utxo = wt_disabler_speedup(&tx, self.ctx.my_idx, op_index, &operator_key)?;

        debug!(id = self.ctx.my_idx, "Signed {}, txid: {}.", name, txid);

        Ok((tx, speedup_utxo.map(Into::into)))
    }

    fn wt_cosign_disabler_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        debug!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::ScriptSpend {
                    input_index: 0,
                    script_index: WT_INIT_CHALLENGE_TX_COSIGN_DISABLER_LEAF,
                    winternitz_data: None,
                },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        let txid = tx.compute_txid();

        let committee =
            self.committee(context, self.full_penalization_data(context)?.committee_id)?;

        // Speedup data
        let speedup_utxo = Utxo::new(
            txid,
            self.ctx.my_idx as u32,
            SPEEDUP_VALUE,
            &committee.members[self.ctx.my_idx].dispute_key,
        );

        debug!(id = self.ctx.my_idx, "Signed {}, txid: {}.", name, txid);

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn disabler_directory_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
        role: ParticipantRole,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} tx", name);
        let (wt_index, op_index) = extract_double_index(name)?;

        let speedup = if role == ParticipantRole::Prover {
            // WT is responsible for speedup OP disabler directory.
            wt_index == self.ctx.my_idx
        } else {
            // OP is responsible for speedup WT disabler directory.
            op_index == self.ctx.my_idx
        };

        let mut protocol = self.load_protocol()?;
        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::KeySpend { input_index: 0 },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        let txid = tx.compute_txid();

        let committee =
            self.committee(context, self.full_penalization_data(context)?.committee_id)?;

        let speedup_data = if speedup {
            // Speedup data
            let speedup_utxo = Utxo::new(
                txid,
                tx.output.len() as u32 - 1,
                SPEEDUP_VALUE,
                &committee.members[self.ctx.my_idx].dispute_key,
            );
            Some(speedup_utxo.into())
        } else {
            None
        };

        info!(id = self.ctx.my_idx, "Signed {} with txid: {} ", name, txid);
        Ok((tx, speedup_data))
    }

    fn create_operator_disablers<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        committee: &Committee,
        data: &FullPenalizationData,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        let member_count = committee.members.len();
        let settings = &committee.settings;

        for operator_index in 0..member_count {
            if committee.members[operator_index].role != ParticipantRole::Prover {
                debug!("Skipping member {} as it is not a prover", operator_index);
                continue;
            }

            let (
                initial_deposit_name,
                disabler_directory_utxo,
                take_enablers,
                initial_deposit_utxos,
            ) = self.create_op_initial_deposit_tx(
                protocol,
                operator_index,
                data.committee_id,
                committee,
                context,
            )?;

            let dispute_protocol_pid = get_dispute_core_pid(
                data.committee_id,
                &committee.members[operator_index].take_key,
            );
            // CLAIM_START output of each reveal. STOP_OP_WON_TX spends its key path.
            let mut operator_won_enablers = vec![];

            for slot_index in 0..committee.packet_size as usize {
                let claim_start = self.dispute_core_utxo(
                    context,
                    dispute_protocol_pid,
                    &indexed_name(REVEAL_CLAIM_START_UTXO, slot_index),
                )?;
                if claim_start.1 as usize != REVEAL_CLAIM_START_VOUT {
                    return Err(BitVMXError::InvalidParameter(format!(
                        "CLAIM_START of operator {operator_index} slot {slot_index} is at vout {}, expected {REVEAL_CLAIM_START_VOUT}",
                        claim_start.1
                    )));
                }

                operator_won_enablers.push(claim_start.clone());

                // The reference also holds the OP STOPPER and CHALLENGE SETTLED outputs of every
                // watchtower, spent by OP_WON_CHALLENGE_TX and CHALLENGE_SETTLED_TX.
                let mut reveal_utxos = vec![claim_start];
                for watchtower_index in 0..member_count {
                    if watchtower_index == operator_index {
                        continue;
                    }
                    for key in [REVEAL_OP_STOPPER_UTXO, REVEAL_CHALLENGE_SETTLED_UTXO] {
                        reveal_utxos.push(self.dispute_core_utxo(
                            context,
                            dispute_protocol_pid,
                            &double_indexed_name(key, slot_index, watchtower_index),
                        )?);
                    }
                }

                let reveal_name = &double_indexed_name(REVEAL_INPUT_TX, operator_index, slot_index);
                create_transaction_reference(protocol, reveal_name, &mut reveal_utxos)?;
            }

            for watchtower_index in 0..member_count {
                if operator_index == watchtower_index {
                    continue;
                }

                debug!(
                    "Creating operator disabler for operator {} with watchtower {}",
                    operator_index, watchtower_index
                );

                self.create_operator_disabler(
                    protocol,
                    context,
                    data.committee_id,
                    &committee,
                    operator_index,
                    watchtower_index,
                    &initial_deposit_name,
                    &disabler_directory_utxo,
                    &take_enablers,
                    &initial_deposit_utxos,
                    &operator_won_enablers,
                    settings,
                )?;
            }
        }
        Ok(())
    }

    fn create_op_initial_deposit_tx<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        operator_index: usize,
        committee_id: Uuid,
        committee: &Committee,
        context: &ProgramContext<BC>,
    ) -> Result<(String, PartialUtxo, Vec<PartialUtxo>, Vec<PartialUtxo>), BitVMXError> {
        let dispute_core_pid =
            get_dispute_core_pid(committee_id, &committee.members[operator_index].take_key);

        let disabler_directory_utxo = self.op_disabler_directory_utxo(context, dispute_core_pid)?;

        let amount = self.op_initial_deposit_amount(context, dispute_core_pid)?;
        let op_initial_deposit_txid = self.op_initial_deposit_txid(context, dispute_core_pid)?;

        let mut take_enablers: Vec<PartialUtxo> = vec![];
        let mut initial_deposit_utxos: Vec<PartialUtxo> = vec![];

        for slot_index in 0..committee.packet_size as usize {
            // Load reimbursement take enablers for the operator and create TX reference just once.
            let take_enabler = self.operator_take_enabler(context, dispute_core_pid, slot_index)?;
            take_enablers.push(take_enabler.clone());

            create_transaction_reference(
                protocol,
                &double_indexed_name(REIMBURSEMENT_KICKOFF_TX, operator_index, slot_index),
                &mut vec![take_enabler],
            )?;

            let scripts =
                self.op_initial_deposit_out_scripts(context, dispute_core_pid, slot_index)?;

            let output_type = get_initial_deposit_output_type(
                amount.into(),
                &committee.dispute_aggregated_key,
                scripts.as_slice(),
            )?;

            // Load initial deposit UTXOs and create TX reference just once.
            initial_deposit_utxos.push((
                op_initial_deposit_txid,
                slot_index as u32,
                Some(amount),
                Some(output_type),
            ));
        }

        initial_deposit_utxos.push(disabler_directory_utxo.clone());

        let initial_deposit_name = indexed_name(OP_INITIAL_DEPOSIT_TX, operator_index);
        create_transaction_reference(protocol, &initial_deposit_name, &mut initial_deposit_utxos)?;

        Ok((
            initial_deposit_name,
            disabler_directory_utxo,
            take_enablers,
            initial_deposit_utxos,
        ))
    }

    fn create_watchtower_disablers<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        committee: &Committee,
        data: &FullPenalizationData,
        context: &ProgramContext<BC>,
        claim_init_utxos: &ClaimInitUtxosByWatchtower,
    ) -> Result<(), BitVMXError> {
        let member_count = committee.members.len();

        for wt_index in 0..member_count {
            let dispute_core_pid =
                get_dispute_core_pid(data.committee_id, &committee.members[wt_index].take_key);

            let init_challenge_utxos = self.wt_init_challenge_utxos(context, dispute_core_pid)?;
            let disabler_directory_utxo =
                self.wt_disabler_directory_utxo(context, dispute_core_pid)?;

            create_transaction_reference(
                protocol,
                &indexed_name(WT_START_ENABLER_TX, wt_index),
                &mut vec![disabler_directory_utxo.clone()],
            )?;

            // Create the WT INIT CHALLENGE references just once. CLAIM_INIT references are
            // created centrally because they are shared with WT_STOPPER_CONSUMER_TX.
            for op_index in 0..member_count {
                if wt_index == op_index
                    || committee.members[op_index].role != ParticipantRole::Prover
                {
                    continue;
                }
                debug!(
                    "Creating WT_INIT_CHALLENGE_TX for watchtower {} with member {}",
                    wt_index, op_index
                );

                let cosign_utxo = init_challenge_utxos[op_index].clone().unwrap();
                // The second output enables CHALLENGE_SETTLED_TX
                let settled_enabler = self.dispute_core_utxo(
                    context,
                    dispute_core_pid,
                    &double_indexed_name(CHALLENGE_SETTLED_ENABLER_UTXO, wt_index, op_index),
                )?;
                create_transaction_reference(
                    protocol,
                    &double_indexed_name(WT_INIT_CHALLENGE_TX, wt_index, op_index),
                    &mut vec![cosign_utxo, settled_enabler],
                )?;
            }

            for op_index in 0..member_count {
                if wt_index == op_index
                    || committee.members[op_index].role != ParticipantRole::Prover
                {
                    continue;
                }
                debug!(
                    "Creating watchtower disabler for watchtower {} with member {}",
                    wt_index, op_index
                );

                self.create_watchtower_disabler(
                    protocol,
                    context,
                    data.committee_id,
                    &committee,
                    wt_index,
                    op_index,
                    &init_challenge_utxos,
                    &claim_init_utxos[wt_index],
                    &disabler_directory_utxo,
                )?;
            }
        }

        Ok(())
    }

    fn create_watchtower_disabler<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
        committee: &Committee,
        wt_index: usize, // WT who is going to be disabled
        op_index: usize, // OP who won the challenge and caused the WT to be disabled
        init_challenge_utxos: &Vec<Option<PartialUtxo>>,
        claim_init_utxos: &Vec<Option<ClaimInitUtxos>>,
        disabler_directory_utxo: &PartialUtxo,
    ) -> Result<(), BitVMXError> {
        let wt_disabler_directory_name =
            double_indexed_name(WT_DISABLER_DIRECTORY_TX, wt_index, op_index);

        let op_claim_success_name = double_indexed_name(OP_CLAIM_GATE_SUCCESS, wt_index, op_index);
        let op_claim_success_utxo =
            self.op_claim_success_utxo(context, committee, committee_id, wt_index, op_index)?;

        // The second output enables OP_WON_CHALLENGE_TX
        let won_challenge_enabler = self.dispute_core_utxo(
            context,
            get_dispute_core_pid(committee_id, &committee.members[wt_index].take_key),
            &double_indexed_name(OP_WON_CHALLENGE_ENABLER_UTXO, wt_index, op_index),
        )?;
        create_transaction_reference(
            protocol,
            &op_claim_success_name,
            &mut vec![op_claim_success_utxo.clone(), won_challenge_enabler],
        )?;

        // Funds input to disabler directory from start enabler UTXO
        protocol.add_connection(
            "funds",
            &indexed_name(WT_START_ENABLER_TX, wt_index),
            (disabler_directory_utxo.1 as usize).into(),
            &wt_disabler_directory_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::All {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(disabler_directory_utxo.0),
        )?;

        protocol.add_connection(
            "op_success",
            &op_claim_success_name,
            (op_claim_success_utxo.1 as usize).into(),
            &wt_disabler_directory_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::All {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(op_claim_success_utxo.0),
        )?;

        for member_index in 0..committee.members.len() {
            if claim_init_utxos[member_index].is_none() {
                continue;
            }

            let wt_init_challenge_name =
                &double_indexed_name(WT_INIT_CHALLENGE_TX, wt_index, member_index);
            let claim_init_name = &double_indexed_name(CLAIM_INIT_TX, wt_index, member_index);

            // WT_DISABLER_TX
            let op_stopper = claim_init_utxos[member_index].clone().unwrap().op_stopper;
            let wt_disabler_name =
                triple_indexed_name(WT_DISABLER_TX, wt_index, op_index, member_index);

            // Connection from CLAIM INIT stopper to WT_DISABLER
            // Need to consume op_stopper to prevent WT to disabler it
            protocol.add_connection(
                "from_stopper",
                claim_init_name,
                (op_stopper.1 as usize).into(),
                &wt_disabler_name,
                // First script leaf verify aggregated key
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
                None,
                Some(op_stopper.0),
            )?;

            // Connection from disabler directory to WT_DISABLER
            protocol.add_connection(
                "from_disabler_directory",
                &wt_disabler_directory_name,
                OutputType::taproot(dust_value(), &committee.dispute_aggregated_key, &[])?.into(),
                &wt_disabler_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            // WT DISABLER output
            // Challenged operator is the only one interested on speed up this disabler.
            protocol.add_transaction_output(
                &wt_disabler_name,
                &OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[op_index].dispute_key)?,
            )?;

            // WT_COSIGN_DISABLER_TX
            let wt_init_challenge_cosign = init_challenge_utxos[member_index].clone().unwrap();
            let wt_cosign_disabler_name =
                triple_indexed_name(WT_COSIGN_DISABLER_TX, wt_index, op_index, member_index);

            // Connection from WT INIT CHALLENGE cosign to WT_COSIGN_DISABLER_TX
            protocol.add_connection(
                "from_cosign",
                wt_init_challenge_name,
                (wt_init_challenge_cosign.1 as usize).into(),
                &wt_cosign_disabler_name,
                // Leaf 2 verify aggregated key
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: WT_INIT_CHALLENGE_TX_COSIGN_DISABLER_LEAF,
                    },
                ),
                None,
                Some(wt_init_challenge_cosign.0),
            )?;

            // Connection from disabler directory to WT_COSIGN_DISABLER_TX
            protocol.add_connection(
                "from_disabler_directory",
                &wt_disabler_directory_name,
                OutputType::taproot(dust_value(), &committee.dispute_aggregated_key, &[])?.into(),
                &wt_cosign_disabler_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            // WT_COSIGN_DISABLER_TX output
            add_speedups(protocol, &wt_cosign_disabler_name, committee)?;
        }

        // Add speed up value
        protocol.add_transaction_output(
            &wt_disabler_directory_name,
            &OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[op_index].dispute_key)?,
        )?;

        Ok(())
    }

    fn handle_wt_disabler_directory_tx<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        info!("Handling: {}", tx_name);

        let (wt_index, op_index) = extract_double_index(tx_name)?;

        save_penalized_member(
            program_context,
            self.full_penalization_data(program_context)?.committee_id,
            &PenalizedMember {
                member_index: wt_index,
                role: ParticipantRole::Verifier,
                challenger_index: op_index,
            },
        )?;

        if wt_index == self.ctx.my_idx {
            info!(
                id = self.ctx.my_idx,
                "Skipping dispatch of watchtowers disablers for self"
            );
            return Ok(());
        }

        let committee = self.committee(
            program_context,
            self.full_penalization_data(program_context)?.committee_id,
        )?;

        let mut txs = vec![];

        for (member_index, member) in committee.members.iter().enumerate() {
            // Disabler are just for those outputs that correspond to a Prover and not self
            if wt_index == member_index || member.role != ParticipantRole::Prover {
                continue;
            }

            let disabler_name =
                triple_indexed_name(WT_DISABLER_TX, wt_index, op_index, member_index);
            let (tx, speedup) = self.wt_disabler_tx(&disabler_name, program_context)?;
            txs.push((disabler_name, tx, speedup));
        }

        self.dispatch_batch(program_context, txs)?;

        Ok(())
    }

    pub(crate) fn handle_op_disabler_directory_tx<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        info!("Handling: {}", tx_name);

        let (wt_index, op_index) = extract_double_index(tx_name)?;

        save_penalized_member(
            program_context,
            self.full_penalization_data(program_context)?.committee_id,
            &PenalizedMember {
                member_index: op_index,
                role: ParticipantRole::Prover,
                challenger_index: wt_index,
            },
        )?;

        if op_index == self.ctx.my_idx {
            info!(
                id = self.ctx.my_idx,
                "Skipping dispatch of operator disablers for self"
            );
            return Ok(());
        }

        let committee = self.committee(
            program_context,
            self.full_penalization_data(program_context)?.committee_id,
        )?;

        let mut txs = vec![];

        for slot_index in 0..committee.packet_size as usize {
            let disabler_name = triple_indexed_name(OP_DISABLER_TX, wt_index, op_index, slot_index);
            let (tx, speedup) = self.op_disabler_tx(&disabler_name, program_context)?;
            txs.push((disabler_name, tx, speedup));

            let stop_op_won_name =
                triple_indexed_name(STOP_OP_WON_TX, wt_index, op_index, slot_index);
            let (tx, speedup) = self.stop_operator_won_tx(&stop_op_won_name)?;
            txs.push((stop_op_won_name, tx, speedup));
        }

        self.dispatch_batch(program_context, txs)?;

        self.dispatch_lazy_disablers(program_context, &committee, wt_index, op_index)?;

        Ok(())
    }

    /// Dispatches the lazy disabler of every slot whose kickoff this node has already seen confirmed.
    ///
    /// Lazy disablers spend the kickoff output once `short_timelock` blocks have passed since the
    /// kickoff was confirmed, so they are dispatched with that target height. The kickoff news of the
    /// remaining slots dispatch theirs, because the penalized member is already saved. Errors
    /// propagate so the news step is rolled back and retried.
    fn dispatch_lazy_disablers<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        committee: &Committee,
        wt_index: usize,
        op_index: usize,
    ) -> Result<(), BitVMXError> {
        let committee_id = self.full_penalization_data(program_context)?.committee_id;
        let op_dispute_core_pid =
            get_dispute_core_pid(committee_id, &committee.members[op_index].take_key);
        for slot_index in 0..committee.packet_size as usize {
            let Some(kickoff_height) =
                load_kickoff_height(program_context, &op_dispute_core_pid, slot_index)?
            else {
                continue;
            };

            let lazy_disabler_name =
                triple_indexed_name(OP_LAZY_DISABLER_TX, wt_index, op_index, slot_index);
            let (tx, speedup) = self.op_lazy_disabler_tx(&lazy_disabler_name, program_context)?;
            self.dispatch_with_height(
                program_context,
                &lazy_disabler_name,
                tx,
                speedup,
                Some(lazy_disabler_height(
                    kickoff_height,
                    committee.settings.short_timelock,
                )),
            )?;
        }

        Ok(())
    }

    fn dispatch_batch<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        txs: Vec<(String, Transaction, Option<SpeedupData>)>,
    ) -> Result<(), BitVMXError> {
        for (tx_name, tx, speedup) in txs {
            self.dispatch_with_height(program_context, &tx_name, tx, speedup, None)?;
        }

        Ok(())
    }

    fn dispatch_with_height<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        tx_name: &str,
        tx: Transaction,
        speedup: Option<SpeedupData>,
        block_height: Option<u32>,
    ) -> Result<(), BitVMXError> {
        // Dispatch the transaction through the bitcoin coordinator
        let txid = tx.compute_txid();
        program_context.bitcoin_coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(self.ctx.id).to_string()?,
            block_height,
            self.requested_confirmations(program_context),
        )?;

        info!(
            id = self.ctx.my_idx,
            "{} dispatched with txid: {} and target height: {:?}", tx_name, txid, block_height
        );

        Ok(())
    }

    fn wt_claim_success_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee: &Committee,
        committee_id: Uuid,
        wt_index: usize,
        op_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        let dispute_core_pid =
            get_dispute_core_pid(committee_id, &committee.members[wt_index].take_key);

        context
            .globals
            .get_var(
                &dispute_core_pid,
                &double_indexed_name(WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO, wt_index, op_index),
            )?
            .unwrap()
            .utxo()
    }

    fn op_claim_success_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee: &Committee,
        committee_id: Uuid,
        wt_index: usize,
        op_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        let dispute_core_pid =
            get_dispute_core_pid(committee_id, &committee.members[wt_index].take_key);

        context
            .globals
            .get_var(
                &dispute_core_pid,
                &double_indexed_name(OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO, wt_index, op_index),
            )?
            .unwrap()
            .utxo()
    }
}

/// Speedup data for `WT_DISABLER_TX`.
///
/// The transaction's only output pays the challenged operator's dispute key, so only the operator
/// can spend it in a CPFP. Every other dispatcher gets `None` (the transaction is still
/// dispatched), and so does the operator if the output does not have the expected shape.
fn wt_disabler_speedup(
    tx: &Transaction,
    my_idx: usize,
    op_index: usize,
    op_dispute_key: &PublicKey,
) -> Result<Option<Utxo>, BitVMXError> {
    if my_idx != op_index {
        return Ok(None);
    }
    let Some(vout) = tx.output.len().checked_sub(1) else {
        warn!(
            "WT disabler {} has no outputs; no speedup",
            tx.compute_txid()
        );
        return Ok(None);
    };
    let output = &tx.output[vout];
    let expected = ScriptBuf::new_p2wpkh(&op_dispute_key.wpubkey_hash().map_err(|_| {
        BitVMXError::InvalidParameter("Operator dispute key is not compressed".to_string())
    })?);
    if output.script_pubkey != expected || output.value.to_sat() != SPEEDUP_VALUE {
        warn!(
            "WT disabler {} speedup output does not match the operator key; no speedup",
            tx.compute_txid()
        );
        return Ok(None);
    }
    Ok(Some(Utxo::new(
        tx.compute_txid(),
        vout as u32,
        SPEEDUP_VALUE,
        op_dispute_key,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        program::protocols::union::transport::UnionMessage,
        program::protocols::union::types::MemberData,
        program::variables::VariableTypes,
        test_utils::{TestProgramContextEnv, TestStorageDir},
        types::PROGRAM_TYPE_FULL_PENALIZATION,
    };
    use bitcoin::{
        hashes::Hash,
        secp256k1::{Secp256k1, SecretKey},
        OutPoint,
    };
    use protocol_builder::{builder::Protocol, scripts::check_aggregated_signature};

    fn test_key(byte: u8) -> PublicKey {
        PublicKey::new(
            SecretKey::from_slice(&[byte; 32])
                .unwrap()
                .public_key(&Secp256k1::new()),
        )
    }

    fn disabler_tx(outputs: Vec<(u64, ScriptBuf)>) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: outputs
                .into_iter()
                .map(|(value, script_pubkey)| bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(value),
                    script_pubkey,
                })
                .collect(),
        }
    }

    fn p2wpkh(key: &PublicKey) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&key.wpubkey_hash().unwrap())
    }

    #[test]
    fn wt_disabler_speedup_is_only_for_the_operator() {
        let op_key = test_key(7);
        let tx = disabler_tx(vec![(SPEEDUP_VALUE, p2wpkh(&op_key))]);

        let utxo = wt_disabler_speedup(&tx, 2, 2, &op_key).unwrap().unwrap();
        assert_eq!(utxo.txid, tx.compute_txid());
        assert_eq!(utxo.vout, 0);
        assert_eq!(utxo.amount, SPEEDUP_VALUE);
        assert_eq!(utxo.pub_key, op_key);

        for member in [0usize, 1, 3, 4] {
            assert!(wt_disabler_speedup(&tx, member, 2, &op_key)
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn wt_disabler_speedup_is_none_for_an_unexpected_output() {
        let op_key = test_key(7);
        let other = test_key(8);

        let wrong_script = disabler_tx(vec![(SPEEDUP_VALUE, p2wpkh(&other))]);
        assert!(wt_disabler_speedup(&wrong_script, 2, 2, &op_key)
            .unwrap()
            .is_none());

        let wrong_value = disabler_tx(vec![(SPEEDUP_VALUE + 1, p2wpkh(&op_key))]);
        assert!(wt_disabler_speedup(&wrong_value, 2, 2, &op_key)
            .unwrap()
            .is_none());

        let no_outputs = disabler_tx(vec![]);
        assert!(wt_disabler_speedup(&no_outputs, 2, 2, &op_key)
            .unwrap()
            .is_none());
    }

    #[test]
    fn setup_completion_publishes_the_persisted_merkle_tree_to_l2() {
        let env = TestProgramContextEnv::new("merkle-tree-l2").unwrap();
        let dir = TestStorageDir::new("merkle-tree-l2-protocol");
        let program_id = Uuid::new_v4();
        let committee_id = Uuid::new_v4();
        let handler = FullPenalizationProtocol::new(ProtocolContext::new(
            program_id,
            PROGRAM_TYPE_FULL_PENALIZATION,
            0,
            dir.storage(),
        ));
        assert!(matches!(
            handler.setup_complete(&env.context),
            Err(BitVMXError::VariableNotFound(..))
        ));
        assert!(env.l2_messages().unwrap().is_empty());

        let txids = (0..6).map(|i| Txid::from_byte_array([i + 1; 32])).collect();
        let tree = DisputeTransactionTree::new(txids).unwrap();
        let expected = tree.to_message(committee_id);
        handler
            .save_dispute_transaction_tree(&env.context, &tree, committee_id)
            .unwrap();
        assert!(
            env.l2_messages().unwrap().is_empty(),
            "Must wait for setup completion"
        );
        let restored = handler.dispute_transaction_tree(&env.context).unwrap();
        assert_eq!(restored.proofs(), tree.proofs());

        let stored = env
            .context
            .globals
            .get_var_or_err(&program_id, &MerkleTree::name())
            .unwrap();
        assert_eq!(MerkleTree::from_var(&stored).unwrap(), expected);
        handler.setup_complete(&env.context).unwrap();
        let messages = env.l2_messages().unwrap();
        let [OutgoingBitVMXApiMessages::Variable(id, key, value)] = messages.as_slice() else {
            panic!("Expected one MerkleTree notification, got {messages:?}");
        };
        assert_eq!(*id, program_id);
        assert_eq!(key, &MerkleTree::name());
        assert_eq!(MerkleTree::from_var(value).unwrap(), expected);
    }

    #[test]
    fn dispute_tree_reads_saved_txids_in_member_operator_order() {
        let env = TestProgramContextEnv::new("dispute-tree-order").unwrap();
        let dir = TestStorageDir::new("dispute-tree-protocol");
        let committee_id = Uuid::new_v4();
        // Interleave pure watchtowers and operators to catch filtering or reindexing errors.
        let committee = Committee {
            members: (0..4)
                .map(|i| MemberData {
                    role: if i % 2 == 0 {
                        ParticipantRole::Prover
                    } else {
                        ParticipantRole::Verifier
                    },
                    take_key: test_key(i + 1),
                    dispute_key: test_key(i + 5),
                })
                .collect(),
            take_aggregated_key: test_key(9),
            dispute_aggregated_key: test_key(10),
            packet_size: 1,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let handler = FullPenalizationProtocol::new(ProtocolContext::new(
            Uuid::new_v4(),
            PROGRAM_TYPE_FULL_PENALIZATION,
            0,
            dir.storage(),
        ));
        let txid = |wt, op, kind| Txid::from_byte_array([1 + wt * 16 + op * 4 + kind; 32]);
        for wt in 0..4 {
            let pid = get_dispute_core_pid(committee_id, &committee.members[wt].take_key);
            for (key, kind) in [(WT_INIT_CHALLENGE_UTXOS, 0), (OP_COSIGN_UTXOS, 1)] {
                let utxos: Vec<Option<PartialUtxo>> = (0..4)
                    .map(|op| {
                        if wt == op || op % 2 == 1 {
                            None
                        } else {
                            Some((txid(wt as u8, op as u8, kind), 0, None, None))
                        }
                    })
                    .collect();
                env.context
                    .globals
                    .set_var(
                        &pid,
                        key,
                        VariableTypes::String(serde_json::to_string(&utxos).unwrap()),
                    )
                    .unwrap();
            }
            for op in [0, 2] {
                if wt == op {
                    continue;
                }
                for (key, kind) in [
                    (WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO, 2),
                    (OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO, 3),
                ] {
                    env.context
                        .globals
                        .set_var(
                            &pid,
                            &double_indexed_name(key, wt, op),
                            VariableTypes::Utxo((txid(wt as u8, op as u8, kind), 0, None, None)),
                        )
                        .unwrap();
                }
            }
        }
        let tree = handler
            .build_dispute_transaction_tree(&env.context, &committee, committee_id)
            .unwrap();
        let expected: Vec<_> = [(0, 2), (1, 0), (1, 2), (2, 0), (3, 0), (3, 2)]
            .into_iter()
            .flat_map(|(wt, op)| (0..4).map(move |kind| txid(wt, op, kind)))
            .collect();
        assert_eq!(tree.txids(), expected);
        assert_eq!(
            tree.root(),
            DisputeTransactionTree::new(expected).unwrap().root()
        );

        // Every success transaction must be present; a partial commitment is invalid.
        let success_pid = get_dispute_core_pid(committee_id, &committee.members[0].take_key);
        let success_key = double_indexed_name(OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO, 0, 2);
        let success_utxo = env
            .context
            .globals
            .get_var_or_err(&success_pid, &success_key)
            .unwrap();
        env.context
            .globals
            .unset_var(&success_pid, &success_key)
            .unwrap();
        assert!(matches!(
            handler.build_dispute_transaction_tree(&env.context, &committee, committee_id),
            Err(BitVMXError::VariableNotFound(..))
        ));
        env.context
            .globals
            .set_var(&success_pid, &success_key, success_utxo)
            .unwrap();

        // Incomplete DisputeCore state must fail instead of producing a partial commitment.
        let pid = get_dispute_core_pid(committee_id, &committee.members[0].take_key);
        let save = |value| {
            env.context
                .globals
                .set_var(&pid, OP_COSIGN_UTXOS, VariableTypes::String(value))
                .unwrap()
        };
        save(serde_json::to_string(&vec![None::<PartialUtxo>; 4]).unwrap());
        assert!(handler
            .build_dispute_transaction_tree(&env.context, &committee, committee_id)
            .is_err());
        save("[]".to_string());
        assert!(handler
            .build_dispute_transaction_tree(&env.context, &committee, committee_id)
            .is_err());
        env.context
            .globals
            .unset_var(&pid, OP_COSIGN_UTXOS)
            .unwrap();
        assert!(matches!(
            handler.build_dispute_transaction_tree(&env.context, &committee, committee_id),
            Err(BitVMXError::VariableNotFound(..))
        ));
    }

    #[test]
    fn challenge_settlement_txs_join_the_reveal_with_the_watchtower_challenge_and_claim() {
        let env = TestProgramContextEnv::new("challenge-settlement").unwrap();
        let dir = TestStorageDir::new("challenge-settlement-protocol");
        let committee_id = Uuid::new_v4();
        let committee = Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: test_key(i + 1),
                    dispute_key: test_key(i + 4),
                })
                .collect(),
            take_aggregated_key: test_key(7),
            dispute_aggregated_key: test_key(8),
            packet_size: 2,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let aggregated = &committee.dispute_aggregated_key;
        let members = committee.members.len();
        let stopper_output = OutputType::taproot(
            875u64,
            aggregated,
            &[check_aggregated_signature(aggregated, SignMode::Aggregate)],
        )
        .unwrap();
        let settled_output = OutputType::taproot(
            dust_value(),
            aggregated,
            &[protocol_builder::scripts::timelock(
                committee.settings.challenge_not_settled_timelock,
                aggregated,
                SignMode::Aggregate,
            )],
        )
        .unwrap();
        let enabler_output = OutputType::taproot(dust_value(), aggregated, &[]).unwrap();

        let pid =
            |member: usize| get_dispute_core_pid(committee_id, &committee.members[member].take_key);
        let reveal_txid =
            |op: usize, slot: usize| Txid::from_byte_array([100 + (op * 2 + slot) as u8; 32]);
        let init_txid =
            |wt: usize, op: usize| Txid::from_byte_array([10 + (wt * 3 + op) as u8; 32]);
        let success_txid =
            |wt: usize, op: usize| Txid::from_byte_array([50 + (wt * 3 + op) as u8; 32]);
        let stopper_vout = |wt: usize| 1 + wt as u32;
        let settled_vout = |wt: usize| (1 + members + wt) as u32;

        let mut protocol = Protocol::new("challenge-settlement");
        for op in 0..2 {
            for slot in 0..2 {
                let mut reveal_utxos = vec![];
                for wt in (0..members).filter(|wt| *wt != op) {
                    let stopper: PartialUtxo = (
                        reveal_txid(op, slot),
                        stopper_vout(wt),
                        Some(875),
                        Some(stopper_output.clone()),
                    );
                    let settled: PartialUtxo = (
                        reveal_txid(op, slot),
                        settled_vout(wt),
                        Some(dust_value()),
                        Some(settled_output.clone()),
                    );
                    for (key, utxo) in [
                        (REVEAL_OP_STOPPER_UTXO, &stopper),
                        (REVEAL_CHALLENGE_SETTLED_UTXO, &settled),
                    ] {
                        env.context
                            .globals
                            .set_var(
                                &pid(op),
                                &double_indexed_name(key, slot, wt),
                                VariableTypes::Utxo(utxo.clone()),
                            )
                            .unwrap();
                    }
                    reveal_utxos.push(stopper);
                    reveal_utxos.push(settled);
                }
                create_transaction_reference(
                    &mut protocol,
                    &double_indexed_name(REVEAL_INPUT_TX, op, slot),
                    &mut reveal_utxos,
                )
                .unwrap();
            }
            for wt in (0..members).filter(|wt| *wt != op) {
                for (key, tx_name, txid) in [
                    (
                        CHALLENGE_SETTLED_ENABLER_UTXO,
                        WT_INIT_CHALLENGE_TX,
                        init_txid(wt, op),
                    ),
                    (
                        OP_WON_CHALLENGE_ENABLER_UTXO,
                        OP_CLAIM_GATE_SUCCESS,
                        success_txid(wt, op),
                    ),
                ] {
                    let utxo: PartialUtxo =
                        (txid, 1, Some(dust_value()), Some(enabler_output.clone()));
                    env.context
                        .globals
                        .set_var(
                            &pid(wt),
                            &double_indexed_name(key, wt, op),
                            VariableTypes::Utxo(utxo.clone()),
                        )
                        .unwrap();
                    create_transaction_reference(
                        &mut protocol,
                        &double_indexed_name(tx_name, wt, op),
                        &mut vec![utxo],
                    )
                    .unwrap();
                }
            }
        }

        let handler = FullPenalizationProtocol::new(ProtocolContext::new(
            Uuid::new_v4(),
            PROGRAM_TYPE_FULL_PENALIZATION,
            0,
            dir.storage(),
        ));
        handler
            .create_challenge_settlement_txs(
                &mut protocol,
                &committee,
                &FullPenalizationData { committee_id },
                &env.context,
            )
            .unwrap();

        for prefix in [CHALLENGE_SETTLED_TX, OP_WON_CHALLENGE_TX] {
            let count = protocol
                .transaction_names()
                .into_iter()
                .filter(|name| name.starts_with(prefix))
                .count();
            // 2 operators x 2 remaining members x 2 slots
            assert_eq!(count, 8, "{prefix}");
        }

        let speedup_script = |member: usize| {
            OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[member].dispute_key)
                .unwrap()
                .get_script_pubkey()
                .clone()
        };
        for op in 0..members {
            for wt in 0..members {
                for slot in 0..2 {
                    let settled_name = triple_indexed_name(CHALLENGE_SETTLED_TX, wt, op, slot);
                    let won_name = triple_indexed_name(OP_WON_CHALLENGE_TX, wt, op, slot);
                    if op == wt || op == 2 {
                        assert!(protocol.transaction_by_name(&settled_name).is_err());
                        assert!(protocol.transaction_by_name(&won_name).is_err());
                        continue;
                    }

                    // CHALLENGE_SETTLED_TX: reveal settled output + WT_INIT_CHALLENGE_TX enabler,
                    // both by committee key path, paying the watchtower
                    let settled = protocol.transaction_by_name(&settled_name).unwrap();
                    assert_eq!(settled.input.len(), 2);
                    assert_eq!(
                        settled.input[0].previous_output,
                        OutPoint::new(reveal_txid(op, slot), settled_vout(wt))
                    );
                    assert_eq!(
                        settled.input[1].previous_output,
                        OutPoint::new(init_txid(wt, op), 1)
                    );
                    assert_eq!(settled.output.len(), 1);
                    assert_eq!(settled.output[0].value.to_sat(), SPEEDUP_VALUE);
                    assert_eq!(settled.output[0].script_pubkey, speedup_script(wt));
                    let inputs = protocol.inputs(&settled_name).unwrap();
                    assert!(inputs
                        .iter()
                        .all(|input| matches!(input.spend_mode(), SpendMode::KeyOnly { .. })));

                    // OP_WON_CHALLENGE_TX: OP claim gate SUCCESS enabler by key path + the OP
                    // STOPPER of the watchtower through its committee leaf, paying the operator
                    let won = protocol.transaction_by_name(&won_name).unwrap();
                    assert_eq!(won.input.len(), 2);
                    assert_eq!(
                        won.input[0].previous_output,
                        OutPoint::new(success_txid(wt, op), 1)
                    );
                    assert_eq!(
                        won.input[1].previous_output,
                        OutPoint::new(reveal_txid(op, slot), stopper_vout(wt))
                    );
                    assert_eq!(won.output.len(), 1);
                    assert_eq!(won.output[0].value.to_sat(), SPEEDUP_VALUE);
                    assert_eq!(won.output[0].script_pubkey, speedup_script(op));
                    let inputs = protocol.inputs(&won_name).unwrap();
                    assert!(matches!(inputs[0].spend_mode(), SpendMode::KeyOnly { .. }));
                    assert!(matches!(
                        inputs[1].spend_mode(),
                        SpendMode::Script {
                            leaf: REVEAL_OP_STOPPER_COMMITTEE_LEAF,
                        }
                    ));

                    // Each input covers its relay fee: 1 sat/vB for two inputs and one output
                    for (tx, input_value) in
                        [(settled, 2 * dust_value()), (won, dust_value() + 875)]
                    {
                        let output_value: u64 =
                            tx.output.iter().map(|out| out.value.to_sat()).sum();
                        assert!(
                            input_value
                                >= output_value
                                    + crate::program::protocols::union::common::estimate_fee(
                                        2, 1, 1
                                    )
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn wt_stopper_consumers_link_each_remaining_member_to_the_correct_operator_and_slot() {
        let env = TestProgramContextEnv::new("wt-stopper-consumer").unwrap();
        let dir = TestStorageDir::new("wt-stopper-consumer-protocol");
        let committee_id = Uuid::new_v4();
        let committee = Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: test_key(i + 1),
                    dispute_key: test_key(i + 4),
                })
                .collect(),
            take_aggregated_key: test_key(7),
            dispute_aggregated_key: test_key(8),
            packet_size: 2,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let stopper_output = OutputType::taproot(
            875u64,
            &committee.dispute_aggregated_key,
            &[check_aggregated_signature(
                &committee.dispute_aggregated_key,
                SignMode::Aggregate,
            )],
        )
        .unwrap();
        let stop_txid = |op_index: usize, slot_index: usize, wt_index: usize| {
            Txid::from_byte_array([150 + (op_index * 6 + slot_index * 3 + wt_index) as u8; 32])
        };
        let mut expected_claims = vec![];
        for wt_index in 0..3 {
            let claims: Vec<_> = (0..3)
                .map(|op_index| {
                    if wt_index == op_index || op_index == 2 {
                        return None;
                    }
                    let txid = Txid::from_byte_array([10 + (wt_index * 3 + op_index) as u8; 32]);
                    Some(ClaimInitUtxos {
                        wt_stopper: (txid, 2, Some(875), Some(stopper_output.clone())),
                        op_stopper: (txid, 4, Some(875), Some(stopper_output.clone())),
                    })
                })
                .collect();
            env.context
                .globals
                .set_var(
                    &get_dispute_core_pid(committee_id, &committee.members[wt_index].take_key),
                    CLAIM_INIT_UTXOS,
                    VariableTypes::String(serde_json::to_string(&claims).unwrap()),
                )
                .unwrap();
            expected_claims.push(claims);
        }
        for op_index in 0..2 {
            for slot_index in 0..2 {
                let txid = Txid::from_byte_array([100 + (op_index * 2 + slot_index) as u8; 32]);
                for wt_index in (0..3).filter(|wt_index| *wt_index != op_index) {
                    // Output of REVEAL_CLAIM_GATE_<slot>_STOP_<wt> in the operator's core
                    env.context
                        .globals
                        .set_var(
                            &get_dispute_core_pid(
                                committee_id,
                                &committee.members[op_index].take_key,
                            ),
                            &double_indexed_name(REVEAL_CLAIM_STOP_UTXO, slot_index, wt_index),
                            VariableTypes::Utxo((
                                stop_txid(op_index, slot_index, wt_index),
                                0,
                                Some(SPEEDUP_VALUE),
                                Some(
                                    OutputType::segwit_key(
                                        SPEEDUP_VALUE,
                                        &committee.members[wt_index].dispute_key,
                                    )
                                    .unwrap(),
                                ),
                            )),
                        )
                        .unwrap();
                }
                for wt_index in 0..3 {
                    env.context
                        .globals
                        .set_var(
                            &get_dispute_core_pid(
                                committee_id,
                                &committee.members[op_index].take_key,
                            ),
                            &double_indexed_name(INPUT_NOT_REVEALED_ENABLER, slot_index, wt_index),
                            VariableTypes::Utxo((
                                txid,
                                wt_index as u32,
                                Some(SPEEDUP_VALUE),
                                Some(
                                    OutputType::segwit_key(
                                        SPEEDUP_VALUE,
                                        &committee.members[wt_index].dispute_key,
                                    )
                                    .unwrap(),
                                ),
                            )),
                        )
                        .unwrap();
                }
            }
        }

        // Both operators and pure watchtowers can own consumers. Only the owner signs input 0.
        for my_idx in [0, 2] {
            let handler = FullPenalizationProtocol::new(ProtocolContext::new(
                Uuid::new_v4(),
                PROGRAM_TYPE_FULL_PENALIZATION,
                my_idx,
                dir.storage(),
            ));
            let claims = handler
                .load_claim_init_utxos(&env.context, &committee, committee_id)
                .unwrap();
            let mut protocol = Protocol::new("wt-stopper-consumers");
            handler
                .create_claim_init_references(&mut protocol, &committee, &claims)
                .unwrap();
            handler
                .create_wt_stopper_consumer_txs(
                    &mut protocol,
                    &committee,
                    &FullPenalizationData { committee_id },
                    &env.context,
                    &claims,
                )
                .unwrap();

            handler
                .create_op_claim_stopped_penalization_txs(
                    &mut protocol,
                    &committee,
                    &FullPenalizationData { committee_id },
                    &env.context,
                    &claims,
                )
                .unwrap();
            // One per stopped operator, watchtower that can stop it, and slot
            assert_eq!(
                protocol
                    .transaction_names()
                    .into_iter()
                    .filter(|name| name.starts_with(OP_CLAIM_STOPPED_PENALIZATION_TX))
                    .count(),
                8
            );
            for op_index in 0..3 {
                for wt_index in 0..3 {
                    for slot_index in 0..2 {
                        let name = triple_indexed_name(
                            OP_CLAIM_STOPPED_PENALIZATION_TX,
                            wt_index,
                            op_index,
                            slot_index,
                        );
                        let tx = protocol.transaction_by_name(&name);
                        if op_index == wt_index || op_index == 2 {
                            assert!(tx.is_err(), "unexpected {name}");
                            continue;
                        }
                        let tx = tx.unwrap();
                        assert_eq!(tx.input.len(), 2);
                        // Input 0: the output of the STOP mined by this watchtower for this slot
                        assert_eq!(
                            tx.input[0].previous_output,
                            OutPoint::new(stop_txid(op_index, slot_index, wt_index), 0)
                        );
                        // Input 1: the WT stopper of CLAIM_INIT_TX_<wt>_<op>
                        let stopper = &expected_claims[wt_index][op_index]
                            .as_ref()
                            .unwrap()
                            .wt_stopper;
                        assert_eq!(
                            tx.input[1].previous_output,
                            OutPoint::new(stopper.0, stopper.1)
                        );
                        assert_eq!(tx.output.len(), 1);
                        assert_eq!(tx.output[0].value.to_sat(), SPEEDUP_VALUE);
                        assert_eq!(
                            tx.output[0].script_pubkey,
                            *OutputType::segwit_key(
                                SPEEDUP_VALUE,
                                &committee.members[wt_index].dispute_key,
                            )
                            .unwrap()
                            .get_script_pubkey()
                        );
                        // Its inputs cover the output and a 1 sat/vB fee
                        assert!(
                            SPEEDUP_VALUE + 875
                                >= SPEEDUP_VALUE
                                    + crate::program::protocols::union::common::estimate_fee(
                                        2, 1, 1
                                    )
                        );
                        let inputs = protocol.inputs(&name).unwrap();
                        assert_eq!(inputs[0].spend_mode().is_segwit(), wt_index == my_idx);
                        assert_eq!(inputs[0].spend_mode().is_none(), wt_index != my_idx);
                        assert!(matches!(
                            inputs[1].spend_mode(),
                            SpendMode::Script {
                                leaf: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                            }
                        ));
                    }
                }
            }

            let consumers = protocol
                .transaction_names()
                .into_iter()
                .filter(|name| name.starts_with(WT_STOPPER_CONSUMER_TX))
                .collect::<Vec<_>>();
            assert_eq!(consumers.len(), 8);
            for op_index in 0..3 {
                for wt_index in 0..3 {
                    for slot_index in 0..2 {
                        let name = triple_indexed_name(
                            WT_STOPPER_CONSUMER_TX,
                            wt_index,
                            op_index,
                            slot_index,
                        );
                        let tx = protocol.transaction_by_name(&name);
                        if op_index == wt_index || op_index == 2 {
                            assert!(tx.is_err(), "unexpected consumer {name}");
                            continue;
                        }
                        let tx = tx.unwrap();
                        assert_eq!(tx.input.len(), 2);
                        assert_eq!(
                            tx.input[0].previous_output,
                            OutPoint::new(
                                Txid::from_byte_array(
                                    [100 + (op_index * 2 + slot_index) as u8; 32]
                                ),
                                wt_index as u32,
                            )
                        );
                        let stopper = &expected_claims[wt_index][op_index]
                            .as_ref()
                            .unwrap()
                            .wt_stopper;
                        assert_eq!(
                            tx.input[1].previous_output,
                            OutPoint::new(stopper.0, stopper.1)
                        );
                        assert_eq!(tx.output.len(), 1);
                        assert_eq!(tx.output[0].value.to_sat(), SPEEDUP_VALUE);
                        assert_eq!(
                            tx.output[0].script_pubkey,
                            *OutputType::segwit_key(
                                SPEEDUP_VALUE,
                                &committee.members[wt_index].dispute_key,
                            )
                            .unwrap()
                            .get_script_pubkey()
                        );
                        let inputs = protocol.inputs(&name).unwrap();
                        assert_eq!(inputs[0].spend_mode().is_segwit(), wt_index == my_idx);
                        assert_eq!(inputs[0].spend_mode().is_none(), wt_index != my_idx);
                        assert!(matches!(
                            inputs[1].spend_mode(),
                            SpendMode::Script {
                                leaf: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                            }
                        ));
                    }
                }
            }
            let other_wt = if my_idx == 0 { 2 } else { 0 };
            handler
                .handle_wt_stopper_consumer_tx(
                    &env.context,
                    &triple_indexed_name(WT_STOPPER_CONSUMER_TX, other_wt, 1, 0),
                )
                .unwrap();
            assert!(env.context.bitcoin_coordinator.dispatched().is_empty());
        }
    }
}
