use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::types::ResultDisposition;
use std::collections::HashMap;

use crate::{
    errors::BitVMXError,
    program::{
        participant::{ParticipantKeyDeclaration, ParticipantKeys, ParticipantRole, PublicKeyType},
        protocols::{
            protocol_handler::{ProtocolContext, ProtocolHandler},
            union::{
                common::{
                    collect_input_signatures, create_transaction_reference, extract_index,
                    get_dispute_core_pid, get_operator_output_type, indexed_name,
                    send_dispute_tx_notification, InputSigningInfo,
                },
                scripts::{cancel_take0_script, op_return_leaf},
                types::{
                    dust_value, enabler_value, Committee, DisputeTxType, PacketSettings,
                    PegInAccepted, PegInRequest, UnionSPVNotification, UnionTxType,
                    ACCEPT_PEGIN_TX, CANCEL_TAKE0_TX, LAST_OPERATOR_TAKE_UTXO,
                    OPERATOR_TAKE_ENABLER, OPERATOR_TAKE_TX, OPERATOR_WON_ENABLER, OPERATOR_WON_TX,
                    P2TR_FEE, REIMBURSEMENT_KICKOFF_TX, REQUEST_PEGIN_TX, REVEAL_IN_PROGRESS,
                    SPEEDUP_KEY, SPEEDUP_VALUE, TAKE_AGGREGATED_KEY,
                },
            },
        },
        variables::{PartialUtxo, VariableTypes},
    },
    spv_proof::get_spv_proof,
    types::{OutgoingBitVMXApiMessages, ProgramContext, PROGRAM_TYPE_DISPUTE_CORE},
};
use bitcoin::{hex::FromHex, taproot, PublicKey, Transaction, Txid};
use bitcoin_coordinator::TransactionStatus;
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    graph::graph::GraphOptions,
    scripts::{op_return_script, timelock, verify_signature, ProtocolScript, SignMode},
    types::{
        connection::{InputSpec, OutputSpec},
        input::{InputArgs, SighashType, SpendMode},
        output::{MessageId, SpeedupData},
        OutputType, Utxo,
    },
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

const OP_WON_REVEAL_INPUT_INDEX: usize = 1;
/// Reference, indexed by operator, to the SUCCESS transaction of the claim gate that starts at
/// the operator's REVEAL_INPUT_TX. Its output enables OPERATOR_WON_TX.
const REVEAL_CLAIM_SUCCESS_TX: &str = "REVEAL_CLAIM_SUCCESS_TX";
/// Take aggregated key leaf of the reveal claim gate SUCCESS output.
const OP_WON_REVEAL_INPUT_LEAF: usize = 0;
const OP_WON_PEGIN_INPUT_INDEX: usize = 0;
const OP_TAKE_REIMBURSEMENT_INPUT_INDEX: usize = 1;
const OP_TAKE_PEGIN_INPUT_INDEX: usize = 0;

#[derive(Clone, Serialize, Deserialize)]
pub struct AcceptPegInProtocol {
    ctx: ProtocolContext,
}

impl ProtocolHandler for AcceptPegInProtocol {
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
        let pegin_request = self.pegin_request(context)?;

        Ok(vec![(
            TAKE_AGGREGATED_KEY.to_string(),
            pegin_request.take_aggregated_key,
        )])
    }

    fn generate_keys<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &mut ProgramContext<BC>,
    ) -> Result<ParticipantKeyDeclaration, BitVMXError> {
        let speedup_key = program_context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)?;
        let mut keys = vec![];

        keys.push((
            SPEEDUP_KEY.to_string(),
            PublicKeyType::Public(speedup_key.clone()),
        ));

        program_context.globals.set_var(
            &self.ctx.id,
            SPEEDUP_KEY,
            VariableTypes::PubKey(speedup_key),
        )?;

        ParticipantKeyDeclaration::new(keys, vec![])
    }

    fn build<BC: BitcoinCoordinatorApi>(
        &self,
        keys: Vec<ParticipantKeys>,
        _computed_aggregated: HashMap<String, PublicKey>,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        let pegin_request: PegInRequest = self.pegin_request(context)?;
        let pegin_request_txid = pegin_request.txid;
        let committee = self.committee(context, pegin_request.committee_id)?;

        self.set_requested_confirmations(context, committee.settings.pegin_confirmations)?;

        // Enabler outputs get compensated from input to output so they are removed from the user output calculation
        let user_output_amount =
            self.checked_sub(pegin_request.amount, P2TR_FEE + SPEEDUP_VALUE)?;

        let take_aggregated_key = &pegin_request.take_aggregated_key;
        let mut protocol = self.load_or_create_protocol();
        let settings = committee.settings;

        let leaves = self.request_pegin_leaves(
            pegin_request.amount,
            pegin_request.rootstock_address,
            pegin_request.reimbursement_pubkey,
            &settings,
        )?;

        let mut enabler_scripts = vec![];

        let members = committee.members;
        for member in &members {
            enabler_scripts.push(verify_signature(&member.dispute_key, SignMode::Single)?)
        }

        // External connection from request peg-in to accept peg-in
        protocol.add_connection(
            "pegin_funds_conn",
            REQUEST_PEGIN_TX,
            OutputType::taproot(pegin_request.amount, &take_aggregated_key, &leaves)?.into(),
            ACCEPT_PEGIN_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::KeyOnly {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(pegin_request_txid),
        )?;

        // Add OP_RETURN output
        protocol.add_unknown_outputs(REQUEST_PEGIN_TX, 1)?;

        // External connection from request peg-in to accept peg-in
        protocol.add_connection(
            "accept_enabler_conn",
            REQUEST_PEGIN_TX,
            OutputType::taproot(enabler_value(), &take_aggregated_key, &enabler_scripts)?.into(),
            ACCEPT_PEGIN_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::KeyOnly {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(pegin_request_txid),
        )?;

        let accept_pegin_output =
            OutputType::taproot(user_output_amount, &take_aggregated_key, &[])?;
        protocol.add_transaction_output(ACCEPT_PEGIN_TX, &accept_pegin_output)?;

        let mut take0_scripts = vec![];
        let members = self.committee(context, pegin_request.committee_id)?.members;

        // One leaf per member, so leaf index equals member index. Only operators can spend
        // their leaf, and only through their own CANCEL_TAKE0_TX. Watchtowers get an OP_RETURN.
        for member in members.iter() {
            if member.role == ParticipantRole::Prover {
                take0_scripts.push(cancel_take0_script(
                    take_aggregated_key,
                    &member.dispute_key,
                )?)
            } else {
                take0_scripts.push(op_return_leaf())
            }
        }

        // Etake0
        // TODO: Optimize output value calculation. It should pay CANCEL_TAKE0_TX fee + SPEEDUP_VALUE
        let etake_output =
            OutputType::taproot(2 * SPEEDUP_VALUE, &take_aggregated_key, &take0_scripts)?;
        protocol.add_transaction_output(ACCEPT_PEGIN_TX, &etake_output)?;

        let committee = self.committee(context, pegin_request.committee_id)?;

        for (op_index, member) in committee.members.iter().enumerate() {
            if member.role == ParticipantRole::Verifier {
                continue;
            }

            let cancel_name = &indexed_name(CANCEL_TAKE0_TX, op_index);

            // Only the operator's own leaf is presigned for its CANCEL_TAKE0_TX, so no
            // operator can complete another operator's transaction through its leaf.
            protocol.add_connection(
                "cancel_take0_conn",
                ACCEPT_PEGIN_TX,
                OutputSpec::Last,
                cancel_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script { leaf: op_index },
                ),
                None,
                None,
            )?;

            protocol.add_transaction_output(
                cancel_name,
                &OutputType::segwit_key(SPEEDUP_VALUE, keys[op_index].get_public(SPEEDUP_KEY)?)?,
            )?;
        }

        // Speed up transaction (User pay for it)
        let pb = ProtocolBuilder {};
        pb.add_speedup_output(
            &mut protocol,
            ACCEPT_PEGIN_TX,
            SPEEDUP_VALUE,
            &pegin_request.reimbursement_pubkey,
        )?;

        let committee = self.committee(context, pegin_request.committee_id)?;
        let settings = committee.settings;
        let members = committee.members;

        // Loop over operators and create take 1 and take 2 transactions
        for operator_index in pegin_request.operator_indexes {
            let take_key = members[operator_index].take_key;
            let dispute_key = members[operator_index].dispute_key;
            let speedup_key = keys[operator_index].get_public(SPEEDUP_KEY)?;

            let dispute_protocol_id = get_dispute_core_pid(pegin_request.committee_id, &take_key);

            // Operator take transaction data
            let operator_take_enabler =
                self.operator_take_enabler(context, dispute_protocol_id, pegin_request.slot_index)?;
            let kickoff_tx_name = &indexed_name(REIMBURSEMENT_KICKOFF_TX, operator_index);

            // Create kickoff transaction reference
            create_transaction_reference(
                &mut protocol,
                kickoff_tx_name,
                &mut vec![operator_take_enabler.clone()],
            )?;

            self.create_operator_take_transaction(
                &mut protocol,
                operator_index,
                user_output_amount,
                &dispute_key,
                speedup_key,
                pegin_request_txid,
                kickoff_tx_name,
                operator_take_enabler.clone(),
                &settings,
            )?;

            // Operator won transaction data
            let operator_won_enabler =
                self.operator_won_enabler(context, dispute_protocol_id, pegin_request.slot_index)?;
            // The won enabler is an output of the SUCCESS transaction of the claim gate that
            // starts at the operator's REVEAL_INPUT_TX.
            let won_success_tx_name = &indexed_name(REVEAL_CLAIM_SUCCESS_TX, operator_index);

            // Create won enabler transaction reference
            create_transaction_reference(
                &mut protocol,
                won_success_tx_name,
                &mut vec![operator_won_enabler.clone()],
            )?;

            self.create_operator_won_transaction(
                &mut protocol,
                operator_index,
                user_output_amount,
                &dispute_key,
                speedup_key,
                pegin_request_txid,
                won_success_tx_name,
                operator_won_enabler.clone(),
            )?;
        }

        protocol.build(&context.key_manager, &self.ctx.protocol_name)?;

        let tx = protocol.transaction_by_name(ACCEPT_PEGIN_TX)?;
        let txid = tx.compute_txid();

        // Save Accept Pegin transaction under committee_id to be used in user take
        let output_index = 0;
        context.globals.set_var(
            &pegin_request.committee_id,
            &indexed_name(ACCEPT_PEGIN_TX, pegin_request.slot_index),
            VariableTypes::Utxo((
                txid,
                output_index,
                Some(tx.output.get(output_index as usize).unwrap().value.to_sat()),
                Some(accept_pegin_output),
            )),
        )?;

        context.globals.set_var(
            &pegin_request.committee_id,
            &indexed_name(CANCEL_TAKE0_TX, pegin_request.slot_index),
            VariableTypes::Utxo((txid, 1, Some(dust_value()), Some(etake_output))),
        )?;

        info!("\n{}", protocol.visualize(GraphOptions::EdgeArrows)?);
        self.save_protocol(protocol)?;

        Ok(())
    }

    fn get_transaction_by_name<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        if name == ACCEPT_PEGIN_TX {
            self.accept_pegin_tx()
        } else if name.starts_with(OPERATOR_TAKE_TX) {
            self.operator_take_tx(context, name)
        } else if name.starts_with(OPERATOR_WON_TX) {
            self.operator_won_tx(context, name)
        } else if name.starts_with(CANCEL_TAKE0_TX) {
            self.cancel_take0_tx(context, name)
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
        context: &ProgramContext<BC>,
    ) -> Result<ResultDisposition, BitVMXError> {
        let tx_name = self.get_transaction_name_by_id(tx_id)?;
        info!(
            "Accept Pegin protocol for slot {} received news of transaction: {}, txid: {} with {} confirmations",
            self.pegin_request(context)?.slot_index, tx_name, tx_id, tx_status.confirmations()
        );

        if tx_name.starts_with(CANCEL_TAKE0_TX) {
            self.send_spv_notification(context, tx_id, UnionTxType::CancelUserTake)?;
        } else if tx_name.starts_with(OPERATOR_TAKE_TX) || tx_name.starts_with(OPERATOR_WON_TX) {
            let operator_won = tx_name.starts_with(OPERATOR_WON_TX);
            let operator_index = if operator_won {
                extract_index(&tx_name, OPERATOR_WON_TX)?
            } else {
                extract_index(&tx_name, OPERATOR_TAKE_TX)?
            };

            if operator_won {
                self.clean_reveal_in_progress(context, operator_index)?;
            }

            if operator_index == self.ctx.my_idx {
                // Both, OPERATOR_TAKE_TX and OPERATOR_WON_TX, have the same output index to reimburse funds to the operator
                let output_index: u32 = 0;
                let amount = tx_status.tx_or_err()?.output[output_index as usize]
                    .value
                    .to_sat();
                let utxo = (
                    tx_id,
                    output_index,
                    Some(amount),
                    Some(get_operator_output_type(
                        &self.my_dispute_key(context)?,
                        amount,
                    )?),
                );

                self.update_operator_take_utxo(context, utxo)?;
            }

            if operator_won {
                let request = self.pegin_request(context)?;
                let committee = self.committee(context, request.committee_id)?;
                let dispute_protocol_id = get_dispute_core_pid(
                    request.committee_id,
                    &committee.members[operator_index].take_key,
                );
                let dispute_protocol =
                    self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, dispute_protocol_id)?;
                let kickoff_txid = dispute_protocol.get_transaction_id_by_name(&indexed_name(
                    REIMBURSEMENT_KICKOFF_TX,
                    request.slot_index,
                ))?;

                send_dispute_tx_notification(
                    context,
                    self.ctx.id,
                    self.ctx.my_idx,
                    tx_id,
                    kickoff_txid,
                    request.committee_id,
                    request.slot_index,
                    DisputeTxType::OperatorWon,
                )?;
            } else {
                self.send_spv_notification(context, tx_id, UnionTxType::OperatorTake)?;
            }
        }

        Ok(ResultDisposition::Success)
    }

    fn setup_complete<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // This is called after the protocol is built and ready to be used
        let pegin_request: PegInRequest = self.pegin_request(program_context)?;
        let take_aggregated_key = pegin_request.take_aggregated_key;

        self.send_pegin_accepted(&program_context, &take_aggregated_key)?;

        info!(
            id = self.ctx.my_idx,
            "AcceptPegInProtocol setup complete for program {}", self.ctx.id
        );
        Ok(())
    }
}

impl AcceptPegInProtocol {
    pub fn new(ctx: ProtocolContext) -> Self {
        Self { ctx }
    }

    fn pegin_request<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PegInRequest, BitVMXError> {
        let pegin_request = context
            .globals
            .get_var(&self.ctx.id, &PegInRequest::name())?
            .unwrap()
            .string()?;

        let pegin_request: PegInRequest = serde_json::from_str(&pegin_request)?;
        Ok(pegin_request)
    }

    fn operator_take_enabler<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_protocol_id: Uuid,
        slot_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(
                &dispute_protocol_id,
                &indexed_name(OPERATOR_TAKE_ENABLER, slot_index),
            )?
            .unwrap()
            .utxo()?)
    }

    fn operator_won_enabler<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_protocol_id: Uuid,
        slot_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(
                &dispute_protocol_id,
                &indexed_name(OPERATOR_WON_ENABLER, slot_index),
            )?
            .unwrap()
            .utxo()?)
    }

    fn send_pegin_accepted<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        take_aggregated_key: &PublicKey,
    ) -> Result<(), BitVMXError> {
        let pegin_request: PegInRequest = self.pegin_request(context)?;

        let message_id = MessageId::new_string_id(ACCEPT_PEGIN_TX, 0, 2); // 2 corresponds to key spend (it's equal to scripts_len())
        let nonce = context.key_manager.get_my_pub_nonce(
            &take_aggregated_key,
            &self.ctx.protocol_name,
            &message_id,
        )?;

        let signature = context.key_manager.get_my_partial_signature(
            &take_aggregated_key,
            &self.ctx.protocol_name,
            &message_id,
        )?;

        let mut protocol = self.load_protocol()?;

        let mut operator_take_sighash = None;
        let mut operator_won_sighash = None;

        // Just send operator take and won sighash if we are a prover
        if self.committee(context, pegin_request.committee_id)?.members[self.ctx.my_idx].role
            == ParticipantRole::Prover
        {
            let operator_take_tx_name = &indexed_name(OPERATOR_TAKE_TX, self.ctx.my_idx);
            operator_take_sighash = Some(
                protocol
                    .get_hashed_message(operator_take_tx_name, OP_TAKE_PEGIN_INPUT_INDEX as u32, 0)?
                    .unwrap()
                    .as_ref()
                    .to_vec(),
            );

            let operator_won_tx_name = &indexed_name(OPERATOR_WON_TX, self.ctx.my_idx);
            operator_won_sighash = Some(
                protocol
                    .get_hashed_message(operator_won_tx_name, OP_TAKE_PEGIN_INPUT_INDEX as u32, 0)?
                    .unwrap()
                    .as_ref()
                    .to_vec(),
            );
        }

        let accept_pegin_txid = protocol
            .transaction_by_name(ACCEPT_PEGIN_TX)?
            .compute_txid();

        let accept_pegin_sighash = protocol
            .get_hashed_message(ACCEPT_PEGIN_TX, 0, 2)?
            .unwrap()
            .as_ref()
            .to_vec();

        let pegin_accepted = PegInAccepted {
            committee_id: pegin_request.committee_id,
            accept_pegin_txid,
            accept_pegin_sighash,
            accept_pegin_nonce: nonce,
            accept_pegin_signature: signature,
            operator_take_sighash,
            operator_won_sighash,
        };

        let data = serde_json::to_string(&OutgoingBitVMXApiMessages::Variable(
            self.ctx.id,
            "pegin_accepted".to_string(),
            VariableTypes::String(serde_json::to_string(&pegin_accepted)?),
        ))?;

        info!(
            id = self.ctx.my_idx,
            "Sending pegin accepted data for AcceptPegInProtocol: {}", data
        );

        // Send the pegin accepted data to the broker channel
        context
            .broker_channel
            .send_service(&context.components_config.l2, data)?;

        Ok(())
    }

    fn create_operator_take_transaction(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        operator_index: usize,
        accept_pegin_output_amount: u64,
        dispute_key: &PublicKey,
        speedup_key: &PublicKey,
        pegin_txid: Txid,
        kickoff_tx_name: &str,
        take_enabler: PartialUtxo,
        settings: &PacketSettings,
    ) -> Result<(), BitVMXError> {
        let operator_take_tx_name = &indexed_name(OPERATOR_TAKE_TX, operator_index);

        // Pegin input
        self.add_accept_pegin_connection(protocol, operator_take_tx_name, pegin_txid)?;

        let operator_input_amount = accept_pegin_output_amount + take_enabler.2.unwrap();
        let operator_output_amount =
            self.checked_sub(operator_input_amount, P2TR_FEE + SPEEDUP_VALUE)?;

        protocol.add_connection(
            "take_enabler_conn",
            kickoff_tx_name,
            OutputSpec::Index(take_enabler.1 as usize),
            operator_take_tx_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: operator_index,
                },
            ),
            Some(settings.long_timelock),
            Some(take_enabler.0),
        )?;

        // Operator Output
        self.add_operator_output(
            protocol,
            operator_take_tx_name,
            operator_output_amount,
            dispute_key,
        )?;

        // Speed up transaction (Operator pay for it)
        let pb = ProtocolBuilder {};
        pb.add_speedup_output(protocol, operator_take_tx_name, SPEEDUP_VALUE, &speedup_key)?;

        Ok(())
    }

    fn create_operator_won_transaction(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        operator_index: usize,
        accept_pegin_output_amount: u64,
        dispute_key: &PublicKey,
        speedup_key: &PublicKey,
        pegin_txid: Txid,
        won_success_tx_name: &str,
        won_enabler: PartialUtxo,
    ) -> Result<(), BitVMXError> {
        // Operator won transaction
        let operator_won_tx_name = &indexed_name(OPERATOR_WON_TX, operator_index);

        // Pegin input
        self.add_accept_pegin_connection(protocol, operator_won_tx_name, pegin_txid)?;

        let operator_input_amount = accept_pegin_output_amount + won_enabler.2.unwrap();
        let operator_output_amount =
            self.checked_sub(operator_input_amount, P2TR_FEE + SPEEDUP_VALUE)?;

        // Input from the SUCCESS transaction of the reveal claim gate. The waiting periods are
        // enforced by the claim gate, so this input has no timelock.
        protocol.add_connection(
            "reveal_conn",
            won_success_tx_name,
            OutputSpec::Index(won_enabler.1 as usize),
            operator_won_tx_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: OP_WON_REVEAL_INPUT_LEAF,
                },
            ),
            None,
            Some(won_enabler.0),
        )?;

        // Operator Output
        self.add_operator_output(
            protocol,
            operator_won_tx_name,
            operator_output_amount,
            dispute_key,
        )?;

        // Speed up transaction (Operator pay for it)
        let pb = ProtocolBuilder {};
        pb.add_speedup_output(protocol, operator_won_tx_name, SPEEDUP_VALUE, &speedup_key)?;

        Ok(())
    }

    fn add_accept_pegin_connection(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        tx_name: &str,
        pegin_txid: Txid,
    ) -> Result<(), BitVMXError> {
        protocol.add_connection(
            "accept_pegin_conn",
            ACCEPT_PEGIN_TX,
            OutputSpec::Index(0),
            tx_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::KeyOnly {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            Some(pegin_txid),
        )?;
        Ok(())
    }

    fn add_operator_output(
        &self,
        protocol: &mut protocol_builder::builder::Protocol,
        tx_name: &str,
        amount: u64,
        dispute_key: &PublicKey,
    ) -> Result<(), BitVMXError> {
        protocol
            .add_transaction_output(tx_name, &get_operator_output_type(dispute_key, amount)?)?;

        Ok(())
    }

    fn accept_pegin_tx(&self) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Loading AcceptPegIn transaction for AcceptPegInProtocol"
        );

        let mut protocol = self.load_protocol()?;
        let args = collect_input_signatures(
            &mut protocol,
            ACCEPT_PEGIN_TX,
            &vec![
                InputSigningInfo::KeySpend { input_index: 0 },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = self
            .load_protocol()?
            .transaction_to_send(ACCEPT_PEGIN_TX, &args)?;

        Ok((tx, None))
    }

    fn operator_take_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let op_leaf_index = self.ctx.my_idx;

        info!(
            id = self.ctx.my_idx,
            "Loading {} for AcceptPegInProtocol. Name: {}. Op leaf index: {}",
            OPERATOR_TAKE_TX,
            name,
            op_leaf_index
        );

        let mut protocol: Protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::KeySpend {
                    input_index: OP_TAKE_PEGIN_INPUT_INDEX,
                },
                InputSigningInfo::ScriptSpend {
                    input_index: OP_TAKE_REIMBURSEMENT_INPUT_INDEX,
                    script_index: op_leaf_index,
                    winternitz_data: None,
                },
            ],
        )?;

        // Create transaction
        let tx = protocol.transaction_to_send(name, &args)?;

        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            (tx.output.len() - 1) as u32,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn cancel_take0_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Loading {} for AcceptPegInProtocol. Member leaf index: {}", name, self.ctx.my_idx
        );

        let mut protocol: Protocol = self.load_protocol()?;
        let leaf = self.ctx.my_idx;
        let missing_signature = || BitVMXError::MissingInputSignature {
            tx_name: name.to_string(),
            input_index: 0,
            script_index: Some(leaf),
        };

        // Committee signature for the take aggregated key, presigned during setup
        let aggregated_signature = protocol
            .input_taproot_script_spend_signature(name, 0, leaf)?
            .ok_or_else(missing_signature)?;

        // Operator signature, made now over the same sighash
        let sighash = protocol
            .get_hashed_message(name, 0, leaf as u32)?
            .ok_or_else(missing_signature)?;
        let operator_signature = context
            .key_manager
            .sign_schnorr_message(&sighash, &self.my_dispute_key(context)?)?;

        // The aggregated signature goes last: it is checked first by the leaf script
        let mut args = InputArgs::new_taproot_script_args(leaf);
        args.push_taproot_signature(taproot::Signature {
            signature: operator_signature,
            sighash_type: aggregated_signature.sighash_type,
        })?;
        args.push_taproot_signature(aggregated_signature)?;

        let tx = protocol.transaction_to_send(name, &[args])?;
        let txid = tx.compute_txid();

        let speedup_key = self.my_speedup_key(context)?;
        let speedup_vout = (tx.output.len() - 1) as u32;
        let speedup_utxo = Utxo::new(txid, speedup_vout, SPEEDUP_VALUE, &speedup_key);

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn operator_won_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Loading {} for AcceptPegInProtocol. Name: {}", OPERATOR_WON_TX, name
        );

        let mut protocol: Protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::KeySpend {
                    input_index: OP_WON_PEGIN_INPUT_INDEX,
                },
                InputSigningInfo::ScriptSpend {
                    input_index: OP_WON_REVEAL_INPUT_INDEX,
                    script_index: OP_WON_REVEAL_INPUT_LEAF,
                    winternitz_data: None,
                },
            ],
        )?;

        let tx = protocol.transaction_to_send(name, &args)?;
        let txid = tx.compute_txid();

        let speedup_key = self.my_speedup_key(context)?;
        let speedup_vout = (tx.output.len() - 1) as u32;
        let speedup_utxo = Utxo::new(txid, speedup_vout, SPEEDUP_VALUE, &speedup_key);

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn request_pegin_leaves(
        &self,
        amount: u64,
        rootstock_address: String,
        reimbursement_pubkey: PublicKey,
        settings: &PacketSettings,
    ) -> Result<Vec<ProtocolScript>, BitVMXError> {
        let mut address_bytes = [0u8; 20];
        address_bytes.copy_from_slice(
            Vec::from_hex(&rootstock_address.to_string())
                .unwrap()
                .as_slice(),
        );

        // // Taproot output
        let op_data = [address_bytes.as_slice(), amount.to_be_bytes().as_slice()].concat();
        let script_op_return = op_return_script(op_data)?;
        let script_timelock = timelock(
            settings.request_pegin_timelock,
            &reimbursement_pubkey,
            SignMode::Single,
        );

        let leaves = vec![script_timelock, script_op_return];

        Ok(leaves)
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

    fn my_speedup_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PublicKey, BitVMXError> {
        Ok(context
            .globals
            .get_var(&self.ctx.id, SPEEDUP_KEY)?
            .unwrap()
            .pubkey()?)
    }

    fn update_operator_take_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        utxo: PartialUtxo,
    ) -> Result<(), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Updating operator take UTXO for AcceptPegInProtocol: {:?}", utxo
        );
        context.globals.set_var(
            &self.pegin_request(context)?.committee_id,
            &LAST_OPERATOR_TAKE_UTXO,
            VariableTypes::Utxo(utxo),
        )?;
        Ok(())
    }

    fn my_dispute_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PublicKey, BitVMXError> {
        let committee = self.committee(context, self.pegin_request(context)?.committee_id)?;
        Ok(committee.members[self.ctx.my_idx].dispute_key.clone())
    }

    fn clean_reveal_in_progress<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        operator_index: usize,
    ) -> Result<(), BitVMXError> {
        let request = self.pegin_request(context)?;
        let operator_take_key =
            self.committee(context, request.committee_id)?.members[operator_index].take_key;

        let dispute_protocol_id = get_dispute_core_pid(request.committee_id, &operator_take_key);

        let reveal_in_progress = self.get_reveal_in_progress(context, dispute_protocol_id)?;

        if reveal_in_progress.is_none() {
            warn!(
                id = self.ctx.my_idx,
                "Not cleaning {} for dispute protocol: {}. It was already empty and current request is for slot_index: {}",
                REVEAL_IN_PROGRESS,
                dispute_protocol_id,
                request.slot_index
            );
            return Ok(());
        }

        if reveal_in_progress == Some(request.slot_index as u32) {
            context
                .globals
                .unset_var(&dispute_protocol_id, REVEAL_IN_PROGRESS)?;

            info!(
                id = self.ctx.my_idx,
                "Cleaned {} for dispute protocol: {}", REVEAL_IN_PROGRESS, dispute_protocol_id
            );
        } else {
            warn!(
                id = self.ctx.my_idx,
                "Not cleaning {} for dispute protocol: {}. It is set to slot_index: {} and current request is for slot_index: {}",
                REVEAL_IN_PROGRESS,
                dispute_protocol_id,
                reveal_in_progress.unwrap(),
                request.slot_index
            );
        }

        Ok(())
    }

    fn get_reveal_in_progress<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        protocol_id: Uuid,
    ) -> Result<Option<u32>, BitVMXError> {
        match program_context
            .globals
            .get_var(&protocol_id, REVEAL_IN_PROGRESS)?
        {
            Some(var) => Ok(Some(var.number()?)),
            None => Ok(None),
        }
    }

    fn send_spv_notification<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        txid: Txid,
        tx_type: UnionTxType,
    ) -> Result<(), BitVMXError> {
        let proof = match context.bitcoin_coordinator.get_confirming_block(txid) {
            Ok(Some(block)) => Some(get_spv_proof(txid, block)?),
            Ok(None) => {
                warn!("Transaction {txid} is not confirmed yet, skipping SPV proof");
                None
            }
            Err(e) => {
                warn!(
                    "Failed to retrieve transaction info for txid {}: {:?}",
                    txid, e
                );
                None
            }
        };

        let request = self.pegin_request(context)?;

        let response = UnionSPVNotification {
            txid,
            committee_id: request.committee_id,
            slot_index: request.slot_index,
            spv_proof: proof,
            tx_type: tx_type.clone(),
        };

        let data = serde_json::to_string(&OutgoingBitVMXApiMessages::Variable(
            self.ctx.id,
            UnionSPVNotification::name(),
            VariableTypes::String(serde_json::to_string(&response)?),
        ))?;

        info!(
            id = self.ctx.my_idx,
            "Sending {:#?} SPV data: {}", tx_type, data
        );

        context
            .broker_channel
            .send_service(&context.components_config.l2, data)?;

        Ok(())
    }
}
