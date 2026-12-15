use super::kickoff::{storage, Hold};
use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::types::{NoOpReason, ResultDisposition, RetryReason};
use std::collections::HashMap;

use bitcoin::{PublicKey, ScriptBuf, Transaction, Txid};
use bitcoin_coordinator::TransactionStatus;
use protocol_builder::{
    graph::graph::GraphOptions,
    scripts::op_return_script,
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::SpeedupData,
        OutputType,
    },
};
use serde::{Deserialize, Serialize};
use tracing::info;
use uuid::Uuid;

use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    program::{
        participant::ParticipantKeys,
        protocols::{
            protocol_handler::{ProtocolContext, ProtocolHandler},
            union::{
                common::{
                    collect_input_signatures, create_transaction_reference, get_dispute_core_pid,
                    get_operator_output_type, indexed_name, InputSigningInfo,
                },
                dispute_core::PEGOUT_ID,
                types::{
                    dust_value, AdvanceFundsRequest, Committee, FundsAdvanceSPV, FundsAdvanced,
                    ACCEPT_PEGIN_TX, ADVANCE_FUNDS_INPUT, ADVANCE_FUNDS_TX,
                    LAST_OPERATOR_TAKE_UTXO, OP_INITIAL_DEPOSIT_FLAG, OP_INITIAL_DEPOSIT_TX,
                    USER_TAKE_FEE,
                },
            },
        },
        setup::steps::SetupStepName,
        variables::{PartialUtxo, VariableTypes},
    },
    spv_proof::get_spv_proof,
    types::{OutgoingBitVMXApiMessages, ProgramContext, PROGRAM_TYPE_DISPUTE_CORE},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct AdvanceFundsProtocol {
    ctx: ProtocolContext,
}

impl ProtocolHandler for AdvanceFundsProtocol {
    fn context(&self) -> &ProtocolContext {
        &self.ctx
    }

    fn context_mut(&mut self) -> &mut ProtocolContext {
        &mut self.ctx
    }

    fn build<BC: BitcoinCoordinatorApi>(
        &self,
        _keys: Vec<ParticipantKeys>,
        _computed_aggregated: HashMap<String, PublicKey>,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        info!(
            "Building Advance Funds Protocol for program {}",
            self.ctx.id
        );

        self.set_requested_confirmations(
            context,
            self.committee(context)?.settings.pegin_confirmations,
        )?;

        let request: AdvanceFundsRequest = self.advance_funds_request(context)?;

        //create the protocol
        let mut protocol = self.load_or_create_protocol();

        let accept_pegin_utxo =
            self.accept_pegin_utxo(context, &request.committee_id, request.slot_index)?;
        let accept_pegin_output_amount = accept_pegin_utxo.2.unwrap();

        // NOTE: This is read from storage now, it will be replaced with the wallet request in the future.
        let input_utxo = self.advance_funds_input_utxo(context)?;
        info!("Input UTXO: {:#?}", input_utxo);

        let operator_input_tx_name = "ADVANCE_FUNDS_INPUT_TX";
        create_transaction_reference(
            &mut protocol,
            &operator_input_tx_name,
            &mut [input_utxo.clone()].to_vec(),
        )?;

        // Connect the operator input tx with the advance funds tx
        protocol.add_connection(
            "input",
            &operator_input_tx_name,
            (input_utxo.1 as usize).into(),
            ADVANCE_FUNDS_TX,
            InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
            None,
            Some(input_utxo.0),
        )?;

        let op_take_utxo = self.operator_take_utxo(context)?;
        info!("Operator take UTXO: {:#?}", op_take_utxo);
        if op_take_utxo.is_some() {
            let op_take_utxo = op_take_utxo.clone().unwrap();
            let operator_take_tx_name = "PREV_OPERATOR_TAKE_TX";

            create_transaction_reference(
                &mut protocol,
                &operator_take_tx_name,
                &mut [op_take_utxo.clone()].to_vec(),
            )?;

            // Connect the operator take utxo with the advance funds tx
            protocol.add_connection(
                "input",
                &operator_take_tx_name,
                OutputSpec::Index(op_take_utxo.1 as usize),
                ADVANCE_FUNDS_TX,
                InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::Segwit),
                None,
                Some(op_take_utxo.0),
            )?;
        }

        // Add user output
        let user_wpkh = request
            .user_pubkey
            .wpubkey_hash()
            .expect("key is compressed");
        let user_script_pubkey = ScriptBuf::new_p2wpkh(&user_wpkh);

        let user_amount = self.checked_sub(accept_pegin_output_amount, USER_TAKE_FEE)?;
        protocol.add_transaction_output(
            ADVANCE_FUNDS_TX,
            &OutputType::SegwitPublicKey {
                value: user_amount.into(),
                script_pubkey: user_script_pubkey.clone(),
                public_key: request.user_pubkey,
            },
        )?;

        // Add op return output
        let script_op_return = op_return_script(request.pegout_id.clone())?;
        protocol.add_transaction_output(
            ADVANCE_FUNDS_TX,
            &OutputType::segwit_unspendable(script_op_return.get_script().clone())?,
        )?;

        // Add the operator change output if needed
        let mut input_amount = input_utxo.2.unwrap();

        if op_take_utxo.is_some() {
            input_amount += op_take_utxo.unwrap().2.unwrap();
        }

        let op_change = self.checked_sub(
            input_amount + USER_TAKE_FEE,
            accept_pegin_output_amount + request.fee,
        )?;
        if op_change > dust_value() {
            let op_wpkh = self
                .my_dispute_key(context)?
                .wpubkey_hash()
                .expect("key is compressed");

            let op_script_pubkey = ScriptBuf::new_p2wpkh(&op_wpkh);

            protocol.add_transaction_output(
                ADVANCE_FUNDS_TX,
                &OutputType::SegwitPublicKey {
                    value: op_change.into(),
                    script_pubkey: op_script_pubkey.clone(),
                    public_key: request.my_take_pubkey,
                },
            )?;
        }

        let dispute_protocol_id =
            get_dispute_core_pid(request.committee_id, &request.my_take_pubkey);

        self.save_pegout_id(
            context,
            dispute_protocol_id,
            request.pegout_id,
            request.slot_index,
        )?;

        protocol.build(&context.key_manager, &self.ctx.protocol_name)?;
        info!("\n{}", protocol.visualize(GraphOptions::EdgeArrows)?);
        self.save_protocol(protocol)?;
        Ok(())
    }

    fn get_transaction_by_name<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        _context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        match name {
            ADVANCE_FUNDS_TX => Ok(self.advance_funds_tx()?),
            _ => Err(BitVMXError::InvalidTransactionName(name.to_string())),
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
            "Advance funds protocol received news of transaction: {}, txid: {} with {} confirmations",
            tx_name, tx_id, tx_status.confirmations()
        );

        if tx_name == ADVANCE_FUNDS_TX {
            if !matches!(tx_status, TransactionStatus::Confirmed { .. }) {
                return Ok(ResultDisposition::NoOp(NoOpReason::Stale));
            }
            return self.confirm_advance(context, tx_id);
        }

        Ok(ResultDisposition::Success)
    }

    fn setup_complete<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // This is called after the protocol is built and ready to be used
        info!(
            "AdvanceFundsProtocol setup complete for program {}",
            self.ctx.id
        );

        let txid = self.dispatch_advance_funds_tx(context)?;
        self.send_funds_advanced(&context, txid)?;

        Ok(())
    }

    // Override setup_steps to only use KeysStep
    fn setup_steps(&self) -> Vec<SetupStepName> {
        vec![SetupStepName::Keys]
    }
}

impl AdvanceFundsProtocol {
    pub fn new(ctx: ProtocolContext) -> Self {
        Self { ctx }
    }

    pub(super) fn confirm_advance<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_id: Txid,
    ) -> Result<ResultDisposition, BitVMXError> {
        let confirmations = self
            .requested_confirmations(context)
            .unwrap_or(context.finality);
        let retry = ResultDisposition::Retry(RetryReason::NewsNotReady { retry_after: None });
        let current = context.bitcoin_coordinator.get_transaction(tx_id)?;
        let TransactionStatus::Confirmed {
            ref tx,
            block_hash,
            block_height,
            ..
        } = current
        else {
            return Ok(retry);
        };
        if !current.is_finalized(confirmations) {
            return Ok(retry);
        }
        let request = self.advance_funds_request(context)?;
        let id = get_dispute_core_pid(request.committee_id, &request.my_take_pubkey);
        let store = storage(&self.ctx)?;
        let previous = Hold::load(store, (id, request.slot_index))?;
        if let Some(hold) = &previous {
            if hold.program != self.ctx.id
                || hold.expected.txid != tx_id
                || hold.expected.pegout_id != request.pegout_id
            {
                return Err(BitVMXError::InvalidState(
                    "Conflicting payment for dispute slot".into(),
                ));
            }
            if hold.proof_block == block_hash {
                return Ok(ResultDisposition::NoOp(NoOpReason::Duplicate));
            }
        }
        let script = op_return_script(request.pegout_id.clone())?;
        if tx.compute_txid() != tx_id
            || tx.output.get(1).map(|o| &o.script_pubkey) != Some(script.get_script())
        {
            return Err(BitVMXError::InvalidState(
                "Advance does not match request".into(),
            ));
        }
        let Some(block) = context
            .bitcoin_coordinator
            .get_block(block_height, &block_hash)?
        else {
            return Ok(retry);
        };
        Self::send_spv(
            context,
            self.ctx.id,
            tx_id,
            request.committee_id,
            request.slot_index,
            request.pegout_id.clone(),
            block,
        )?;
        if let Some(mut hold) = previous {
            hold.proof_block = block_hash;
            hold.save(store)?;
            return Ok(ResultDisposition::Success);
        }
        if !self.is_initial_deposit_tx_dispatched(context, &request.committee_id)? {
            self.dispatch_op_initial_deposit_tx(
                context,
                &request.committee_id,
                &request.my_take_pubkey,
            )?;
        }
        self.update_advance_funds_input(context, tx)?;
        let core = self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, id)?;
        let deposit = core.get_transaction_id_by_name(OP_INITIAL_DEPOSIT_TX)?;
        Hold::new(
            &self.ctx,
            request,
            tx_id,
            block_hash,
            deposit,
            confirmations,
        )?
        .enqueue(store)?;
        Ok(ResultDisposition::Success)
    }

    fn advance_funds_request<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<AdvanceFundsRequest, BitVMXError> {
        let request = context
            .globals
            .get_var(&self.ctx.id, &AdvanceFundsRequest::name())?
            .ok_or_else(|| BitVMXError::InvalidState("Missing advance request".into()))?
            .string()?;

        let request: AdvanceFundsRequest = serde_json::from_str(&request)?;
        Ok(request)
    }

    fn advance_funds_input_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(&self.committee_id(context)?, &ADVANCE_FUNDS_INPUT)?
            .unwrap()
            .utxo()?)
    }

    fn operator_take_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Option<PartialUtxo>, BitVMXError> {
        let var = context
            .globals
            .get_var(&self.committee_id(context)?, &LAST_OPERATOR_TAKE_UTXO)?;

        match var {
            Some(value) => Ok(Some(value.utxo()?)),
            None => Ok(None),
        }
    }

    fn accept_pegin_utxo<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: &Uuid,
        slot_index: usize,
    ) -> Result<PartialUtxo, BitVMXError> {
        Ok(context
            .globals
            .get_var(committee_id, &indexed_name(ACCEPT_PEGIN_TX, slot_index))?
            .unwrap()
            .utxo()?)
    }

    fn is_initial_deposit_tx_dispatched<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: &Uuid,
    ) -> Result<bool, BitVMXError> {
        let dispatched = context
            .globals
            .get_var(committee_id, OP_INITIAL_DEPOSIT_FLAG)?
            .unwrap_or_else(|| VariableTypes::Bool(false))
            .bool()?;

        Ok(dispatched)
    }

    fn dispatch_op_initial_deposit_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: &Uuid,
        pubkey: &PublicKey,
    ) -> Result<(), BitVMXError> {
        let dispute_protocol_id = get_dispute_core_pid(*committee_id, pubkey);

        let dispute_core =
            self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, dispute_protocol_id)?;

        let tx_name = OP_INITIAL_DEPOSIT_TX;
        let (tx, speedup) = dispute_core.get_transaction_by_name(&tx_name, context)?;
        let txid = tx.compute_txid();

        context.bitcoin_coordinator.dispatch(
            tx.clone(),
            speedup,
            Context::ProgramId(dispute_core.context().id).to_string()?,
            None,
            self.requested_confirmations(context),
        )?;

        info!("{} dispatched with txid: {}", tx_name, txid);

        // Set the initial deposit flag to true
        context.globals.set_var(
            &self.committee_id(context)?,
            OP_INITIAL_DEPOSIT_FLAG,
            VariableTypes::Bool(true),
        )?;
        Ok(())
    }

    pub(super) fn save_pegout_id<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        dispute_protocol_id: Uuid,
        pegout_id: Vec<u8>,
        slot_index: usize,
    ) -> Result<(), BitVMXError> {
        if Hold::load(storage(&self.ctx)?, (dispute_protocol_id, slot_index))?
            .is_some_and(|hold| hold.expected.pegout_id != pegout_id)
        {
            return Err(BitVMXError::InvalidState(
                "Dispute slot already bound to another advance".into(),
            ));
        }
        context.globals.set_var(
            &dispute_protocol_id,
            &indexed_name(PEGOUT_ID, slot_index),
            VariableTypes::Input(pegout_id.clone()),
        )?;
        Ok(())
    }

    fn my_dispute_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PublicKey, BitVMXError> {
        let my_index = self.find_my_index(context)?;

        let committee = self.committee(context)?;
        Ok(committee.members[my_index].dispute_key.clone())
    }

    fn committee<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Committee, BitVMXError> {
        let committee_id = self.committee_id(context)?;

        let committee = context
            .globals
            .get_var(&committee_id, &Committee::name())?
            .unwrap()
            .string()?;

        let committee: Committee = serde_json::from_str(&committee)?;
        Ok(committee)
    }

    fn committee_id<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Uuid, BitVMXError> {
        Ok(self.advance_funds_request(context)?.committee_id)
    }

    fn find_my_index<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<usize, BitVMXError> {
        let my_key = self.advance_funds_request(context)?.my_take_pubkey;

        let committee = self.committee(context)?;
        for (i, member) in committee.members.iter().enumerate() {
            if member.take_key == my_key {
                return Ok(i);
            }
        }

        Err(BitVMXError::InvalidParticipant(
            "My dispute key not found in committee".to_string(),
        ))
    }

    fn update_advance_funds_input<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx: &Transaction,
    ) -> Result<(), BitVMXError> {
        const CHANGE_INDEX: usize = 2;
        if tx.output.len() < CHANGE_INDEX + 1 {
            info!(
                "Transaction {:#?} has less than 3 outputs, skipping advance funds input update",
                tx
            );
            return Ok(());
        }

        let amount = tx.output[CHANGE_INDEX].value.to_sat();

        let utxo = (
            tx.compute_txid(),
            CHANGE_INDEX as u32,
            Some(amount),
            Some(get_operator_output_type(
                &self.my_dispute_key(context)?,
                amount,
            )?),
        );

        context.globals.set_var(
            &self.committee_id(context)?,
            &ADVANCE_FUNDS_INPUT,
            VariableTypes::Utxo(utxo),
        )?;
        Ok(())
    }

    fn dispatch_advance_funds_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Txid, BitVMXError> {
        info!(
            "Dispatching {} transaction from protocol {}",
            ADVANCE_FUNDS_TX, self.ctx.id
        );

        // Get the signed transaction
        let (tx, speedup) = self.advance_funds_tx()?;
        let txid = tx.compute_txid();

        info!("Auto-dispatching ADVANCE_FUNDS_TX transaction: {}", txid);

        // Dispatch the transaction through the bitcoin coordinator
        context.bitcoin_coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(self.ctx.id).to_string()?,
            None,
            self.requested_confirmations(context),
        )?;

        info!("{} dispatched with txid: {}", ADVANCE_FUNDS_TX, txid);

        Ok(txid)
    }

    fn advance_funds_tx(&self) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let name = ADVANCE_FUNDS_TX;
        let mut protocol = self.load_protocol()?;
        let tx = protocol.transaction_by_name(name)?;

        let mut inputs = vec![InputSigningInfo::Edcsa { input_index: 0 }];
        if tx.input.len() > 1 {
            inputs.push(InputSigningInfo::Edcsa { input_index: 1 });
        }

        let args = collect_input_signatures(&mut protocol, name, &inputs)?;
        let tx2send = protocol.transaction_to_send(name, &args)?;
        Ok((tx2send, None))
    }

    fn send_funds_advanced<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        txid: Txid,
    ) -> Result<(), BitVMXError> {
        let request: AdvanceFundsRequest = self.advance_funds_request(context)?;

        let funds_advanced = FundsAdvanced {
            txid: txid,
            committee_id: request.committee_id,
            slot_index: request.slot_index,
            pegout_id: request.pegout_id,
        };

        let data = serde_json::to_string(&OutgoingBitVMXApiMessages::Variable(
            self.ctx.id,
            FundsAdvanced::name(),
            VariableTypes::String(serde_json::to_string(&funds_advanced)?),
        ))?;

        info!(
            id = self.ctx.my_idx,
            "Sending funds advanced data for AdvanceFunds: {}", data
        );

        // Send the funds advanced data to the broker channel
        context
            .broker_channel
            .send_service(&context.components_config.l2, data)?;

        Ok(())
    }

    pub(super) fn send_spv<BC: BitcoinCoordinatorApi>(
        context: &ProgramContext<BC>,
        program: Uuid,
        txid: Txid,
        committee_id: Uuid,
        slot_index: usize,
        pegout_id: Vec<u8>,
        block: bitcoin_coordinator::FullBlock,
    ) -> Result<(), BitVMXError> {
        let proof = Some(get_spv_proof(txid, block)?);

        let response = FundsAdvanceSPV {
            txid,
            committee_id,
            slot_index,
            pegout_id,
            spv_proof: proof,
        };

        let data = serde_json::to_string(&OutgoingBitVMXApiMessages::Variable(
            program,
            FundsAdvanceSPV::name(),
            VariableTypes::String(serde_json::to_string(&response)?),
        ))?;

        info!(
            %program,
            "Sending funds advance SPV data for AdvanceFunds: {}", data
        );

        context
            .broker_channel
            .send_service(&context.components_config.l2, data)?;

        Ok(())
    }
}
