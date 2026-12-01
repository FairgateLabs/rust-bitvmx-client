use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::types::ResultDisposition;
use std::collections::HashMap;

use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    program::{
        participant::{ParticipantKeyDeclaration, ParticipantKeys, PublicKeyType},
        protocols::{
            protocol_handler::{ProtocolContext, ProtocolHandler},
            union::{
                common::{collect_input_signatures, InputSigningInfo},
                types::{
                    enabler_value, Committee, RejectPeginData, REJECT_PEGIN_TX, REQUEST_PEGIN_TX,
                    SPEEDUP_KEY, SPEEDUP_VALUE,
                },
            },
        },
        setup::steps::SetupStepName,
        variables::VariableTypes,
    },
    types::ProgramContext,
};
use bitcoin::{PublicKey, Transaction, Txid};
use bitcoin_coordinator::NewsKind;
use key_manager::key_type::BitcoinKeyType;
use protocol_builder::{
    builder::Protocol,
    graph::graph::GraphOptions,
    scripts::{verify_signature, SignMode},
    types::{
        connection::InputSpec,
        input::{SighashType, SpendMode},
        output::SpeedupData,
        OutputType, Utxo,
    },
};
use serde::{Deserialize, Serialize};
use tracing::info;
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
pub struct RejectPegInProtocol {
    ctx: ProtocolContext,
}

impl ProtocolHandler for RejectPegInProtocol {
    fn context(&self) -> &ProtocolContext {
        &self.ctx
    }

    fn context_mut(&mut self) -> &mut ProtocolContext {
        &mut self.ctx
    }

    fn setup_steps(&self) -> Vec<SetupStepName> {
        // Rejection uses one member's existing dispute key, not MuSig2.
        // KeysStep builds the graph and creates the speedup key. Program's
        // finalization still signs the selected script leaf before dispatch.
        vec![SetupStepName::Keys]
    }

    fn generate_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &mut ProgramContext<BC>,
    ) -> Result<ParticipantKeyDeclaration, BitVMXError> {
        let keys = &mut vec![];
        let speedup_key = context.key_manager.next_keypair(BitcoinKeyType::P2tr)?;

        keys.push((
            SPEEDUP_KEY.to_string(),
            PublicKeyType::Public(speedup_key.clone()),
        ));

        context.globals.set_var(
            &self.ctx.id,
            SPEEDUP_KEY,
            VariableTypes::PubKey(speedup_key),
        )?;
        ParticipantKeyDeclaration::new(keys.to_vec(), vec![])
    }

    fn build<BC: BitcoinCoordinatorApi>(
        &self,
        _keys: Vec<ParticipantKeys>,
        _computed_aggregated: HashMap<String, PublicKey>,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        let data: RejectPeginData = self.reject_pegin(context)?;
        let committee = self.committee(context, data.committee_id)?;
        self.set_requested_confirmations(context, committee.settings.reject_pegin_confirmations)?;

        let pegin_request_txid = data.txid;
        let take_aggregated_key = committee.take_aggregated_key;
        let mut protocol = self.load_or_create_protocol();

        let mut enabler_scripts = vec![];
        for member in &committee.members {
            enabler_scripts.push(verify_signature(&member.dispute_key, SignMode::Single)?)
        }

        // External connection from request peg-in to accept peg-in
        protocol.add_external_transaction(REQUEST_PEGIN_TX)?;
        protocol.add_unknown_outputs(REQUEST_PEGIN_TX, 2)?;

        // External connection from request peg-in to accept peg-in
        protocol.add_connection(
            "accept_enabler_conn",
            REQUEST_PEGIN_TX,
            OutputType::taproot(enabler_value(), &take_aggregated_key, &enabler_scripts)?.into(),
            REJECT_PEGIN_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: data.member_index,
                },
            ),
            None,
            Some(pegin_request_txid),
        )?;

        let speedup_key = self.my_speedup_key(context)?;

        protocol.add_transaction_output(
            REJECT_PEGIN_TX,
            &OutputType::segwit_key(SPEEDUP_VALUE, &speedup_key)?,
        )?;

        protocol.build(&context.key_manager, &self.ctx.protocol_name)?;
        info!("\n{}", protocol.visualize(GraphOptions::EdgeArrows)?);
        self.save_protocol(protocol)?;

        Ok(())
    }

    fn get_transaction_by_name<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        if name == REJECT_PEGIN_TX {
            self.reject_tx(context)
        } else {
            Err(BitVMXError::InvalidTransactionName(name.to_string()))
        }
    }

    fn notify_news<BC: BitcoinCoordinatorApi>(
        &self,
        tx_id: Txid,
        _vout: Option<u32>,
        kind: NewsKind,
        _context: String,
        _program_context: &ProgramContext<BC>,
    ) -> Result<ResultDisposition, BitVMXError> {
        // TODO: The unreachable kinds are not handled by this protocol yet.
        let NewsKind::Transaction {
            status: tx_status, ..
        } = kind
        else {
            return Ok(ResultDisposition::Success);
        };
        let tx_name = self.get_transaction_name_by_id(tx_id)?;
        info!(
            "Reject Pegin protocol received news of transaction: {}, txid: {} with {} confirmations",
            tx_name, tx_id, tx_status.confirmations()
        );

        Ok(ResultDisposition::Success)
    }

    fn setup_complete<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // This is called after the protocol is built and ready to be used
        // self.send_pegin_accepted(&program_context, &take_aggregated_key)?;
        let (tx, speedup) = self.reject_tx(context)?;
        info!(
            id = self.ctx.my_idx,
            "Auto-dispatching {} transaction: {}",
            REJECT_PEGIN_TX,
            tx.compute_txid()
        );

        // Dispatch the transaction through the bitcoin coordinator
        context.bitcoin_coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(self.ctx.id).to_string()?,
            None, // Dispatch immediately
            self.requested_confirmations(context),
        )?;

        info!(
            id = self.ctx.my_idx,
            "RejectPegInProtocol setup complete for program {}", self.ctx.id
        );
        Ok(())
    }
}

impl RejectPegInProtocol {
    pub fn new(ctx: ProtocolContext) -> Self {
        Self { ctx }
    }

    fn reject_pegin<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<RejectPeginData, BitVMXError> {
        let data = context
            .globals
            .get_var(&self.ctx.id, &RejectPeginData::name())?
            .unwrap()
            .string()?;

        let data: RejectPeginData = serde_json::from_str(&data)?;
        Ok(data)
    }

    fn reject_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let member_leaf_index = self.reject_pegin(context)?.member_index;
        let name = REJECT_PEGIN_TX;

        info!(
            id = self.ctx.my_idx,
            "Loading {} for RejectPeginProtocol. Member leaf index: {}", name, member_leaf_index
        );

        let mut protocol: Protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::ScriptSpend {
                input_index: 0,
                script_index: member_leaf_index,
                winternitz_data: None,
            }],
        )?;

        let tx = self.load_protocol()?.transaction_to_send(name, &args)?;

        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            (tx.output.len() - 1) as u32,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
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
}
