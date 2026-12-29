mod shared;
pub use shared::*;

use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use bitcoin::{PublicKey, ScriptBuf, Txid};
use key_manager::{key_manager::KeyManager, winternitz};
use protocol_builder::{
    builder::Protocol,
    errors::ProtocolBuilderError,
    scripts::{ProtocolScript, SignMode},
    types::{input::SpendMode, output::AmountType, InputArgs, OutputType},
};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    errors::BitVMXError,
    program::{
        participant::ParticipantRole,
        protocols::union::types::{
            Committee, DisputeTxNotification, DisputeTxType, PenalizedMember, ACCEPT_PEGIN_TX,
            MY_IDX, OP_CLAIM_GATE, REIMBURSEMENT_KICKOFF_HEIGHT, REVEAL_HEIGHT, REVEAL_IN_PROGRESS,
            REVEAL_OP_STOPPER_CONSUMED, SPEEDUP_VALUE, WT_CLAIM_GATE,
        },
        variables::{PartialUtxo, VariableTypes},
    },
    spv_proof::get_spv_proof,
    types::{OutgoingBitVMXApiMessages, ProgramContext},
};

pub fn get_accept_pegin_txid<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    committee_id: Uuid,
    slot_index: usize,
) -> Result<Txid, BitVMXError> {
    context
        .globals
        .get_var(&committee_id, &indexed_name(ACCEPT_PEGIN_TX, slot_index))?
        .ok_or_else(|| {
            BitVMXError::InvalidParameter(format!(
                "Accept pegin transaction not found for committee {committee_id}, slot {slot_index}"
            ))
        })?
        .utxo()
        .map(|utxo| utxo.0)
}

#[allow(clippy::too_many_arguments)]
pub fn send_dispute_tx_notification<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    program_id: Uuid,
    member_index: usize,
    txid: Txid,
    kickoff_txid: Txid,
    committee_id: Uuid,
    slot_index: usize,
    tx_type: DisputeTxType,
) -> Result<(), BitVMXError> {
    let proof = match context.bitcoin_coordinator.get_confirming_block(txid) {
        Ok(Some(block)) => Some(get_spv_proof(txid, block)?),
        Ok(None) => {
            warn!("Transaction {txid} is not confirmed yet, skipping SPV proof");
            None
        }
        Err(error) => {
            warn!("Failed to retrieve transaction info for txid {txid}: {error:?}");
            None
        }
    };
    let accept_pegin_txid = match get_accept_pegin_txid(context, committee_id, slot_index) {
        Ok(accept_pegin_txid) => Some(accept_pegin_txid),
        Err(error) => {
            warn!(
                "Failed to retrieve accept pegin txid for committee {committee_id}, slot {slot_index}: {error:?}"
            );
            None
        }
    };
    let notification = DisputeTxNotification {
        txid,
        kickoff_txid,
        accept_pegin_txid,
        committee_id,
        slot_index,
        spv_proof: proof,
        tx_type: tx_type.clone(),
    };
    let data = serde_json::to_string(&OutgoingBitVMXApiMessages::Variable(
        program_id,
        DisputeTxNotification::name(),
        VariableTypes::String(serde_json::to_string(&notification)?),
    ))?;

    info!(
        id = member_index,
        "Sending {tx_type:#?} dispute SPV data: {data}"
    );
    context
        .broker_channel
        .send_service(&context.components_config.l2, data)?;
    Ok(())
}

pub fn create_transaction_reference(
    protocol: &mut protocol_builder::builder::Protocol,
    tx_name: &str,
    utxos: &mut Vec<PartialUtxo>,
) -> Result<(), BitVMXError> {
    if utxos.is_empty() {
        return Err(BitVMXError::InvalidParameter("UTXOs list is empty".into()));
    }

    // Create transaction
    protocol.add_external_transaction_with_txid(tx_name, utxos[0].0)?;

    // Sort UTXOs by index
    utxos.sort_by_key(|utxo| utxo.1);

    let mut last_index = 0;

    for (i, utxo) in utxos.iter().enumerate() {
        let index = utxo.1;

        // Handle missing outputs BEFORE the first UTXO
        if i == 0 && index > 0 {
            protocol.add_unknown_outputs(tx_name, index)?;
        } else if index > last_index + 1 {
            let gap = index - last_index - 1;
            protocol.add_unknown_outputs(tx_name, gap)?;
        }

        // Add the UTXO
        protocol.add_transaction_output(tx_name, &utxo.3.clone().unwrap())?;

        last_index = index;
    }

    Ok(())
}

pub fn extract_index(full_name: &str, tx_name: &str) -> Result<usize, BitVMXError> {
    let prefix = format!("{}_", tx_name);
    let slot_index = full_name
        .strip_prefix(&prefix)
        .ok_or_else(|| {
            BitVMXError::InvalidTransactionName(format!(
                "'{}' does not match expected format '{}{{slot_index}}'",
                full_name, prefix
            ))
        })?
        .parse::<usize>()
        .map_err(|_| {
            BitVMXError::InvalidTransactionName(format!(
                "Could not parse slot_index from: {}",
                full_name
            ))
        })?;

    Ok(slot_index)
}

pub fn extract_double_index(input: &str) -> Result<(usize, usize), BitVMXError> {
    let parts: Vec<&str> = input.split('_').collect();
    if parts.len() < 2 {
        return Err(BitVMXError::InvalidParameter(format!(
            "Input '{}' does not contain two indices separated by '_'",
            input
        )));
    }
    let len = parts.len();

    let index2 = parts[len - 2].parse::<usize>().map_err(|_| {
        BitVMXError::InvalidParameter(format!(
            "Could not parse second index from part: '{}'",
            parts[0]
        ))
    })?;

    let index1 = parts[len - 1].parse::<usize>().map_err(|_| {
        BitVMXError::InvalidParameter(format!(
            "Could not parse first index from part: '{}'",
            parts[1]
        ))
    })?;

    Ok((index2, index1))
}

pub fn extract_triple_index(input: &str) -> Result<(usize, usize, usize), BitVMXError> {
    let mut parts = input.rsplit('_');
    let index3 = parts
        .next()
        .and_then(|part| part.parse::<usize>().ok())
        .ok_or_else(|| BitVMXError::InvalidParameter(format!("Invalid third index in {input}")))?;
    let index2 = parts
        .next()
        .and_then(|part| part.parse::<usize>().ok())
        .ok_or_else(|| BitVMXError::InvalidParameter(format!("Invalid second index in {input}")))?;
    let index1 = parts
        .next()
        .and_then(|part| part.parse::<usize>().ok())
        .ok_or_else(|| BitVMXError::InvalidParameter(format!("Invalid first index in {input}")))?;

    Ok((index1, index2, index3))
}

pub fn extract_index_from_claim_gate(input: &str) -> Result<(usize, usize), BitVMXError> {
    let prefix = if input.starts_with(WT_CLAIM_GATE) {
        WT_CLAIM_GATE
    } else if input.starts_with(OP_CLAIM_GATE) {
        OP_CLAIM_GATE
    } else {
        return Err(BitVMXError::InvalidParameter(format!(
            "Input '{}' does not start with expected prefixes",
            input
        )));
    };

    let prefix = &format!("{}_", prefix);
    let rest = input.strip_prefix(prefix).ok_or_else(|| {
        BitVMXError::InvalidParameter(format!(
            "Input '{}' does not match expected format '{}{{a}}_{{b}}'",
            input, prefix
        ))
    })?;
    let parts: Vec<&str> = rest.split('_').collect();
    let a: usize = parts[0].parse().map_err(|_| {
        BitVMXError::InvalidParameter(format!(
            "Could not parse first index from part: '{}'",
            parts[0]
        ))
    })?;
    let b: usize = parts[1].parse().map_err(|_| {
        BitVMXError::InvalidParameter(format!(
            "Could not parse second index from part: '{}'",
            parts[1]
        ))
    })?;
    Ok((a, b))
}

pub fn get_operator_output_type(
    dispute_key: &PublicKey,
    amount: u64,
) -> Result<OutputType, BitVMXError> {
    let wpkh = dispute_key.wpubkey_hash().expect("key is compressed");
    let script_pubkey = ScriptBuf::new_p2wpkh(&wpkh);

    Ok(OutputType::SegwitPublicKey {
        value: amount.into(),
        script_pubkey,
        public_key: *dispute_key,
    })
}

pub fn get_initial_deposit_output_type(
    amount: AmountType,
    internal_key: &PublicKey,
    script: &[ProtocolScript],
) -> Result<OutputType, BitVMXError> {
    Ok(OutputType::taproot(amount, &internal_key, script)?)
}

/// Size in vB used for every output in `estimate_fee`: a P2TR output (8 value + 1 length + 34
/// script). It also covers P2WPKH (31 vB) and P2WSH (43 vB) outputs.
const ESTIMATE_OUTPUT_VBYTES: u64 = 43;

/// Rough upper-bound estimate of a fee: every output is priced as P2TR and every input at 68 vB.
///
/// For the two disabler directories (`OP_DISABLER_DIRECTORY_TX`, `WT_DISABLER_DIRECTORY_TX`: two
/// taproot key-path inputs, taproot outputs and one P2WPKH speedup output) it stays at least
/// 66 vB above the real size at any output count. This is not a guarantee for arbitrary scripts or
/// witnesses.
pub fn estimate_fee(input_quantity: usize, output_quantity: usize, fee_rate: u64) -> u64 {
    (46 + input_quantity as u64 * 68 + output_quantity as u64 * ESTIMATE_OUTPUT_VBYTES) * fee_rate
}

pub fn get_dispatch_action(block_height: Option<u32>) -> String {
    if block_height.is_some() {
        "scheduled".to_string()
    } else {
        "dispatched".to_string()
    }
}

pub struct WinternitzData<'a> {
    pub data: Vec<u8>,
    pub key_type: winternitz::WinternitzType,
    pub key_name: String,
    pub key_manager: &'a KeyManager,
}

pub enum InputSigningInfo<'a> {
    // Used to retrieve input's signatures that have been signed in build process
    KeySpend {
        input_index: usize,
    },
    ScriptSpend {
        input_index: usize,
        script_index: usize,
        winternitz_data: Option<WinternitzData<'a>>,
    },
    Edcsa {
        input_index: usize,
    },
    // Used to sign inputs at the moment
    SignTaproot {
        input_index: usize,
        script_index: Option<usize>,
        key_manager: &'a KeyManager,
        id: String,
    },
    SignEdcsa {
        input_index: usize,
        key_manager: &'a KeyManager,
    },
}

impl<'a> InputSigningInfo<'a> {
    pub fn get_input_signature(
        &self,
        name: &str,
        protocol: &mut Protocol,
    ) -> Result<InputArgs, BitVMXError> {
        match self {
            InputSigningInfo::KeySpend { input_index } => {
                self.get_key_spend_signature(name, *input_index, protocol)
            }
            InputSigningInfo::ScriptSpend {
                input_index,
                script_index,
                winternitz_data,
            } => self.get_script_spend_signature(
                name,
                *input_index,
                *script_index,
                winternitz_data,
                protocol,
            ),
            InputSigningInfo::Edcsa { input_index } => {
                self.get_ecdsa_signature(name, *input_index, protocol)
            }
            InputSigningInfo::SignTaproot {
                input_index,
                script_index,
                key_manager,
                id,
            } => self.sign_taproot(name, *input_index, *script_index, key_manager, id, protocol),
            InputSigningInfo::SignEdcsa {
                input_index,
                key_manager,
            } => self.sign_ecdsa(name, *input_index, key_manager, protocol),
        }
    }

    pub fn get_key_spend_signature(
        &self,
        name: &str,
        input_index: usize,
        protocol: &mut Protocol,
    ) -> Result<InputArgs, BitVMXError> {
        let signature = protocol
            .input_taproot_key_spend_signature(name, input_index)?
            .ok_or_else(|| BitVMXError::MissingInputSignature {
                tx_name: name.to_string(),
                input_index,
                script_index: None,
            })?;

        let mut args = InputArgs::new_taproot_key_args();
        args.push_taproot_signature(signature)?;

        Ok(args)
    }

    pub fn get_script_spend_signature(
        &self,
        name: &str,
        input_index: usize,
        script_index: usize,
        winternitz_data: &Option<WinternitzData>,
        protocol: &mut Protocol,
    ) -> Result<InputArgs, BitVMXError> {
        let signature = protocol
            .input_taproot_script_spend_signature(name, input_index, script_index)?
            .ok_or_else(|| BitVMXError::MissingInputSignature {
                tx_name: name.to_string(),
                input_index,
                script_index: Some(script_index),
            })?;

        let mut args = InputArgs::new_taproot_script_args(script_index);

        if let Some(wt_data) = winternitz_data {
            let script =
                protocol.get_script_to_spend(name, input_index as u32, script_index as u32)?;

            // TODO: Should we use get_keys() instead and iterate over them to sign all?
            // In that case data should be a vector of data to sign.
            let key = script.get_key(&wt_data.key_name).ok_or_else(|| {
                        BitVMXError::InvalidParameter(format!(
                            "Winternitz key '{}' not found in script. Tx name: {}. Input index: {}. Script index: {}",
                            wt_data.key_name, name, input_index, script_index
                        ))
                    })?;

            let wt_signature = wt_data.key_manager.sign_winternitz_message_by_index(
                wt_data.data.as_slice(),
                wt_data.key_type,
                key.derivation_index(),
            )?;
            args.push_winternitz_signature(wt_signature);
        }

        args.push_taproot_signature(signature)?;
        Ok(args)
    }

    pub fn get_ecdsa_signature(
        &self,
        name: &str,
        input_index: usize,
        protocol: &mut Protocol,
    ) -> Result<InputArgs, BitVMXError> {
        let signature = protocol
            .input_ecdsa_signature(name, input_index)?
            .ok_or_else(|| BitVMXError::MissingInputSignature {
                tx_name: name.to_string(),
                input_index,
                script_index: None,
            })?;
        let mut args = InputArgs::new_segwit_args();
        args.push_ecdsa_signature(signature)?;
        Ok(args)
    }

    pub fn sign_taproot(
        &self,
        name: &str,
        input_index: usize,
        script_index: Option<usize>,
        key_manager: &KeyManager,
        id: &str,
        protocol: &mut Protocol,
    ) -> Result<InputArgs, BitVMXError> {
        let spend_mode = if script_index.is_some() {
            SpendMode::Script {
                leaf: script_index.unwrap(),
            }
        } else {
            SpendMode::KeyOnly {
                key_path_sign: SignMode::Single,
            }
        };

        let signatures = protocol
            .sign_taproot_input(name, input_index, &spend_mode, key_manager, &id)
            .map_err(|e| BitVMXError::ErrorSigningInput {
                tx_name: name.to_string(),
                input_index,
                script_index: None,
                source: e,
            })?;

        let (sig_index, mut args) = if let Some(script_idx) = script_index {
            (script_idx, InputArgs::new_taproot_script_args(script_idx))
        } else {
            (signatures.len() - 1, InputArgs::new_taproot_key_args())
        };
        let signature = signatures[sig_index].ok_or_else(|| BitVMXError::ErrorSigningInput {
            tx_name: name.to_string(),
            input_index,
            script_index,
            source: ProtocolBuilderError::MissingSignature,
        })?;

        args.push_taproot_signature(signature)?;
        Ok(args)
    }

    pub fn sign_ecdsa(
        &self,
        name: &str,
        input_index: usize,
        key_manager: &KeyManager,
        protocol: &mut Protocol,
    ) -> Result<InputArgs, BitVMXError> {
        let signature = protocol
            .sign_ecdsa_input(name, input_index, key_manager)
            .map_err(|e| BitVMXError::ErrorSigningInput {
                tx_name: name.to_string(),
                input_index,
                script_index: None,
                source: e,
            })?;
        let mut args = InputArgs::new_segwit_args();
        args.push_ecdsa_signature(signature)?;
        Ok(args)
    }
}

pub fn collect_input_signatures(
    protocol: &mut Protocol,
    name: &str,
    signing_infos: &Vec<InputSigningInfo>,
) -> Result<Vec<InputArgs>, BitVMXError> {
    let mut input_args = Vec::new();

    for info in signing_infos {
        input_args.push(info.get_input_signature(name, protocol)?);
    }

    Ok(input_args)
}

/// Clears the REVEAL_IN_PROGRESS marker of a dispute core only if it is set for `slot_index`: the
/// confirmation of an old slot never clears the marker of a later one. Returns whether it cleared.
pub fn clear_reveal_in_progress_for_slot<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    dispute_core_id: &Uuid,
    slot_index: usize,
) -> Result<bool, BitVMXError> {
    let in_progress = match context
        .globals
        .get_var(dispute_core_id, REVEAL_IN_PROGRESS)?
    {
        Some(var) => Some(var.number()?),
        None => None,
    };
    if in_progress != Some(slot_index as u32) {
        info!(
            "Not cleaning {} for dispute core {}: it is {:?} and the confirmed slot is {}",
            REVEAL_IN_PROGRESS, dispute_core_id, in_progress, slot_index
        );
        return Ok(false);
    }
    context
        .globals
        .unset_var(dispute_core_id, REVEAL_IN_PROGRESS)?;
    info!(
        "Cleaned {} for dispute core {}",
        REVEAL_IN_PROGRESS, dispute_core_id
    );
    Ok(true)
}

pub fn save_penalized_member<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    committee_id: Uuid,
    data: &PenalizedMember,
) -> Result<(), BitVMXError> {
    let name = data.storage_name();
    info!(
        "Updating penalized member data in storage: {}. Data: {:?}",
        name, data
    );

    context.globals.set_var(
        &committee_id,
        &name,
        VariableTypes::String(serde_json::to_string(data)?),
    )?;
    Ok(())
}

pub fn load_penalized_member<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    committee_id: Uuid,
    member_index: usize,
    role: ParticipantRole,
) -> Result<Option<PenalizedMember>, BitVMXError> {
    let storage_name = PenalizedMember::name(member_index, &role);
    let var = match context.globals.get_var(&committee_id, &storage_name)? {
        Some(v) => v,
        None => return Ok(None),
    };

    let data: PenalizedMember = serde_json::from_str(&var.string()?)?;
    Ok(Some(data))
}

/// Records the confirmed height of the reimbursement kickoff of `slot_index` in the globals of the
/// operator's dispute core `dispute_core_pid`. A repeated or reorged confirmation overwrites it.
pub fn save_kickoff_height<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    dispute_core_pid: &Uuid,
    slot_index: usize,
    block_height: u32,
) -> Result<(), BitVMXError> {
    context.globals.set_var(
        dispute_core_pid,
        &indexed_name(REIMBURSEMENT_KICKOFF_HEIGHT, slot_index),
        VariableTypes::Number(block_height),
    )
}

/// Confirmed height of the reimbursement kickoff of `slot_index`, if this node has seen it.
pub fn load_kickoff_height<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    dispute_core_pid: &Uuid,
    slot_index: usize,
) -> Result<Option<u32>, BitVMXError> {
    match context.globals.get_var(
        dispute_core_pid,
        &indexed_name(REIMBURSEMENT_KICKOFF_HEIGHT, slot_index),
    )? {
        Some(var) => Ok(Some(var.number()?)),
        None => Ok(None),
    }
}

/// Height from which the lazy disabler spending a kickoff confirmed at `kickoff_height` is final
/// (the kickoff output leaf is locked by `short_timelock` blocks).
pub fn lazy_disabler_height(kickoff_height: u32, short_timelock: u16) -> u32 {
    kickoff_height + short_timelock as u32
}

pub fn set_my_idx<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    pid: Uuid,
    my_idx: usize,
) -> Result<(), BitVMXError> {
    context
        .globals
        .set_var(&pid, MY_IDX, VariableTypes::Number(my_idx as u32))?;
    Ok(())
}

pub fn get_my_idx<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    pid: Uuid,
) -> Result<usize, BitVMXError> {
    match context.globals.get_var(&pid, MY_IDX)? {
        Some(var) => Ok(var.number()? as usize),
        None => Err(BitVMXError::InvalidParameter(format!(
            "My index not found for protocol {}",
            pid
        ))),
    }
}

pub fn add_speedups(
    protocol: &mut protocol_builder::builder::Protocol,
    tx_name: &str,
    committee: &Committee,
) -> Result<(), BitVMXError> {
    for member in &committee.members {
        protocol.add_transaction_output(
            tx_name,
            &OutputType::segwit_key(SPEEDUP_VALUE, &member.dispute_key)?,
        )?;
    }
    Ok(())
}

pub fn get_reveal_output_value(members_count: usize) -> u64 {
    let two_dispute_penalization_fee = estimate_fee(2, members_count, 1); // All speed up outputs
    let reveal_output_value =
        (SPEEDUP_VALUE * members_count as u64 + two_dispute_penalization_fee) / 2;
    // With two reveal outputs should be able to cover the fees of the TWO_DISPUTE_PENALIZATION_TX and its speed up outputs
    reveal_output_value
}

/// x coordinate of the BIP-341 NUMS point `H`. Nobody knows its discrete logarithm.
const NUMS_X_ONLY_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// Dust taproot output that nobody can spend: its internal key is the BIP-341 NUMS point and it
/// has no script leaves. It keeps one output per member in groups where a member has no output of
/// its own, and it is the same for every participant so transaction ids match.
pub fn unspendable_placeholder_output() -> Result<OutputType, BitVMXError> {
    let key: PublicKey = format!("02{NUMS_X_ONLY_KEY}").parse().map_err(|e| {
        BitVMXError::InvalidParameter(format!("Invalid NUMS key for placeholder output: {e}"))
    })?;
    Ok(OutputType::taproot(
        OutputType::generic_dust_limit(None).to_sat(),
        &key,
        &[],
    )?)
}

/// REVEAL_INPUT_TX output layout for a committee of `members_count` members: the CLAIM_START
/// output, one OP STOPPER per member, one CHALLENGE SETTLED output per member and the operator
/// speedup. The entries of the revealing operator in both groups are unspendable placeholders.
pub const REVEAL_CLAIM_START_VOUT: usize = 0;

pub fn reveal_op_stopper_vout(member_index: usize) -> usize {
    REVEAL_CLAIM_START_VOUT + 1 + member_index
}

pub fn reveal_challenge_settled_vout(members_count: usize, member_index: usize) -> usize {
    REVEAL_CLAIM_START_VOUT + 1 + members_count + member_index
}

/// Records, in the globals of the operator's dispute core `op_dispute_core_pid`, that the OP
/// STOPPER of `wt_index` in the reveal of `slot_index` was consumed.
pub fn save_reveal_stopper_consumed<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    op_dispute_core_pid: Uuid,
    slot_index: usize,
    wt_index: usize,
) -> Result<(), BitVMXError> {
    context.globals.set_var(
        &op_dispute_core_pid,
        &double_indexed_name(REVEAL_OP_STOPPER_CONSUMED, slot_index, wt_index),
        VariableTypes::Bool(true),
    )
}

/// Whether this node saw the OP STOPPER of `wt_index` in the reveal of `slot_index` consumed.
pub fn is_reveal_stopper_consumed<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    op_dispute_core_pid: Uuid,
    slot_index: usize,
    wt_index: usize,
) -> Result<bool, BitVMXError> {
    Ok(context
        .globals
        .get_var(
            &op_dispute_core_pid,
            &double_indexed_name(REVEAL_OP_STOPPER_CONSUMED, slot_index, wt_index),
        )?
        .is_some())
}

/// First member, other than the operator, whose OP STOPPER in the reveal of `slot_index` this
/// node has not seen consumed. `None` means no watchtower can stop the reveal claim.
pub fn first_unspent_reveal_stopper<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    op_dispute_core_pid: Uuid,
    slot_index: usize,
    members_count: usize,
    op_index: usize,
) -> Result<Option<usize>, BitVMXError> {
    for wt_index in (0..members_count).filter(|wt_index| *wt_index != op_index) {
        if !is_reveal_stopper_consumed(context, op_dispute_core_pid, slot_index, wt_index)? {
            return Ok(Some(wt_index));
        }
    }
    Ok(None)
}

/// Target height of the reveal claim gate START of `slot_index`: the confirmed height of the
/// reveal plus `challenge_not_settled_timelock`. `None` if this node did not record the reveal.
pub fn reveal_claim_start_height<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    op_dispute_core_pid: Uuid,
    slot_index: usize,
    challenge_not_settled_timelock: u16,
) -> Result<Option<u32>, BitVMXError> {
    match context.globals.get_var(
        &op_dispute_core_pid,
        &indexed_name(REVEAL_HEIGHT, slot_index),
    )? {
        Some(height) => Ok(Some(
            height.number()? + u32::from(challenge_not_settled_timelock),
        )),
        None => Ok(None),
    }
}

pub fn get_op_disabler_directory_output_value(members_count: usize) -> u64 {
    (SPEEDUP_VALUE * members_count as u64 + estimate_fee(2, members_count, 1)) / 2
}

#[cfg(test)]
mod estimate_fee_tests {
    use super::*;
    use crate::program::protocols::union::types::dust_value;
    use bitcoin::{
        absolute::LockTime, transaction::Version, Amount, OutPoint, Sequence, Transaction, TxIn,
        TxOut, Witness,
    };

    fn script(prefix: [u8; 2], len: usize) -> ScriptBuf {
        let mut bytes = prefix.to_vec();
        bytes.extend(vec![0u8; len]);
        ScriptBuf::from_bytes(bytes)
    }

    /// Directory-shaped transaction: 2 taproot key-path inputs (one 65-byte signature each),
    /// `taproot` P2TR outputs and one P2WPKH speedup output.
    fn directory_tx(taproot: usize) -> Transaction {
        let input = (0..2)
            .map(|_| TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[vec![0u8; 65]]),
            })
            .collect();
        let mut output: Vec<TxOut> = (0..taproot)
            .map(|_| TxOut {
                value: Amount::from_sat(dust_value()),
                script_pubkey: script([0x51, 0x20], 32),
            })
            .collect();
        output.push(TxOut {
            value: Amount::from_sat(SPEEDUP_VALUE),
            script_pubkey: script([0x00, 0x14], 20),
        });
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        }
    }

    /// Estimate of the pre-fix formula (34 vB per output).
    fn old_estimate(inputs: u64, outputs: u64) -> u64 {
        46 + inputs * 68 + outputs * 34
    }

    #[test]
    fn estimate_fee_covers_directory_shaped_transactions_tightly() {
        for t in [0usize, 1, 2, 10, 66, 67, 100, 251, 252, 253, 300] {
            let vsize = directory_tx(t).vsize() as u64;
            let estimate = estimate_fee(2, t + 1, 1);
            assert!(
                estimate >= vsize,
                "T={t}: estimate {estimate} < vsize {vsize}"
            );
            assert!(
                estimate - vsize <= 69,
                "T={t}: estimate {estimate}, vsize {vsize}"
            );
        }
    }

    #[test]
    fn old_estimate_fell_below_the_directory_size() {
        // WT directory of 5 provers: 2 outputs per prover plus the speedup output
        let vsize = directory_tx(10).vsize() as u64;
        assert!(old_estimate(2, 11) < vsize);
        assert!(estimate_fee(2, 11, 1) >= vsize);
    }

    #[test]
    fn wt_directory_fee_meets_1_sat_per_vb() {
        // Funding formula of WT_START_ENABLER_TX's directory output (dispute_core.rs): the fee is
        // the funds output minus the outputs it pays; the SUCCESS input pays the speedup output.
        for p in [1usize, 2, 4, 5, 34, 100] {
            for c in [p, p - 1] {
                let funds = SPEEDUP_VALUE * p as u64 * 2 + estimate_fee(2, p * 2 + 1, 1);
                let inputs = funds + dust_value();
                let outputs = 2 * c as u64 * dust_value() + SPEEDUP_VALUE;
                let vsize = directory_tx(2 * c).vsize() as u64;
                assert!(inputs - outputs >= vsize, "P={p} C={c}");
            }
        }
    }

    #[test]
    fn op_directory_fee_meets_1_sat_per_vb() {
        // Funding formula of OP_INITIAL_DEPOSIT_TX's directory output (dispute_core.rs)
        let members = 4;
        let v = get_op_disabler_directory_output_value(members);
        for s in [1usize, 2, 10, 67, 100, 253] {
            let funds = s as u64 * v + SPEEDUP_VALUE + estimate_fee(2, s + 1, 1);
            let inputs = funds + dust_value();
            let outputs = s as u64 * v + SPEEDUP_VALUE;
            let vsize = directory_tx(s).vsize() as u64;
            assert!(inputs - outputs >= vsize, "S={s}");
        }
        // The pre-fix formula left the S=100 directory below 1 sat/vB
        let old_fee = old_estimate(2, 101) + dust_value();
        assert!(old_fee < directory_tx(100).vsize() as u64);
    }
}
