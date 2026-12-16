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
            MY_IDX, OP_CLAIM_GATE, REIMBURSEMENT_KICKOFF_HEIGHT, SPEEDUP_VALUE, WT_CLAIM_GATE,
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

//Rough estimate of fee for P2WPKH outputs
pub fn estimate_fee(input_quantity: usize, output_quantity: usize, fee_rate: u64) -> u64 {
    (46 + input_quantity as u64 * 68 + output_quantity as u64 * 34) * fee_rate // rough estimate
}

/// Fee rate (sat/vB) used to fund the presigned disabler directory transactions.
pub const DIRECTORY_FEE_RATE: u64 = 1;

const fn compact_size_len(n: usize) -> u64 {
    if n < 0xfd {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Upper-bound vsize (vB) of a transaction whose inputs are all taproot key-path spends (one
/// 65-byte Schnorr signature with an explicit sighash byte) and whose outputs are taproot (P2TR,
/// 43 vB) and P2WPKH (31 vB). Unlike `estimate_fee`, it does not price every output as P2WPKH.
pub fn estimate_taproot_keypath_vsize(
    inputs: usize,
    taproot_outputs: usize,
    p2wpkh_outputs: usize,
) -> u64 {
    let outputs = taproot_outputs + p2wpkh_outputs;
    // version + locktime + counts + inputs (outpoint 36 + empty scriptSig len 1 + sequence 4)
    // + outputs (value 8 + script len 1 + script 34 or 22)
    let non_witness = 4
        + 4
        + compact_size_len(inputs)
        + compact_size_len(outputs)
        + 41 * inputs as u64
        + 43 * taproot_outputs as u64
        + 31 * p2wpkh_outputs as u64;
    // marker + flag, then per input: item count 1 + length 1 + 65-byte signature
    let witness = if inputs > 0 {
        2 + 67 * inputs as u64
    } else {
        0
    };
    (4 * non_witness + witness).div_ceil(4)
}

/// Fee for a transaction described by `estimate_taproot_keypath_vsize` at `fee_rate` sat/vB.
pub fn estimate_taproot_keypath_fee(
    inputs: usize,
    taproot_outputs: usize,
    p2wpkh_outputs: usize,
    fee_rate: u64,
) -> u64 {
    estimate_taproot_keypath_vsize(inputs, taproot_outputs, p2wpkh_outputs) * fee_rate
}

/// Fee funding `OP_DISABLER_DIRECTORY_TX`: 2 key-path inputs, `packet_size` taproot outputs and
/// 1 P2WPKH speedup output.
pub fn op_disabler_directory_fee(packet_size: usize) -> u64 {
    estimate_taproot_keypath_fee(2, packet_size, 1, DIRECTORY_FEE_RATE)
}

/// Fee funding `WT_DISABLER_DIRECTORY_TX`: 2 key-path inputs, 2 taproot outputs per prover (an
/// upper bound when the watchtower is itself a prover) and 1 P2WPKH speedup output.
pub fn wt_disabler_directory_fee(prover_count: usize) -> u64 {
    estimate_taproot_keypath_fee(2, 2 * prover_count, 1, DIRECTORY_FEE_RATE)
}

/// Amount of the output of `WT_START_ENABLER_TX` that funds `WT_DISABLER_DIRECTORY_TX`.
pub fn wt_disabler_directory_funding(prover_count: usize) -> u64 {
    SPEEDUP_VALUE * prover_count as u64 * 2 + wt_disabler_directory_fee(prover_count)
}

/// Amount of the output of `OP_INITIAL_DEPOSIT_TX` that funds `OP_DISABLER_DIRECTORY_TX`.
pub fn op_disabler_directory_funding(packet_size: usize, members_count: usize) -> u64 {
    packet_size as u64 * get_op_disabler_directory_output_value(members_count)
        + SPEEDUP_VALUE
        + op_disabler_directory_fee(packet_size)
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

pub fn get_op_disabler_directory_output_value(members_count: usize) -> u64 {
    (SPEEDUP_VALUE * members_count as u64 + estimate_fee(2, members_count, 1)) / 2
}

#[cfg(test)]
mod directory_fee_tests {
    use super::*;
    use crate::program::protocols::union::types::dust_value;
    use bitcoin::{
        absolute::LockTime, transaction::Version, Amount, OutPoint, Sequence, Transaction, TxIn,
        TxOut, Witness,
    };

    fn p2tr_script() -> ScriptBuf {
        let mut b = vec![0x51, 0x20];
        b.extend([0u8; 32]);
        ScriptBuf::from_bytes(b)
    }

    fn p2wpkh_script() -> ScriptBuf {
        let mut b = vec![0x00, 0x14];
        b.extend([0u8; 20]);
        ScriptBuf::from_bytes(b)
    }

    /// Transaction with real shapes: key-path inputs (65-byte signature) and P2TR/P2WPKH outputs.
    fn shaped_tx(inputs: usize, taproot: &[u64], p2wpkh: &[u64]) -> Transaction {
        let input = (0..inputs)
            .map(|_| TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[vec![0u8; 65]]),
            })
            .collect();
        let mut output: Vec<TxOut> = taproot
            .iter()
            .map(|v| TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: p2tr_script(),
            })
            .collect();
        output.extend(p2wpkh.iter().map(|v| TxOut {
            value: Amount::from_sat(*v),
            script_pubkey: p2wpkh_script(),
        }));
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        }
    }

    #[test]
    fn taproot_keypath_vsize_upper_bounds_real_tx() {
        for taproot in [0usize, 1, 10, 100, 252, 253, 300] {
            let tx = shaped_tx(2, &vec![540; taproot], &[540]);
            let vsize = tx.vsize() as u64;
            let estimate = estimate_taproot_keypath_vsize(2, taproot, 1);
            assert!(
                vsize <= estimate && estimate <= vsize + 1,
                "taproot outputs {taproot}: vsize {vsize}, estimate {estimate}"
            );
        }
    }

    #[test]
    fn op_disabler_directory_fee_meets_1_sat_per_vb() {
        let members = 4;
        let v = get_op_disabler_directory_output_value(members);
        for s in [1usize, 2, 10, 67, 100, 253] {
            let tx = shaped_tx(2, &vec![v; s], &[SPEEDUP_VALUE]);
            let inputs = op_disabler_directory_funding(s, members) + dust_value();
            let outputs = s as u64 * v + SPEEDUP_VALUE;
            let fee = inputs - outputs;
            assert!(
                fee >= tx.vsize() as u64,
                "S={s}: fee {fee} < vsize {}",
                tx.vsize()
            );
            // The fee term alone must already cover the size.
            assert!(op_disabler_directory_fee(s) >= tx.vsize() as u64);
        }
        // Pre-fix model left the S=100 directory below 1 sat/vB.
        let tx = shaped_tx(2, &vec![v; 100], &[SPEEDUP_VALUE]);
        assert!(estimate_fee(2, 101, 1) + dust_value() < tx.vsize() as u64);
    }

    #[test]
    fn wt_disabler_directory_fee_meets_1_sat_per_vb() {
        for (p, c) in [
            (1usize, 1usize),
            (2, 2),
            (5, 5),
            (34, 34),
            (100, 100),
            (5, 4),
        ] {
            let tx = shaped_tx(2, &vec![dust_value(); 2 * c], &[SPEEDUP_VALUE]);
            let inputs = wt_disabler_directory_funding(p) + dust_value();
            let outputs = 2 * c as u64 * dust_value() + SPEEDUP_VALUE;
            let fee = inputs - outputs;
            assert!(
                fee >= tx.vsize() as u64,
                "P={p} C={c}: fee {fee} < vsize {}",
                tx.vsize()
            );
        }
        // Pre-fix model left the P=5 directory below 1 sat/vB.
        let tx = shaped_tx(2, &vec![dust_value(); 10], &[SPEEDUP_VALUE]);
        let old_fee = SPEEDUP_VALUE * 10 + estimate_fee(2, 11, 1) + dust_value()
            - (10 * dust_value() + SPEEDUP_VALUE);
        assert!(old_fee < tx.vsize() as u64);
    }
}
