mod shared;
pub use shared::*;

use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use bitcoin::{PublicKey, ScriptBuf, Txid};
use key_manager::{
    key_manager::KeyManager,
    verifier::SignatureVerifier,
    winternitz::{self, WinternitzPublicKey, WinternitzSignature, WinternitzType},
};
use protocol_builder::{
    builder::Protocol,
    errors::ProtocolBuilderError,
    scripts::{ProtocolScript, SignMode},
    types::{input::SpendMode, output::AmountType, InputArgs, OutputType},
};
use serde::{Deserialize, Serialize};
use storage_backend::{error::StorageError, key::StorageKey};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    errors::BitVMXError,
    program::{
        participant::ParticipantRole,
        protocols::union::types::{
            Committee, DisputeTxNotification, DisputeTxType, PenalizedMember, ACCEPT_PEGIN_TX,
            MY_IDX, OP_CLAIM_GATE, SPEEDUP_VALUE, WT_CLAIM_GATE,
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
    operator_key: &PublicKey,
    script: &[ProtocolScript],
) -> Result<OutputType, BitVMXError> {
    Ok(OutputType::taproot(amount, &operator_key, script)?)
}

//Rough estimate of fee for P2WPKH outputs
pub fn estimate_fee(input_quantity: usize, output_quantity: usize, fee_rate: u64) -> u64 {
    (46 + input_quantity as u64 * 68 + output_quantity as u64 * 34) * fee_rate // rough estimate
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
    /// When set, the signature goes through `sign_winternitz_once` with this key: the same
    /// message can be presented again, a different one is refused.
    pub replay_key: Option<WinternitzPublicKey>,
}

// Record of a signature this node produced with a one-time Winternitz key, kept in the key-manager
// store in the same transaction as the key manager's used mark.
#[derive(Serialize, Deserialize)]
struct OwnWinternitzSignature {
    index: u32,
    key_type: WinternitzType,
    public_key: WinternitzPublicKey,
    message: Vec<u8>,
    signature: WinternitzSignature,
}

/// Signs `message` with this node's one-time Winternitz key `public_key`, or presents again the
/// signature it already produced for exactly this key, type and message. A different message is
/// refused. The record is kept in the key-manager store, in the same transaction as the key
/// manager's used mark, so one is never committed without the other.
///
/// Without an active global transaction on the key store this call owns one and commits or rolls
/// it back. With one active (a news step), it joins it and never commits or rolls it back: errors
/// are returned and the owner decides.
pub fn sign_winternitz_once(
    key_manager: &KeyManager,
    public_key: &WinternitzPublicKey,
    key_type: WinternitzType,
    message: &[u8],
) -> Result<WinternitzSignature, BitVMXError> {
    let store = key_manager.storage();
    let owned = match store.begin_global_transaction() {
        Ok(()) => true,
        Err(StorageError::GlobalTransactionAlreadyActiveError) => false,
        Err(error) => return Err(error.into()),
    };

    let result = sign_winternitz_once_in_transaction(key_manager, public_key, key_type, message);

    if owned {
        match &result {
            Ok(_) => store.commit_global_transaction()?,
            Err(_) => {
                if let Err(error) = store.rollback_global_transaction() {
                    warn!("Could not roll back the one-time signature transaction: {error:?}");
                }
            }
        }
    }
    result
}

fn sign_winternitz_once_in_transaction(
    key_manager: &KeyManager,
    public_key: &WinternitzPublicKey,
    key_type: WinternitzType,
    message: &[u8],
) -> Result<WinternitzSignature, BitVMXError> {
    if key_type != public_key.key_type() {
        return Err(BitVMXError::InvalidParameter(format!(
            "Winternitz key type {key_type:?} does not match the public key type {:?}",
            public_key.key_type()
        )));
    }
    let index = public_key.derivation_index()?;
    let store = key_manager.storage();
    let key = StorageKey::new(["client", "own_winternitz", index.to_string().as_str()])?;

    if let Some(record) = store.get::<OwnWinternitzSignature>(&key, None)? {
        if record.index != index || record.key_type != key_type || record.public_key != *public_key
        {
            return Err(BitVMXError::InvalidParameter(format!(
                "The recorded signature for one-time Winternitz key {index} belongs to another key"
            )));
        }
        if record.message != message {
            return Err(BitVMXError::InvalidParameter(format!(
                "refusing a second message for one-time Winternitz key {index}"
            )));
        }
        if !SignatureVerifier::new().verify_winternitz_signature(
            &record.signature,
            message,
            public_key,
        ) {
            return Err(BitVMXError::InvalidParameter(format!(
                "The recorded signature for one-time Winternitz key {index} does not verify"
            )));
        }
        return Ok(record.signature);
    }

    let signature = key_manager.sign_winternitz_message_by_pubkey(message, public_key)?;
    store.set(
        &key,
        OwnWinternitzSignature {
            index,
            key_type,
            public_key: public_key.clone(),
            message: message.to_vec(),
            signature: signature.clone(),
        },
        None,
    )?;
    Ok(signature)
}

/// True if this node holds a record of a signature made with the one-time Winternitz key at `index`.
pub fn has_own_winternitz_record(
    key_manager: &KeyManager,
    index: u32,
) -> Result<bool, BitVMXError> {
    let key = StorageKey::new(["client", "own_winternitz", index.to_string().as_str()])?;
    Ok(key_manager
        .storage()
        .get::<OwnWinternitzSignature>(&key, None)?
        .is_some())
}

/// The public key this node declared for `key_name` in the program `program_id`.
pub fn own_winternitz_public_key<BC: BitcoinCoordinatorApi>(
    context: &ProgramContext<BC>,
    program_id: &Uuid,
    key_name: &str,
) -> Result<WinternitzPublicKey, BitVMXError> {
    let keys: crate::program::participant::ParticipantKeys = context
        .globals
        .get_var(program_id, crate::program::setup::MY_KEYS)?
        .ok_or_else(|| {
            BitVMXError::InvalidParameter(format!("No own keys stored for program {program_id}"))
        })
        .and_then(|value| Ok(serde_json::from_str(&value.string()?)?))?;
    Ok(keys.get_winternitz(key_name)?.clone())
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

            let wt_signature = match &wt_data.replay_key {
                Some(public_key) => {
                    if public_key.derivation_index()? != key.derivation_index() {
                        return Err(BitVMXError::InvalidParameter(format!(
                            "Winternitz key '{}' of the script is not the declared key",
                            wt_data.key_name
                        )));
                    }
                    sign_winternitz_once(
                        wt_data.key_manager,
                        public_key,
                        wt_data.key_type,
                        wt_data.data.as_slice(),
                    )?
                }
                None => wt_data.key_manager.sign_winternitz_message_by_index(
                    wt_data.data.as_slice(),
                    wt_data.key_type,
                    key.derivation_index(),
                )?,
            };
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
mod tests {
    use super::*;
    use crate::test_utils::TestProgramContextEnv;
    use key_manager::errors::KeyManagerError;

    fn own_key_store(
        env: &TestProgramContextEnv,
    ) -> std::rc::Rc<storage_backend::storage::Storage> {
        env.context.key_manager.storage()
    }

    fn issue(env: &TestProgramContextEnv, size: usize) -> WinternitzPublicKey {
        env.context
            .key_manager
            .next_winternitz(size, WinternitzType::HASH160)
            .unwrap()
    }

    #[test]
    fn one_time_signature_is_presented_again_for_the_same_message_only() {
        let env = TestProgramContextEnv::new("winternitz-once").unwrap();
        let key_manager = &env.context.key_manager;
        let public_key = issue(&env, 1);
        let index = public_key.derivation_index().unwrap();

        let first =
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap();
        assert!(has_own_winternitz_record(key_manager, index).unwrap());
        assert!(SignatureVerifier::new().verify_winternitz_signature(&first, &[1], &public_key));

        // The locked key manager refuses a second signature for the key, even for this message,
        // so a second answer can only come from the record
        assert!(matches!(
            key_manager.sign_winternitz_message_by_index(&[1], WinternitzType::HASH160, index),
            Err(KeyManagerError::WinternitzIndexAlreadyUsed(used)) if used == index
        ));
        let second =
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap();
        assert_eq!(first, second);

        // Another message is refused, before and after the replay
        let err = sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[2])
            .unwrap_err();
        assert!(
            matches!(&err, BitVMXError::InvalidParameter(message)
                if message.contains("refusing a second message")),
            "{err:?}"
        );
        assert_eq!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap(),
            first
        );
        // No global transaction is left open by any of the calls
        let store = own_key_store(&env);
        store.begin_global_transaction().unwrap();
        store.rollback_global_transaction().unwrap();
    }

    #[test]
    fn one_time_signature_record_is_bound_to_key_type_and_signature() {
        let env = TestProgramContextEnv::new("winternitz-once-record").unwrap();
        let key_manager = &env.context.key_manager;
        let store = own_key_store(&env);
        let public_key = issue(&env, 1);
        let other_key = issue(&env, 1);
        let index = public_key.derivation_index().unwrap();
        let signature =
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap();
        let other_signature =
            sign_winternitz_once(key_manager, &other_key, WinternitzType::HASH160, &[1]).unwrap();

        // A request whose type does not match the public key is refused
        assert!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::SHA256, &[1]).is_err()
        );
        // A key the key manager never issued is refused
        let foreign = TestProgramContextEnv::new("winternitz-once-foreign").unwrap();
        let foreign_key = issue(&foreign, 1);
        assert!(
            sign_winternitz_once(key_manager, &foreign_key, WinternitzType::HASH160, &[1]).is_err()
        );

        let record_key =
            StorageKey::new(["client", "own_winternitz", index.to_string().as_str()]).unwrap();
        let record =
            |public_key: &WinternitzPublicKey,
             key_type: WinternitzType,
             signature: &WinternitzSignature| OwnWinternitzSignature {
                index,
                key_type,
                public_key: public_key.clone(),
                message: vec![1],
                signature: signature.clone(),
            };

        // A record whose signature does not verify
        store
            .set(
                &record_key,
                record(&public_key, WinternitzType::HASH160, &other_signature),
                None,
            )
            .unwrap();
        assert!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).is_err()
        );
        // A record of another key, and one of another type
        store
            .set(
                &record_key,
                record(&other_key, WinternitzType::HASH160, &signature),
                None,
            )
            .unwrap();
        assert!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).is_err()
        );
        store
            .set(
                &record_key,
                record(&public_key, WinternitzType::SHA256, &signature),
                None,
            )
            .unwrap();
        assert!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).is_err()
        );
        // A corrupt record
        store.set(&record_key, "not a record", None).unwrap();
        assert!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).is_err()
        );
        // The intact record is accepted again
        store
            .set(
                &record_key,
                record(&public_key, WinternitzType::HASH160, &signature),
                None,
            )
            .unwrap();
        assert_eq!(
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap(),
            signature
        );
    }

    #[test]
    fn one_time_signature_joins_and_leaves_the_transaction_to_its_owner() {
        let env = TestProgramContextEnv::new("winternitz-once-join").unwrap();
        let key_manager = &env.context.key_manager;
        let store = own_key_store(&env);
        let public_key = issue(&env, 1);
        let index = public_key.derivation_index().unwrap();

        // Joined and rolled back by the owner: neither the used mark nor the record survive
        store.begin_global_transaction().unwrap();
        let rolled_back =
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap();
        store.rollback_global_transaction().unwrap();
        assert!(!has_own_winternitz_record(key_manager, index).unwrap());
        let again =
            sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[1]).unwrap();
        assert_eq!(rolled_back, again);

        // A failure inside a joined transaction is returned and the transaction stays open
        store.begin_global_transaction().unwrap();
        sign_winternitz_once(key_manager, &public_key, WinternitzType::HASH160, &[2]).unwrap_err();
        assert!(matches!(
            store.begin_global_transaction(),
            Err(StorageError::GlobalTransactionAlreadyActiveError)
        ));
        store.rollback_global_transaction().unwrap();
        assert!(has_own_winternitz_record(key_manager, index).unwrap());

        // A failure in an owned transaction leaves nothing behind
        let unissued = issue(
            &TestProgramContextEnv::new("winternitz-once-other").unwrap(),
            1,
        );
        sign_winternitz_once(key_manager, &unissued, WinternitzType::HASH160, &[1]).unwrap_err();
        store.begin_global_transaction().unwrap();
        store.rollback_global_transaction().unwrap();
    }
}
