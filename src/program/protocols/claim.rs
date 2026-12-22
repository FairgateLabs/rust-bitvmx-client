use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use bitcoin::{hashes::Hash, PublicKey, Sequence, Txid};
use bitcoin_coordinator::TransactionStatus;
use protocol_builder::{
    builder::{Protocol, ProtocolBuilder},
    scripts::{self, SignMode},
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        OutputType,
    },
};
use tracing::{info, warn};

use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    program::{
        participant::ParticipantRole,
        protocols::{
            dispute::{self, START_CH},
            protocol_handler::{
                action_wins, action_wins_prefix, get_tx_name_from_timeout, ClaimGateConfig,
                ProtocolHandler, WithClaimGateConfig,
            },
            timeouts::{TxOwnership, TxOwnershipTable},
        },
        variables::VariableTypes,
    },
    types::ProgramContext,
};

pub const CLAIM_GATE_START: &str = "START";
pub const CLAIM_GATE_STOP: &str = "STOP";
pub const CLAIM_GATE_SUCCESS: &str = "SUCCESS";

pub struct ClaimGate {
    name: String,
    from: String,
    pub vout: usize,
    stop_count: u8,
    pub cost: u64,
    pub exclusive_success_vout: Option<usize>,
    pub stoppers: Vec<OutputType>,
}

impl ClaimGate {
    pub fn tx_start(claim_name: &str) -> String {
        format!("{}_{}", claim_name, CLAIM_GATE_START)
    }
    pub fn tx_stop(claim_name: &str, stopper: u8) -> String {
        format!("{}_{}_{}", claim_name, CLAIM_GATE_STOP, stopper)
    }
    pub fn tx_success(claim_name: &str) -> String {
        format!("{}_{}", claim_name, CLAIM_GATE_SUCCESS)
    }

    /// Cost estimate for dust-valued action outputs. `new` also accounts for the
    /// actual values of any additional outputs supplied through `outputs`.
    pub fn cost(
        amount_fee: u64,
        amount_dust: u64,
        stop_count: u8,
        actions: usize,
        add_exclusive_success: bool,
    ) -> u64 {
        let fees = (2 + stop_count as u64) * amount_fee;
        let exclusive_success = if add_exclusive_success { 1 } else { 0 };
        let dust = (2 + actions as u64 + stop_count as u64 + exclusive_success) * amount_dust;
        fees + dust
    }

    pub fn output_from_aggregated(
        aggregated: &PublicKey,
        dust: u64,
    ) -> Result<OutputType, BitVMXError> {
        let verify_aggregated_action =
            scripts::check_aggregated_signature(aggregated, SignMode::Aggregate);
        let output_action = OutputType::taproot(dust, aggregated, &[verify_aggregated_action])?;
        Ok(output_action)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        protocol: &mut Protocol,
        from: &str,
        claim_name: &str,
        claimer: (&PublicKey, SignMode),
        aggregated: &PublicKey,
        amount_fee: u64,
        amount_dust: u64,
        stoppers_pub: Vec<&PublicKey>,
        subset_cov: Option<Vec<&PublicKey>>,
        timelock_blocks: u16,
        action_count: u64,
        outputs: Vec<OutputType>,
        add_exclusive_success: bool,
        exclusive_success_vout: Option<usize>,
    ) -> Result<Self, BitVMXError> {
        // Additional success outputs carry their own amounts. Metadata contributes no
        // satoshis; spendable outputs must still meet the claim gate's dust minimum.
        let invalid_amount =
            || BitVMXError::InvalidParameter(format!("Claim gate {claim_name} funding overflow"));
        let mut success_outputs_value = action_count
            .checked_mul(amount_dust)
            .ok_or_else(invalid_amount)?;
        for output in &outputs {
            let value = output.get_value_or_err()?.to_sat();
            let valid = if output.get_script_pubkey().is_op_return() {
                value == 0
            } else {
                value >= amount_dust
            };
            if !valid {
                return Err(BitVMXError::InvalidParameter(format!(
                    "Claim gate {claim_name} requires zero-valued OP_RETURN outputs and spendable outputs of at least {amount_dust} sats; found {value} sats"
                )));
            }
            success_outputs_value = success_outputs_value
                .checked_add(value)
                .ok_or_else(invalid_amount)?;
        }
        let funded_value = |fee_count: u64, dust_count: u64| {
            fee_count
                .checked_mul(amount_fee)
                .and_then(|fees| {
                    dust_count
                        .checked_mul(amount_dust)
                        .and_then(|dust| fees.checked_add(dust))
                })
                .and_then(|value| value.checked_add(success_outputs_value))
                .ok_or_else(invalid_amount)
        };
        let claim_start_value = funded_value(2, 2)?;
        let start_output_value = funded_value(1, 1)?;
        let stop_count = stoppers_pub.len() as u64;
        let cost = funded_value(
            2 + stop_count,
            2 + stop_count + u64::from(add_exclusive_success),
        )?;

        // if exclusive vout will be added create the output for it
        let exclusive_success_vout = if add_exclusive_success {
            let verify_aggregated =
                scripts::check_aggregated_signature(aggregated, SignMode::Aggregate);
            let exclusive_output = OutputType::taproot(
                amount_dust,
                aggregated,
                std::slice::from_ref(&verify_aggregated),
            )?;

            let vout_idx = protocol.transaction_by_name(from)?.output.len();
            protocol.add_transaction_output(from, &exclusive_output)?;
            Some(vout_idx)
        } else {
            exclusive_success_vout
        };

        // Add the claim start transaction
        // This transaction will verify onlye the claimer's signature
        // as the claimer is the one who will be able to spend it
        let claim_start_check = scripts::check_signature(claimer.0, claimer.1);
        let claim_start = OutputType::taproot(claim_start_value, aggregated, &[claim_start_check])?;

        let vout_idx = protocol.transaction_by_name(from)?.output.len();
        let stx = Self::tx_start(claim_name);
        protocol.add_connection(
            &format!("{}__{}", from, stx),
            from,
            claim_start.clone().into(),
            &stx,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
            None,
            None,
        )?;

        // Add the output to the claim transaction that contains two leaves:
        // 1. The aggregated signature for the stoppers
        // 2. The timelock script that will be used by the claimer if he succeeds the claim
        let verify_aggregated =
            scripts::check_aggregated_signature(aggregated, SignMode::Aggregate);
        let timeout = scripts::timelock(timelock_blocks, aggregated, SignMode::Aggregate);

        let start_tx_output = OutputType::taproot(
            start_output_value,
            aggregated,
            &[verify_aggregated.clone(), timeout],
        )?;
        protocol.add_transaction_output(&stx, &start_tx_output)?;

        let pb = ProtocolBuilder {};

        let mut claim_stoppers = vec![];

        // add stoppers transactions consuming the stop vout in the origin transaction and the output on the start tx
        // to penalize the claimer if he tries to start the claim before winning (consuming all the stops)
        for (i, stopper_pub) in stoppers_pub.iter().enumerate() {
            let mut leaves = vec![verify_aggregated.clone()];
            // if a covenant of the subset is provided, add the signature check for the subset
            if let Some(subset_cov) = &subset_cov {
                if let Some(subset_pub) = subset_cov.get(i) {
                    leaves.push(scripts::check_signature(subset_pub, SignMode::Aggregate));
                }
            }

            let claim_stop = OutputType::taproot(amount_fee + amount_dust, aggregated, &leaves)?;
            claim_stoppers.push(claim_stop.clone());

            let stopname = Self::tx_stop(claim_name, i as u8);
            protocol.add_connection(
                &format!("{}__{}", from, stopname),
                from,
                claim_stop.into(),
                &stopname,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
                None,
                None,
            )?;

            protocol.add_connection(
                &format!("CANCEL_CLAIM_{}_BY_{}", claim_name, i as u8),
                &stx,
                0.into(),
                &stopname,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::All {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            pb.add_speedup_output(protocol, &stopname, amount_dust, stopper_pub)?;
        }

        // add the claimer success tx that is able to fullfill the claim is he was not stopped after TL
        let success = Self::tx_success(claim_name);
        protocol.add_connection(
            &format!("{}_TL_{}", from, success),
            &stx,
            OutputSpec::Last,
            &success,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 1 }),
            Some(timelock_blocks),
            None,
        )?;

        if let Some(exclusive_success_vout) = exclusive_success_vout {
            protocol.add_connection(
                &format!("{}_EXCLUSIVE_{}", from, success),
                from,
                OutputSpec::Index(exclusive_success_vout),
                &success,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
                None,
                None,
            )?;
        }

        // add action/enablers as the vouts in the success transaction
        let aggregated_output = Self::output_from_aggregated(aggregated, amount_dust)?;
        let action_outputs = (0..action_count)
            .map(|_x| aggregated_output.clone())
            .collect::<Vec<OutputType>>();

        for action in action_outputs.iter().chain(outputs.iter()) {
            protocol.add_transaction_output(&success, action)?;
        }

        // claimer speedup output for the claim success transaction
        pb.add_speedup_output(protocol, &success, amount_dust, claimer.0)?;

        // claimer speedup output for the claim start transaction
        pb.add_speedup_output(protocol, &stx, amount_dust, claimer.0)?;

        Ok(Self {
            name: claim_name.to_string(),
            from: from.to_string(),
            vout: vout_idx,
            stop_count: stoppers_pub.len() as u8,
            cost,
            exclusive_success_vout,
            stoppers: claim_stoppers,
        })
    }

    // Add the connections to the protocol to allow the claimer to spend the stops if he wins
    pub fn add_claimer_win_connection(
        &self,
        protocol: &mut Protocol,
        to: &str,
    ) -> Result<(), BitVMXError> {
        for i in 0..self.stop_count {
            protocol.add_transaction_input(
                Hash::all_zeros(),
                self.vout + 1,
                to,
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                &SpendMode::All {
                    key_path_sign: SignMode::Aggregate,
                },
                &SighashType::taproot_all(),
            )?;

            let input_index = protocol.transaction_by_name(to)?.input.len() - 1;
            protocol.add_connection(
                &format!("CLAIMER_WINS_{}_STOP_{}__{}", self.name, i, to),
                &self.from,
                (self.vout + 1).into(),
                to,
                input_index.into(),
                None,
                None,
            )?;
        }

        Ok(())
    }
}

fn get_claim_name<T: ProtocolHandler + WithClaimGateConfig>(
    protocol_handler: &T,
    other: bool,
) -> String {
    let (role, other_role) = match protocol_handler.role() {
        ParticipantRole::Prover => (dispute::PROVER_WINS, dispute::VERIFIER_WINS),
        ParticipantRole::Verifier => (dispute::VERIFIER_WINS, dispute::PROVER_WINS),
    };
    if other {
        other_role.to_string()
    } else {
        role.to_string()
    }
}

pub fn auto_claim_start<T: ProtocolHandler + WithClaimGateConfig, BC: BitcoinCoordinatorApi>(
    protocol_handler: &T,
    name: &str,
    vout: Option<u32>,
    program_context: &ProgramContext<BC>,
    ownership_table: &TxOwnershipTable,
) -> Result<(), BitVMXError> {
    if vout.is_some() {
        return Ok(());
    }

    if let Some(orig_tx) = get_tx_name_from_timeout(name) {
        if ownership_table.is_other_tx(&orig_tx, protocol_handler.role()) {
            let claim_name = ClaimGate::tx_start(&get_claim_name(protocol_handler, false));
            let tx = protocol_handler.get_signed(program_context, &claim_name, vec![0.into()])?;
            let speedup_data =
                protocol_handler.get_speedup_data_from_tx(&tx, program_context, None)?;
            info!("{claim_name}: {:?}", tx);
            protocol_handler.dispatch(program_context, tx, Some(speedup_data), None)?;
        } else {
            program_context.globals.set_var(
                &protocol_handler.context().id,
                "our_claim_gate_consumed",
                VariableTypes::Bool(true),
            )?;
        }
    }

    // at least for now, in every protocol, the last tx in the ownership table consumes the claim gate
    if let Some(TxOwnership { tx_name, owner }) = ownership_table.txs.last() {
        if tx_name == name && owner != &protocol_handler.role() {
            program_context.globals.set_var(
                &protocol_handler.context().id,
                "our_claim_gate_consumed",
                VariableTypes::Bool(true),
            )?;
        }
    };

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn claim_state_handle<T: ProtocolHandler + WithClaimGateConfig, BC: BitcoinCoordinatorApi>(
    protocol_handler: &T,
    tx_id: Txid,
    name: &str,
    vout: Option<u32>,
    tx_status: TransactionStatus,
    program_context: &ProgramContext<BC>,
    current_height: u32,
    timelock_blocks: u32,
) -> Result<(), BitVMXError> {
    if vout.is_some() {
        return Ok(());
    }
    let my_claim = get_claim_name(protocol_handler, false);
    let other_claim = get_claim_name(protocol_handler, true);
    // start claim
    if name == ClaimGate::tx_start(dispute::PROVER_WINS)
        || name == ClaimGate::tx_start(dispute::VERIFIER_WINS)
    {
        let our_claim_gate_consumed = program_context
            .globals
            .get_var(&protocol_handler.context().id, "our_claim_gate_consumed")?
            .and_then(|var| var.bool().ok())
            .unwrap_or(false);

        // my start
        if name == ClaimGate::tx_start(&my_claim) {
            info!("{my_claim} SUCCESS dispatch");

            let tx = protocol_handler.get_signed(
                program_context,
                &ClaimGate::tx_success(&my_claim),
                vec![1.into()],
            )?;
            let speedup_data =
                protocol_handler.get_speedup_data_from_tx(&tx, program_context, None)?;
            let height = Some(current_height + timelock_blocks);
            protocol_handler.dispatch(program_context, tx, Some(speedup_data), height)?;
        } else if our_claim_gate_consumed {
            warn!("Can't stop {other_claim}, claim gate was consumed by the opposing party.");
        }
        //other start
        else {
            info!("{other_claim} STOP dispatch attempt");
            let tx = protocol_handler.get_signed(
                program_context,
                &ClaimGate::tx_stop(&other_claim, 0),
                vec![0.into()],
            )?;
            let speedup_data =
                protocol_handler.get_speedup_data_from_tx(&tx, program_context, None)?;
            protocol_handler.dispatch(program_context, tx, Some(speedup_data), None)?;
        }
    }

    if (name == ClaimGate::tx_success(dispute::PROVER_WINS)
        && protocol_handler.role() == ParticipantRole::Prover)
        || (name == ClaimGate::tx_success(dispute::VERIFIER_WINS)
            && protocol_handler.role() == ParticipantRole::Verifier)
    {
        let config = T::Config::load(&protocol_handler.context().id, &program_context.globals)?;
        let actions = match protocol_handler.role() {
            ParticipantRole::Prover => &config.get_prover_actions(),
            ParticipantRole::Verifier => &config.get_verifier_actions(),
        };

        for (i, action) in actions.iter().enumerate() {
            info!("{}. Execute Action {}", protocol_handler.role(), i);
            let tx = protocol_handler.get_signed(
                program_context,
                &action_wins(&protocol_handler.role(), 1),
                vec![0.into(), (action.1[0] as u32).into()],
            )?;
            let speedup_data =
                protocol_handler.get_speedup_data_from_tx(&tx, program_context, None)?;

            protocol_handler.dispatch(program_context, tx, Some(speedup_data), None)?;
        }
    }

    if name.starts_with(&action_wins_prefix(&ParticipantRole::Prover))
        || name.starts_with(&action_wins_prefix(&ParticipantRole::Verifier))
        || name == START_CH
    {
        let config = T::Config::load(&protocol_handler.context().id, &program_context.globals)?;

        for (protocol_name, protocol_id) in config.get_notify_protocol() {
            let protocol = protocol_handler.load_protocol_by_name(protocol_name, *protocol_id)?;
            info!(
                "Notifying protocol {} about tx {}:{:?} seen on-chain",
                protocol_name, tx_id, vout
            );
            protocol.notify_external_news(
                tx_id,
                vout,
                tx_status.clone(),
                Context::Protocol(protocol_handler.context().id, T::PROGRAM_TYPE.to_string())
                    .to_string()?,
                program_context,
            )?;
            info!(
                "Notified protocol {} about tx {}:{:?} seen on-chain",
                protocol_name, tx_id, vout
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod output_tests {
    use super::*;
    use bitcoin::{
        secp256k1::{Secp256k1, SecretKey},
        Amount,
    };

    const DUST: u64 = 540;
    const FEE: u64 = 335;

    fn key() -> PublicKey {
        PublicKey::new(
            SecretKey::from_slice(&[1; 32])
                .unwrap()
                .public_key(&Secp256k1::new()),
        )
    }

    fn gate_with_outputs(outputs: Vec<OutputType>) -> Result<(Protocol, ClaimGate), BitVMXError> {
        let key = key();
        let mut protocol = Protocol::new("claim-output-values");
        protocol.add_transaction("ORIGIN")?;
        let gate = ClaimGate::new(
            &mut protocol,
            "ORIGIN",
            "CLAIM",
            (&key, SignMode::Single),
            &key,
            FEE,
            DUST,
            vec![&key],
            None,
            6,
            1,
            outputs,
            false,
            None,
        )?;
        Ok((protocol, gate))
    }

    #[test]
    fn success_outputs_fund_their_actual_values_and_keep_speedup_last() {
        let marker = OutputType::segwit_unspendable(
            scripts::op_return_script(vec![b'W', b'W', 1, 2])
                .unwrap()
                .get_script()
                .clone(),
        )
        .unwrap();
        let payment = OutputType::segwit_key(2 * DUST, &key()).unwrap();
        let (protocol, gate) = gate_with_outputs(vec![payment, marker]).unwrap();
        let origin = protocol.transaction_by_name("ORIGIN").unwrap();
        let start = protocol
            .transaction_by_name(&ClaimGate::tx_start("CLAIM"))
            .unwrap();
        let success = protocol
            .transaction_by_name(&ClaimGate::tx_success("CLAIM"))
            .unwrap();
        let sum = |tx: &bitcoin::Transaction| {
            tx.output
                .iter()
                .map(|output| output.value.to_sat())
                .sum::<u64>()
        };
        assert_eq!(gate.cost, sum(&origin));
        assert_eq!(origin.output[gate.vout].value.to_sat() - sum(&start), FEE);
        assert_eq!(start.output[0].value.to_sat() - sum(&success), FEE);
        assert_eq!(success.output.len(), 4);
        assert_eq!(success.output[0].value.to_sat(), DUST);
        assert_eq!(success.output[1].value.to_sat(), 2 * DUST);
        assert_eq!(success.output[2].value, Amount::ZERO);
        assert_eq!(
            success.output[2].script_pubkey.as_bytes(),
            &[0x6a, 4, b'W', b'W', 1, 2]
        );
        assert_eq!(success.output.last().unwrap().value.to_sat(), DUST);
        assert!(success.output.last().unwrap().script_pubkey.is_p2wpkh());
    }

    #[test]
    fn zero_value_metadata_does_not_add_dust_to_funding() {
        let marker = OutputType::segwit_unspendable(
            scripts::op_return_script(vec![b'O', b'W', 1, 2])
                .unwrap()
                .get_script()
                .clone(),
        )
        .unwrap();
        let (plain, plain_gate) = gate_with_outputs(vec![]).unwrap();
        let (tagged, tagged_gate) = gate_with_outputs(vec![marker]).unwrap();
        assert_eq!(plain_gate.cost, tagged_gate.cost);
        assert_eq!(plain_gate.cost, ClaimGate::cost(FEE, DUST, 1, 1, false));
        for name in ["ORIGIN", "CLAIM_START"] {
            let amounts = |protocol: &Protocol| {
                protocol
                    .transaction_by_name(name)
                    .unwrap()
                    .output
                    .iter()
                    .map(|o| o.value)
                    .collect::<Vec<_>>()
            };
            assert_eq!(amounts(&plain), amounts(&tagged));
        }
    }

    #[test]
    fn rejects_dust_spendable_outputs_nonzero_metadata_and_overflow() {
        for amount in [0u64, DUST - 1] {
            assert!(
                gate_with_outputs(vec![OutputType::segwit_key(amount, &key()).unwrap()]).is_err()
            );
        }
        let mut nonzero_marker = OutputType::segwit_unspendable(
            scripts::op_return_script(vec![1])
                .unwrap()
                .get_script()
                .clone(),
        )
        .unwrap();
        nonzero_marker.set_value(Amount::from_sat(1));
        assert!(gate_with_outputs(vec![nonzero_marker]).is_err());
        assert!(
            gate_with_outputs(vec![OutputType::segwit_key(u64::MAX, &key()).unwrap()]).is_err()
        );
    }
}
