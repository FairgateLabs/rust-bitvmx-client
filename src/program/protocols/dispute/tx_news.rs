use crate::error_handling::try_send_error_report;
use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    program::{
        participant::ParticipantRole::{self, Prover, Verifier},
        protocols::{
            claim::{auto_claim_start, claim_state_handle, ClaimGate},
            dispute::{
                build_trace_vars, build_translation_keys_2nd_nary,
                challenge::READ_VALUE_NARY_SEARCH_CHALLENGE,
                config::{DisputeConfiguration, ForceFailConfiguration},
                input_handler::{
                    get_txs_configuration, set_input, set_input_u64, unify_inputs, unify_witnesses,
                },
                input_tx_name, program_input, DisputeResolutionProtocol, CHALLENGE, CHALLENGE_READ,
                COMMITMENT, EXECUTE, GET_HASHES_AND_STEP, INPUT_TX, POST_COMMITMENT,
                PRE_COMMITMENT, START_CH, VERIFIER_FINAL, VERIFIER_WINS,
            },
            protocol_handler::{timeout_input_tx, ProtocolHandler, WithClaimGateConfig},
            timeouts::{auto_dispatch_timeout, cancel_timeout, TxOwnershipTable},
        },
        variables::VariableTypes,
    },
    types::{
        ErrorReport, ErrorReportKind, ErrorScope, JobDispatcherType, ProgramContext,
        ResultDisposition, RetryReason,
    },
};
use bitcoin::{script::read_scriptint, Transaction, Txid};
use bitcoin_coordinator::TransactionStatus;
use bitvmx_cpu_definitions::{memory::MemoryWitness, trace::*};
use bitvmx_job_dispatcher_types::emulator_messages::EmulatorJobType;
use console::style;
use emulator::{decision::nary_search::NArySearchType, executor::utils::FailConfiguration};
use protocol_builder::types::output::SpeedupData;
use tracing::{info, warn};

fn to_u8(bytes: &[u8]) -> Result<u8, BitVMXError> {
    Ok(u8::from_be_bytes(bytes.try_into()?))
}
fn to_u32(bytes: &[u8]) -> Result<u32, BitVMXError> {
    Ok(u32::from_be_bytes(bytes.try_into()?))
}
fn to_u64(bytes: &[u8]) -> Result<u64, BitVMXError> {
    Ok(u64::from_be_bytes(bytes.try_into()?))
}
fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn create_ownership_table(
    rounds: u8,
    inputs: Vec<(usize, String)>,
) -> Result<TxOwnershipTable, BitVMXError> {
    if rounds == 0 || inputs.is_empty() {
        return Err(TxOwnershipTable::invalid_inputs(&inputs));
    }

    let mut table = TxOwnershipTable::new();
    table.add_ignored(START_CH.to_string());
    table.add_ignored(VERIFIER_FINAL.to_string());

    table.add(START_CH, Verifier);

    for (index, owner) in &inputs {
        let owner = if owner.as_str() == "verifier" {
            Verifier
        } else {
            Prover
        };

        table.add(&input_tx_name(*index as u32), owner);
    }

    //requires that the last input is owned by the prover, otherwise the sequence of timeout txs cannot be properly chained
    let &(_last_index, last_owner) = &inputs
        .last()
        .ok_or_else(|| TxOwnershipTable::invalid_inputs(&inputs))?;
    if !last_owner.starts_with("prover") {
        return Err(TxOwnershipTable::invalid_inputs(&inputs));
    }

    table.add(PRE_COMMITMENT, Verifier);
    table.add(COMMITMENT, Prover);
    table.add(POST_COMMITMENT, Verifier);
    add_nary_search(&mut table, "NARY", 1, rounds);
    table.add(EXECUTE, Prover);
    table.add(CHALLENGE, Verifier);
    add_nary_search(&mut table, "NARY2", 2, rounds);
    table.add(GET_HASHES_AND_STEP, Prover);
    table.add(CHALLENGE_READ, Verifier);
    table.add(VERIFIER_FINAL, Verifier);
    Ok(table)
}

fn add_nary_search(
    table: &mut TxOwnershipTable,
    nary_type: &str,
    start_round: u8,
    total_rounds: u8,
) {
    for round in start_round..=total_rounds {
        let prover = format!("{}_PROVER_{}", nary_type, round);
        let verifier = format!("{}_VERIFIER_{}", nary_type, round);
        table.add(&prover, Prover);
        table.add(&verifier, Verifier);
    }
}

pub fn handle_tx_news<BC: BitcoinCoordinatorApi>(
    drp: &DisputeResolutionProtocol,
    tx_id: Txid,
    vout: Option<u32>,
    tx_status: TransactionStatus,
    program_context: &ProgramContext<BC>,
) -> Result<ResultDisposition, BitVMXError> {
    let name = drp.get_transaction_name_by_id(tx_id)?;
    let TransactionStatus::Confirmed {
        block_height: current_height,
        ..
    } = tx_status
    else {
        return Err(BitVMXError::InvalidTransactionStatus(format!(
            "Transaction {tx_id} is not confirmed"
        )));
    };
    info!(
        "Program {}: Transaction name: {}  id: {}:{:?} has been seen on-chain {}. Height: {}",
        drp.ctx.id,
        style(&name).blue(),
        style(&tx_id).green(),
        style(&vout).yellow(),
        drp.role(),
        current_height,
    );

    let config = DisputeConfiguration::load(&drp.ctx.id, &program_context.globals)?;

    let rounds = drp
        .get_program_definition(program_context)?
        .0
        .nary_def()
        .total_rounds();

    let inputs = program_context
        .globals
        .get_var_or_err(&drp.ctx.id, "input_txs")?
        .vec_string()?;

    let inputs = inputs
        .iter()
        .enumerate()
        .filter(|(_, owner)| owner.as_str() != "skip" && owner.as_str() != "prover_prev")
        .map(|(i, owner)| (i, owner.to_string()))
        .collect();

    let ownership_table = create_ownership_table(rounds, inputs)?;

    cancel_timeout(drp, &name, vout, program_context, &ownership_table)?;

    let timelock_blocks = config.timelock_blocks;

    auto_dispatch_timeout(
        drp,
        &name,
        vout,
        program_context,
        current_height,
        &ownership_table,
    )?;

    auto_claim_start(drp, &name, vout, program_context, &ownership_table)?;

    claim_state_handle(
        drp,
        tx_id,
        &name,
        vout,
        tx_status.clone(),
        program_context,
        current_height,
        timelock_blocks as u32,
    )?;

    let fail_force_config = config.fail_force_config.unwrap_or_default();

    match vout {
        Some(vout) => {
            let transaction = &tx_status.tx_or_err()?;
            let input_index = drp.find_prevout(tx_id, vout, transaction)?;
            let witness = transaction.input[input_index as usize].witness.clone();

            let leaf = read_scriptint(
                witness
                    .third_to_last()
                    .ok_or_else(|| BitVMXError::InvalidWitness(witness.clone()))?,
            )? as u32;

            let params = program_context
                .globals
                .get_var_or_err(&drp.ctx.id, &timeout_input_tx(&name))?
                .vec_number()?;

            let timeout_leaf = params[0];

            if leaf == timeout_leaf {
                warn!("The timeout input for {name} was consumed");
                return Ok(ResultDisposition::Success);
            }

            let my_tx = ownership_table.is_my_tx(&name, drp.role());
            let (program_def, program_definition) = drp.get_program_definition(program_context)?;

            let mut leaf = 0;
            let mut names = vec![];
            if !my_tx {
                (names, leaf) = drp.decode_witness_from_speedup(
                    tx_id,
                    vout,
                    &name,
                    program_context,
                    tx_status.tx_or_err()?,
                    None,
                )?;
            }

            if !my_tx {
                let execution_path = drp.get_execution_path()?;
                let execution_file = format!("{}/{}", execution_path, "execution.json").to_string();

                match name.as_str() {
                    name if name.starts_with(INPUT_TX) => {
                        let idx = name
                            .strip_prefix(INPUT_TX)
                            .ok_or_else(|| BitVMXError::InvalidStringOperation(name.to_string()))?
                            .parse::<u32>()?;

                        let (_, _, input_txs_offsets, last_tx_id) =
                            get_txs_configuration(&drp.ctx.id, program_context)?;

                        unify_witnesses(&drp.ctx.id, program_context, idx as usize)?;

                        if drp.role() == ParticipantRole::Prover {
                            if idx != last_tx_id as u32 {
                                // This branch only fires for a verifier input tx (a tx that is not ours as prover), so the next tx is its cosign.
                                let offset = input_txs_offsets[idx as usize];
                                let committed = program_context
                                    .globals
                                    .get_var_or_err(&drp.ctx.id, &program_input(idx, None))?
                                    .input()?;
                                for (word, input_chunk) in committed.chunks(4).enumerate() {
                                    // Each input chunk is 4 bytes.
                                    set_input(
                                        &drp.ctx.id,
                                        program_context,
                                        &program_input(
                                            offset + word as u32,
                                            Some(&ParticipantRole::Prover),
                                        ),
                                        input_chunk.to_vec(),
                                    )?;
                                }
                                let (tx, sp) = drp.get_tx_with_speedup_data(
                                    program_context,
                                    &input_tx_name(idx + 1),
                                    0,
                                    0,
                                    true,
                                )?;
                                drp.dispatch(program_context, tx, Some(sp), None)?;
                            }
                        } else {
                            if idx == last_tx_id {
                                let (tx, sp) = drp.get_tx_with_speedup_data(
                                    program_context,
                                    PRE_COMMITMENT,
                                    0,
                                    0,
                                    true,
                                )?;
                                drp.dispatch(program_context, tx, Some(sp), None)?;
                            }
                        }
                    }

                    PRE_COMMITMENT => {
                        let full_input = unify_inputs(&drp.ctx.id, program_context)?;
                        drp.execute_job(
                            program_context,
                            JobDispatcherType::Emulator,
                            EmulatorJobType::ProverExecute(
                                program_definition.clone(),
                                full_input,
                                execution_path.clone(),
                                execution_file.clone(),
                                fail_force_config.main.fail_config_prover.clone(),
                            ),
                            "prover_execute",
                            None,
                        )?;
                    }

                    COMMITMENT => {
                        let input_program = unify_inputs(&drp.ctx.id, program_context)?;

                        let last_hash = program_context
                            .witness
                            .get_witness_or_err(&drp.ctx.id, "prover_last_hash")?
                            .winternitz()?
                            .message_bytes();

                        let last_step = program_context
                            .witness
                            .get_witness_or_err(&drp.ctx.id, "prover_last_step")?
                            .winternitz()?
                            .message_bytes();
                        let last_step_len = last_step.len();
                        let last_step = u64::from_be_bytes(last_step.try_into().map_err(|_| {
                            BitVMXError::InvalidParameter(format!(
                                "Invalid last_step length: {}",
                                last_step_len
                            ))
                        })?);
                        set_input_u64(
                            &drp.ctx.id,
                            program_context,
                            "verifier_last_step_tk",
                            last_step,
                        )?;

                        drp.execute_job(
                            program_context,
                            JobDispatcherType::Emulator,
                            EmulatorJobType::VerifierCheckExecution(
                                program_definition.clone(),
                                input_program,
                                execution_path.clone(),
                                last_step,
                                hex::encode(last_hash),
                                format!("{}/{}", execution_path, "execution.json").to_string(),
                                fail_force_config.main.force_condition.clone(),
                                fail_force_config.main.fail_config_verifier.clone(),
                            ),
                            "verifier_check_execution",
                            None,
                        )?;

                        let (tx, sp) = drp.get_tx_with_speedup_data(
                            program_context,
                            POST_COMMITMENT,
                            0,
                            0,
                            true,
                        )?;
                        drp.dispatch(program_context, tx, Some(sp), None)?;
                    }
                    name if name == POST_COMMITMENT || name.starts_with("NARY_VERIFIER") => {
                        let round = name
                            .strip_prefix("NARY_VERIFIER_")
                            .unwrap_or("0")
                            .parse::<u32>()?;

                        handle_nary_verifier(
                            &name,
                            drp,
                            program_context,
                            &fail_force_config,
                            "verifier_selection_bits",
                            POST_COMMITMENT,
                            0,
                            round,
                            NArySearchType::ConflictStep,
                        )?;
                    }

                    name if name.starts_with("NARY_PROVER") => {
                        handle_nary_prover(
                            &name,
                            drp,
                            program_context,
                            leaf,
                            &fail_force_config,
                            "NARY_PROVER_",
                            "prover_hash",
                            NArySearchType::ConflictStep,
                        )?;
                    }

                    EXECUTE => {
                        // leaf 0 is prover_challenge_step, we lost
                        if leaf == 0 {
                            return Ok(ResultDisposition::Success);
                        }

                        let execution_path = drp.get_execution_path()?;

                        let mut values = std::collections::HashMap::new();

                        let trace_vars = build_trace_vars(program_def.nary_def().total_rounds());
                        for (name, _) in &trace_vars {
                            if *name == "prover_witness" {
                                continue;
                            }
                            let value = program_context
                                .witness
                                .get_witness_or_err(&drp.ctx.id, name)?
                                .winternitz()?
                                .message_bytes();
                            values.insert(name.clone(), value);
                        }

                        let step_number = to_u64(&values["prover_step_number"])?;
                        let trace_read1 = TraceRead::new(
                            to_u32(&values["prover_read_1_address"])?,
                            to_u32(&values["prover_read_1_value"])?,
                            to_u64(&values["prover_read_1_last_step"])?,
                        );
                        let trace_read2 = TraceRead::new(
                            to_u32(&values["prover_read_2_address"])?,
                            to_u32(&values["prover_read_2_value"])?,
                            to_u64(&values["prover_read_2_last_step"])?,
                        );
                        let program_counter = ProgramCounter::new(
                            to_u32(&values["prover_read_pc_address"])?,
                            to_u8(&values["prover_read_pc_micro"])?,
                        );
                        let read_pc = TraceReadPC::new(
                            program_counter,
                            to_u32(&values["prover_read_pc_opcode"])?,
                        );
                        let trace_write = TraceWrite::new(
                            to_u32(&values["prover_write_address"])?,
                            to_u32(&values["prover_write_value"])?,
                        );
                        let program_counter = ProgramCounter::new(
                            to_u32(&values["prover_write_pc"])?,
                            to_u8(&values["prover_write_micro"])?,
                        );
                        let trace_step = TraceStep::new(trace_write, program_counter);
                        let witness = if let Some(witness) = program_context
                            .witness
                            .get_witness(&drp.ctx.id, "prover_witness")?
                        {
                            let bytes = witness.winternitz()?.message_bytes();
                            Some(to_u32(&bytes)?)
                        } else {
                            None
                        };

                        let mem_witness =
                            MemoryWitness::from_byte(to_u8(&values["prover_mem_witness"])?);
                        let prover_step_hash = to_hex(&values["prover_step_hash_tk"]);
                        let prover_next_hash = to_hex(&values["prover_next_hash_tk"]);
                        let _conflict_step = to_u64(&values["prover_conflict_step_tk"])?;

                        let final_trace = TraceRWStep::new(
                            step_number,
                            trace_read1,
                            trace_read2,
                            read_pc,
                            trace_step,
                            witness,
                            mem_witness,
                        );

                        drp.execute_job(
                            program_context,
                            JobDispatcherType::Emulator,
                            EmulatorJobType::VerifierChooseChallenge(
                                program_definition.clone(),
                                execution_path.clone(),
                                final_trace,
                                prover_step_hash,
                                prover_next_hash,
                                format!("{}/{}", execution_path, "execution.json").to_string(),
                                fail_force_config.main.fail_config_verifier.clone(),
                                fail_force_config.main.force_challenge.clone(),
                            ),
                            "verifier_choose_challenge",
                            None,
                        )?;
                    }

                    CHALLENGE => {
                        let read_value_nary_search_leaf = program_context
                            .globals
                            .get_var_or_err(
                                &drp.ctx.id,
                                &format!("challenge_leaf_start_{}", "read_value_nary_search"),
                            )?
                            .number()?
                            as u32;

                        let selection_bits: Option<u32> = if leaf == read_value_nary_search_leaf {
                            let mut expected_names: Vec<&str> = READ_VALUE_NARY_SEARCH_CHALLENGE
                                .iter()
                                .map(|(name, _)| *name)
                                .collect();

                            expected_names.insert(0, "prover_continue");

                            if names == expected_names {
                                let bits_name = &names[1];
                                let witness = program_context
                                    .witness
                                    .get_witness_or_err(&drp.ctx.id, bits_name)?;
                                let bytes = witness.winternitz()?.message_bytes();
                                info!(
                                        "Challenge will be extended with a 2nd nary search. {bits_name} are {:?}",
                                        bytes
                                    );
                                if bytes.len() != 1 {
                                    return Err(BitVMXError::InvalidState(
                                        "Expected exactly one byte for selection bits".to_string(),
                                    ));
                                }
                                let selection_bits = bytes[0] as u32;
                                Some(selection_bits)
                            } else {
                                return Err(BitVMXError::InvalidLeaf(format!(
                                        "The challenge leaf does not match the expected witness names.\n\
                                        Expected: {:?}, got: {:?}",
                                        expected_names, names
                                    )));
                            }
                        } else if fail_force_config.prover_force_second_nary {
                            // for testing purposes we will try to start the second nary search but it should fail
                            Some(0)
                        } else {
                            info!("Challenge ended successfully");
                            None
                        };

                        if let Some(selection_bits) = selection_bits {
                            handle_nary_verifier(
                                &name,
                                drp,
                                program_context,
                                &fail_force_config,
                                "verifier_selection_bits2",
                                CHALLENGE,
                                selection_bits,
                                1, // round 2
                                NArySearchType::ReadValueChallenge,
                            )?;
                        }
                    }

                    name if name.starts_with("NARY2_VERIFIER") => {
                        let round = name
                            .strip_prefix("NARY2_VERIFIER_")
                            .ok_or_else(|| BitVMXError::InvalidStringOperation(name.to_string()))?
                            .parse::<u32>()?;
                        handle_nary_verifier(
                            &name,
                            drp,
                            program_context,
                            &fail_force_config,
                            "verifier_selection_bits2",
                            CHALLENGE,
                            0, // Will be ignored
                            round,
                            NArySearchType::ReadValueChallenge,
                        )?;
                    }

                    name if name.starts_with("NARY2_PROVER") => {
                        handle_nary_prover(
                            &name,
                            drp,
                            program_context,
                            leaf,
                            &fail_force_config,
                            "NARY2_PROVER_",
                            "prover_hash2",
                            NArySearchType::ReadValueChallenge,
                        )?;
                    }

                    GET_HASHES_AND_STEP => {
                        // leaf 0 is prover_challenge_step2, we lost
                        if leaf == 0 {
                            return Ok(ResultDisposition::Success);
                        }

                        let execution_path = drp.get_execution_path()?;

                        let mut values = std::collections::HashMap::new();

                        let trace_vars =
                            build_translation_keys_2nd_nary(program_def.nary_def().total_rounds());
                        for (name, _) in &trace_vars {
                            let value = program_context
                                .witness
                                .get_witness_or_err(&drp.ctx.id, name)?
                                .winternitz()?
                                .message_bytes();
                            values.insert(name.clone(), value);
                        }

                        let prover_step_hash = to_hex(&values["prover_step_hash_tk2"]);
                        let prover_next_hash = to_hex(&values["prover_next_hash_tk2"]);
                        let _prover_write_step = to_u64(&values["prover_write_step_tk2"])?;

                        let msg = EmulatorJobType::VerifierChooseChallengeForReadChallenge(
                            program_definition.clone(),
                            execution_path.clone(),
                            execution_file.clone(),
                            prover_step_hash,
                            prover_next_hash,
                            fail_force_config.read.fail_config_verifier.clone(),
                            fail_force_config.read.force_challenge.clone(),
                        );
                        drp.execute_job(
                            program_context,
                            JobDispatcherType::Emulator,
                            msg,
                            "verifier_choose_challenge_for_read",
                            None,
                        )?;
                    }

                    CHALLENGE_READ => {
                        info!("The challenge has ended after the 2nd n-ary search.");
                    }

                    _ => {}
                }
            }
        }
        None => {
            if name == START_CH && drp.role() == ParticipantRole::Prover {
                if let Some(auto_dispatch_input) = config.auto_dispatch_input {
                    let disposition =
                        dispatch_auto_input(drp, program_context, auto_dispatch_input, |name| {
                            drp.get_transaction_by_name(name, program_context)
                        })?;
                    if disposition != ResultDisposition::Success {
                        return Ok(disposition);
                    }
                }
            }

            if CHALLENGE_READ == name && ParticipantRole::Verifier == drp.role() {
                let tx =
                    drp.get_signed(program_context, &VERIFIER_FINAL, vec![(1, true).into()])?;
                let speedup_data = drp.get_speedup_data_from_tx(&tx, program_context, None)?;
                let height = Some(current_height + 2 * timelock_blocks as u32);
                drp.dispatch(program_context, tx, Some(speedup_data), height)?;
            }

            if VERIFIER_FINAL == name && ParticipantRole::Verifier == drp.role() {
                let claim_name = ClaimGate::tx_start(VERIFIER_WINS);
                let tx = drp.get_signed(program_context, &claim_name, vec![0.into()])?;
                let speedup_data = drp.get_speedup_data_from_tx(&tx, program_context, None)?;
                info!("{claim_name}: {:?}", tx);
                program_context.bitcoin_coordinator.dispatch(
                    tx,
                    Some(speedup_data),
                    Context::ProgramId(drp.ctx.id).to_string()?,
                    None,
                    drp.requested_confirmations(program_context),
                )?;
            }
        }
    }
    Ok(ResultDisposition::Success)
}

/// Dispatches the input transaction a prover sends automatically after START_CH. The input is
/// provided by the user at any time. Until it is set, the news is retried instead of failing. Only an
/// absent value counts as not set: lookup, type and storage errors still propagate.
fn dispatch_auto_input<BC: BitcoinCoordinatorApi>(
    drp: &DisputeResolutionProtocol,
    program_context: &ProgramContext<BC>,
    auto_dispatch_input: u8,
    build: impl FnOnce(&str) -> Result<(Transaction, Option<SpeedupData>), BitVMXError>,
) -> Result<ResultDisposition, BitVMXError> {
    let input_key = program_input(auto_dispatch_input as u32, None);
    if program_context
        .globals
        .get_var(&drp.ctx.id, &input_key)?
        .is_none()
    {
        warn!(
            "Program {}: dispute input {} is not set, START_CH will be retried",
            drp.ctx.id, auto_dispatch_input
        );
        // Best effort: the report may repeat on every retry.
        if let Err(e) = try_send_error_report(
            &program_context.broker_channel,
            &program_context.components_config.l2,
            ErrorReport::new(
                ErrorScope::Program(drp.ctx.id),
                ErrorReportKind::NonFatal,
                Some(format!(
                    "dispute input {} is not set; the START_CH reaction will be retried",
                    auto_dispatch_input
                )),
            ),
        ) {
            warn!("Failed to report the missing dispute input: {:?}", e);
        }
        return Ok(ResultDisposition::Retry(RetryReason::NewsNotReady {
            retry_after: None,
        }));
    }

    let input_name = input_tx_name(auto_dispatch_input as u32);
    let (tx, speedup) = build(&input_name)?;

    info!("Auto Dispatching input tx {}", &input_name);
    drp.dispatch(program_context, tx, speedup, None)?;
    Ok(ResultDisposition::Success)
}

fn handle_nary_common<BC: BitcoinCoordinatorApi>(
    drp: &DisputeResolutionProtocol,
    program_context: &ProgramContext<BC>,
    fail_force_config: &ForceFailConfiguration,
    nary_search_type: NArySearchType,
    round: u32,
) -> Result<Option<FailConfiguration>, BitVMXError> {
    let (main, read) = match drp.role() {
        ParticipantRole::Prover => (
            &fail_force_config.main.fail_config_prover,
            &fail_force_config.read.fail_config_prover,
        ),
        ParticipantRole::Verifier => (
            &fail_force_config.main.fail_config_verifier,
            &fail_force_config.read.fail_config_verifier,
        ),
    };

    let (fail_config, current_round) = match nary_search_type {
        NArySearchType::ConflictStep => (main.clone(), "current_round"),
        NArySearchType::ReadValueChallenge => (read.clone(), "current_round2"),
    };

    //TODO: make this value return from execution
    program_context.globals.set_var(
        &drp.ctx.id,
        current_round,
        VariableTypes::Number(round as u32),
    )?;

    Ok(fail_config)
}

#[allow(clippy::too_many_arguments)]
fn handle_nary_verifier<BC: BitcoinCoordinatorApi>(
    name: &str,
    drp: &DisputeResolutionProtocol,
    program_context: &ProgramContext<BC>,
    fail_force_config: &ForceFailConfiguration,
    selection_bits: &str,             // "selection_bits"
    prev_name: &str,                  // COMMITMENT
    decision_start_value: u32,        // 0
    mut round: u32,                   // current round
    nary_search_type: NArySearchType, // ConflictStep
) -> Result<(), BitVMXError> {
    let (program_definition, pdf) = drp.get_program_definition(program_context)?;
    let nary = program_definition.nary_def();

    let decision = if name == prev_name {
        decision_start_value
    } else {
        let bits = program_context
            .witness
            .get_witness_or_err(&drp.ctx.id, &format!("{}_{}", selection_bits, round))?
            .winternitz()?
            .message_bytes();
        if bits.len() != 1 {
            return Err(BitVMXError::InvalidState(
                "Expected exactly one byte for selection bits".to_string(),
            ));
        }
        bits[0] as u32
    };

    round += 1;

    let fail_config = handle_nary_common(
        drp,
        program_context,
        fail_force_config,
        nary_search_type,
        round,
    )?;

    let execution_path = drp.get_execution_path()?;
    let execution_file = format!("{}/{}", execution_path, "execution.json").to_string();
    let nary_type_str = match nary_search_type {
        NArySearchType::ConflictStep => "conflict_step",
        NArySearchType::ReadValueChallenge => "read_value",
    };
    let (job_type, step_name) = if round <= nary.total_rounds() as u32 {
        (
            EmulatorJobType::ProverGetHashesForRound(
                pdf,
                execution_path.clone(),
                round as u8,
                decision,
                execution_file.clone(),
                fail_config,
                nary_search_type,
            ),
            format!("prover_get_hashes_{}_round_{}", nary_type_str, round),
        )
    } else {
        match nary_search_type {
            NArySearchType::ConflictStep => (
                EmulatorJobType::ProverFinalTrace(
                    pdf,
                    execution_path.clone(),
                    (decision + 1) as u32,
                    execution_file.clone(),
                    fail_force_config.main.fail_config_prover.clone(),
                ),
                "prover_final_trace".to_string(),
            ),

            NArySearchType::ReadValueChallenge => (
                EmulatorJobType::ProverGetHashesAndStep(
                    pdf,
                    execution_path.clone(),
                    (decision) as u32,
                    execution_file.clone(),
                    fail_force_config.read.fail_config_prover.clone(),
                ),
                "prover_get_hashes_and_step".to_string(),
            ),
        }
    };
    drp.execute_job(
        program_context,
        JobDispatcherType::Emulator,
        job_type,
        &step_name,
        None,
    )?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_nary_prover<BC: BitcoinCoordinatorApi>(
    name: &str,
    drp: &DisputeResolutionProtocol,
    program_context: &ProgramContext<BC>,
    leaf: u32,
    fail_force_config: &ForceFailConfiguration,
    strip_prefix: &str,               // "NARY_PROVER_"
    prover_hash: &str,                // "prover_hash"
    nary_search_type: NArySearchType, // ConflictStep
) -> Result<(), BitVMXError> {
    let params = program_context
        .globals
        .get_var_or_err(&drp.ctx.id, &timeout_input_tx(name))?
        .vec_number()?;
    let timeout_leaf = params[0];
    if leaf == timeout_leaf {
        info!("Verifier consumed the timeout input for {name}");
        return Ok(());
    }

    let round = name
        .strip_prefix(strip_prefix)
        .map(str::trim)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1);

    let fail_config = handle_nary_common(
        drp,
        program_context,
        fail_force_config,
        nary_search_type,
        round,
    )?;

    let (program_definition, pdf) = drp.get_program_definition(program_context)?;
    let nary = program_definition.nary_def();
    let hashes_count = nary.hashes_for_round(round as u8);
    let execution_path = drp.get_execution_path()?;

    let hashes: Vec<String> = (1..=hashes_count)
        .map(|h| -> Result<String, BitVMXError> {
            let name = format!("{}_{}_{}", prover_hash, round, h);

            let bytes = program_context
                .witness
                .get_witness_or_err(&drp.ctx.id, &name)?
                .winternitz()?
                .message_bytes();

            Ok(hex::encode(bytes))
        })
        .collect::<Result<_, _>>()?;

    let job = EmulatorJobType::VerifierChooseSegment(
        pdf,
        execution_path.clone(),
        round as u8,
        hashes,
        format!("{}/{}", execution_path, "execution.json").to_string(),
        fail_config,
        nary_search_type,
    );

    let nary_type_str = match nary_search_type {
        NArySearchType::ConflictStep => "conflict_step",
        NArySearchType::ReadValueChallenge => "read_value",
    };
    let step_name = format!("verifier_choose_segment_{}_round_{}", nary_type_str, round);

    let ready = program_context
        .globals
        .contains_var(&drp.ctx.id, "execution-check-ready")?;

    if round > 1 || ready {
        drp.execute_job(
            program_context,
            JobDispatcherType::Emulator,
            job,
            &step_name,
            None,
        )?;
    } else {
        info!("The execution is not ready. Saving the message.");
        let msg = serde_json::to_string(&job)?;
        program_context.globals.set_var(
            &drp.ctx.id,
            "choose-segment-msg",
            VariableTypes::String(msg),
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tx_ownership_table() {
        let table = create_ownership_table(4, vec![(0, "prover".to_string())]).unwrap();

        assert_eq!(
            table.get_timeout_tx("START_CHALLENGE", Verifier).unwrap().0,
            "INPUT_0_TO".to_string()
        );

        assert_eq!(table.get_timeout_tx("START_CHALLENGE", Prover), None);

        assert_eq!(
            table.get_timeout_tx("INPUT_0", Verifier).unwrap().0,
            "INPUT_0_INPUT_TO".to_string()
        );

        assert_eq!(
            table.get_timeout_tx("INPUT_0", Prover).unwrap().0,
            "PRE_COMMITMENT_TO".to_string()
        );
    }

    mod auto_input {
        use super::super::*;
        use crate::program::protocols::protocol_handler::ProtocolContext;
        use crate::program::variables::VariableTypes;
        use crate::test_utils::{TestProgramContextEnv, TestStorageDir};
        use crate::types::OutgoingBitVMXApiMessages;
        use bitcoin::{absolute::LockTime, transaction::Version};
        use std::cell::Cell;
        use uuid::Uuid;

        const INPUT: u8 = 2;

        fn drp(dir: &TestStorageDir) -> DisputeResolutionProtocol {
            DisputeResolutionProtocol::new(ProtocolContext::new(
                Uuid::new_v4(),
                "dispute",
                0,
                dir.storage(),
            ))
        }

        fn input_tx() -> Transaction {
            Transaction {
                version: Version::TWO,
                lock_time: LockTime::from_consensus(7),
                input: vec![],
                output: vec![],
            }
        }

        #[test]
        fn a_missing_input_is_retried_and_reported_for_the_program() {
            let env = TestProgramContextEnv::new("auto-input-missing").unwrap();
            let dir = TestStorageDir::new("auto-input-missing-protocol");
            let drp = drp(&dir);
            let built = Cell::new(false);

            let disposition = dispatch_auto_input(&drp, &env.context, INPUT, |_| {
                built.set(true);
                Ok((input_tx(), None))
            })
            .unwrap();

            assert_eq!(
                disposition,
                ResultDisposition::Retry(RetryReason::NewsNotReady { retry_after: None })
            );
            assert!(!built.get());
            assert!(env.context.bitcoin_coordinator.dispatched().is_empty());
            let reports: Vec<_> = env
                .l2_messages()
                .unwrap()
                .into_iter()
                .filter_map(|message| match message {
                    OutgoingBitVMXApiMessages::Error(report) => Some(report),
                    _ => None,
                })
                .collect();
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].scope, ErrorScope::Program(drp.ctx.id));
            assert_eq!(reports[0].kind, ErrorReportKind::NonFatal);
            assert!(reports[0].detail.as_deref().unwrap().contains("is not set"));
        }

        #[test]
        fn the_input_is_dispatched_once_when_it_is_set() {
            let env = TestProgramContextEnv::new("auto-input-set").unwrap();
            let dir = TestStorageDir::new("auto-input-set-protocol");
            let drp = drp(&dir);
            env.context
                .globals
                .set_var(
                    &drp.ctx.id,
                    &program_input(INPUT as u32, None),
                    VariableTypes::Input(vec![1, 2, 3]),
                )
                .unwrap();

            let disposition = dispatch_auto_input(&drp, &env.context, INPUT, |name| {
                assert_eq!(name, "INPUT_2");
                Ok((input_tx(), None))
            })
            .unwrap();

            assert_eq!(disposition, ResultDisposition::Success);
            let dispatched = env.context.bitcoin_coordinator.dispatched();
            assert_eq!(dispatched.len(), 1);
            assert_eq!(dispatched[0].tx, input_tx());
            assert!(env.l2_messages().unwrap().is_empty());
        }

        #[test]
        fn a_lookup_error_is_not_read_as_a_missing_input() {
            let env = TestProgramContextEnv::new("auto-input-lookup-error").unwrap();
            let dir = TestStorageDir::new("auto-input-lookup-error-protocol");
            let drp = drp(&dir);
            // A value that cannot be read back as a variable.
            env.storage()
                .set(
                    storage_backend::key::StorageKey::new([
                        "bitvmx",
                        "var",
                        drp.ctx.id.to_string().as_str(),
                        program_input(INPUT as u32, None).as_str(),
                    ])
                    .unwrap(),
                    "not a variable",
                    None,
                )
                .unwrap();

            let result = dispatch_auto_input(&drp, &env.context, INPUT, |_| Ok((input_tx(), None)));

            assert!(result.is_err());
            assert!(env.context.bitcoin_coordinator.dispatched().is_empty());
        }
    }
}
