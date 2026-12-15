use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::types::ResultDisposition;
#[cfg(feature = "union")]
use crate::types::PROGRAM_TYPE_DISPUTE_CORE;
pub mod challenge;
pub mod config;
pub mod execution;
pub mod input_handler;
pub mod tx_news;
use std::{collections::HashMap, vec};

use bitcoin::{PublicKey, ScriptBuf, Transaction, Txid};
use bitcoin_coordinator::TransactionStatus;
use bitcoin_script_riscv::riscv::{
    instruction_mapping::create_verification_script_mapping,
    script_utils::{
        is_lower_than, var_to_decisions_in_altstack, verify_challenge_step, StackTables,
    },
};
use bitcoin_script_stack::stack::{StackTracker, StackVariable};
use emulator::{
    constants::REGISTERS_BASE_ADDRESS, decision::nary_search::NArySearchType,
    loader::program_definition::ProgramDefinition,
};
use key_manager::{key_type::BitcoinKeyType, winternitz::WinternitzType};
use protocol_builder::{
    builder::ProtocolBuilder,
    graph::graph::GraphOptions,
    scripts::{self, ProtocolScript, SignMode},
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::{AmountType, SpeedupData},
        OutputType,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{info, warn};

use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    program::{
        participant::{ParticipantKeyDeclaration, ParticipantKeys, ParticipantRole},
        protocols::{
            claim::ClaimGate,
            dispute::{
                challenge::{challenge_scripts, get_verifier_keys},
                config::DisputeConfiguration,
                execution::execution_result,
                input_handler::{
                    generate_input_owner_list, get_required_keys, get_txs_configuration,
                    set_inputs, split_input, ProgramInputType,
                },
            },
            protocol_handler::{
                timeout_input_tx, ProtocolContext, ProtocolHandler, WithClaimGateConfig,
            },
        },
        variables::VariableTypes,
    },
    types::{ProgramContext, PROGRAM_TYPE_DRP},
};

pub const EXTERNAL_START: &str = "EXTERNAL_START";
pub const START_CH: &str = "START_CHALLENGE";
pub const INPUT_TX: &str = "INPUT_";
pub const PRE_COMMITMENT: &str = "PRE_COMMITMENT"; // TODO: Only to complete challenge-response sequence. See if can be avoided
pub const COMMITMENT: &str = "COMMITMENT";
pub const POST_COMMITMENT: &str = "POST_COMMITMENT"; // TODO: Only to complete challenge-response sequence. See if can be avoided
pub const EXECUTE: &str = "EXECUTE";
pub const TIMELOCK_BLOCKS: u16 = 15;
pub const PROVER_WINS: &str = "PROVER_WINS";
pub const VERIFIER_WINS: &str = "VERIFIER_WINS";
pub const CHALLENGE: &str = "CHALLENGE";
pub const GET_HASHES_AND_STEP: &str = "GET_HASHES_AND_STEP";
pub const CHALLENGE_READ: &str = "CHALLENGE_READ"; // For the second N-ary search
pub const TIMELOCK_BLOCKS_KEY: &str = "TIMELOCK_BLOCKS";
pub const VERIFIER_FINAL: &str = "VERIFIER_FINAL";

/// Joins the low nibbles of the verifier's selections `{prefix}1` ..= `{prefix}{rounds}` into
/// one variable of `rounds` nibbles. Each selection is signed as a byte but only its low nibble
/// is used, so the high nibble must be zero (SCR-007 item 7, as SCR-004 does for the micro).
pub fn join_selection_bits(
    stack: &mut StackTracker,
    stackvars: &HashMap<String, StackVariable>,
    prefix: &str,
    rounds: u8,
    name: &str,
) -> StackVariable {
    for i in 1..rounds + 1 {
        let var = stackvars[&format!("{prefix}{i}")];
        let high = stack.move_var_sub_n(var, 0);
        let zero = stack.number(0);
        stack.equals(high, true, zero, true);
        stack.move_var_sub_n(var, 0);
    }
    stack.join_in_stack(rounds as u32, None, Some(name))
}

pub fn build_trace_vars(rounds: u8) -> Vec<(String, usize)> {
    let mut vars = vec![
        ("prover_write_address".to_string(), 4),
        ("prover_write_value".to_string(), 4),
        ("prover_write_pc".to_string(), 4),
        ("prover_write_micro".to_string(), 1),
        ("prover_witness".to_string(), 4),
        ("prover_mem_witness".to_string(), 1),
        ("prover_read_1_address".to_string(), 4),
        ("prover_read_1_value".to_string(), 4),
        ("prover_read_1_last_step".to_string(), 8),
        ("prover_read_2_address".to_string(), 4),
        ("prover_read_2_value".to_string(), 4),
        ("prover_read_2_last_step".to_string(), 8),
        ("prover_read_pc_address".to_string(), 4),
        ("prover_read_pc_micro".to_string(), 1),
        ("prover_read_pc_opcode".to_string(), 4),
        ("prover_step_number".to_string(), 8),
        ("prover_step_hash_tk".to_string(), 20),
        ("prover_next_hash_tk".to_string(), 20),
        ("prover_conflict_step_tk".to_string(), 8),
        // the verifier needs this to continue with the challenge, if the prover chooses to challenge the step,
        // he won't sign this variable and the verifier won't be able to continue
        ("prover_continue".to_string(), 1),
    ];

    for i in 1..rounds + 1 {
        vars.push((format!("verifier_selection_bits_{}", i), 1));
    }

    vars
}

fn build_challenge_step_vars(rounds: u8) -> Vec<(String, usize)> {
    let mut vars = vec![("verifier_last_step_tk".to_string(), 8)];

    for i in 1..rounds + 1 {
        vars.push((format!("verifier_selection_bits_{}", i), 1));
    }

    vars
}

pub(super) fn build_translation_keys_2nd_nary(rounds: u8) -> Vec<(String, usize)> {
    let mut vars = vec![
        ("prover_step_hash_tk2".to_string(), 20),
        ("prover_next_hash_tk2".to_string(), 20),
        ("prover_write_step_tk2".to_string(), 8),
        ("prover_continue2".to_string(), 1),
    ];

    for i in 1..rounds + 1 {
        vars.push((format!("verifier_selection_bits2_{}", i), 1));
    }

    vars
}

fn build_challenge_step_vars_2nd_nary(rounds: u8) -> Vec<(String, usize)> {
    let mut vars = vec![];

    for i in 1..rounds + 1 {
        vars.push((format!("verifier_selection_bits_{}", i), 1));
    }

    for i in 1..rounds + 1 {
        vars.push((format!("verifier_selection_bits2_{}", i), 1));
    }

    vars
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DisputeResolutionProtocol {
    ctx: ProtocolContext,
}

// Cost of the dispute graph, derived from the program that will be disputed.
//
// The graph is a chain of connector outputs and its cost is linear in two things only: the number of nary search
// rounds, and the number of input transactions committed on chain. Everything else is the same for every program
// and lives in COST_BASE. The constants are measured. The calibration test is in tests/protocol_cost.rs
pub const COST_BASE: u64 = 14_495;
pub const COST_PER_ROUND: u64 = 2_956;
pub const COST_PER_INPUT_TX: u64 = 739;
pub const COST_MARGIN: u64 = 1_000; // The sum of the outputs of START_CHALLENGE and its own relay fee

/// Number of DRP transactions the builder creates for `input_txs` and `total_rounds` of the n-ary
/// search: the input transactions (not skipped), pre-commitment, commitment, post-commitment, two per
/// round of the first search, execute and challenge, two per round of the second search after its
/// first, and get-hashes-and-step and challenge-read.
pub fn drp_step_count(input_txs: &[String], total_rounds: u8) -> u32 {
    let inputs = input_txs
        .iter()
        .filter(|owner| owner.as_str() != "skip" && owner.as_str() != "prover_prev")
        .count() as u32;
    let rounds = total_rounds as u32;

    inputs + 3 + 2 * rounds + 2 + 2 * rounds.saturating_sub(1) + 2
}

/// Cost of the dispute graph for a program with the given number of nary search rounds and input transactions.
pub const fn protocol_cost_for(rounds: u8, input_txs: u64) -> u64 {
    COST_BASE + COST_PER_ROUND * rounds as u64 + COST_PER_INPUT_TX * input_txs + COST_MARGIN
}

// Protocols that reserve the funding of a dispute before knowing which program will run in it (DONT USE IN PRODUCTION)
pub const DEFAULT_PROTOCOL_COST: u64 = protocol_cost_for(10, 3);

/// Input transactions the graph will hold. A verifier owned input needs two, the verifier commitment and the
/// prover cosign of it. Const and prover_prev inputs are never committed on chain, so they add no transaction.
pub fn input_tx_count(program_def: &ProgramDefinition) -> Result<u64, BitVMXError> {
    let (inputs, _) = generate_input_owner_list(program_def)?;
    Ok(inputs
        .iter()
        .map(|input| match input {
            ProgramInputType::Prover(..) => 1,
            ProgramInputType::Verifier(..) => 2,
            ProgramInputType::Const(..) | ProgramInputType::ProverPrev(..) => 0,
        })
        .sum())
}

/// Amount the funding utxo of a dispute needs for the given program.
pub fn protocol_cost(program_def: &ProgramDefinition) -> Result<u64, BitVMXError> {
    Ok(protocol_cost_for(
        program_def.nary_def().total_rounds(),
        input_tx_count(program_def)?,
    ))
}

/// for callers that hold the path of the program definition instead of the loaded one.
pub fn protocol_cost_from_config(program_definition: &str) -> Result<u64, BitVMXError> {
    protocol_cost(&ProgramDefinition::from_config(program_definition)?)
}

fn get_role(my_idx: usize) -> ParticipantRole {
    if my_idx == 0 {
        ParticipantRole::Prover
    } else {
        ParticipantRole::Verifier
    }
}

pub fn input_tx_name(index: u32) -> String {
    format!("INPUT_{}", index)
}
pub fn program_input(index: u32, role: Option<&ParticipantRole>) -> String {
    match role {
        Some(ParticipantRole::Prover) => format!("prover_program_input_{}", index),
        Some(ParticipantRole::Verifier) => format!("verifier_program_input_{}", index),
        None => format!("program_input_{}", index),
    }
}

pub fn program_input_prev_protocol(index: u32) -> String {
    format!("program_input_prev_protocol_{}", index)
}

pub fn program_input_prev_prefix(index: u32) -> String {
    format!("program_input_prev_prefix_{}", index)
}

pub fn program_input_word(index: u32, word: u32) -> String {
    format!("program_input_{}_{}", index, word)
}

impl ProtocolHandler for DisputeResolutionProtocol {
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
        let config = DisputeConfiguration::load(&self.ctx.id, &context.globals)?;

        Ok(vec![(
            "pregenerated".to_string(),
            config.operators_aggregated_pub.clone(),
        )])
    }

    fn generate_keys<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &mut ProgramContext<BC>,
    ) -> Result<ParticipantKeyDeclaration, BitVMXError> {
        let program_def = self.get_program_definition(&program_context)?.0;

        let aggregated_1 = program_context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)?;

        let speedup = program_context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)?;

        program_context
            .globals
            .set_var(&self.ctx.id, "speedup", VariableTypes::PubKey(speedup))?;

        let mut keys = vec![
            ("aggregated_1".to_string(), aggregated_1.into()),
            ("speedup".to_string(), speedup.into()),
        ];

        for (name, size) in self.winternitz_keys(&self.role(), &program_def, program_context)? {
            let key = program_context
                .key_manager
                .next_winternitz(size, WinternitzType::HASH160)?;
            keys.push((name, key.into()));
        }

        if self.role() == ParticipantRole::Prover {
            set_inputs(
                &self.ctx.id,
                &program_context,
                vec![
                    ("prover_continue", 0u8).into(),
                    ("prover_continue2", 0u8).into(),
                ],
            )?;
        }

        ParticipantKeyDeclaration::new(keys, vec!["aggregated_1".to_string()])
    }

    fn get_transaction_by_name<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        if name.starts_with(INPUT_TX) {
            let idx = name
                .strip_prefix(INPUT_TX)
                .ok_or_else(|| BitVMXError::InvalidStringOperation(name.to_string()))?
                .parse::<u32>()?;
            split_input(&self.ctx.id, idx, context)?;
            let (tx, speedup) =
                self.get_tx_with_speedup_data(context, &input_tx_name(idx), 0, 0, true)?;
            Ok((tx, Some(speedup)))
        } else if name == START_CH {
            let config = DisputeConfiguration::load(&self.ctx.id, &context.globals)?;
            let leaf = config.protocol_connection.1 as u32;
            let tx = self.get_signed(context, START_CH, vec![leaf.into()])?;
            let speedup = self.get_speedup_data_from_tx(&tx, context, Some(0))?;
            Ok((tx, Some(speedup)))
        } else {
            Err(BitVMXError::InvalidTransactionName(name.to_string()))
        }
    }

    fn notify_news<BC: BitcoinCoordinatorApi>(
        &self,
        tx_id: Txid,
        vout: Option<u32>,
        tx_status: TransactionStatus,
        _context: String,
        program_context: &ProgramContext<BC>,
    ) -> Result<ResultDisposition, BitVMXError> {
        tx_news::handle_tx_news(&self, tx_id, vout, tx_status, program_context)?;
        Ok(ResultDisposition::Success)
    }

    fn build<BC: BitcoinCoordinatorApi>(
        &self,
        keys: Vec<ParticipantKeys>,
        computed_aggregated: HashMap<String, PublicKey>,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // TODO get this from config, all values expressed in satoshis

        let dust = OutputType::generic_dust_limit(None).to_sat();
        let speedup_dust = dust;
        let fee = dust;

        let (prover_signs, verifier_signs) = if self.role() == ParticipantRole::Prover {
            (SignMode::Single, SignMode::Skip)
        } else {
            (SignMode::Skip, SignMode::Single)
        };

        let config = DisputeConfiguration::load(&self.ctx.id, &context.globals)?;
        config.fail_force_config.map(|fail_force_config| {
            fail_force_config.fail_input_tx.map(|fail_input_tx| {
                context.globals.set_var(
                    &self.ctx.id,
                    format!("fail_input_{fail_input_tx}").as_str(),
                    VariableTypes::Bool(true),
                )
            })
        });
        let utxo = config.protocol_connection.0.clone();

        let prover_speedup_pub = keys[0].get_public("speedup")?;
        let verifier_speedup_pub = keys[1].get_public("speedup")?;
        let aggregated = computed_aggregated
            .get("aggregated_1")
            .ok_or_else(|| BitVMXError::NotFound("aggregated_1".to_string()))?;
        let (agg_or_prover, agg_or_verifier, sign_mode) =
            (prover_speedup_pub, verifier_speedup_pub, SignMode::Single);

        let program_def = self.get_program_definition(context)?;
        self.validate_winternitz_keys(&keys, &program_def.0, context)?;
        let nary_def = program_def.0.nary_def();

        // The Union DRP is bound to the constants the operator-won timelock is computed from
        #[cfg(feature = "union")]
        if config
            .notify_protocol
            .iter()
            .any(|(program_type, _)| program_type == PROGRAM_TYPE_DISPUTE_CORE)
        {
            let (input_txs, ..) = get_txs_configuration(&self.ctx.id, context)?;
            crate::program::protocols::union::timing::validate_union_drp(
                config.timelock_blocks,
                drp_step_count(&input_txs, nary_def.total_rounds()),
            )?;
        }

        let mut protocol = self.load_or_create_protocol();

        let amount = utxo
            .2
            .ok_or_else(|| BitVMXError::MissingParameter("UTXO amount is required".to_string()))?;
        info!("Protocol amount: {}", amount);
        let output_type = utxo.3.ok_or_else(|| {
            BitVMXError::MissingParameter("UTXO output type is required".to_string())
        })?;

        protocol.add_external_transaction(EXTERNAL_START)?;
        protocol.add_unknown_outputs(EXTERNAL_START, utxo.1)?;
        protocol.add_transaction_output(EXTERNAL_START, &output_type)?;

        protocol.add_connection(
            &format!("{}_{}", EXTERNAL_START, START_CH),
            EXTERNAL_START,
            (utxo.1 as usize).into(),
            START_CH,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 1 }),
            None,
            Some(utxo.0),
        )?;

        let pb = ProtocolBuilder {};
        pb.add_speedup_output(&mut protocol, START_CH, speedup_dust, verifier_speedup_pub)?;

        let timelock_blocks = config.timelock_blocks;

        let claim_prover = ClaimGate::new(
            &mut protocol,
            START_CH,
            PROVER_WINS,
            (prover_speedup_pub, prover_signs),
            aggregated,
            fee,
            speedup_dust,
            vec![verifier_speedup_pub],
            None,
            timelock_blocks,
            config.prover_actions.len() as u64,
            config.prover_enablers,
            true,
            None,
        )?;

        let claim_verifier = ClaimGate::new(
            &mut protocol,
            START_CH,
            VERIFIER_WINS,
            (verifier_speedup_pub, verifier_signs),
            aggregated,
            fee,
            speedup_dust,
            vec![prover_speedup_pub],
            None,
            timelock_blocks,
            config.verifier_actions.len() as u64,
            config.verifier_enablers,
            false,
            claim_prover.exclusive_success_vout,
        )?;

        for (n, (utxo, leaves)) in config.prover_actions.iter().enumerate() {
            self.add_action(
                &mut protocol,
                utxo,
                leaves,
                &prover_speedup_pub,
                &ParticipantRole::Prover,
                PROVER_WINS,
                n as u32 + 1,
            )?;
        }

        for (n, (utxo, leaves)) in config.verifier_actions.iter().enumerate() {
            self.add_action(
                &mut protocol,
                utxo,
                leaves,
                &verifier_speedup_pub,
                &ParticipantRole::Verifier,
                VERIFIER_WINS,
                n as u32 + 1,
            )?;
        }

        let mut prev_tx = START_CH.to_string();

        let (input_txs, input_txs_sizes, input_txs_offsets, _) =
            get_txs_configuration(&self.ctx.id, context)?;

        for (idx, tx_owner) in input_txs.iter().enumerate() {
            if tx_owner == "skip" || tx_owner == "prover_prev" {
                continue;
            }
            let input_tx = format!("INPUT_{}", idx);

            let words = input_txs_sizes[idx];
            let offset = input_txs_offsets[idx];

            let (owner, claim, agg, ordered_keys, speedup_keys, extra_script, extra_vars) =
                match tx_owner.as_str() {
                    "verifier" => (
                        ParticipantRole::Verifier,
                        &claim_prover,
                        agg_or_verifier,
                        &keys.iter().cloned().rev().collect::<Vec<_>>(),
                        (verifier_speedup_pub, prover_speedup_pub),
                        None,
                        vec![],
                    ),
                    "prover_cosign" => (
                        ParticipantRole::Prover,
                        &claim_verifier,
                        agg_or_prover,
                        &keys,
                        (prover_speedup_pub, verifier_speedup_pub),
                        Some(vec![Self::get_cosign_extra_script(words)]),
                        (offset..offset + words)
                            .map(|i| program_input(i, Some(&ParticipantRole::Verifier)))
                            .collect(),
                    ),
                    "prover" => (
                        ParticipantRole::Prover,
                        &claim_verifier,
                        agg_or_prover,
                        &keys,
                        (prover_speedup_pub, verifier_speedup_pub),
                        None,
                        vec![],
                    ),
                    _ => {
                        return Err(BitVMXError::InvalidInput(format!(
                            "Invalid input tx owner: {}",
                            tx_owner
                        )))
                    }
                };

            let input_var = (offset..offset + words)
                .map(|i| program_input(i, Some(&owner)))
                .collect::<Vec<_>>();
            let composite_input_vars = vec![input_var, extra_vars];
            let input_vars = composite_input_vars.iter().collect();

            self.add_connection_with_scripts(
                context,
                aggregated,
                &mut protocol,
                timelock_blocks,
                AmountType::Auto,
                speedup_dust,
                &prev_tx,
                &input_tx,
                &claim,
                Self::winternitz_check_cosigned_input_script(
                    agg,
                    sign_mode,
                    ordered_keys,
                    &input_vars,
                    extra_script,
                )?,
                speedup_keys,
            )?;

            prev_tx = input_tx.clone();
        }

        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            &prev_tx,
            PRE_COMMITMENT,
            &claim_prover,
            Self::winternitz_check(agg_or_verifier, sign_mode, &keys[1], &Vec::<&str>::new())?,
            (&verifier_speedup_pub, &prover_speedup_pub),
        )?;

        let reverse_script = Self::get_reverse_script(16 + 40); // sizeof prover_last_step + sizeof prover_last_hash
        let validate_last_step_script =
            Self::get_validate_last_step_script(program_def.0.max_steps);

        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            PRE_COMMITMENT,
            COMMITMENT,
            &claim_verifier,
            Self::winternitz_check_extra_script(
                agg_or_prover,
                sign_mode,
                &keys[0],
                &vec!["prover_last_step", "prover_last_hash"],
                Some(vec![reverse_script, validate_last_step_script]),
            )?,
            (&prover_speedup_pub, &verifier_speedup_pub),
        )?;

        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            COMMITMENT,
            POST_COMMITMENT,
            &claim_prover,
            Self::winternitz_check_cosigned_input_script(
                agg_or_verifier,
                sign_mode,
                &keys,
                &vec![&vec!["prover_last_step"], &vec!["verifier_last_step_tk"]],
                Some(vec![Self::get_verify_last_step_script()]),
            )?,
            (&verifier_speedup_pub, prover_speedup_pub),
        )?;

        let mut prev = POST_COMMITMENT.to_string();
        for i in 1..nary_def.total_rounds() + 1 {
            let next = format!("NARY_PROVER_{}", i);
            let hashes = nary_def.hashes_for_round(i);
            let vars = (1..hashes + 1)
                .map(|h| format!("prover_hash_{}_{}", i, h))
                .collect::<Vec<_>>();

            self.add_connection_with_scripts(
                context,
                aggregated,
                &mut protocol,
                timelock_blocks,
                AmountType::Auto,
                speedup_dust,
                &prev,
                &next,
                &claim_verifier,
                Self::winternitz_check(
                    agg_or_prover,
                    sign_mode,
                    &keys[0],
                    &vars.iter().map(|s| s.as_str()).collect::<Vec<&str>>(),
                )?,
                (&prover_speedup_pub, &verifier_speedup_pub),
            )?;

            prev = next;
            let next = format!("NARY_VERIFIER_{}", i);
            let bits = nary_def.bits_for_round(i);
            let validate_selection_bits_script =
                Self::get_validate_selection_bits_script((1 << bits) - 1);

            self.add_connection_with_scripts(
                context,
                aggregated,
                &mut protocol,
                timelock_blocks,
                AmountType::Auto,
                speedup_dust,
                &prev,
                &next,
                &claim_prover,
                Self::winternitz_check_extra_script(
                    agg_or_verifier,
                    sign_mode,
                    &keys[1],
                    &vec![&format!("verifier_selection_bits_{}", i)],
                    Some(vec![validate_selection_bits_script]),
                )?,
                (&verifier_speedup_pub, &prover_speedup_pub),
            )?;
            prev = next;
        }

        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            &prev,
            EXECUTE,
            &claim_verifier,
            self.execute_script(
                context,
                agg_or_prover,
                sign_mode,
                &keys,
                NArySearchType::ConflictStep,
            )?,
            (&prover_speedup_pub, &verifier_speedup_pub),
        )?;

        let (program_def, _) = self.get_program_definition(context)?;
        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            EXECUTE,
            CHALLENGE,
            &claim_prover,
            challenge_scripts(
                &self.ctx.id,
                self.role(),
                &program_def,
                context,
                agg_or_verifier,
                sign_mode,
                &keys,
                NArySearchType::ConflictStep,
            )?,
            (&verifier_speedup_pub, &prover_speedup_pub),
        )?;

        prev = CHALLENGE.to_string();
        for i in 2..nary_def.total_rounds() + 1 {
            let next = format!("NARY2_PROVER_{}", i);
            let hashes = nary_def.hashes_for_round(i);
            let vars = (1..hashes + 1)
                .map(|h| format!("prover_hash2_{}_{}", i, h))
                .collect::<Vec<_>>();

            let winternitz_check = if i == 2 {
                Self::winternitz_check_cosigned_input_script(
                    agg_or_prover,
                    sign_mode,
                    &keys,
                    &vec![
                        &vars.iter().map(|s| s.as_str()).collect(),
                        &vec!["verifier_selection_bits2_1"],
                    ],
                    None,
                )?
            } else {
                Self::winternitz_check(
                    agg_or_prover,
                    sign_mode,
                    &keys[0],
                    &vars.iter().map(|s| s.as_str()).collect::<Vec<&str>>(),
                )?
            };

            self.add_connection_with_scripts(
                context,
                aggregated,
                &mut protocol,
                timelock_blocks,
                AmountType::Auto,
                speedup_dust,
                &prev,
                &next,
                &claim_verifier,
                winternitz_check,
                (&prover_speedup_pub, &verifier_speedup_pub),
            )?;

            prev = next;
            let next = format!("NARY2_VERIFIER_{}", i);
            let bits = nary_def.bits_for_round(i);
            let validate_selection_bits_script =
                Self::get_validate_selection_bits_script((1 << bits) - 1);

            self.add_connection_with_scripts(
                context,
                aggregated,
                &mut protocol,
                timelock_blocks,
                AmountType::Auto,
                speedup_dust,
                &prev,
                &next,
                &claim_prover,
                Self::winternitz_check_extra_script(
                    agg_or_verifier,
                    sign_mode,
                    &keys[1],
                    &vec![&format!("verifier_selection_bits2_{}", i)],
                    Some(vec![validate_selection_bits_script]),
                )?,
                (&verifier_speedup_pub, &prover_speedup_pub),
            )?;
            prev = next;
        }

        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            &prev,
            GET_HASHES_AND_STEP,
            &claim_verifier,
            self.execute_script(
                context,
                agg_or_prover,
                sign_mode,
                &keys,
                NArySearchType::ReadValueChallenge,
            )?,
            (&prover_speedup_pub, &verifier_speedup_pub),
        )?;

        self.add_connection_with_scripts(
            context,
            aggregated,
            &mut protocol,
            timelock_blocks,
            AmountType::Auto,
            speedup_dust,
            &GET_HASHES_AND_STEP,
            CHALLENGE_READ,
            &claim_prover,
            challenge_scripts(
                &self.ctx.id,
                self.role(),
                &program_def,
                context,
                agg_or_verifier,
                sign_mode,
                &keys,
                NArySearchType::ReadValueChallenge,
            )?,
            (&verifier_speedup_pub, &prover_speedup_pub),
        )?;

        let mut speedup_timeout =
            scripts::check_aggregated_signature(&aggregated, SignMode::Aggregate);
        speedup_timeout.set_assert_leaf_id(0);
        let mut verifier_final =
            scripts::timelock(2 * timelock_blocks, &aggregated, SignMode::Aggregate);
        verifier_final.set_assert_leaf_id(1);

        let output_type = OutputType::taproot(
            AmountType::Auto,
            aggregated,
            &vec![speedup_timeout, verifier_final],
        )?;

        protocol.add_connection(
            &format!(
                "{}_TL_{}_{}",
                CHALLENGE_READ,
                2 * timelock_blocks,
                VERIFIER_FINAL
            ),
            CHALLENGE_READ,
            output_type.into(),
            VERIFIER_FINAL,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 1 }),
            Some(2 * timelock_blocks),
            None,
        )?;

        protocol.add_connection(
            &format!("{}__CONNECTOR__INPUT_TO", CHALLENGE_READ),
            CHALLENGE_READ,
            OutputSpec::Last,
            &timeout_input_tx(CHALLENGE_READ),
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
            None,
            None,
        )?;

        pb.add_speedup_output(
            &mut protocol,
            VERIFIER_FINAL,
            speedup_dust,
            &verifier_speedup_pub,
        )?;

        // Last transaction of the protocol, so the remaining amount would be burned as fee.
        // Send it to the verifier, who is the party that reaches this transaction.
        //TODO: We should recover but the TO needs to burn a little more fees that the original tx,
        // otherwise it could remain in the mempool without being mined but blocking the TO tx
        /*protocol.add_transaction_output(
            VERIFIER_FINAL,
            &OutputType::segwit_key(AmountType::Recover, verifier_speedup_pub)?,
        )?;*/

        claim_verifier.add_claimer_win_connection(&mut protocol, VERIFIER_FINAL)?;
        // Sizes every connector output marked Auto by walking the graph backwards. The funding output stays fixed.
        protocol.compute_minimum_output_values()?;
        protocol.build(&context.key_manager, &self.ctx.protocol_name)?;
        info!("\n{}", protocol.visualize(GraphOptions::EdgeArrows)?);
        self.save_protocol(protocol)?;
        Ok(())
    }

    fn setup_complete<BC: BitcoinCoordinatorApi>(
        &self,
        _program_context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // This is called after the protocol is built and ready to be used
        info!(
            "DisputeResolutionProtocol setup complete for program {}",
            self.ctx.id
        );
        Ok(())
    }
}

impl WithClaimGateConfig for DisputeResolutionProtocol {
    type Config = DisputeConfiguration;
    const PROGRAM_TYPE: &str = PROGRAM_TYPE_DRP;

    fn role(&self) -> ParticipantRole {
        get_role(self.ctx.my_idx)
    }
}

impl DisputeResolutionProtocol {
    pub fn new(context: ProtocolContext) -> Self {
        Self { ctx: context }
    }

    /// Winternitz keys, and their sizes in bytes, that the participant with `role` declares.
    fn winternitz_keys<BC: BitcoinCoordinatorApi>(
        &self,
        role: &ParticipantRole,
        program_def: &ProgramDefinition,
        context: &ProgramContext<BC>,
    ) -> Result<Vec<(String, usize)>, BitVMXError> {
        let nary_def = program_def.nary_def();
        let rounds = nary_def.total_rounds();
        let mut keys: Vec<(String, usize)> =
            get_required_keys(&self.ctx.id, program_def, context, role)?
                .into_iter()
                .map(|name| (name, 4))
                .collect();

        if role.is_prover() {
            keys.push(("prover_last_step".to_string(), 8));
            keys.push(("prover_last_hash".to_string(), 20));
            keys.extend(
                build_trace_vars(rounds)
                    .into_iter()
                    .chain(build_translation_keys_2nd_nary(rounds))
                    .filter(|(name, _)| name.starts_with("prover")),
            );
            for i in 1..rounds + 1 {
                for h in 1..nary_def.hashes_for_round(i) + 1 {
                    keys.push((format!("prover_hash_{}_{}", i, h), 20));
                    // for the second n-ary search
                    keys.push((format!("prover_hash2_{}_{}", i, h), 20));
                }
            }
        } else {
            keys.push(("verifier_last_step_tk".to_string(), 8));
            keys.extend(get_verifier_keys()?);
            for i in 1..rounds + 1 {
                keys.push((format!("verifier_selection_bits_{}", i), 1));
                if i > 1 {
                    // verifier_selection_bits2_1 is generated as part of READ_VALUE_NARY_SEARCH_CHALLENGE
                    keys.push((format!("verifier_selection_bits2_{}", i), 1));
                }
            }
        }

        Ok(keys)
    }

    /// Checks that every Winternitz key of the prover (0) and the verifier (1) has the size its
    /// name implies.
    fn validate_winternitz_keys<BC: BitcoinCoordinatorApi>(
        &self,
        keys: &[ParticipantKeys],
        program_def: &ProgramDefinition,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        for (participant, role) in [ParticipantRole::Prover, ParticipantRole::Verifier]
            .iter()
            .enumerate()
        {
            for (name, size) in self.winternitz_keys(role, program_def, context)? {
                keys[participant]
                    .get_winternitz(&name)?
                    .validate_for(size, WinternitzType::HASH160)
                    .map_err(|error| {
                        BitVMXError::DisputeResolutionProtocolSetup(format!(
                            "Winternitz key {} of participant {}: {}",
                            name, participant, error
                        ))
                    })?;
            }
        }
        Ok(())
    }

    pub fn get_tx_with_speedup_data<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
        _input_index: u32,
        mut leaf_index: u32,
        leaf_identification: bool,
    ) -> Result<(Transaction, SpeedupData), BitVMXError> {
        let tx = self.get_signed(context, name, vec![(0, leaf_identification).into()])?;
        let protocol = self.load_protocol()?;
        let (output_type, scripts) = protocol.get_script_from_output(name, 0)?;
        info!("Scripts length: {}", scripts.len());
        let wots_sigs =
            self.get_winternitz_signature_for_script(&scripts[leaf_index as usize], context)?;

        // NOTE: This logic exists to support a specific failure case used in tests,
        // where inputs are intentionally marked as failed via `fail_input_{name}`.
        if context
            .globals
            .get_var(&self.ctx.id, format!("fail_input_{name}").as_str())?
            .is_some_and(|var| matches!(var, VariableTypes::Bool(true)))
        {
            // last script is timeout, we don't want to fail on timeouts.
            if leaf_index != scripts.len() as u32 - 1 {
                warn!("Failing input {name}");
                leaf_index += 1;
            }
        };

        let speedup_data = SpeedupData::new_with_input(
            self.partial_utxo_from(&tx, 0),
            output_type,
            wots_sigs,
            leaf_index as usize,
            true,
        );

        Ok((tx, speedup_data))
    }

    fn winternitz_check_extra_script<T: AsRef<str> + std::fmt::Debug>(
        aggregated: &PublicKey,
        sign_mode: SignMode,
        keys: &ParticipantKeys,
        var_names: &Vec<T>,
        extra_check_scripts: Option<Vec<ScriptBuf>>,
    ) -> Result<Vec<ProtocolScript>, BitVMXError> {
        info!("Winternitz check for variables: {:?}", &var_names);
        let names_and_keys = var_names
            .iter()
            .map(|v| Ok::<_, BitVMXError>((v, keys.get_winternitz(v.as_ref())?)))
            .collect::<Result<Vec<_>, _>>()?;

        let winternitz_check = scripts::verify_winternitz_signatures_aux(
            aggregated,
            &names_and_keys,
            sign_mode,
            extra_check_scripts.is_some(),
            extra_check_scripts,
        )?;

        Ok(vec![winternitz_check])
    }

    fn winternitz_check_cosigned_input_script<T: AsRef<str> + std::fmt::Debug>(
        aggregated: &PublicKey,
        sign_mode: SignMode,
        keys: &Vec<ParticipantKeys>,
        var_names: &Vec<&Vec<T>>,
        extra_check_scripts: Option<Vec<ScriptBuf>>,
    ) -> Result<Vec<ProtocolScript>, BitVMXError> {
        if keys.len() != var_names.len() {
            return Err(BitVMXError::InvalidInput(
                "Keys and var_names length mismatch".to_string(),
            ));
        }
        let names_and_keys: Vec<_> = keys
            .iter()
            .zip(var_names.iter())
            .map(|(k, vars)| {
                vars.iter()
                    .map(move |v| Ok::<_, BitVMXError>((v, k.get_winternitz(v.as_ref())?)))
            })
            .flatten()
            .collect::<Result<Vec<_>, _>>()?;

        let winternitz_check = scripts::verify_winternitz_signatures_aux(
            aggregated,
            &names_and_keys,
            sign_mode,
            extra_check_scripts.is_some(),
            extra_check_scripts,
        )?;

        Ok(vec![winternitz_check])
    }

    fn winternitz_check<T: AsRef<str> + std::fmt::Debug>(
        aggregated: &PublicKey,
        sign_mode: SignMode,
        keys: &ParticipantKeys,
        var_names: &Vec<T>,
    ) -> Result<Vec<ProtocolScript>, BitVMXError> {
        Self::winternitz_check_extra_script(aggregated, sign_mode, keys, var_names, None)
    }

    fn get_reverse_script(total_size: u32) -> ScriptBuf {
        //TODO: This is a workaround to inverse the order of the stack
        let mut stack = StackTracker::new();
        let all = stack.define(total_size, "all");
        for i in 1..total_size {
            stack.move_var_sub_n(all, total_size - i - 1);
        }
        stack.get_script()
    }

    pub fn get_reverse_and_strip_scripts(
        vars: &Vec<(String, usize)>,
        program_definitions: &ProgramDefinition,
        nary_search_type: NArySearchType,
    ) -> (ScriptBuf, ScriptBuf) {
        let rounds = program_definitions.nary_def().total_rounds();
        let nary = program_definitions.nary_def().nary;
        let nary_last_round = program_definitions.nary_def().nary_last_round;
        let total_size = vars.iter().map(|(_, size)| (*size as u32) * 2).sum();
        let reverse_script = Self::get_reverse_script(total_size);
        //TODO: This is a workaround to remove one nibble from the micro instructions
        //and drop the last steps. (this can be avoided)
        let mut stack = StackTracker::new();
        let mut stackvars = HashMap::new();
        for (name, size) in vars.iter() {
            stackvars.insert(name.clone(), stack.define((size * 2) as u32, name));
        }

        match nary_search_type {
            NArySearchType::ConflictStep => {
                let prover_continue = stack.move_var(stackvars["prover_continue"]);
                stack.drop(prover_continue);
                let step_n = stack.move_var(stackvars["prover_step_number"]);
                stack.drop(step_n);
                // SCR-004: the micro is signed as a byte but the instruction scripts use one
                // nibble. The step hash covers the whole byte, so the high nibble must be zero.
                for micro in ["prover_write_micro", "prover_read_pc_micro"] {
                    let high = stack.move_var_sub_n(stackvars[micro], 0);
                    let zero = stack.number(0);
                    stack.equals(high, true, zero, true);
                }
                // EMU-003: nothing is ever written at step 0 (the initial state), and the
                // emulator reports unused reads with LAST_STEP_INIT, so a read last_step of 0
                // is always a lie. No challenge leaf can prove it, so reject it here: every
                // EXECUTE leaf shares this script, and the trace can't be published with it.
                let last_step_1 = stack.move_var(stackvars["prover_read_1_last_step"]);
                let zero = stack.number_u64(0);
                stack.equality(last_step_1, true, zero, true, false, true);
                let last_step_2 = stack.move_var(stackvars["prover_read_2_last_step"]);
                let zero = stack.number_u64(0);
                stack.equality(last_step_2, true, zero, true, false, true);
                let step_hash = stack.move_var(stackvars["prover_step_hash_tk"]);
                stack.drop(step_hash);
                let next_hash = stack.move_var(stackvars["prover_next_hash_tk"]);
                stack.drop(next_hash);
                let selection = join_selection_bits(
                    &mut stack,
                    &stackvars,
                    "verifier_selection_bits_",
                    rounds,
                    "selection_bits",
                );
                verify_challenge_step(
                    &mut stack,
                    stackvars["prover_conflict_step_tk"],
                    selection,
                    nary,
                    nary_last_round,
                    rounds,
                );
            }
            NArySearchType::ReadValueChallenge => {
                let prover_continue = stack.move_var(stackvars["prover_continue2"]);
                stack.drop(prover_continue);
                let step_hash = stack.move_var(stackvars["prover_step_hash_tk2"]);
                stack.drop(step_hash);
                let next_hash = stack.move_var(stackvars["prover_next_hash_tk2"]);
                stack.drop(next_hash);
                let selection = join_selection_bits(
                    &mut stack,
                    &stackvars,
                    "verifier_selection_bits2_",
                    rounds,
                    "selection_bits",
                );
                // stack.drop(selection);
                verify_challenge_step(
                    &mut stack,
                    stackvars["prover_write_step_tk2"],
                    selection,
                    nary,
                    nary_last_round,
                    rounds,
                );
            }
        }

        (reverse_script, stack.get_script())
    }

    fn challenge_step_script<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        aggregated: &PublicKey,
        sign_mode: SignMode,
        keys: &Vec<ParticipantKeys>,
        nary_search_type: NArySearchType,
    ) -> Result<ProtocolScript, BitVMXError> {
        let prover_keys = &keys[0];
        let verifier_keys = &keys[1];
        let program_def = self.get_program_definition(context)?.0;
        let rounds = program_def.nary_def().total_rounds();

        let challenge_step_vars = match nary_search_type {
            NArySearchType::ConflictStep => build_challenge_step_vars(rounds),
            _ => build_challenge_step_vars_2nd_nary(rounds),
        };

        let challenge_names_and_keys: Vec<(&str, &key_manager::winternitz::WinternitzPublicKey)> =
            challenge_step_vars
                .iter()
                .map(|(name, _)| {
                    let key_provider = if name.starts_with("prover") {
                        prover_keys
                    } else {
                        verifier_keys
                    };
                    Ok::<_, BitVMXError>((name.as_str(), key_provider.get_winternitz(name)?))
                })
                .collect::<Result<Vec<_>, _>>()?;

        let mut stack = StackTracker::new();
        let mut stackvars = HashMap::new();
        for (name, size) in challenge_step_vars.iter() {
            stackvars.insert(name.clone(), stack.define((size * 2) as u32, name));
        }

        let nary = program_def.nary_def().nary;
        let nary_last_round = program_def.nary_def().nary_last_round;
        let total_size = challenge_step_vars
            .iter()
            .map(|(_, size)| (*size as u32) * 2)
            .sum();
        let reverse_script = Self::get_reverse_script(total_size);

        if nary_search_type == NArySearchType::ConflictStep {
            let tables = &StackTables::new(&mut stack, false, false, 0b111, 0b111, 0);

            let selection = join_selection_bits(
                &mut stack,
                &stackvars,
                "verifier_selection_bits_",
                rounds,
                "selection_bits",
            );

            // Convert the last step to the same format as the selection bits to be able to compare them.
            var_to_decisions_in_altstack(
                &mut stack,
                tables,
                stackvars["verifier_last_step_tk"],
                nary,
                nary_last_round,
                rounds,
            );
            let last_step = stack.from_altstack_joined(rounds as u32, "last_step");

            // The prover can challenge only if the selected step is greater or equal than the commited last_step
            // It's invalid for the selected step to be equal because the nary search is off by one, the trace the verifier is asking
            // corresponds to the 'selected_step+1' step and 'last_step+1' is an invalid step.
            stack.equality(last_step, false, selection, false, true, false); // last_step == selection
            is_lower_than(&mut stack, last_step, selection, true); // last_step < selection
            stack.op_boolor(); // last_step == selection || last_step < selection -> last_step <= selection
            stack.op_verify(); // verify(last_step <= selection)
            tables.drop(&mut stack);
        } else {
            let selection_first_nary = join_selection_bits(
                &mut stack,
                &stackvars,
                "verifier_selection_bits_",
                rounds,
                "selection_bits_1",
            );
            let selection_second_nary = join_selection_bits(
                &mut stack,
                &stackvars,
                "verifier_selection_bits2_",
                rounds,
                "selection_bits_2",
            );
            // The prover can challenge only if the selected step in the second nary search is greater than the one in the first nary search.
            // Note that this time the prover can't challenge if the selected step is the same in both searches, the verifier has to challenge
            // if in the second nary search the prover changed the hash of the selected step in the first nary search.
            is_lower_than(
                &mut stack,
                selection_first_nary,
                selection_second_nary,
                true,
            );
            stack.op_verify();
        };

        let winternitz_check = scripts::verify_winternitz_signatures_aux(
            aggregated,
            &challenge_names_and_keys.iter().cloned().collect(),
            sign_mode,
            true,
            Some(vec![reverse_script, stack.get_script()]),
        )?;

        Ok(winternitz_check)
    }

    fn execute_script<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        aggregated: &PublicKey,
        sign_mode: SignMode,
        keys: &Vec<ParticipantKeys>,
        nary_search_type: NArySearchType,
    ) -> Result<Vec<ProtocolScript>, BitVMXError> {
        let prover_keys = &keys[0];
        let verifier_keys = &keys[1];
        let program_def = self.get_program_definition(context)?.0;
        let rounds = program_def.nary_def().total_rounds();
        let vars = match nary_search_type {
            NArySearchType::ConflictStep => build_trace_vars(rounds),
            NArySearchType::ReadValueChallenge => build_translation_keys_2nd_nary(rounds),
        };

        let vars_names = vars
            .iter()
            .filter(|(name, _)| name.starts_with("prover"))
            .map(|(name, _)| name.as_str())
            .collect::<Vec<&str>>();

        let mut names_and_keys: Vec<(&str, &key_manager::winternitz::WinternitzPublicKey)> =
            vars_names
                .iter()
                .map(|v| Ok::<_, BitVMXError>((*v, prover_keys.get_winternitz(v)?)))
                .collect::<Result<Vec<_>, _>>()?;

        names_and_keys.extend(
            vars.iter()
                .filter(|(name, _)| name.starts_with("verifier_selection_bits"))
                .map(|(name, _)| {
                    verifier_keys
                        .get_winternitz(name)
                        .map(|k| (name.as_str(), k))
                })
                .collect::<Result<Vec<_>, _>>()?,
        );

        let vars_without_witness = vars
            .iter()
            .filter(|(var, _)| var != "prover_witness")
            .cloned()
            .collect();

        let (reverse_script, strip_script) =
            Self::get_reverse_and_strip_scripts(&vars, &program_def, nary_search_type);

        let (reverse_script_ww, strip_script_ww) = Self::get_reverse_and_strip_scripts(
            &vars_without_witness,
            &program_def,
            nary_search_type,
        );

        let mut winternitz_check_list = vec![self.challenge_step_script(
            context,
            aggregated,
            sign_mode,
            keys,
            nary_search_type,
        )?];

        match nary_search_type {
            NArySearchType::ConflictStep => {
                let mapping = create_verification_script_mapping(REGISTERS_BASE_ADDRESS);
                let mut instruction_names: Vec<_> = mapping.keys().cloned().collect();
                instruction_names.sort();

                for (_, name) in instruction_names.iter().enumerate() {
                    let (script, requires_witness) = mapping[name].clone();
                    let (reverse, strip) = if requires_witness {
                        (reverse_script.clone(), strip_script.clone())
                    } else {
                        (reverse_script_ww.clone(), strip_script_ww.clone())
                    };

                    let winternitz_check = scripts::verify_winternitz_signatures_aux(
                        aggregated,
                        &names_and_keys
                            .iter()
                            .filter(|(var_name, _)| {
                                requires_witness || *var_name != "prover_witness"
                            })
                            .cloned()
                            .collect(),
                        sign_mode,
                        true,
                        Some(vec![reverse, strip, script]),
                    )?;
                    winternitz_check_list.push(winternitz_check);
                }
            }
            NArySearchType::ReadValueChallenge => {
                let winternitz_check = scripts::verify_winternitz_signatures_aux(
                    aggregated,
                    &names_and_keys,
                    sign_mode,
                    true,
                    Some(vec![reverse_script.clone(), strip_script.clone()]),
                )?;
                winternitz_check_list.push(winternitz_check);
            }
        };

        Ok(winternitz_check_list)
    }

    pub fn execution_result<BC: BitcoinCoordinatorApi>(
        &self,
        result: Value,
        job_context: &Context,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        execution_result(&self.ctx.id, &self, result, job_context, context)
    }

    fn get_execution_path(&self) -> Result<String, BitVMXError> {
        let execution_path = format!("runs/{}/{}/", self.role(), self.ctx.id);
        let _ = std::fs::create_dir_all(&execution_path);
        Ok(execution_path)
    }

    fn get_program_definition<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(ProgramDefinition, String), BitVMXError> {
        let config = DisputeConfiguration::load(&self.ctx.id, &context.globals)?;
        Ok((
            ProgramDefinition::from_config(&config.program_definition)?,
            config.program_definition,
        ))
    }

    fn get_cosign_extra_script(words: u32) -> ScriptBuf {
        let word_size = 4;
        let mut stack = StackTracker::new();
        let verifier = stack.define(word_size * 2 * words, "value_verifier"); // each word is 4 bytes, each byte is 2 nibbles
        let prover = stack.define(word_size * 2 * words, "value_prover");
        stack.equals(verifier, true, prover, true);
        stack.get_script()
    }

    pub fn get_validate_selection_bits_script(max_bits: u8) -> ScriptBuf {
        let mut stack = StackTracker::new();
        let selection_bits = stack.define(2, "verifier_selection_bits");

        // we have to check that the most significant nibble is zero, but since we won't use the reverse script it is at position 1 instead of 0
        stack.move_var_sub_n(selection_bits, 1);
        stack.number(0);
        stack.op_equalverify();

        stack.number(max_bits as u32);
        stack.op_lessthanorequal();
        stack.op_verify();
        stack.get_script()
    }

    fn get_validate_last_step_script(max_steps: u64) -> ScriptBuf {
        let mut stack = StackTracker::new();
        let last_step = stack.define(16, "prover_last_step");
        let last_hash = stack.define(40, "prover_last_hash");
        stack.drop(last_hash);

        let zero = stack.number_u64(0);
        stack.equality(zero, true, last_step, false, false, true);

        let max_steps = stack.number_u64(max_steps);
        stack.equality(last_step, false, max_steps, false, true, false);
        is_lower_than(&mut stack, last_step, max_steps, true);
        stack.op_boolor();
        stack.op_verify();

        stack.get_script()
    }

    fn get_verify_last_step_script() -> ScriptBuf {
        let mut stack = StackTracker::new();
        // vars are swaped and inverted because we won't use the reverse script but it doesn't matter since a == b iff rev(b) == rev(a)
        let verifier_last_step = stack.define(16, "verifier_last_step_tk");
        let prover_last_step = stack.define(16, "prover_last_step");

        stack.equals(verifier_last_step, true, prover_last_step, true);

        stack.get_script()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::participant::PublicKeyType;
    use crate::test_utils::{TestProgramContextEnv, TestStorageDir};
    use crate::types::PROGRAM_TYPE_DRP;
    use uuid::Uuid;

    /// The prover (0) and verifier (1) declarations, with every Winternitz key the program needs.
    fn declarations(
        env: &TestProgramContextEnv,
        handler: &DisputeResolutionProtocol,
        program_def: &ProgramDefinition,
    ) -> Vec<ParticipantKeys> {
        [ParticipantRole::Prover, ParticipantRole::Verifier]
            .iter()
            .map(|role| {
                let keys = handler
                    .winternitz_keys(role, program_def, &env.context)
                    .unwrap()
                    .into_iter()
                    .map(|(name, size)| (name, wots(env, size)))
                    .collect();
                ParticipantKeys::new(keys, vec![]).unwrap()
            })
            .collect()
    }

    fn wots(env: &TestProgramContextEnv, size: usize) -> PublicKeyType {
        PublicKeyType::Winternitz(
            env.context
                .key_manager
                .next_winternitz(size, WinternitzType::HASH160)
                .unwrap(),
        )
    }

    #[test]
    fn rejects_winternitz_keys_of_another_size() {
        let env = TestProgramContextEnv::new("drp-key-sizes").unwrap();
        let dir = TestStorageDir::new("drp-key-sizes-protocol");
        let handler = DisputeResolutionProtocol::new(ProtocolContext::new(
            Uuid::new_v4(),
            PROGRAM_TYPE_DRP,
            1,
            dir.storage(),
        ));
        let program_def =
            ProgramDefinition::from_config("verifiers/add-test-with-verifier.yaml").unwrap();

        let honest = declarations(&env, &handler, &program_def);
        handler
            .validate_winternitz_keys(&honest, &program_def, &env.context)
            .unwrap();

        // The prover's last step and hash split at another byte, and a verifier input of 5 bytes
        let verifier_input = handler
            .winternitz_keys(&ParticipantRole::Verifier, &program_def, &env.context)
            .unwrap()
            .into_iter()
            .map(|(name, _)| name)
            .find(|name| name.starts_with("verifier_program_input"))
            .unwrap();
        let cases = [
            (0, "prover_last_step".to_string(), 9),
            (0, "prover_last_hash".to_string(), 19),
            (1, verifier_input, 5),
        ];
        for (participant, name, size) in cases {
            let mut keys = honest.clone();
            keys[participant]
                .mapping
                .insert(name.clone(), wots(&env, size));

            let result = handler.validate_winternitz_keys(&keys, &program_def, &env.context);

            assert!(
                matches!(&result, Err(BitVMXError::DisputeResolutionProtocolSetup(message)) if message.contains(&name)),
                "{name}: {result:?}"
            );
        }
    }

    // ---- the Union DRP is bound to the timing constants of the operator-won timelock ----

    #[test]
    fn counts_the_drp_transactions_of_the_builder() {
        let owners = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        // I + 4R + 5, skipped and previous-prover inputs are not transactions
        assert_eq!(
            drp_step_count(&owners(&["skip", "skip", "prover", "prover_prev"]), 10),
            46
        );
        assert_eq!(
            drp_step_count(&owners(&["verifier", "prover_cosign", "prover"]), 3),
            3 + 4 * 3 + 5
        );
        // No underflow without rounds
        assert_eq!(drp_step_count(&owners(&["prover"]), 0), 1 + 3 + 2 + 2);
    }

    #[cfg(feature = "union")]
    mod union_drp {
        use super::*;
        use crate::program::protocols::dispute::{
            config::DisputeConfiguration, input_handler::get_required_keys,
        };
        use crate::program::protocols::union::timing::{DRP_TIMELOCK, ROUND_COUNT};
        use crate::program::variables::VariableTypes;
        use crate::types::PROGRAM_TYPE_DISPUTE_CORE;

        const UNION_VERIFIER: &str = "verifiers/union-verifier.yaml";

        struct Drp {
            env: TestProgramContextEnv,
            handler: DisputeResolutionProtocol,
            program_def: ProgramDefinition,
            keys: Vec<ParticipantKeys>,
            aggregated: HashMap<String, PublicKey>,
            _dir: TestStorageDir,
        }

        fn test_key(env: &TestProgramContextEnv) -> PublicKey {
            env.context
                .key_manager
                .next_keypair(key_manager::key_type::BitcoinKeyType::P2tr)
                .unwrap()
        }

        /// A DRP set up for `program` with the given timelock and notify entries, ready to build.
        fn drp(
            name: &str,
            program: &str,
            timelock_blocks: u16,
            notify_protocol: Vec<(String, Uuid)>,
        ) -> Drp {
            let env = TestProgramContextEnv::new(name).unwrap();
            let dir = TestStorageDir::new(&format!("{name}-protocol"));
            let id = Uuid::new_v4();
            let handler = DisputeResolutionProtocol::new(ProtocolContext::new(
                id,
                PROGRAM_TYPE_DRP,
                0,
                dir.storage(),
            ));
            let program_def = ProgramDefinition::from_config(program).unwrap();
            let aggregated_key = test_key(&env);
            let config = DisputeConfiguration::new(
                id,
                aggregated_key,
                (("00".repeat(32).parse().unwrap(), 0, None, None), 1),
                vec![],
                vec![],
                vec![],
                vec![],
                timelock_blocks,
                program.to_string(),
                None,
                notify_protocol,
                None,
            );
            env.context
                .globals
                .set_var(
                    &id,
                    DisputeConfiguration::NAME,
                    VariableTypes::String(serde_json::to_string(&config).unwrap()),
                )
                .unwrap();
            // The values of the constant inputs of the program
            for tx in 0..16 {
                env.context
                    .globals
                    .set_var(
                        &id,
                        &program_input(tx, None),
                        VariableTypes::Input(vec![0; 256]),
                    )
                    .unwrap();
            }
            get_required_keys(&id, &program_def, &env.context, &ParticipantRole::Prover).unwrap();

            let mut keys = declarations(&env, &handler, &program_def);
            for participant in keys.iter_mut() {
                participant
                    .mapping
                    .insert("speedup".to_string(), PublicKeyType::Public(test_key(&env)));
            }
            let aggregated = HashMap::from([("aggregated_1".to_string(), test_key(&env))]);

            Drp {
                env,
                handler,
                program_def,
                keys,
                aggregated,
                _dir: dir,
            }
        }

        fn build(drp: &Drp) -> Result<(), BitVMXError> {
            drp.handler
                .build(drp.keys.clone(), drp.aggregated.clone(), &drp.env.context)
        }

        fn is_union_drp_error(result: &Result<(), BitVMXError>, expected: &str) -> bool {
            matches!(result, Err(BitVMXError::InvalidParameter(m)) if m.contains(expected))
        }

        fn dispute_core_notify() -> Vec<(String, Uuid)> {
            vec![(PROGRAM_TYPE_DISPUTE_CORE.to_string(), Uuid::new_v4())]
        }

        #[test]
        fn the_union_verifier_has_the_configured_round_count() {
            let drp = drp("drp-union-steps", UNION_VERIFIER, DRP_TIMELOCK, vec![]);
            let (input_txs, ..) =
                get_txs_configuration(&drp.handler.ctx.id, &drp.env.context).unwrap();
            assert_eq!(
                drp_step_count(&input_txs, drp.program_def.nary_def().total_rounds()),
                ROUND_COUNT
            );
        }

        #[test]
        fn a_union_drp_with_another_timelock_fails_its_setup() {
            let drp = drp(
                "drp-union-timelock",
                UNION_VERIFIER,
                60,
                dispute_core_notify(),
            );
            let result = build(&drp);
            assert!(is_union_drp_error(&result, "DRP timelock"), "{result:?}");
            // Nothing of the graph was stored
            assert!(drp.handler.load_protocol().is_err());
        }

        #[test]
        fn a_union_drp_with_the_configured_timelock_passes_the_check() {
            let drp = drp(
                "drp-union-ok",
                UNION_VERIFIER,
                DRP_TIMELOCK,
                dispute_core_notify(),
            );
            // The dispute needs funding data this fixture does not set: it fails later, not in the check
            let result = build(&drp);
            assert!(
                !is_union_drp_error(&result, "DRP timelock")
                    && !is_union_drp_error(&result, "transactions"),
                "{result:?}"
            );
        }

        #[test]
        fn a_union_drp_with_more_steps_fails_its_setup() {
            // The union verifier with a narrower search has more rounds
            let dir = TestStorageDir::new("drp-union-more-steps-yaml");
            let path = format!("{}/union-narrow.yaml", dir.path());
            let yaml = std::fs::read_to_string(UNION_VERIFIER)
                .unwrap()
                .replace("nary_search: 8", "nary_search: 4");
            std::fs::create_dir_all(dir.path()).unwrap();
            std::fs::write(&path, yaml).unwrap();

            let drp = drp(
                "drp-union-steps-limit",
                &path,
                DRP_TIMELOCK,
                dispute_core_notify(),
            );
            let result = build(&drp);
            assert!(is_union_drp_error(&result, "transactions"), "{result:?}");
            assert!(drp.handler.load_protocol().is_err());
        }

        #[test]
        fn a_drp_without_a_dispute_core_notification_is_not_checked() {
            let drp = drp("drp-generic-timelock", UNION_VERIFIER, 60, vec![]);
            let result = build(&drp);
            assert!(!is_union_drp_error(&result, "DRP timelock"), "{result:?}");
        }
    }
}
