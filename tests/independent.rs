#![cfg(test)]
use anyhow::Result;
use bitvmx_client::program;
use bitvmx_client::program::participant::{
    CommsAddress,
    ParticipantRole::{self, Prover, Verifier},
};
use bitvmx_client::program::protocols::dispute::config::{ConfigResult, ForceFailConfiguration};
use bitvmx_client::program::protocols::dispute::{
    input_tx_name, program_input, program_input_prev_prefix, program_input_prev_protocol,
    protocol_cost_from_config, COMMITMENT, POST_COMMITMENT, PRE_COMMITMENT,
};
use bitvmx_client::program::protocols::protocol_handler::action_wins;
use bitvmx_client::program::variables::{VariableTypes, WitnessTypes};
use bitvmx_client::types::{IncomingBitVMXApiMessages, OutgoingBitVMXApiMessages};
use bitvmx_wallet::wallet::Destination;
use common::dispute::{prepare_dispute, program_definition_path, ForcedChallenges};
use common::helper::{Mode, TestHelper, TxNameWaitOutcome};
use common::init_utxo_new;
use common::{config_trace, send_all};
use emulator::decision::challenge::{ForceChallenge, ForceCondition};
use emulator::executor::utils::{FailConfiguration, FailReads};
use key_manager::winternitz::{
    self, checksum_length, to_checksummed_message, WinternitzPublicKey, WinternitzSignature,
    WinternitzType,
};
use protocol_builder::scripts::{self, SignMode};
use protocol_builder::types::Utxo;
use std::{env, vec};
use tracing::info;
use uuid::Uuid;

use crate::common::check_bitvmx_cpu_built;

mod common;

const MIN_TX_FEE: f64 = 2.0;

/// One entry of the program input, mirroring the entries declared in the program definition yaml.
pub enum InputType {
    /// A const input, as (value, entry index). It has to be set on both participants before the setup starts.
    Const(String, u32),
    /// An input committed on chain by a participant, as (value, input index, owner). A verifier owned input is automatically cosigned by the prover
    Participant(String, u32, ParticipantRole),
    /// A prover_prev input, as (value, entry index).
    PreviousInput(String, u32),
}

impl InputType {
    /// hello-world's single prover input word, the default program input.
    pub fn hello_world() -> Self {
        InputType::Participant("11111111".to_string(), 0, Prover)
    }

    /// The add tests previous input: entry 0, single word value one, delivered from a simulated previous protocol.
    pub fn default_previous() -> Self {
        InputType::PreviousInput("00000001".to_string(), 0)
    }
}

/// Fail fast if the test inputs disagree with the program yaml. Checks every yaml entry lines up by owner kind and byte size.
fn check_inputs_match_yaml(inputs: &[InputType], program_path: &str) {
    let program_def =
        emulator::loader::program_definition::ProgramDefinition::from_config(program_path).unwrap();

    let listed = |index: usize| {
        inputs.iter().find_map(|input| match input {
            InputType::Const(v, i) if *i as usize == index => Some(("const", v.len() / 2)),
            InputType::Participant(v, i, Prover) if *i as usize == index => {
                Some(("prover", v.len() / 2))
            }
            InputType::Participant(v, i, Verifier) if *i as usize == index => {
                Some(("verifier", v.len() / 2))
            }
            InputType::PreviousInput(v, i) if *i as usize == index => {
                Some(("prover_prev", v.len() / 2))
            }
            _ => None,
        })
    };

    for (index, entry) in program_def.inputs.iter().enumerate() {
        let (owner, bytes) = listed(index)
            .unwrap_or_else(|| panic!("entry {index} ({}) missing from test inputs", entry.owner));
        assert_eq!(
            entry.owner, owner,
            "entry {index}: yaml is {}, test is {owner}",
            entry.owner
        );
        assert_eq!(
            entry.size, bytes as u64,
            "entry {index}: yaml is {} bytes, test value is {bytes}",
            entry.size
        );
    }
}

pub fn test_all_aux(
    mode: Mode,
    program: Option<String>,
    inputs: Vec<InputType>,
    force_challenge: Option<ForcedChallenges>,
    force_winner: Option<ParticipantRole>,
) -> Result<()> {
    // Check if BitVMX-CPU is built before running the test
    check_bitvmx_cpu_built()?;

    config_trace();

    let mut helper = TestHelper::new(mode, Some(1000))?;
    helper.wallet.sync_wallet()?;

    let command = IncomingBitVMXApiMessages::GetCommInfo(Uuid::new_v4());
    helper.send_all(command)?;

    let addresses: Vec<CommsAddress> = helper
        .wait_all_msg()?
        .iter()
        .map(|msg| msg.comm_info().unwrap().1)
        .collect::<Vec<_>>();

    //one time per bitvmx instance, we need to get the public key for the speedup funding utxo
    let funding_public_id = Uuid::new_v4();
    let command = IncomingBitVMXApiMessages::GetPubKey(funding_public_id, true);
    helper.send_all(command)?;
    let msgs = helper.wait_all_msg()?;
    let funding_key_0 = msgs[0].public_key().unwrap().1;
    let funding_key_1 = msgs[1].public_key().unwrap().1;
    let _funding_key_2 = msgs[2].public_key().unwrap().1;

    info!("Creating speedup funds");
    let speedup_amount = 100_000 * MIN_TX_FEE as u64;

    let fund_tx_0 = helper
        .wallet
        .fund_destination(Destination::P2WPKH(funding_key_0, speedup_amount))?;
    let fund_txid_0 = fund_tx_0.compute_txid();

    helper.wallet.mine(1)?;
    info!("Wait for the fund for operator 0 speedups");

    let fund_tx_1 = helper
        .wallet
        .fund_destination(Destination::P2WPKH(funding_key_1, speedup_amount))?;
    let fund_txid_1 = fund_tx_1.compute_txid();
    helper.wallet.mine(1)?;
    info!("Wait for the first funding ready");
    info!("Wait for the fund for operator 1 speedups");

    let funds_utxo_0 = Utxo::new(fund_txid_0, 0, speedup_amount, &funding_key_0);
    let command =
        IncomingBitVMXApiMessages::SetFundingUtxo(Uuid::new_v4(), funds_utxo_0).to_string()?;
    helper.send_msg(0, command)?;
    let funds_utxo_1 = Utxo::new(fund_txid_1, 0, speedup_amount, &funding_key_1);
    let command =
        IncomingBitVMXApiMessages::SetFundingUtxo(Uuid::new_v4(), funds_utxo_1).to_string()?;
    helper.send_msg(1, command)?;

    info!("Generate Aggregated from pair");
    let pair_0_1 = vec![addresses[0].clone(), addresses[1].clone()];
    let pair_0_1_agg_id = Uuid::new_v4();
    let command =
        IncomingBitVMXApiMessages::SetupKey(pair_0_1_agg_id, pair_0_1.clone(), None, 0, None);
    helper.send_msg(0, command.to_string()?)?;
    helper.send_msg(1, command.to_string()?)?;
    let _msg = helper.wait_msg(0)?;
    let msg = helper.wait_msg(1)?;
    let pair_0_1_agg_pub_key = msg
        .aggregated_pub_key()
        .ok_or_else(|| anyhow::anyhow!("expected AggregatedPubkey from op_2, got {msg:?}"))?;

    // prepare a second fund available so we don't need 2 blocks to get the UTXO

    info!("Initializing UTXO for program");
    let spending_condition = vec![
        scripts::check_aggregated_signature(&pair_0_1_agg_pub_key, SignMode::Aggregate),
        scripts::check_aggregated_signature(&pair_0_1_agg_pub_key, SignMode::Aggregate),
    ];
    let forced_challenge = force_challenge.unwrap_or(ForcedChallenges::Execution);
    let program_definition = program_definition_path(&forced_challenge, program.clone());

    let (utxo, initial_out_type) = init_utxo_new(
        &mut helper.wallet,
        &pair_0_1_agg_pub_key,
        spending_condition.clone(),
        protocol_cost_from_config(&program_definition)?,
    )?;

    info!("Wait for the first funding ready");

    info!("Initializing UTXO for the prover action");
    let (prover_win_utxo, prover_win_out_type) = init_utxo_new(
        &mut helper.wallet,
        &pair_0_1_agg_pub_key,
        spending_condition.clone(),
        11_000,
    )?;
    info!("Wait for the action utxo ready");

    let pair_0_1_channels = vec![
        helper.id_channel_pairs[0].clone(),
        helper.id_channel_pairs[1].clone(),
    ];
    let prog_id = Uuid::new_v4();

    if let Some(program_path) = &program {
        check_inputs_match_yaml(&inputs, program_path);
    }

    // Each verifier entry expands into two input txs (verifier plus its cosign), so an entry's tx index is its
    // entry index shifted by the number of verifier entries before it.
    let tx_index_of = |entry: u32| -> u32 {
        let verifiers_before = inputs
            .iter()
            .filter(|i| matches!(i, InputType::Participant(_, idx, Verifier) if *idx < entry))
            .count() as u32;
        entry + verifiers_before
    };

    // A prover_prev input comes from a previous protocol, simulated here. Only wire it when a test lists a
    // PreviousInput, and deliver its witness later, once the dispute is set up.
    let prev = inputs.iter().find_map(|input| match input {
        InputType::PreviousInput(value, entry) => Some((value.clone(), *entry)),
        _ => None,
    });
    let set_witness = match prev {
        Some((prev_value, prev_entry)) => {
            let prev_bytes = hex::decode(&prev_value).unwrap();
            let previous_protocol = Uuid::new_v4();
            let pub_key = derive_winternitz(prev_bytes.len(), 0);
            let signature = sign_winternitz_message(&prev_bytes, 0);
            let set_pub_key = VariableTypes::WinternitzPubKey(pub_key)
                .set_msg(previous_protocol, "previous_input_0")?;
            let set_witness = WitnessTypes::Winternitz(signature)
                .set_msg(previous_protocol, "previous_input_0")?;
            send_all(&pair_0_1_channels, &set_pub_key)?;

            let prev_protocol = VariableTypes::Uuid(previous_protocol)
                .set_msg(prog_id, &program_input_prev_protocol(prev_entry))?;
            let prev_prefix = VariableTypes::String("previous_input_".to_string())
                .set_msg(prog_id, &program_input_prev_prefix(prev_entry))?;
            send_all(&pair_0_1_channels, &prev_protocol)?;
            send_all(&pair_0_1_channels, &prev_prefix)?;
            Some(set_witness)
        }
        None => None,
    };

    // Const inputs are known upfront and have to reach both participants before the setup starts.
    for input in inputs.iter() {
        if let InputType::Const(value, index) = input {
            let const_input = VariableTypes::Input(hex::decode(value).unwrap())
                .set_msg(prog_id, &program_input(tx_index_of(*index), None))?;
            let _ = send_all(&pair_0_1_channels, &const_input);
        }
    }

    prepare_dispute(
        prog_id,
        pair_0_1,
        pair_0_1_channels.clone(),
        &pair_0_1_agg_pub_key,
        utxo,
        initial_out_type,
        prover_win_utxo,
        prover_win_out_type,
        forced_challenge.clone(),
        program,
        None,
    )?;

    for participant in 0..2 {
        loop {
            let msg = helper.wait_msg(participant)?;
            match &msg {
                OutgoingBitVMXApiMessages::SetupCompleted(id) if *id == prog_id => {
                    info!(
                        "Setup dispute done for participant {}: {:?}",
                        participant, msg
                    );
                    break;
                }
                OutgoingBitVMXApiMessages::Error(report) => {
                    anyhow::bail!(
                        "dispute setup failed for participant {}: {:?}",
                        participant,
                        report
                    );
                }
                other => info!(
                    "Ignoring unrelated response while waiting for dispute setup for participant {}: {:?}",
                    participant, other
                ),
            }
        }
    }

    // wait input from command line
    info!("Waiting for funding ready");

    //the witness is observed and then the challenge is sent
    if let Some(set_witness) = &set_witness {
        send_all(&pair_0_1_channels, set_witness)?;
    }

    let _ = helper.send_msg(
        1,
        IncomingBitVMXApiMessages::DispatchTransactionName(
            prog_id,
            program::protocols::dispute::START_CH.to_string(),
        )
        .to_string()?,
    );

    helper.wait_tx_name(1, program::protocols::dispute::START_CH)?;

    // The two participants run on their own channel. This is the single place that ties a role to its channel.
    let channel_of = |role: &ParticipantRole| -> usize {
        match role {
            Prover => 0,
            Verifier => 1,
        }
    };

    // Get input. Each entry becomes (value, tx index, role). Inputs are dispatched in tx order.
    let mut to_dispatch: Vec<_> = inputs
        .iter()
        .filter_map(|input| match input {
            InputType::Const(_, _) | InputType::PreviousInput(_, _) => None,
            InputType::Participant(value, idx, role) => {
                Some((value.clone(), tx_index_of(*idx), role.clone()))
            }
        })
        .collect();
    to_dispatch.sort_by_key(|(_, tx_idx, _)| *tx_idx);

    let mut previous_tx = None;
    for (msg, tx_idx, role) in to_dispatch.iter() {
        // A participant can only build its input transaction once it has seen the one it spends on chain.
        // After a verifier input the prover auto-dispatches the cosign at tx_idx + 1.
        let participant = channel_of(role);
        if let Some(previous) = previous_tx {
            helper.wait_tx_name(participant, &input_tx_name(previous))?;
        }
        helper.set_input_and_send(hex::decode(msg).unwrap(), *tx_idx, participant, prog_id)?;
        previous_tx = Some(if role.is_verifier() {
            tx_idx + 1
        } else {
            *tx_idx
        });
    }

    let role = match force_winner {
        Some(role) => role,
        None => forced_challenge.get_role().unwrap_or(Verifier).opposite(),
    };

    let expected_action = action_wins(&role, 1);
    let opposite_action = action_wins(&role.opposite(), 1);
    let winner = helper.wait_tx_name_or(1, &expected_action, &[&opposite_action])?;

    helper.stop()?;

    match winner {
        TxNameWaitOutcome::Expected(_) => Ok(()),
        TxNameWaitOutcome::Alternative { name, .. }
            if env::var("BITVMX_TEST_EXECUTION").as_deref() == Ok("process")
                && env::var_os("BITVMX_TEST_RESTART_INTERVAL_MS").is_some() =>
        {
            info!(
                "PROCESS_RESTART_OPPOSITE_WINNER expected={} observed={}",
                expected_action, name
            );
            Ok(())
        }
        TxNameWaitOutcome::Alternative { name, .. } => {
            anyhow::bail!("expected terminal transaction {expected_action}, observed {name}")
        }
    }
}

pub fn derive_winternitz(message_size_in_bytes: usize, index: u32) -> WinternitzPublicKey {
    let message_digits_length = winternitz::message_digits_length(message_size_in_bytes);
    let checksum_size = checksum_length(message_digits_length);

    let winternitz = winternitz::Winternitz::new();
    let master_secret = vec![
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    let public_key = winternitz
        .generate_public_key(
            &master_secret,
            WinternitzType::HASH160,
            message_digits_length,
            checksum_size,
            index,
        )
        .unwrap();

    public_key
}

pub fn sign_winternitz_message(message_bytes: &[u8], index: u32) -> WinternitzSignature {
    let message_digits_length = winternitz::message_digits_length(message_bytes.len());
    let checksummed_message = to_checksummed_message(message_bytes);
    let checksum_size = checksum_length(message_digits_length);
    let message_size = checksummed_message.len() - checksum_size;

    assert!(message_size == message_digits_length);

    let master_secret = vec![
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let winternitz = winternitz::Winternitz::new();
    let private_key = winternitz
        .generate_private_key(
            &master_secret,
            WinternitzType::HASH160,
            message_size,
            checksum_size,
            index,
        )
        .unwrap();

    let signature =
        winternitz.sign_message(message_digits_length, &checksummed_message, &private_key);

    signature
}

/*
#[ignore]
#[test]
fn test_independent_testnet() -> Result<()> {
    test_all_aux(true, Network::Testnet, None, None, None, None)?;
    Ok(())
}*/
/*
#[ignore]
#[test]
fn test_independent_regtest() -> Result<()> {
    test_all_aux(true, Network::Regtest, None, None, None, None)?;
    Ok(())
}*/
#[ignore]
#[test]
fn test_all() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        None,
        vec![InputType::hello_world()],
        None,
        None,
    )?;
    Ok(())
}

// Same protocol as `test_all`, but against a simchain docker stack the harness brings up
// and tears down. Blocks are mined externally, so the harness waits rather than mining.
#[ignore]
#[test]
fn test_simchain() -> Result<()> {
    test_all_aux(
        Mode::Simchain,
        None,
        vec![InputType::hello_world()],
        None,
        None,
    )?;
    Ok(())
}

#[ignore]
#[test]
fn test_const_only() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-const-pre.yaml".to_string()),
        vec![
            InputType::Const("0000000100000002".to_string(), 0),
            InputType::Participant("00000003".to_string(), 1, Prover),
        ],
        None,
        None,
    )?;

    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-const-post.yaml".to_string()),
        vec![
            InputType::Participant("00000001".to_string(), 0, Prover),
            InputType::Const("0000000200000003".to_string(), 1),
        ],
        None,
        None,
    )?;

    Ok(())
}

#[ignore]
#[test]
fn test_const_fail_input() -> Result<()> {
    let main_config = ConfigResult {
        fail_config_prover: Some(FailConfiguration::new_fail_reads(FailReads::new(
            None,
            Some(&vec![
                "16".to_string(),
                "0xaa000000".to_string(),
                "0x00000002".to_string(),
                "0xaa000000".to_string(),
                "0xffffffffffffffff".to_string(),
            ]),
        ))),
        fail_config_verifier: None,
        force_challenge: ForceChallenge::No,
        force_condition: ForceCondition::ValidInputWrongStepOrHash,
    };

    let fail_config = ForceFailConfiguration {
        prover_force_second_nary: false,
        fail_input_tx: None,
        main: main_config,
        read: ConfigResult::default(),
    };

    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-previous-wots.yaml".to_string()),
        vec![
            InputType::default_previous(),
            InputType::Const("00000002".to_string(), 1),
            InputType::Participant("00000003".to_string(), 2, Prover),
        ],
        Some(ForcedChallenges::Personalized(fail_config.clone())),
        Some(Verifier),
    )?;
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-const-post.yaml".to_string()),
        vec![
            InputType::Participant("00000001".to_string(), 0, Prover),
            InputType::Const("0000000200000004".to_string(), 1),
        ],
        Some(ForcedChallenges::Personalized(fail_config.clone())),
        Some(Verifier),
    )?;
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-const-pre.yaml".to_string()),
        vec![
            InputType::Const("0000000100000002".to_string(), 0),
            InputType::Participant("00000004".to_string(), 1, Prover),
        ],
        Some(ForcedChallenges::Personalized(fail_config)),
        Some(Verifier),
    )?;

    Ok(())
}

/// EMU-003: the prover lies about a never-written read and claims it was last written at step 0.
///
/// Step 9 of hello-world-uninitialized reads the uninitialized word 0xa0001004 (really 0). The
/// prover reports the value 0x11111100 with `last_step = 0` instead of `LAST_STEP_INIT`. Nothing
/// is ever written at step 0, but no challenge leaf can prove that (the static data leaves need
/// `LAST_STEP_INIT`, `future_read` needs `last_step > step`), and the verifier can't run a read
/// value search towards step 0.
///
/// The EXECUTE leaves reject a trace with a read `last_step` of 0, so the prover can't publish its
/// final trace and the verifier wins. Without that check the prover's EXECUTE succeeds, the
/// verifier has no challenge it can win, and the lying prover wins.
#[ignore]
#[test]
fn challenge_read_last_step_zero_prover() -> Result<()> {
    let main_config = ConfigResult {
        fail_config_prover: Some(FailConfiguration::new_fail_reads(FailReads::new(
            None,
            Some(&vec![
                "9".to_string(),
                "0xa0001004".to_string(),
                "0x11111100".to_string(),
                "0xa0001004".to_string(),
                "0".to_string(),
            ]),
        ))),
        fail_config_verifier: None,
        force_challenge: ForceChallenge::No,
        force_condition: ForceCondition::ValidInputWrongStepOrHash,
    };

    let fail_config = ForceFailConfiguration {
        prover_force_second_nary: false,
        fail_input_tx: None,
        main: main_config,
        read: ConfigResult::default(),
    };

    test_all_aux(
        Mode::Regtest,
        Some(
            "../BitVMX-CPU/docker-riscv32/riscv32/build/hello-world-uninitialized.yaml".to_string(),
        ),
        vec![InputType::hello_world()],
        Some(ForcedChallenges::Personalized(fail_config)),
        Some(Verifier),
    )
}

#[ignore]
#[test]
fn test_previous_input() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-previous-wots.yaml".to_string()),
        vec![
            InputType::default_previous(),
            InputType::Const("00000002".to_string(), 1),
            InputType::Participant("00000003".to_string(), 2, Prover),
        ],
        None,
        None,
    )?;

    Ok(())
}

#[ignore]
#[test]
fn test_verifier_input() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("../BitVMX-CPU/docker-riscv32/riscv32/build/hello-world-verifier.yaml".to_string()),
        vec![InputType::Participant("11111111".to_string(), 0, Verifier)],
        None,
        None,
    )?;

    // test_all_aux(
    //     Mode::Regtest,
    //     Some("../BitVMX-CPU/docker-riscv32/riscv32/build/add-test-verifier.yaml".to_string()),
    //     vec![InputType::Participant(
    //         "000000010000000200000003".to_string(),
    //         0,
    //         Verifier,
    //     )],
    //     None,
    //     None,
    // )?;

    Ok(())
}

#[ignore]
#[test]
fn test_prover_and_verifier_input() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-verifier.yaml".to_string()),
        vec![
            InputType::Participant("00000001".to_string(), 0, Prover),
            InputType::Participant("0000000200000003".to_string(), 1, Verifier),
        ],
        None,
        None,
    )?;

    Ok(())
}

#[ignore]
#[test]
fn test_const_prover_and_verifier_input() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-const-and-verifier.yaml".to_string()),
        vec![
            InputType::Participant("00000001".to_string(), 0, Prover),
            InputType::Const("00000002".to_string(), 1),
            InputType::Participant("00000003".to_string(), 2, Verifier),
        ],
        None,
        None,
    )?;

    Ok(())
}

#[ignore]
#[test]
fn test_previous_wots_and_verifier_input() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-previous-wots-and-verifier.yaml".to_string()),
        vec![
            InputType::default_previous(),
            InputType::Const("00000002".to_string(), 1),
            InputType::Participant("00000003".to_string(), 2, Verifier),
        ],
        None,
        None,
    )?;

    Ok(())
}

#[ignore]
#[test]
fn test_verifier_first_input() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-verifier-first.yaml".to_string()),
        vec![
            InputType::Participant("00000001".to_string(), 0, Verifier),
            InputType::Participant("0000000200000003".to_string(), 1, Prover),
        ],
        None,
        None,
    )?;

    Ok(())
}

// Verifier commits `count` data bytes (byte i == i) after a prover count word. Change `count` here and the
// verifier input size in the yaml to test a different length.
#[ignore]
#[test]
fn test_verifier_input_count() -> Result<()> {
    let count: u32 = 64;

    // Prover puts the count in the first 4 byte word, verifier commits the count data bytes as byte i == i.
    let count_word = hex::encode(count.to_le_bytes());
    let data: String = (0..count).map(|i| format!("{:02x}", i as u8)).collect();

    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/test_input_count.yaml".to_string()),
        vec![
            InputType::Participant(count_word, 0, Prover),
            InputType::Participant(data, 1, Verifier),
        ],
        None,
        None,
    )?;

    Ok(())
}

#[cfg(target_os = "linux")]
#[ignore]
#[test]
fn test_zkp() -> Result<()> {
    config_trace();
    let mut helper = TestHelper::new(Mode::Regtest, Some(1000))?;

    let id = Uuid::new_v4();

    let _ = helper.send_msg(
        0,
        IncomingBitVMXApiMessages::GenerateZKP(
            id,
            vec![1, 2, 3, 4],
            "../rust-bitvmx-zk-proof/target/riscv-guest/methods/bitvmx/riscv32im-risc0-zkvm-elf/release/bitvmx.bin".to_string(),
            None,
        ).to_string()?,
    );

    let msg = helper.wait_msg(0)?;
    info!("ZKP generated: {:?}", msg);

    let _ = helper.send_msg(
        0,
        IncomingBitVMXApiMessages::GetZKPExecutionResult(id).to_string()?,
    );

    let msg = helper.wait_msg(0)?;
    info!("ZKP result: {:?}", msg);

    helper.stop()?;
    Ok(())
}

fn test_challenge(challenge: ForcedChallenges) -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        None,
        vec![InputType::hello_world()],
        Some(challenge),
        None,
    )?;
    Ok(())
}

#[ignore]
#[test]
fn challenge_trace_hash_prover() -> Result<()> {
    test_challenge(ForcedChallenges::TraceHash(Prover))
}

#[ignore]
#[test]
fn challenge_trace_hash_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::TraceHash(Verifier))
}

#[ignore]
#[test]
fn challenge_trace_hash_zero_prover() -> Result<()> {
    test_challenge(ForcedChallenges::TraceHashZero(Prover))
}

#[ignore]
#[test]
fn challenge_trace_hash_zero_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::TraceHashZero(Verifier))
}

#[ignore]
#[test]
fn challenge_entry_point_prover() -> Result<()> {
    test_challenge(ForcedChallenges::EntryPoint(Prover))
}

#[ignore]
#[test]
fn challenge_entry_point_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::EntryPoint(Verifier))
}

#[ignore]
#[test]
fn challenge_program_counter_prover() -> Result<()> {
    test_challenge(ForcedChallenges::ProgramCounter(Prover))
}

#[ignore]
#[test]
fn challenge_program_counter_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::ProgramCounter(Verifier))
}

#[ignore]
#[test]
fn challenge_input_prover() -> Result<()> {
    test_challenge(ForcedChallenges::Input(Prover))
}

#[ignore]
#[test]
fn challenge_input_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::Input(Verifier))
}

/// EMU-013: add-test input `a = 0xff, b = 1, c = 0x100` as little-endian words. The program only
/// accepts it when it reads the words little-endian, and no word is a palindrome, so the `input`
/// leaves only work if they compare the committed word in the order the program reads it
/// (`hello_world`'s `11111111` hides the byte order).
const EMU013_INPUT: &str = "ff0000000100000000010000";

/// Step 16 of add-test reads input word 0 (address 0xaa000000, the 4 bytes `ff 00 00 00`, read
/// as 0x000000ff) in `read_2`. The fail config replaces that read with its byte-swapped value.
fn emu013_byte_swapped_read() -> FailConfiguration {
    FailConfiguration::new_fail_reads(FailReads::new(
        None,
        Some(&vec![
            "16".to_string(),
            "0xaa000000".to_string(),
            "0xff000000".to_string(),
            "0xaa000000".to_string(),
            "0xffffffffffffffff".to_string(),
        ]),
    ))
}

/// `lying = Prover`: the prover commits the byte-swapped read of input word 0. The verifier's
/// `input` challenge must refute it, so the verifier wins.
/// `lying = Verifier`: the prover is honest, the verifier's emulator sees the byte-swapped read
/// and forces the `input` challenge on it. The leaf must reject it, so the prover wins.
fn emu013_challenge_input(
    lying: ParticipantRole,
    program: &str,
    inputs: Vec<InputType>,
) -> Result<()> {
    let main = match lying {
        Prover => ConfigResult {
            fail_config_prover: Some(emu013_byte_swapped_read()),
            fail_config_verifier: None,
            force_challenge: ForceChallenge::No,
            force_condition: ForceCondition::ValidInputWrongStepOrHash,
        },
        Verifier => ConfigResult {
            fail_config_prover: None,
            fail_config_verifier: Some(emu013_byte_swapped_read()),
            force_challenge: ForceChallenge::InputData,
            force_condition: ForceCondition::ValidInputWrongStepOrHash,
        },
    };
    let fail_config = ForceFailConfiguration {
        prover_force_second_nary: false,
        fail_input_tx: None,
        main,
        read: ConfigResult::default(),
    };
    let winner = lying.opposite();
    test_all_aux(
        Mode::Regtest,
        Some(program.to_string()),
        inputs,
        Some(ForcedChallenges::Personalized(fail_config)),
        Some(winner),
    )
}

/// EMU-013, prover input word: a byte-swapped lie about the input is refuted.
#[ignore]
#[test]
fn challenge_input_byte_order_prover() -> Result<()> {
    emu013_challenge_input(
        Prover,
        "./verifiers/add-test.yaml",
        vec![InputType::Participant(EMU013_INPUT.to_string(), 0, Prover)],
    )
}

/// EMU-013, prover input word: the verifier can't win the `input` challenge against an honest
/// prover.
#[ignore]
#[test]
fn challenge_input_byte_order_verifier() -> Result<()> {
    emu013_challenge_input(
        Verifier,
        "./verifiers/add-test.yaml",
        vec![InputType::Participant(EMU013_INPUT.to_string(), 0, Prover)],
    )
}

/// EMU-013, `Const` input word (words 0 and 1 are const): a byte-swapped lie is refuted.
#[ignore]
#[test]
fn challenge_const_input_byte_order_prover() -> Result<()> {
    emu013_challenge_input(
        Prover,
        "./verifiers/add-test-with-const-pre.yaml",
        vec![
            InputType::Const(EMU013_INPUT[..16].to_string(), 0),
            InputType::Participant(EMU013_INPUT[16..].to_string(), 1, Prover),
        ],
    )
}

/// EMU-013, `Const` input word: the verifier can't win the `input` challenge against an honest
/// prover.
#[ignore]
#[test]
fn challenge_const_input_byte_order_verifier() -> Result<()> {
    emu013_challenge_input(
        Verifier,
        "./verifiers/add-test-with-const-pre.yaml",
        vec![
            InputType::Const(EMU013_INPUT[..16].to_string(), 0),
            InputType::Participant(EMU013_INPUT[16..].to_string(), 1, Prover),
        ],
    )
}

/// DSP-001: the prover ends a search at step 0 and resigns a wrong hash for it. Step 0 is never
/// revealed in an n-ary round, so the verifier must not build an `equivocation_resign` challenge
/// for it (it used to panic on the missing round mapping, and the prover won by timeout). The
/// verifier is not forced: it has to find the winning challenge itself.
fn dsp001_bogus_step_zero_resign(
    main_prover: FailConfiguration,
    read_prover: Option<FailConfiguration>,
) -> Result<()> {
    let fail_config = ForceFailConfiguration {
        prover_force_second_nary: false,
        fail_input_tx: None,
        main: ConfigResult {
            fail_config_prover: Some(main_prover),
            fail_config_verifier: None,
            force_challenge: ForceChallenge::No,
            force_condition: ForceCondition::ValidInputWrongStepOrHash,
        },
        read: ConfigResult {
            fail_config_prover: read_prover,
            fail_config_verifier: None,
            force_challenge: ForceChallenge::No,
            force_condition: ForceCondition::No,
        },
    };
    test_all_aux(
        Mode::Regtest,
        None,
        vec![InputType::hello_world()],
        Some(ForcedChallenges::Personalized(fail_config)),
        Some(Verifier),
    )
}

/// DSP-001, first search: a wrong hash for step 1 ends the search at step 0, and the prover
/// resigns garbage as `prover_step_hash_tk`. The verifier wins with `trace_hash_zero`.
#[ignore]
#[test]
fn dsp001_bogus_step_zero_resign_conflict_search() -> Result<()> {
    let prover = FailConfiguration {
        fail_hash: Some(1),
        fail_resign_hash: Some(0),
        ..Default::default()
    };
    dsp001_bogus_step_zero_resign(prover, None)
}

/// DSP-001, read-value search: the prover claims the input word read at step 1106 was last
/// written at step 1 (it was never written), so the second search ends at step 0, and the prover
/// resigns garbage as `prover_step_hash_tk2`. The verifier wins with `correct_hash`.
#[ignore]
#[test]
fn dsp001_bogus_step_zero_resign_read_search() -> Result<()> {
    let lie = FailConfiguration::new_fail_reads(FailReads::new(
        None,
        Some(
            &["1106", "0xaa000000", "0x11111100", "0xaa000000", "1"]
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<String>>(),
        ),
    ));
    let resign = FailConfiguration {
        fail_resign_hash: Some(0),
        ..lie.clone()
    };
    dsp001_bogus_step_zero_resign(lie, Some(resign))
}

#[ignore]
#[test]
fn challenge_opcode_prover() -> Result<()> {
    test_challenge(ForcedChallenges::Opcode(Prover))
}

#[ignore]
#[test]
fn challenge_opcode_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::Opcode(Verifier))
}

#[ignore]
#[test]
fn challenge_read_section_prover() -> Result<()> {
    test_challenge(ForcedChallenges::ReadSection(Prover))
}

#[ignore]
#[test]
fn challenge_read_section_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::ReadSection(Verifier))
}

#[ignore]
#[test]
fn challenge_write_section_prover() -> Result<()> {
    test_challenge(ForcedChallenges::WriteSection(Prover))
}

#[ignore]
#[test]
fn challenge_write_section_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::WriteSection(Verifier))
}

#[ignore]
#[test]
fn challenge_program_counter_section_prover() -> Result<()> {
    test_challenge(ForcedChallenges::ProgramCounterSection(Prover))
}

#[ignore]
#[test]
fn challenge_program_counter_section_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::ProgramCounterSection(Verifier))
}

#[ignore]
#[test]
fn challenge_initialized_prover() -> Result<()> {
    test_challenge(ForcedChallenges::Initialized(Prover))
}

#[ignore]
#[test]
fn challenge_initialized_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::Initialized(Verifier))
}

#[ignore]
#[test]
fn challenge_uninitialized_prover() -> Result<()> {
    test_challenge(ForcedChallenges::Uninitialized(Prover))
}

#[ignore]
#[test]
fn challenge_uninitialized_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::Uninitialized(Verifier))
}

#[ignore]
#[test]
fn challenge_witness_prover() -> Result<()> {
    test_challenge(ForcedChallenges::WitnessDiv(Prover))
}

#[ignore]
#[test]
fn challenge_witness_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::WitnessDiv(Verifier))
}

#[ignore]
#[test]
fn challenge_future_read_prover() -> Result<()> {
    test_challenge(ForcedChallenges::FutureRead(Prover))
}

#[ignore]
#[test]
fn challenge_future_read_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::FutureRead(Verifier))
}

#[ignore]
#[test]
fn challenge_halt_prover() -> Result<()> {
    test_challenge(ForcedChallenges::Halt(Prover))
}

#[ignore]
#[test]
fn challenge_halt_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::Halt(Verifier))
}

#[ignore]
#[test]
fn challenge_read_value_prover() -> Result<()> {
    test_challenge(ForcedChallenges::ReadValue(Prover))
}

#[ignore]
#[test]
fn challenge_read_value_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::ReadValue(Verifier))
}

#[ignore]
#[test]
fn challenge_correct_hash_prover() -> Result<()> {
    test_challenge(ForcedChallenges::CorrectHash(Prover))
}

#[ignore]
#[test]
fn challenge_correct_hash_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::CorrectHash(Verifier))
}

#[ignore]
#[test]
fn challenge_equivocation_hash_prover() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationHash(Prover))
}

#[ignore]
#[test]
fn challenge_equivocation_hash_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationHash(Verifier))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_step_prover() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignStep(Prover))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_step_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignStep(Verifier))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_next_prover() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignNext(Prover))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_next_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignNext(Verifier))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_step2_prover() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignStep2(Prover))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_step2_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignStep2(Verifier))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_next2_prover() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignNext2(Prover))
}

#[ignore]
#[test]
fn challenge_equivocation_resign_next2_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::EquivocationResignNext2(Verifier))
}

#[ignore]
#[test]
fn challenge_prover_challenge_step_prover() -> Result<()> {
    test_challenge(ForcedChallenges::ProverChallengeStep(Prover))
}

#[ignore]
#[test]
fn challenge_prover_challenge_step_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::ProverChallengeStep(Verifier))
}

#[ignore]
#[test]
fn challenge_prover_challenge_step2_prover() -> Result<()> {
    test_challenge(ForcedChallenges::ProverChallengeStep2(Prover))
}

#[ignore]
#[test]
fn challenge_prover_challenge_step2_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::ProverChallengeStep2(Verifier))
}

#[ignore]
#[test]
fn challenge_prover_force_second_nary() -> Result<()> {
    test_challenge(ForcedChallenges::ProverForceSecondNary)
}

#[ignore]
#[test]
fn challenge_verifier_out_of_bounds_bits() -> Result<()> {
    test_challenge(ForcedChallenges::VerifierOutOfBoundsBits)
}

#[ignore]
#[test]
fn challenge_verifier_out_of_bounds_bits_in_challenge() -> Result<()> {
    test_challenge(ForcedChallenges::VerifierOutOfBoundsBitsInChallenge)
}

#[ignore]
#[test]
fn test_input_timeout_hashes_prover() -> Result<()> {
    test_challenge(ForcedChallenges::InputTimeOut(
        "NARY_PROVER_1".to_string(),
        ParticipantRole::Prover,
    ))
}

#[ignore]
#[test]
fn test_input_timeout_pre_commitment_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::InputTimeOut(
        PRE_COMMITMENT.to_string(),
        ParticipantRole::Verifier,
    ))
}

#[ignore]
#[test]
fn test_input_timeout_commitment_prover() -> Result<()> {
    test_challenge(ForcedChallenges::InputTimeOut(
        COMMITMENT.to_string(),
        ParticipantRole::Prover,
    ))
}

#[ignore]
#[test]
fn test_input_timeout_post_commitment_verifier() -> Result<()> {
    test_challenge(ForcedChallenges::InputTimeOut(
        POST_COMMITMENT.to_string(),
        ParticipantRole::Verifier,
    ))
}

#[ignore]
#[test]
fn test_input_timeout_input_prover() -> Result<()> {
    test_challenge(ForcedChallenges::InputTimeOut(
        input_tx_name(0),
        ParticipantRole::Prover,
    ))
}

#[ignore]
#[test]
fn test_input_timeout_input_prover_with_previous() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("./verifiers/add-test-with-previous-wots.yaml".to_string()),
        vec![
            InputType::default_previous(),
            InputType::Const("00000002".to_string(), 1),
            InputType::Participant("00000003".to_string(), 2, Prover),
        ],
        Some(ForcedChallenges::InputTimeOut(
            input_tx_name(2),
            ParticipantRole::Prover,
        )),
        None,
    )?;
    Ok(())
}

#[ignore]
#[test]
fn test_input_timeout_input_verifier() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("../BitVMX-CPU/docker-riscv32/riscv32/build/hello-world-verifier.yaml".to_string()),
        vec![InputType::Participant("11111111".to_string(), 0, Verifier)],
        Some(ForcedChallenges::InputTimeOut(
            input_tx_name(0),
            ParticipantRole::Verifier,
        )),
        None,
    )?;
    Ok(())
}

#[ignore]
#[test]
fn test_input_timeout_input_prover_cosign() -> Result<()> {
    test_all_aux(
        Mode::Regtest,
        Some("../BitVMX-CPU/docker-riscv32/riscv32/build/hello-world-verifier.yaml".to_string()),
        vec![InputType::Participant("11111111".to_string(), 0, Verifier)],
        Some(ForcedChallenges::InputTimeOut(
            input_tx_name(1),
            ParticipantRole::Prover,
        )),
        None,
    )?;
    Ok(())
}

// The forced Execution is required for testing because without it, the prover or verifier will not execute directly
// #[ignore]
// #[test]
// fn challenge_no() -> Result<()> {
//     test_challenge(ForcedChallenges::No)
// }

#[ignore]
#[test]
fn challenge_execution() -> Result<()> {
    test_challenge(ForcedChallenges::Execution)
}
