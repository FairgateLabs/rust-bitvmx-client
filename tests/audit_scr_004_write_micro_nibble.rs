//! SCR-004: the EXECUTE leaf must reject a non-zero high nibble in `prover_write_micro`.
//!
//! The prover signs the micro as one byte, and the step hash covers the whole byte
//! (`TraceStep::to_bytes`, `trace_hash_challenge`), but the instruction scripts only use one
//! nibble. If the strip script drops the high nibble without checking it, `0x00` and `0x10` are
//! two different hashed steps that the same leaf accepts, and a lying prover can fork its hash
//! chain on any step and still prove it.
//!
//! The tests run `verifiers/add-test.elf`, take real trace steps, and build their EXECUTE leaf
//! as `execute_script` does: `build_trace_vars`, `get_reverse_and_strip_scripts`, the
//! instruction script from the mapping and `verify_winternitz_signatures_aux`. They run the leaf
//! with real Schnorr and Winternitz signatures.

use std::collections::HashMap;

use bitcoin::{
    absolute::LockTime,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, PublicKey, ScriptBuf, Transaction, TxIn, TxOut,
};
use bitcoin_script_riscv::riscv::instruction_mapping::{
    create_verification_script_mapping, get_key_from_opcode, InstructionMapping,
};
use bitvmx_client::program::protocols::dispute::{build_trace_vars, DisputeResolutionProtocol};
use bitvmx_cpu_definitions::trace::TraceRWStep;
use emulator::{
    constants::REGISTERS_BASE_ADDRESS, decision::nary_search::NArySearchType,
    executor::fetcher::execute_program, loader::program_definition::ProgramDefinition,
    ExecutionResult as EmulatorResult,
};
use key_manager::winternitz::{
    checksum_length, message_digits_length, to_checksummed_message, Winternitz,
    WinternitzPublicKey, WinternitzType,
};
use protocol_builder::{
    scripts::{self, ProtocolScript, SignMode},
    types::input::InputArgs,
};

const PROGRAM: &str = "./verifiers/add-test.yaml";
/// `a = 0xff`, `b = 1`, `c = 0x100`, each word as its 4 little-endian bytes.
const INPUT: [u8; 12] = [
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
];
/// Steps of `add-test.elf` whose EXECUTE leaf is run.
const STEPS: [u64; 3] = [1, 2, 16];

const SEED: [u8; 32] = [42; 32];

fn winternitz_key(bytes: usize, index: u32) -> WinternitzPublicKey {
    let digits = message_digits_length(bytes);
    Winternitz::new()
        .generate_public_key(
            &SEED,
            WinternitzType::HASH160,
            digits,
            checksum_length(digits),
            index,
        )
        .unwrap()
}

fn push_signature(args: &mut InputArgs, key: &WinternitzPublicKey, message: &[u8]) {
    let winternitz = Winternitz::new();
    let digits = key.message_size().unwrap();
    assert_eq!(digits, message_digits_length(message.len()));
    let private_key = winternitz
        .generate_private_key(
            &SEED,
            WinternitzType::HASH160,
            digits,
            key.checksum_size().unwrap(),
            key.derivation_index().unwrap(),
        )
        .unwrap();
    args.push_winternitz_signature(winternitz.sign_message(
        digits,
        &to_checksummed_message(message),
        &private_key,
    ));
}

fn dispute_keypair() -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[1; 32]).unwrap())
}

fn dispute_key() -> PublicKey {
    PublicKey::new(dispute_keypair().public_key())
}

/// Runs the whole tapscript leaf, including the aggregated-key Schnorr signature.
fn execute(script: &ProtocolScript, mut args: InputArgs) -> bool {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let prevouts = vec![TxOut {
        value: Amount::from_sat(2_000),
        script_pubkey: ScriptBuf::new(),
    }];
    let leaf_hash = TapLeafHash::from_script(script.get_script(), LeafVersion::TapScript);
    let sighash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&prevouts),
            leaf_hash,
            TapSighashType::All,
        )
        .unwrap();
    let signature =
        Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from(sighash), &dispute_keypair());
    args.push_taproot_signature(bitcoin::taproot::Signature {
        signature,
        sighash_type: TapSighashType::All,
    })
    .unwrap();
    let mut exec = bitcoin_scriptexec::Exec::new(
        bitcoin_scriptexec::ExecCtx::Tapscript,
        bitcoin_scriptexec::Options::default(),
        bitcoin_scriptexec::TxTemplate {
            tx,
            prevouts,
            input_idx: 0,
            taproot_annex_scriptleaf: Some((leaf_hash, None)),
        },
        script.get_script().clone(),
        args.iter().cloned().collect(),
    )
    .unwrap();
    while exec.exec_next().is_ok() {}
    exec.result().unwrap().success
}

/// The trace of `add-test.elf` on `INPUT`.
fn run_program(definition: &ProgramDefinition) -> Vec<TraceRWStep> {
    let mut program = definition.load_program().unwrap();
    let (result, trace) = execute_program(
        &mut program,
        INPUT.to_vec(),
        &definition.input_section_name,
        false,
        &None,
        Some(definition.max_steps),
        true,
        false,
        false,
        false,
        false,
        true,
        None,
        None,
        Default::default(),
        false,
    );
    assert!(matches!(result, EmulatorResult::Halt(0, _)), "{result:?}");
    trace.into_iter().map(|(step, _)| step).collect()
}

/// The EXECUTE leaf of one instruction, its signed variables and one Winternitz key per variable.
struct Leaf {
    script: ProtocolScript,
    vars: Vec<(String, usize)>,
    keys: Vec<WinternitzPublicKey>,
}

/// Builds the EXECUTE leaf of `instruction` as `execute_script` does.
fn execute_leaf(
    definition: &ProgramDefinition,
    mapping: &InstructionMapping,
    instruction: &str,
) -> Leaf {
    let rounds = definition.nary_def().total_rounds();
    let (script, requires_witness) = mapping[instruction].clone();
    let vars: Vec<(String, usize)> = build_trace_vars(rounds)
        .into_iter()
        .filter(|(name, _)| requires_witness || name != "prover_witness")
        .collect();
    let (reverse, strip) = DisputeResolutionProtocol::get_reverse_and_strip_scripts(
        &vars,
        definition,
        NArySearchType::ConflictStep,
    );
    let keys: Vec<_> = vars
        .iter()
        .enumerate()
        .map(|(i, (_, size))| winternitz_key(*size, i as u32 + 1))
        .collect();
    let names_and_keys: Vec<(&str, &WinternitzPublicKey)> = vars
        .iter()
        .zip(&keys)
        .map(|((name, _), key)| (name.as_str(), key))
        .collect();
    let script = scripts::verify_winternitz_signatures_aux(
        &dispute_key(),
        &names_and_keys,
        SignMode::Single,
        true,
        Some(vec![reverse, strip, script]),
    )
    .unwrap();
    Leaf { script, vars, keys }
}

/// The values the prover and the verifier sign for `trace`, by variable name, as
/// `execution.rs` encodes them (integers big-endian). The conflict step is the step before
/// `trace`, and the verifier's selection bits are that step's n-ary decisions.
fn messages(definition: &ProgramDefinition, trace: &TraceRWStep) -> HashMap<String, Vec<u8>> {
    let nary = definition.nary_def();
    let conflict_step = trace.step_number - 1;
    let mut m: HashMap<String, Vec<u8>> = [
        (
            "prover_write_address",
            trace.trace_step.get_write().address.to_be_bytes().to_vec(),
        ),
        (
            "prover_write_value",
            trace.trace_step.get_write().value.to_be_bytes().to_vec(),
        ),
        (
            "prover_write_pc",
            trace
                .trace_step
                .get_pc()
                .get_address()
                .to_be_bytes()
                .to_vec(),
        ),
        (
            "prover_write_micro",
            vec![trace.trace_step.get_pc().get_micro()],
        ),
        (
            "prover_witness",
            trace.witness.unwrap_or(0).to_be_bytes().to_vec(),
        ),
        ("prover_mem_witness", vec![trace.mem_witness.byte()]),
        (
            "prover_read_1_address",
            trace.read_1.address.to_be_bytes().to_vec(),
        ),
        (
            "prover_read_1_value",
            trace.read_1.value.to_be_bytes().to_vec(),
        ),
        (
            "prover_read_1_last_step",
            trace.read_1.last_step.to_be_bytes().to_vec(),
        ),
        (
            "prover_read_2_address",
            trace.read_2.address.to_be_bytes().to_vec(),
        ),
        (
            "prover_read_2_value",
            trace.read_2.value.to_be_bytes().to_vec(),
        ),
        (
            "prover_read_2_last_step",
            trace.read_2.last_step.to_be_bytes().to_vec(),
        ),
        (
            "prover_read_pc_address",
            trace.read_pc.pc.get_address().to_be_bytes().to_vec(),
        ),
        ("prover_read_pc_micro", vec![trace.read_pc.pc.get_micro()]),
        (
            "prover_read_pc_opcode",
            trace.read_pc.opcode.to_be_bytes().to_vec(),
        ),
        (
            "prover_step_number",
            trace.step_number.to_be_bytes().to_vec(),
        ),
        ("prover_step_hash_tk", vec![0x11; 20]),
        ("prover_next_hash_tk", vec![0x22; 20]),
        (
            "prover_conflict_step_tk",
            conflict_step.to_be_bytes().to_vec(),
        ),
        ("prover_continue", vec![1]),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value))
    .collect();
    for round in 1..nary.total_rounds() + 1 {
        let bits = nary.step_bits_for_round(round, conflict_step) as u8;
        m.insert(format!("verifier_selection_bits_{round}"), vec![bits]);
    }
    m
}

fn sign_and_run(leaf: &Leaf, messages: &HashMap<String, Vec<u8>>) -> bool {
    let mut args = InputArgs::new_taproot_script_args(0);
    for ((name, _), key) in leaf.vars.iter().zip(&leaf.keys).rev() {
        push_signature(&mut args, key, &messages[name]);
    }
    execute(&leaf.script, args)
}

/// Runs the EXECUTE leaf of each step in `STEPS`, with `var` set to each of `values`, and
/// returns `(step, instruction, value, accepted)`.
fn run_with(var: &str, values: &[u8]) -> Vec<(u64, String, u8, bool)> {
    let definition = ProgramDefinition::from_config(PROGRAM).unwrap();
    let trace = run_program(&definition);
    let mapping = create_verification_script_mapping(REGISTERS_BASE_ADDRESS);
    let mut results = vec![];
    for step in STEPS {
        let t = trace.iter().find(|t| t.step_number == step).unwrap();
        let instruction = get_key_from_opcode(t.read_pc.opcode, t.read_pc.pc.get_micro()).unwrap();
        let leaf = execute_leaf(&definition, &mapping, &instruction);
        let honest = messages(&definition, t);
        assert_eq!(honest[var], vec![0], "step {step}: {var} is not 0");
        for &value in values {
            let mut m = honest.clone();
            m.insert(var.to_string(), vec![value]);
            let accepted = sign_and_run(&leaf, &m);
            println!("step {step} ({instruction}): {var} 0x{value:02x} -> accepted = {accepted}");
            results.push((step, instruction.clone(), value, accepted));
        }
    }
    results
}

/// Control: the honest step is accepted, a wrong low nibble of the micro is rejected.
#[test]
fn scr004_control_low_nibble_is_checked() {
    for (step, instruction, value, accepted) in run_with("prover_write_micro", &[0x00, 0x01]) {
        assert_eq!(
            accepted,
            value == 0,
            "step {step} ({instruction}): micro 0x{value:02x}"
        );
    }
}

/// The high nibble of the write micro is hashed, so it must be zero.
#[test]
fn scr004_execute_leaf_rejects_non_zero_high_nibble() {
    for (step, instruction, value, accepted) in run_with("prover_write_micro", &[0x10, 0xf0]) {
        assert!(
            !accepted,
            "step {step} ({instruction}): write micro 0x{value:02x} accepted"
        );
    }
}

/// Same for the read pc micro (defence in depth: the `program_counter` challenge already
/// compares the full byte with the previous write).
#[test]
fn scr004_execute_leaf_rejects_non_zero_read_pc_micro_high_nibble() {
    for (step, instruction, value, accepted) in
        run_with("prover_read_pc_micro", &[0x00, 0x10, 0xf0])
    {
        assert_eq!(
            accepted,
            value == 0,
            "step {step} ({instruction}): read pc micro 0x{value:02x}"
        );
    }
}
