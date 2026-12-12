//! SCR-006: a read challenge must not apply to a read the instruction doesn't use.
//!
//! An unused read is committed as `(address 0, value 0, last_step LAST_STEP_INIT)` and a step
//! without a write as `write address 0`. Without the prover's memory witness the `read_value`
//! leaf can't tell them apart from a real read that a later write overwrote: a malicious verifier
//! picks an unused read of the conflict step and any earlier step that doesn't write, and wins
//! against an honest prover.
//!
//! The tests run `verifiers/add-test.elf`, pick such a pair of honest steps, build the leaves with
//! `challenge_scripts` (as the setup does) and run the `read_value` leaf with real Schnorr and
//! Winternitz signatures:
//! * with the prover's honest memory witness the verifier must lose;
//! * the same data with a witness that marks the read as used wins (control), so the leaf
//!   rejects the attack because of the witness.

use std::collections::HashMap;

use bitcoin::{
    absolute::LockTime,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, PublicKey, ScriptBuf, Transaction, TxIn, TxOut,
};
use bitvmx_client::{
    program::{
        participant::{ParticipantKeys, ParticipantRole, PublicKeyType},
        protocols::dispute::challenge::{challenge_scripts, CHALLENGES, READ_CHALLENGES},
    },
    test_utils::TestProgramContextEnv,
};
use bitvmx_cpu_definitions::{
    constants::LAST_STEP_INIT,
    memory::{MemoryAccessType, MemoryWitness},
    trace::TraceRWStep,
};
use emulator::{
    decision::nary_search::NArySearchType, executor::fetcher::execute_program,
    loader::program_definition::ProgramDefinition, ExecutionResult as EmulatorResult,
};
use key_manager::winternitz::{
    checksum_length, message_digits_length, to_checksummed_message, Winternitz,
    WinternitzPublicKey, WinternitzType,
};
use protocol_builder::{
    scripts::{ProtocolScript, SignMode},
    types::input::InputArgs,
};
use uuid::Uuid;

const PROGRAM: &str = "./verifiers/add-test.yaml";
/// `a = 0xff`, `b = 1`, `c = 0x100`, each word as its 4 little-endian bytes.
const INPUT: [u8; 12] = [
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
];

const SEED: [u8; 32] = [6; 32];

fn dispute_keypair() -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[1; 32]).unwrap())
}

fn dispute_key() -> PublicKey {
    PublicKey::new(dispute_keypair().public_key())
}

/// One Winternitz key per variable `challenge_scripts` asks for, with its derivation index.
struct Keys {
    keys: HashMap<String, WinternitzPublicKey>,
}

impl Keys {
    fn new(definition: &ProgramDefinition) -> Self {
        let mut sizes: HashMap<String, usize> = HashMap::new();
        for (_, vars) in CHALLENGES.iter().chain(READ_CHALLENGES.iter()) {
            for (name, size) in vars.iter() {
                sizes.insert(name.to_string(), *size);
            }
        }
        sizes.insert("prover_continue".to_string(), 1);
        sizes.insert("prover_continue2".to_string(), 1);
        let input_words = definition
            .inputs
            .iter()
            .map(|input| input.size / 4)
            .sum::<u64>();
        for j in 0..input_words {
            sizes.insert(format!("prover_program_input_{j}"), 4);
        }
        let nary = definition.nary_def();
        for round in 1..=nary.total_rounds() {
            for h in 1..=nary.hashes_for_round(round) {
                sizes.insert(format!("prover_hash_{round}_{h}"), 20);
                sizes.insert(format!("prover_hash2_{round}_{h}"), 20);
            }
        }
        let mut names: Vec<_> = sizes.into_iter().collect();
        names.sort();
        let keys = names
            .into_iter()
            .enumerate()
            .map(|(index, (name, size))| {
                let digits = message_digits_length(size);
                let key = Winternitz::new()
                    .generate_public_key(
                        &SEED,
                        WinternitzType::HASH160,
                        digits,
                        checksum_length(digits),
                        index as u32,
                    )
                    .unwrap();
                (name, key)
            })
            .collect();
        Self { keys }
    }

    fn participants(&self) -> Vec<ParticipantKeys> {
        let keys: Vec<(String, PublicKeyType)> = self
            .keys
            .iter()
            .map(|(name, key)| (name.clone(), key.clone().into()))
            .collect();
        (0..2)
            .map(|_| ParticipantKeys::new(keys.clone(), vec![]).unwrap())
            .collect()
    }

    fn sign(&self, args: &mut InputArgs, name: &str, message: &[u8]) {
        let key = &self.keys[name];
        let winternitz = Winternitz::new();
        let digits = key.message_size().unwrap();
        assert_eq!(digits, message_digits_length(message.len()), "{name}");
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

/// The honest trace of `add-test.elf`: each step with the step hash after it.
fn honest_trace() -> Vec<(TraceRWStep, [u8; 20])> {
    let definition = ProgramDefinition::from_config(PROGRAM).unwrap();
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
        false, // hash every step
        None,
        None,
        Default::default(),
        false,
    );
    assert!(matches!(result, EmulatorResult::Halt(0, _)), "{result:?}");
    trace
        .into_iter()
        .map(|(step, hash)| (step, hex::decode(hash).unwrap().try_into().unwrap()))
        .collect()
}

/// The `read_value` leaf as the setup builds it.
fn read_value_leaf(keys: &Keys) -> ProtocolScript {
    let definition = ProgramDefinition::from_config(PROGRAM).unwrap();
    let env = TestProgramContextEnv::new("scr006-read-value").unwrap();
    let id = Uuid::new_v4();
    let leaves = challenge_scripts(
        &id,
        ParticipantRole::Prover,
        &definition,
        &env.context,
        &dispute_key(),
        SignMode::Single,
        &keys.participants(),
        NArySearchType::ReadValueChallenge,
    )
    .unwrap();
    let start = env
        .context
        .globals
        .get_var(&id, "challenge_leaf_start_read_value")
        .unwrap()
        .unwrap()
        .number()
        .unwrap() as usize;
    leaves[start].clone()
}

/// The verifier's `read_value` challenge on the conflict step `conflict` with `read_selector`,
/// against the write of step `write` (the prover's hashes h_{write-1}, h_write).
fn run_read_value(
    leaf: &ProtocolScript,
    keys: &Keys,
    trace: &[(TraceRWStep, [u8; 20])],
    conflict: usize,
    write: usize,
    read_selector: u8,
    witness: &MemoryWitness,
) -> bool {
    let (conflict_step, _) = &trace[conflict];
    let (write_step, next_hash) = &trace[write];
    let (_, step_hash) = &trace[write - 1];
    let step = &write_step.trace_step;
    let read_1 = &conflict_step.read_1;
    let read_2 = &conflict_step.read_2;

    let mut messages: HashMap<&str, Vec<u8>> = HashMap::new();
    messages.insert(
        "prover_read_1_address",
        read_1.address.to_be_bytes().to_vec(),
    );
    messages.insert("prover_read_1_value", read_1.value.to_be_bytes().to_vec());
    messages.insert(
        "prover_read_1_last_step",
        read_1.last_step.to_be_bytes().to_vec(),
    );
    messages.insert(
        "prover_read_2_address",
        read_2.address.to_be_bytes().to_vec(),
    );
    messages.insert("prover_read_2_value", read_2.value.to_be_bytes().to_vec());
    messages.insert(
        "prover_read_2_last_step",
        read_2.last_step.to_be_bytes().to_vec(),
    );
    messages.insert("verifier_read_selector", vec![read_selector]);
    messages.insert("prover_step_hash_tk2", step_hash.to_vec());
    messages.insert(
        "verifier_write_addr",
        step.write_1.address.to_be_bytes().to_vec(),
    );
    messages.insert(
        "verifier_write_value",
        step.write_1.value.to_be_bytes().to_vec(),
    );
    messages.insert(
        "verifier_write_pc",
        step.write_pc.get_address().to_be_bytes().to_vec(),
    );
    messages.insert("verifier_write_micro", vec![step.write_pc.get_micro()]);
    messages.insert("prover_next_hash_tk2", next_hash.to_vec());
    // the second n-ary search points at the step before the write
    messages.insert(
        "prover_write_step_tk2",
        (write_step.step_number - 1).to_be_bytes().to_vec(),
    );
    messages.insert(
        "prover_conflict_step_tk",
        conflict_step.step_number.to_be_bytes().to_vec(),
    );
    messages.insert("prover_mem_witness", vec![witness.byte()]);
    messages.insert("prover_continue2", vec![1]);

    let names: Vec<String> = leaf
        .get_keys()
        .iter()
        .map(|key| key.name().to_string())
        .collect();
    assert_eq!(names.len(), messages.len(), "leaf signs {names:?}");
    let mut args = InputArgs::new_taproot_script_args(0);
    for name in names.iter().rev() {
        keys.sign(&mut args, name, &messages[name.as_str()]);
    }
    execute(leaf, args)
}

/// An honest conflict step with an unused read_2 and an earlier honest step that doesn't write.
fn attack_steps(trace: &[(TraceRWStep, [u8; 20])]) -> (usize, usize) {
    let write = (1..trace.len())
        .find(|&i| trace[i].0.mem_witness.write() == MemoryAccessType::Unused)
        .expect("add-test has a step without a write");
    let conflict = (write + 1..trace.len())
        .find(|&i| trace[i].0.mem_witness.read_2() == MemoryAccessType::Unused)
        .expect("add-test has a later step with an unused read_2");
    let (t, _) = &trace[conflict];
    assert_eq!(
        (t.read_2.address, t.read_2.value, t.read_2.last_step),
        (0, 0, LAST_STEP_INIT)
    );
    assert_eq!(trace[write].0.trace_step.write_1.address, 0);
    (conflict, write)
}

#[test]
fn scr006_read_value_leaf_rejects_unused_read() {
    let definition = ProgramDefinition::from_config(PROGRAM).unwrap();
    let keys = Keys::new(&definition);
    let leaf = read_value_leaf(&keys);
    let trace = honest_trace();
    let (conflict, write) = attack_steps(&trace);
    let witness = &trace[conflict].0.mem_witness;

    let verifier_wins = run_read_value(&leaf, &keys, &trace, conflict, write, 2, witness);
    println!(
        "read_value on the unused read_2 of step {} against step {}: verifier_wins = {verifier_wins}",
        trace[conflict].0.step_number, trace[write].0.step_number
    );
    assert!(!verifier_wins);
}

#[test]
fn scr006_read_value_leaf_witness_is_what_rejects() {
    let definition = ProgramDefinition::from_config(PROGRAM).unwrap();
    let keys = Keys::new(&definition);
    let leaf = read_value_leaf(&keys);
    let trace = honest_trace();
    let (conflict, write) = attack_steps(&trace);
    let honest = &trace[conflict].0.mem_witness;
    // the same data, with read_2 marked as a register read
    let forged = MemoryWitness::new(honest.read_1(), MemoryAccessType::Register, honest.write());

    assert!(run_read_value(
        &leaf, &keys, &trace, conflict, write, 2, &forged
    ));
}
