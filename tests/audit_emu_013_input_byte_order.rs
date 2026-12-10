//! EMU-013: the `input` challenge leaves must compare the committed input word in the byte order
//! the program reads it.
//!
//! The program `verifiers/add-test.elf` reads three little-endian words `a`, `b`, `c` from
//! `.input` and halts with 0 when `a + b == c`. The input `ff000000 01000000 00010000`
//! (`0xff + 1 == 0x100`) is only accepted when the words are read little-endian, and none of its
//! words is a palindrome, so a leaf that compares the raw input bytes with the read value would
//! let the verifier win against the honest prover.
//!
//! The tests run the emulator on that input, take every initial read of an input word from the
//! real trace, and run the real leaves (`input_word_leaf`, `const_input_word_leaf`) with real
//! Schnorr and Winternitz signatures:
//! * with the honest read values the leaf fails (the verifier can't win);
//! * with a byte-swapped or a 1-bit lie in the read value the leaf succeeds (the verifier wins).

use bitcoin::{
    absolute::LockTime,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, PublicKey, ScriptBuf, Transaction, TxIn, TxOut,
};
use bitcoin_scriptexec::{Exec, ExecCtx, ExecutionResult, Options, TxTemplate};
use bitvmx_client::program::protocols::dispute::challenge::{
    const_input_word_leaf, input_word_leaf, INPUT_CHALLENGE,
};
use bitvmx_cpu_definitions::{constants::LAST_STEP_INIT, memory::MemoryWitness, trace::TraceRead};
use emulator::{
    executor::fetcher::execute_program, loader::program_definition::ProgramDefinition,
    ExecutionResult as EmulatorResult,
};
use key_manager::winternitz::{
    checksum_length, message_digits_length, to_checksummed_message, Winternitz,
    WinternitzPublicKey, WinternitzType,
};
use protocol_builder::{
    scripts::{ProtocolScript, SignMode},
    types::input::InputArgs,
};

const PROGRAM: &str = "./verifiers/add-test.yaml";
/// `a = 0xff`, `b = 1`, `c = 0x100`, each word as its 4 little-endian bytes.
const INPUT: [u8; 12] = [
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
];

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
fn execute(script: &ProtocolScript, mut args: InputArgs) -> ExecutionResult {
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
    let mut exec = Exec::new(
        ExecCtx::Tapscript,
        Options::default(),
        TxTemplate {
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
    exec.result().unwrap().clone()
}

/// An initial (`LAST_STEP_INIT`) read of an input word, as the honest prover commits it.
struct InputRead {
    step: u64,
    word: usize,
    address: u32,
    read_1: TraceRead,
    read_2: TraceRead,
    mem_witness: MemoryWitness,
}

/// Runs `add-test.elf` on `input` and returns the program exit code and the initial reads of
/// input words found in the trace.
fn run_program(input: &[u8]) -> (u32, u32, Vec<InputRead>) {
    let definition = ProgramDefinition::from_config(PROGRAM).unwrap();
    let mut program = definition.load_program().unwrap();
    let input_start = program
        .find_section_by_name(&definition.input_section_name)
        .unwrap()
        .start;
    let (result, trace) = execute_program(
        &mut program,
        input.to_vec(),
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
    let exit_code = match result {
        EmulatorResult::Halt(code, _) => code,
        other => panic!("add-test didn't halt: {other:?}"),
    };
    let is_input = |read: &TraceRead| {
        read.last_step == LAST_STEP_INIT
            && read.address >= input_start
            && read.address < input_start + input.len() as u32
    };
    let reads = trace
        .iter()
        .flat_map(|(step, _)| {
            [&step.read_1, &step.read_2]
                .into_iter()
                .filter(|read| is_input(read))
                .map(|read| InputRead {
                    step: step.step_number,
                    word: ((read.address - input_start) / 4) as usize,
                    address: read.address,
                    read_1: step.read_1.clone(),
                    read_2: step.read_2.clone(),
                    mem_witness: step.mem_witness.clone(),
                })
                .collect::<Vec<_>>()
        })
        .collect();
    (exit_code, input_start, reads)
}

/// The values the leaf's signatures commit to, in `INPUT_CHALLENGE` order (+ `prover_continue`).
fn read_messages(read_1: &TraceRead, read_2: &TraceRead, witness: &MemoryWitness) -> Vec<Vec<u8>> {
    vec![
        read_1.address.to_be_bytes().to_vec(),
        read_1.value.to_be_bytes().to_vec(),
        read_1.last_step.to_be_bytes().to_vec(),
        read_2.address.to_be_bytes().to_vec(),
        read_2.value.to_be_bytes().to_vec(),
        read_2.last_step.to_be_bytes().to_vec(),
        vec![witness.byte()],
        vec![1], // prover_continue
    ]
}

/// One Winternitz key per signed variable of the leaf.
fn leaf_keys(with_input_word: bool) -> Vec<(String, WinternitzPublicKey)> {
    let skip = if with_input_word { 0 } else { 1 };
    INPUT_CHALLENGE
        .iter()
        .skip(skip)
        .chain([("prover_continue", 1)].iter())
        .enumerate()
        .map(|(i, (name, size))| (name.to_string(), winternitz_key(*size, i as u32 + 1)))
        .collect()
}

fn sign_and_run(
    leaf: &ProtocolScript,
    keys: &[(String, WinternitzPublicKey)],
    messages: &[Vec<u8>],
) -> bool {
    assert_eq!(keys.len(), messages.len());
    let mut args = InputArgs::new_taproot_script_args(0);
    for ((_, key), message) in keys.iter().zip(messages).rev() {
        push_signature(&mut args, key, message);
    }
    execute(leaf, args).success
}

/// The honest reads, and the same step with the input read lied about.
fn cases(read: &InputRead) -> Vec<(&'static str, TraceRead, TraceRead)> {
    let lie = |f: fn(u32) -> u32| {
        let (mut read_1, mut read_2) = (read.read_1.clone(), read.read_2.clone());
        for slot in [&mut read_1, &mut read_2] {
            if slot.address == read.address && slot.last_step == LAST_STEP_INIT {
                slot.value = f(slot.value);
            }
        }
        (read_1, read_2)
    };
    let (swap_1, swap_2) = lie(u32::swap_bytes);
    let (bit_1, bit_2) = lie(|v| v ^ 1);
    vec![
        ("honest", read.read_1.clone(), read.read_2.clone()),
        ("byte-swapped lie", swap_1, swap_2),
        ("1-bit lie", bit_1, bit_2),
    ]
}

#[test]
fn emu013_add_test_reads_input_words_little_endian() {
    let (exit_code, _, reads) = run_program(&INPUT);
    assert_eq!(exit_code, 0, "0xff + 1 == 0x100 must be accepted");

    let mut swapped = INPUT;
    for word in swapped.chunks_mut(4) {
        word.reverse();
    }
    let (exit_code, _, _) = run_program(&swapped);
    assert_ne!(
        exit_code, 0,
        "the big-endian reading of the input must be rejected"
    );

    // every input word is read, each as its little-endian value
    for word in 0..INPUT.len() / 4 {
        let read = reads
            .iter()
            .find(|read| read.word == word)
            .unwrap_or_else(|| panic!("input word {word} isn't read"));
        let slot = [&read.read_1, &read.read_2]
            .into_iter()
            .find(|slot| slot.address == read.address)
            .unwrap();
        let bytes: [u8; 4] = INPUT[word * 4..word * 4 + 4].try_into().unwrap();
        assert_eq!(slot.value, u32::from_le_bytes(bytes));
        assert_ne!(
            bytes,
            [bytes[3], bytes[2], bytes[1], bytes[0]],
            "word {word} is a palindrome"
        );
    }
}

#[test]
fn emu013_input_leaves_match_emulator_byte_order() {
    let (_, _, reads) = run_program(&INPUT);
    assert!(!reads.is_empty());
    let keys = leaf_keys(true);
    let names_and_keys: Vec<_> = keys
        .iter()
        .map(|(name, key)| (name.as_str(), key))
        .collect();

    for read in &reads {
        let leaf = input_word_leaf(
            &dispute_key(),
            &names_and_keys,
            SignMode::Single,
            read.address,
        )
        .unwrap();
        let word = INPUT[read.word * 4..read.word * 4 + 4].to_vec();
        for (case, read_1, read_2) in cases(read) {
            let mut messages = vec![word.clone()];
            messages.extend(read_messages(&read_1, &read_2, &read.mem_witness));
            let verifier_wins = sign_and_run(&leaf, &keys, &messages);
            println!(
                "input leaf, step {} word {} {:02x?}: {case} -> verifier_wins = {verifier_wins}",
                read.step, read.word, word
            );
            assert_eq!(verifier_wins, case != "honest", "step {} {case}", read.step);
        }
    }
}

#[test]
fn emu013_const_input_leaves_match_emulator_byte_order() {
    let (_, _, reads) = run_program(&INPUT);
    assert!(!reads.is_empty());
    let keys = leaf_keys(false);
    let names_and_keys: Vec<_> = keys
        .iter()
        .map(|(name, key)| (name.as_str(), key))
        .collect();

    for read in &reads {
        let word = &INPUT[read.word * 4..read.word * 4 + 4];
        let leaf = const_input_word_leaf(
            &dispute_key(),
            &names_and_keys,
            SignMode::Single,
            read.address,
            word,
        )
        .unwrap();
        for (case, read_1, read_2) in cases(read) {
            let verifier_wins = sign_and_run(
                &leaf,
                &keys,
                &read_messages(&read_1, &read_2, &read.mem_witness),
            );
            println!(
                "const leaf, step {} word {} {:02x?}: {case} -> verifier_wins = {verifier_wins}",
                read.step, read.word, word
            );
            assert_eq!(verifier_wins, case != "honest", "step {} {case}", read.step);
        }
    }
}
