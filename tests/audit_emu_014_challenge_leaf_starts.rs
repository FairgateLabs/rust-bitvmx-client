//! EMU-014: every `challenge_leaf_start_<name>` must point at the first leaf `challenge_scripts`
//! actually pushed for that challenge.
//!
//! The removed `rom` leaves counted `floor(words / 4) + 1` leaves but pushed `ceil(words / 4)`,
//! so with a `.rodata` section of a multiple of 4 words every later challenge (`initialized`,
//! `uninitialized`, `future_read`, `read_value_nary_search`, `equivocation_resign`) pointed one
//! leaf too far.
//!
//! No program in the repo has such a `.rodata` (`add-test.elf` has 5 words), so the tests also
//! build a copy of `add-test.elf` whose `.rodata` section header is grown to 8 words. The tests
//! only build the leaves (setup), the program never runs.
//!
//! For each program, both n-ary search types:
//! * the leaf starts are consecutive and cover every leaf, with each challenge's leaf count
//!   derived from the program (code chunks, input words, initialized chunks, n-ary hashes);
//! * every leaf in a challenge's range signs exactly that challenge's variables.

use std::collections::{BTreeSet, HashMap};

use bitcoin::{
    secp256k1::{Secp256k1, SecretKey},
    PublicKey,
};
use bitvmx_client::{
    program::{
        participant::{ParticipantKeys, ParticipantRole, PublicKeyType},
        protocols::dispute::challenge::{challenge_scripts, CHALLENGES, READ_CHALLENGES},
    },
    test_utils::TestProgramContextEnv,
};
use bitvmx_cpu_definitions::constants::CHUNK_SIZE;
use emulator::{
    decision::nary_search::NArySearchType, loader::program_definition::ProgramDefinition,
};
use key_manager::winternitz::{checksum_length, message_digits_length, Winternitz, WinternitzType};
use protocol_builder::scripts::{ProtocolScript, SignMode};
use uuid::Uuid;

const ADD_TEST: &str = "./verifiers/add-test.yaml";

/// A copy of `add-test` whose `.rodata` has `words` words, in a fresh directory under the cargo
/// test tmpdir. Returns the program definition path.
fn add_test_with_rodata_words(words: u32) -> String {
    let dir = format!(
        "{}/emu014-rodata-{words}",
        env!("CARGO_TARGET_TMPDIR").replace('\\', "/")
    );
    std::fs::create_dir_all(&dir).unwrap();

    let mut elf = std::fs::read("./verifiers/add-test.elf").unwrap();
    let u16_at = |elf: &[u8], at: usize| u16::from_le_bytes(elf[at..at + 2].try_into().unwrap());
    let u32_at = |elf: &[u8], at: usize| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap());
    assert_eq!(
        &elf[..6],
        b"\x7fELF\x01\x01",
        "expected a 32-bit little-endian ELF"
    );
    let shoff = u32_at(&elf, 0x20) as usize;
    let shentsize = u16_at(&elf, 0x2e) as usize;
    let shnum = u16_at(&elf, 0x30) as usize;
    let shstrndx = u16_at(&elf, 0x32) as usize;
    let strtab = u32_at(&elf, shoff + shstrndx * shentsize + 16) as usize;
    let rodata = (0..shnum)
        .map(|i| shoff + i * shentsize)
        .find(|header| {
            let name = strtab + u32_at(&elf, *header) as usize;
            elf[name..].starts_with(b".rodata\0")
        })
        .expect("add-test.elf has a .rodata section");
    let offset = u32_at(&elf, rodata + 16) as usize;
    let size = words * 4;
    assert!(offset + size as usize <= elf.len());
    elf[rodata + 20..rodata + 24].copy_from_slice(&size.to_le_bytes());
    std::fs::write(format!("{dir}/add-test-rodata.elf"), elf).unwrap();

    let yaml = std::fs::read_to_string(ADD_TEST)
        .unwrap()
        .replace("elf: add-test.elf", "elf: add-test-rodata.elf");
    assert!(yaml.contains("add-test-rodata.elf"));
    let path = format!("{dir}/add-test-rodata.yaml");
    std::fs::write(&path, yaml).unwrap();
    path
}

/// Every Winternitz key `challenge_scripts` asks for, for both participants.
fn participant_keys(definition: &ProgramDefinition) -> Vec<ParticipantKeys> {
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

    let keys: Vec<(String, PublicKeyType)> = sizes
        .into_iter()
        .enumerate()
        .map(|(index, (name, size))| {
            let digits = message_digits_length(size);
            let key = Winternitz::new()
                .generate_public_key(
                    &[7; 32],
                    WinternitzType::HASH160,
                    digits,
                    checksum_length(digits),
                    index as u32,
                )
                .unwrap();
            (name, key.into())
        })
        .collect();
    (0..2)
        .map(|_| ParticipantKeys::new(keys.clone(), vec![]).unwrap())
        .collect()
}

/// The names a leaf signs, with the per-leaf indices removed.
fn leaf_vars(leaf: &ProtocolScript) -> BTreeSet<String> {
    leaf.get_keys()
        .iter()
        .map(|key| {
            let name = key.name();
            if name.starts_with("prover_program_input_") {
                "prover_program_input".to_string()
            } else if name.starts_with("prover_hash_") || name.starts_with("prover_hash2_") {
                "prover_hash".to_string()
            } else {
                name.replace("prover_next_hash_tk", "prover_step_hash_tk")
            }
        })
        .collect()
}

/// The names every leaf of `challenge` signs, normalized like `leaf_vars`.
fn challenge_vars(challenge: &str, vars: &[(&str, usize)], continue_var: &str) -> BTreeSet<String> {
    let mut names: Vec<String> = vars.iter().map(|(name, _)| name.to_string()).collect();
    if challenge.starts_with("equivocation_resign") {
        names[0] = "prover_hash".to_string();
    }
    names.push(continue_var.to_string());
    names
        .into_iter()
        .map(|name| name.replace("prover_next_hash_tk", "prover_step_hash_tk"))
        .collect()
}

/// The number of leaves each challenge has, from the program and its n-ary search.
fn expected_leaves(definition: &ProgramDefinition, challenge: &str) -> usize {
    let program = definition.load_program().unwrap();
    let nary = definition.nary_def();
    let hashes: usize = (1..=nary.total_rounds())
        .map(|round| nary.hashes_for_round(round) as usize)
        .sum();
    match challenge {
        "input" => definition
            .inputs
            .iter()
            .map(|input| input.size as usize / 4)
            .sum(),
        "opcode" => program.get_code_chunks(CHUNK_SIZE).len(),
        "initialized" => program.get_initialized_chunks(CHUNK_SIZE).len(),
        // only before the fix: one leaf per 4 `.rodata` words
        "rom" => program
            .find_section_by_name(".rodata")
            .map_or(0, |rodata| rodata.data.len().div_ceil(4)),
        "equivocation_resign" | "equivocation_resign2" => 2 * hashes,
        _ => 1,
    }
}

fn check_leaf_starts(program_path: &str, prefix: &str) {
    let definition = ProgramDefinition::from_config(program_path).unwrap();
    let env = TestProgramContextEnv::new(prefix).unwrap();
    let keys = participant_keys(&definition);
    let aggregated = PublicKey::new(
        SecretKey::from_slice(&[1; 32])
            .unwrap()
            .public_key(&Secp256k1::new()),
    );

    for (search, challenges, continue_var) in [
        (
            NArySearchType::ConflictStep,
            &CHALLENGES[..],
            "prover_continue",
        ),
        (
            NArySearchType::ReadValueChallenge,
            &READ_CHALLENGES[..],
            "prover_continue2",
        ),
    ] {
        let id = Uuid::new_v4();
        let leaves = challenge_scripts(
            &id,
            ParticipantRole::Prover,
            &definition,
            &env.context,
            &aggregated,
            SignMode::Single,
            &keys,
            search.clone(),
        )
        .unwrap();

        let mut next = 0;
        for (challenge, vars) in challenges.iter() {
            let start = env
                .context
                .globals
                .get_var(&id, &format!("challenge_leaf_start_{challenge}"))
                .unwrap()
                .unwrap_or_else(|| panic!("no leaf start for {challenge}"))
                .number()
                .unwrap() as usize;
            let count = expected_leaves(&definition, challenge);
            println!("{program_path} {search:?}: {challenge} starts at {start}, {count} leaves");
            assert_eq!(start, next, "{challenge}: leaf start");

            let expected = challenge_vars(challenge, vars, continue_var);
            for index in start..start + count {
                assert_eq!(
                    leaf_vars(&leaves[index]),
                    expected,
                    "{challenge}: leaf {index} signs another challenge's variables"
                );
            }
            next = start + count;
        }
        assert_eq!(
            next,
            leaves.len(),
            "{search:?}: leaves not covered by a challenge"
        );
    }
}

#[test]
fn emu014_leaf_starts_match_leaves_add_test() {
    // 5 `.rodata` words: the old counter happened to be right here
    check_leaf_starts(ADD_TEST, "emu014-add-test");
}

#[test]
fn emu014_leaf_starts_match_leaves_rodata_multiple_of_4_words() {
    // 8 `.rodata` words: the old counter added 3 leaves for 2 pushed rom leaves
    let program = add_test_with_rodata_words(8);
    let definition = ProgramDefinition::from_config(&program).unwrap();
    let rodata = definition.load_program().unwrap();
    let rodata = rodata.find_section_by_name(".rodata").unwrap();
    assert_eq!(rodata.data.len(), 8);
    check_leaf_starts(&program, "emu014-rodata-8");
}

#[test]
fn emu014_no_rom_challenge() {
    // `.rodata` reads are challenged with the "initialized" chunk leaves
    assert!(CHALLENGES.iter().all(|(name, _)| *name != "rom"));
}
