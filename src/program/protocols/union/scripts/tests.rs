use super::*;
use bitcoin::{
    absolute::LockTime,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, Sequence, Transaction, TxIn, TxOut,
};
use bitcoin_scriptexec::{Exec, ExecCtx, ExecutionResult, Options, TxTemplate};
use key_manager::winternitz::{
    checksum_length, message_digits_length, to_checksummed_message, Winternitz, WinternitzType,
};
use protocol_builder::{scripts::build_taproot_spend_info, types::input::InputArgs};

struct CosignKeys {
    op_slot: WinternitzPublicKey,
    op_pegout: WinternitzPublicKey,
    wt_slot: WinternitzPublicKey,
    wt_pegout: Vec<WinternitzPublicKey>,
    op_cosign_slot: WinternitzPublicKey,
    op_cosign_pegout: Vec<WinternitzPublicKey>,
}

impl CosignKeys {
    fn new() -> Self {
        let mut index = 0;
        let mut key = |bytes| {
            index += 1;
            winternitz_key(bytes, index)
        };
        Self {
            op_slot: key(2),
            op_pegout: key(32),
            wt_slot: key(4),
            wt_pegout: (0..PEGOUT_ID_KEY_WORDS).map(|_| key(4)).collect(),
            op_cosign_slot: key(4),
            op_cosign_pegout: (0..PEGOUT_ID_KEY_WORDS).map(|_| key(4)).collect(),
        }
    }
}

fn winternitz_key(bytes: usize, index: u32) -> WinternitzPublicKey {
    let digits = message_digits_length(bytes);
    Winternitz::new()
        .generate_public_key(
            &[42; 32],
            WinternitzType::HASH160,
            digits,
            checksum_length(digits),
            index,
        )
        .unwrap()
}

fn dispute_key() -> PublicKey {
    PublicKey::new(dispute_keypair().public_key())
}

fn dispute_keypair() -> Keypair {
    keypair(1)
}

fn push_signature(args: &mut InputArgs, key: &WinternitzPublicKey, message: &[u8]) {
    // Low-level test keys let us construct conflicting, individually valid
    // signatures to test the scripts. Production KeyManager forbids this reuse.
    let winternitz = Winternitz::new();
    let digits = key.message_size().unwrap();
    assert_eq!(digits, message_digits_length(message.len()));
    let private_key = winternitz
        .generate_private_key(
            &[42; 32],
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

fn keypair(secret: u8) -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[secret; 32]).unwrap(),
    )
}

// Execute the complete tapscript, including a real Schnorr signature and the
// optional leaf assertion used by WT_START_ENABLER_TX.
fn execute(script: &ProtocolScript, args: InputArgs, leaf: Option<u32>) -> ExecutionResult {
    execute_signed(script, args, &[dispute_keypair()], leaf)
}

// Same as `execute`, pushing one real Schnorr signature per signer, in order,
// so the last signer ends on top of the stack.
fn execute_signed(
    script: &ProtocolScript,
    args: InputArgs,
    signers: &[Keypair],
    leaf: Option<u32>,
) -> ExecutionResult {
    execute_signed_with_sequence(script, args, signers, leaf, Sequence::MAX)
}

// Same as `execute_signed`, with the input sequence that OP_CSV checks.
fn execute_signed_with_sequence(
    script: &ProtocolScript,
    mut args: InputArgs,
    signers: &[Keypair],
    leaf: Option<u32>,
    sequence: Sequence,
) -> ExecutionResult {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            sequence,
            ..TxIn::default()
        }],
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
    for signer in signers {
        let signature = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from(sighash), signer);
        args.push_taproot_signature(bitcoin::taproot::Signature {
            signature,
            sighash_type: TapSighashType::All,
        })
        .unwrap();
    }
    if let Some(leaf) = leaf {
        args.push_slice(&bitcoin_scriptexec::scriptint_vec(leaf as i64));
    }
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

#[test]
fn wt_init_challenge_binds_the_cosigned_pegout_to_the_operator_slot_key() {
    let keys = CosignKeys::new();
    let other_slot_key = winternitz_key(32, 100);
    let slot = 0x1234u16;
    let mut script = init_challenge_script(
        &dispute_key(),
        SignMode::Single,
        slot as u32,
        0,
        &keys.op_slot,
        &keys.op_pegout,
        &keys.wt_slot,
        &keys.wt_pegout.iter().collect(),
    )
    .unwrap();
    script.set_assert_leaf_id(slot as u32);

    let run = |op_key: &WinternitzPublicKey, op_pegout: &[u8], wt_pegout: &[u8]| {
        let mut args = InputArgs::new_taproot_script_args(slot as usize);
        for word in (0..PEGOUT_ID_KEY_WORDS).rev() {
            push_signature(
                &mut args,
                &keys.wt_pegout[word],
                &wt_pegout[word * 4..word * 4 + 4],
            );
        }
        push_signature(&mut args, op_key, op_pegout);
        push_signature(&mut args, &keys.op_slot, &slot.to_be_bytes());
        push_signature(&mut args, &keys.wt_slot, &(slot as u32).to_be_bytes());
        execute(&script, args, Some(slot as u32))
    };

    // No pegout value is fixed in the script; either value works when both
    // signatures agree. Distinct bytes catch reversed words and byte order.
    for pegout in [(0..32).collect::<Vec<u8>>(), (224..=255).rev().collect()] {
        let result = run(&keys.op_pegout, &pegout, &pegout);
        assert!(result.success, "{result:?}");
        assert!(!run(&other_slot_key, &pegout, &pegout).success);
        for word in 0..PEGOUT_ID_KEY_WORDS {
            let mut different = pegout.clone();
            different[word * 4] ^= 1;
            assert!(
                !run(&keys.op_pegout, &pegout, &different).success,
                "WT cosigned a different pegout word {word}"
            );
        }
    }
}

#[test]
fn op_cosign_requires_the_same_pegout_as_the_watchtower() {
    let keys = CosignKeys::new();
    let committee = keypair(2);
    let script = cosign_script(
        &PublicKey::new(committee.public_key()),
        &dispute_key(),
        0,
        &keys.op_cosign_slot,
        &keys.wt_slot,
        &keys.op_cosign_pegout.iter().collect::<Vec<_>>(),
        &keys.wt_pegout.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let slot = 0x1234u32.to_be_bytes();
    let pegout: Vec<u8> = (0..32).collect();
    let run = |op_pegout: &[u8], wt_pegout: &[u8]| {
        let mut args = InputArgs::new_taproot_script_args(0);
        for word in (0..PEGOUT_ID_KEY_WORDS).rev() {
            push_signature(
                &mut args,
                &keys.wt_pegout[word],
                &wt_pegout[word * 4..word * 4 + 4],
            );
            push_signature(
                &mut args,
                &keys.op_cosign_pegout[word],
                &op_pegout[word * 4..word * 4 + 4],
            );
        }
        push_signature(&mut args, &keys.wt_slot, &slot);
        push_signature(&mut args, &keys.op_cosign_slot, &slot);
        execute_signed(&script, args, &[dispute_keypair(), committee], None)
    };

    let result = run(&pegout, &pegout);
    assert!(result.success, "{result:?}");
    for word in 0..PEGOUT_ID_KEY_WORDS {
        let mut different = pegout.clone();
        different[word * 4] ^= 1;
        assert!(
            !run(&different, &pegout).success,
            "OP cosigned a different pegout word {word}"
        );
    }
}

// Witness for the cosign leaf with matching values, signed by `signers` in order
fn run_cosign_leaf(
    script: &ProtocolScript,
    keys: &CosignKeys,
    signers: &[Keypair],
) -> ExecutionResult {
    let slot = 0x1234u32.to_be_bytes();
    let pegout: Vec<u8> = (0..32).collect();
    let mut args = InputArgs::new_taproot_script_args(0);
    for word in (0..PEGOUT_ID_KEY_WORDS).rev() {
        let value = &pegout[word * 4..word * 4 + 4];
        push_signature(&mut args, &keys.wt_pegout[word], value);
        push_signature(&mut args, &keys.op_cosign_pegout[word], value);
    }
    push_signature(&mut args, &keys.wt_slot, &slot);
    push_signature(&mut args, &keys.op_cosign_slot, &slot);
    execute_signed(script, args, signers, None)
}

#[test]
fn op_cosign_requires_the_committee_and_the_operator() {
    let keys = CosignKeys::new();
    let committee = keypair(2);
    let operator = dispute_keypair();
    let other_operator = keypair(4);
    let script = cosign_script(
        &PublicKey::new(committee.public_key()),
        &PublicKey::new(operator.public_key()),
        0,
        &keys.op_cosign_slot,
        &keys.wt_slot,
        &keys.op_cosign_pegout.iter().collect::<Vec<_>>(),
        &keys.wt_pegout.iter().collect::<Vec<_>>(),
    )
    .unwrap();

    // Layout the contracts must reproduce:
    // OP_PUSHBYTES_32 <aggregated x-only> OP_CHECKSIGVERIFY OP_PUSHBYTES_32 <operator x-only> OP_CHECKSIGVERIFY ...
    let expected_prefix = [
        &[0x20][..],
        &committee.x_only_public_key().0.serialize(),
        &[0xad, 0x20],
        &operator.x_only_public_key().0.serialize(),
        &[0xad],
    ]
    .concat();
    assert!(script
        .get_script()
        .as_bytes()
        .starts_with(expected_prefix.as_slice()));

    let result = run_cosign_leaf(&script, &keys, &[operator, committee]);
    assert!(result.success, "{result:?}");
    // Every member holds the aggregated signature after setup
    assert!(
        !run_cosign_leaf(&script, &keys, &[committee]).success,
        "committee signature alone"
    );
    assert!(
        !run_cosign_leaf(&script, &keys, &[operator]).success,
        "operator signature alone"
    );
    assert!(
        !run_cosign_leaf(&script, &keys, &[other_operator, committee]).success,
        "another operator"
    );
    assert!(
        !run_cosign_leaf(&script, &keys, &[committee, operator]).success,
        "signatures swapped"
    );
}

#[test]
fn op_no_cosign_requires_the_committee_and_the_watchtower() {
    let committee = keypair(2);
    let watchtower = keypair(3);
    let other_watchtower = keypair(4);
    let blocks = 10u16;
    let script = op_no_cosign_timelock_script(
        blocks,
        &PublicKey::new(committee.public_key()),
        &PublicKey::new(watchtower.public_key()),
    );

    // <blocks> OP_CSV OP_DROP <aggregated> OP_CHECKSIGVERIFY <watchtower> OP_CHECKSIG
    let expected = [
        &[0x5a, 0xb2, 0x75, 0x20][..],
        &committee.x_only_public_key().0.serialize(),
        &[0xad, 0x20],
        &watchtower.x_only_public_key().0.serialize(),
        &[0xac],
    ]
    .concat();
    assert_eq!(script.get_script().as_bytes(), expected.as_slice());

    let run = |signers: &[Keypair], sequence: u32| {
        execute_signed_with_sequence(
            &script,
            InputArgs::new_taproot_script_args(1),
            signers,
            None,
            Sequence::from_consensus(sequence),
        )
    };

    let result = run(&[watchtower, committee], blocks as u32);
    assert!(result.success, "{result:?}");
    assert!(
        !run(&[watchtower, committee], blocks as u32 - 1).success,
        "timelock not enforced"
    );
    assert!(!run(&[committee], blocks as u32).success, "committee alone");
    assert!(
        !run(&[watchtower], blocks as u32).success,
        "watchtower alone"
    );
    assert!(
        !run(&[other_watchtower, committee], blocks as u32).success,
        "another watchtower"
    );
    assert!(
        !run(&[committee, watchtower], blocks as u32).success,
        "signatures swapped"
    );
}

#[test]
fn cancel_take0_requires_the_committee_and_the_leaf_operator() {
    let committee = keypair(2);
    let operator = keypair(3);
    let other_operator = keypair(4);
    let script = cancel_take0_script(
        &PublicKey::new(committee.public_key()),
        &PublicKey::new(operator.public_key()),
    )
    .unwrap();

    // Layout the contracts must reproduce:
    // OP_PUSHBYTES_32 <aggregated x-only> OP_CHECKSIGVERIFY OP_PUSHBYTES_32 <operator x-only> OP_CHECKSIG
    let expected = [
        &[0x20][..],
        &committee.x_only_public_key().0.serialize(),
        &[0xad, 0x20],
        &operator.x_only_public_key().0.serialize(),
        &[0xac],
    ]
    .concat();
    assert_eq!(script.get_script().as_bytes(), expected.as_slice());

    let run = |signers: &[Keypair]| {
        execute_signed(
            &script,
            InputArgs::new_taproot_script_args(0),
            signers,
            None,
        )
    };

    let result = run(&[operator, committee]);
    assert!(result.success, "{result:?}");
    // Every member holds the aggregated signature after setup
    assert!(!run(&[committee]).success, "committee signature alone");
    assert!(
        !run(&[other_operator, committee]).success,
        "another operator"
    );
    assert!(!run(&[operator]).success, "operator signature alone");
    assert!(!run(&[committee, operator]).success, "signatures swapped");
}

#[test]
fn aggregated_and_member_script_requires_committee_and_member() {
    let committee = keypair(2);
    let member = keypair(3);
    let other_member = keypair(4);
    let script = aggregated_and_member_script(
        &PublicKey::new(committee.public_key()),
        &PublicKey::new(member.public_key()),
    )
    .unwrap();

    // OP_PUSHBYTES_32 <aggregated x-only> OP_CHECKSIGVERIFY OP_PUSHBYTES_32 <member x-only> OP_CHECKSIG
    let expected = [
        &[0x20][..],
        &committee.x_only_public_key().0.serialize(),
        &[0xad, 0x20],
        &member.x_only_public_key().0.serialize(),
        &[0xac],
    ]
    .concat();
    assert_eq!(script.get_script().as_bytes(), expected.as_slice());

    let run = |signers: &[Keypair]| {
        execute_signed(
            &script,
            InputArgs::new_taproot_script_args(0),
            signers,
            None,
        )
    };

    let result = run(&[member, committee]);
    assert!(result.success, "{result:?}");
    assert!(!run(&[committee]).success, "committee signature alone");
    assert!(!run(&[other_member, committee]).success, "another member");
    assert!(!run(&[member]).success, "member signature alone");
    assert!(!run(&[committee, member]).success, "signatures swapped");
}

#[test]
fn cancel_take0_script_matches_aggregated_and_member_script() {
    let aggregated = PublicKey::new(keypair(2).public_key());
    let member = PublicKey::new(keypair(3).public_key());
    let cancel_take0 = cancel_take0_script(&aggregated, &member).unwrap();
    let shared = aggregated_and_member_script(&aggregated, &member).unwrap();

    assert_eq!(cancel_take0.get_script(), shared.get_script());
    assert_eq!(
        format!("{:?}", cancel_take0.stack_items()),
        format!("{:?}", shared.stack_items())
    );
}

#[test]
fn op_return_leaf_is_unspendable() {
    let leaf = op_return_leaf();
    assert_eq!(leaf.get_script().as_bytes(), &[0x6a]);
    assert!(leaf.skip_signing());

    let result = execute_signed(
        &leaf,
        InputArgs::new_taproot_script_args(0),
        &[dispute_keypair()],
        None,
    );
    assert!(!result.success);
}

#[test]
fn operator_leaves_stay_spendable_next_to_repeated_op_returns() {
    // Committee [operator, watchtower, watchtower, operator]: both watchtowers get the same leaf
    let secp = Secp256k1::new();
    let aggregated = PublicKey::new(keypair(2).public_key());
    let operator_leaf = |secret| {
        cancel_take0_script(&aggregated, &PublicKey::new(keypair(secret).public_key())).unwrap()
    };
    let leaves = vec![
        operator_leaf(3),
        op_return_leaf(),
        op_return_leaf(),
        operator_leaf(4),
    ];

    let spend_info =
        build_taproot_spend_info(&secp, &XOnlyPublicKey::from(aggregated), &leaves).unwrap();

    for leaf in [&leaves[0], &leaves[3]] {
        let script = leaf.get_script().clone();
        let control_block = spend_info
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .unwrap();
        assert!(control_block.verify_taproot_commitment(
            &secp,
            spend_info.output_key().to_x_only_public_key(),
            &script
        ));
    }
}
