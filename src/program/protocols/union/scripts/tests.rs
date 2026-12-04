use super::*;
use bitcoin::{
    absolute::LockTime,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, Transaction, TxIn, TxOut,
};
use bitcoin_scriptexec::{Exec, ExecCtx, ExecutionResult, Options, TxTemplate};
use key_manager::winternitz::{
    checksum_length, message_digits_length, to_checksummed_message, Winternitz, WinternitzType,
};
use protocol_builder::types::input::InputArgs;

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
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[1; 32]).unwrap())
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

// Execute the complete tapscript, including a real Schnorr signature and the
// optional leaf assertion used by WT_START_ENABLER_TX.
fn execute(script: &ProtocolScript, mut args: InputArgs, leaf: Option<u32>) -> ExecutionResult {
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
    let script = cosign_script(
        &dispute_key(),
        SignMode::Single,
        0,
        &keys.op_cosign_slot,
        &keys.wt_slot,
        &keys.op_cosign_pegout.iter().collect(),
        &keys.wt_pegout.iter().collect(),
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
        execute(&script, args, None)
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
