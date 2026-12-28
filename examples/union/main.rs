use crate::{
    bitcoin::{BitcoinWrapper, HIGH_FEE_NODE_ENABLED},
    participants::{
        committee::{Committee, PACKET_SIZE},
        common::{
            calculate_taproot_key_path_sighash, format_solidity_data_file, get_user_take_tx,
            set_program_input, PEGIN_CONFIRMATIONS,
        },
        member::Member,
        user::User,
    },
    setup::dispute_channel_setup::{
        derive_winternitz, sign_winternitz_message, DRPVerifier, VERIFIER,
    },
    wallet::{
        helper::{
            ask_user_confirmation, create_wallet, fund_members, fund_user_pegin_utxos,
            fund_user_speedup, load_change_key_from_env, load_private_key_from_env, print_balance,
            print_link, print_members_balances, recover_funds, recover_user_funds,
            string_to_network, wallet_recover_funds,
        },
        master_wallet::MasterWallet,
    },
};
use ::bitcoin::{Network, OutPoint, PublicKey, Transaction, Txid};
use anyhow::Result;
use bitvmx_bitcoin_rpc::bitcoin_client::BitcoinClientApi;
use bitvmx_client::{
    program::{
        participant::ParticipantRole,
        protocols::{
            claim::ClaimGate,
            dispute::program_input,
            union::{
                common::{
                    double_indexed_name, get_accept_pegin_pid, get_advance_funds_pid,
                    get_dispute_channel_pid, get_dispute_core_pid, get_full_penalization_pid,
                    indexed_name, triple_indexed_name,
                },
                types::{
                    FundsAdvanced, PegInAccepted, ACCEPT_PEGIN_TX, ADVANCE_FUNDS_TX,
                    CANCEL_TAKE0_TX, CHALLENGE_NO_SETTLED_TX, CHALLENGE_SETTLED_TX, CHALLENGE_TX,
                    INPUT_NOT_REVEALED_TX, OPERATOR_TAKE_TX, OPERATOR_WON_TX, OP_CLAIM_GATE,
                    OP_COSIGN_TX, OP_INITIAL_DEPOSIT_TX, OP_SELF_DISABLER_TX, OP_WON_CHALLENGE_TX,
                    PROTOCOL_FUNDING_TX, REIMBURSEMENT_KICKOFF_TX, REQUEST_PEGIN_TX,
                    REVEAL_CLAIM_GATE, REVEAL_INPUT_TX, WT_INIT_CHALLENGE_TX, WT_NO_CHALLENGE_TX,
                    WT_SELF_DISABLER_TX, WT_START_ENABLER_TX,
                },
            },
        },
        variables::{VariableTypes, WitnessTypes},
    },
    types::OutgoingBitVMXApiMessages,
};
use core::convert::Into;
use std::{collections::HashSet, env, thread, time::Duration};
use tracing::{error, info};
use uuid::Uuid;

mod bitcoin;
mod dev;
mod log;
mod macros;
mod participants;
mod setup;
mod wallet;

// Network and stream denomination configuration
pub const NETWORK: Network = Network::Regtest;
pub const STREAM_DENOMINATION: u64 = 100_000;

// Challenge tests settings
const GROTH16_PROOF: &str = "9920feef6ebc40e90477493e5c63e85eaf2a30acedc1eab650756777e3ded5a68a2da80f87163d65282bee67a0939e16d0db68617db6534cb79849467f48470551299af71d10899067e87f282a53aad5bb04e2ef8b0dccc8bbf1d0faa4a82010b51fadf240621e2b22a276d098d07ec2f61a2b364f918bde9016aad8dd829ba2";
const PEGOUT_ID_CHALLENGED: &str =
    "c0fa6e8e79ec89544b173f6f17f30c4c8acfa14d4abf519d41c587ae35cc995c";
const SLOT_ID_CHALLENGED: usize = 4; // It should be set in the journal

// Fixed pegout ID used for testing (equivalent to bytes32(uint256(1)) in Solidity)
pub const TESTING_PEGOUT_ID: [u8; 32] = {
    let mut id = [0u8; 32];
    id[31] = 1;
    id
};

static mut SLOT_INDEX_COUNTER: usize = 0;

pub fn main() -> Result<()> {
    log::configure_tracing();

    if PACKET_SIZE < SLOT_ID_CHALLENGED as u32 {
        panic!("Invalid PACKET_SIZE and SLOT_ID_CHALLENGED");
    }

    let args: Vec<String> = env::args().collect();
    let command = args.get(1);

    match command.map(|s| s.as_str()) {
        Some("setup_bitcoin_node") => setup_bitcoin_node()?,
        Some("committee") => cli_committee()?,
        Some("watchtowers_start_enabler") => cli_watchtowers_start_enabler()?,
        Some("request_pegin") => cli_request_pegin()?,
        Some("accept_pegin") => cli_accept_pegin()?,
        Some("request_pegout") => cli_request_pegout()?,
        Some("advance_funds") => cli_advance_funds()?,
        Some("advance_funds_twice") => cli_advance_funds_twice()?,
        Some("challenge") => cli_challenge(args.get(2))?,
        Some("challenge_reason") => cli_challenge_reason(args.get(2))?,
        Some("wt_disabler") => cli_wt_disabler()?,
        Some("op_no_cosign") => cli_op_no_cosign()?,
        Some("wt_no_challenge") => cli_wt_no_challenge()?,
        Some("challenge_no_settled") => cli_challenge_no_settled()?,
        Some("input_not_revealed") => cli_input_not_revealed()?,
        Some("double_challenge") => cli_double_challenge()?,
        Some("self_disablers") => cli_self_disablers()?,
        Some("cancel_take0") => cli_cancel_take0()?,
        Some("reject_pegin") => cli_reject_pegin()?,
        // Utils
        Some("create_wallet") => cli_create_wallet(args.get(2))?,
        Some("latency") => cli_latency(args.get(2))?,
        Some("members_balance") => cli_members_balance()?,
        Some("wallet_balance") => cli_wallet_balance()?,
        Some("fund_members") => cli_fund_members()?,
        Some("members_recover_funds") => cli_members_recover_funds()?,
        Some("user_recover_funds") => cli_user_recover_funds()?,
        Some("wallet_recover_funds") => cli_wallet_recover_funds()?,
        Some("solidity_txs") => cli_solidity_txs()?,
        Some(cmd) => {
            eprintln!("Unknown command: {}", cmd);
            print_usage();
            std::process::exit(1);
        }
        None => {
            print_usage();
            std::process::exit(1);
        }
    }

    Ok(())
}

fn print_cmd_help(cmd: &str, description: &str) {
    println!(
        "  cargo run --release --example union {:<30} - {}",
        cmd, description
    );
}

fn print_usage() {
    println!("Protocol examples:");
    print_cmd_help("committee", "Setups a new committee");
    print_cmd_help("request_pegin", "Setups a request pegin");
    print_cmd_help(
        "reject_pegin",
        "Dispatch REJECT_PEGIN_TX to reject a peg in request before it's accepted",
    );
    print_cmd_help("accept_pegin", "Setups the accept peg in protocol");
    print_cmd_help(
        "cancel_take0",
        "Dispatch CANCEL_TAKE0_TX to disable UserTake Protocol",
    );
    print_cmd_help("request_pegout", "Setups the request peg out protocol");
    print_cmd_help("advance_funds", "Performs an advancement of funds");
    print_cmd_help("advance_funds_twice", "Performs advancement of funds twice");
    print_cmd_help(
        "challenge",
        "Forces challenge. It receives `op` or `wt` as argument to decide the winner",
    );
    print_cmd_help(
        "challenge_reason",
        "Forces challenge with a particular reason with a WT winning it. It receives a list of reasons separated by commas. `slot,pegout_id,operator_pubkey,funds_advanced`",
    );
    print_cmd_help(
        "wt_disabler",
        "Forces an already disabler watchtower to open a new challenge to dispatch WT_DISABLER_TX",
    );
    print_cmd_help(
        "op_no_cosign",
        "Forces to dispatch OP_NO_COSIGN_TX after a challenge",
    );
    print_cmd_help(
        "wt_no_challenge",
        "Forces to dispatch WT_NO_CHALLENGE_TX after a challenge, then follows the operator to OPERATOR_WON_TX",
    );
    print_cmd_help(
        "challenge_no_settled",
        "Watchtowers challenge the kickoff but never init the challenge: CHALLENGE_NO_SETTLED_TX, then OPERATOR_WON_TX",
    );
    print_cmd_help(
        "input_not_revealed",
        "Forces INPUT_NOT_REVEALED_TX to be dispatched",
    );
    print_cmd_help(
        "double_challenge",
        "Forces to send TWO_DISPUTE_PENALIZATION_TX to test double challenge handling",
    );
    print_cmd_help(
        "watchtowers_start_enabler",
        "Dispatch WT start enabler transactions",
    );
    print_cmd_help(
        "self_disablers",
        "Dispatch WT and OP self disablers transactions",
    );

    // Testing commands
    println!("\nUtility commands:");
    print_cmd_help("setup_bitcoin_node", "Sets up Bitcoin node only");
    print_cmd_help(
        "create_wallet",
        "Create wallet: key pair and address. (optionally pass network: regtest, testnet, bitcoin)",
    );
    print_cmd_help("wallet_balance", "Print Master wallet balance");
    print_cmd_help(
        "latency",
        "Analyses latency to the Bitcoin node. (optionally pass network: regtest, testnet, bitcoin)",
    );
    print_cmd_help("members_balance", "Print members balance");
    print_cmd_help(
        "fund_members",
        "Funds all committee members from master wallet with a testing amount",
    );
    print_cmd_help(
        "members_recover_funds",
        "Send all members funds to master wallet address",
    );
    print_cmd_help(
        "user_recover_funds",
        "Send user funds to master wallet address",
    );
    print_cmd_help(
        "wallet_recover_funds",
        "Send master wallet funds to address",
    );
    print_cmd_help("print_txs", "Print protocol TXs to create contracts tests");
}

fn cli_create_wallet(network: Option<&String>) -> Result<()> {
    let network = string_to_network(network)?;
    create_wallet(network)?;
    Ok(())
}

fn cli_latency(network: Option<&String>) -> Result<()> {
    let network = string_to_network(network)?;
    dev::latency(network)?;
    Ok(())
}

pub fn setup_bitcoin_node() -> Result<()> {
    bitcoin::stop_existing_bitcoind()?;
    let (_bitcoin_client, _bitcoind) = bitcoin::prepare_bitcoin()?;

    Ok(())
}

pub fn cli_committee() -> Result<()> {
    let mut wallet = get_master_wallet()?;
    committee(&mut wallet)?;
    Ok(())
}

pub fn cli_watchtowers_start_enabler() -> Result<()> {
    let mut wallet = get_master_wallet()?;
    let committee = committee(&mut wallet)?;

    dispatch_wt_start_enabler(&committee)?;
    Ok(())
}

pub fn cli_request_pegin() -> Result<()> {
    let (committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;

    request_pegin(&committee, &mut user)?;
    Ok(())
}

pub fn cli_reject_pegin() -> Result<()> {
    let (committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;

    let (txid, _, _) = request_pegin(&committee, &mut user)?;

    let member_index = 1;
    committee.members[member_index].reject_pegin(committee.committee_id(), txid, member_index)?;

    thread::sleep(Duration::from_secs(1));
    wait_for_blocks(&committee.bitcoin_client, 5)?;

    Ok(())
}

pub fn cli_accept_pegin() -> Result<()> {
    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;

    request_and_accept_pegin(&mut committee, &mut user)?;
    Ok(())
}

pub fn cli_cancel_take0() -> Result<()> {
    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;

    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    thread::sleep(Duration::from_secs(1));

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;

    let op_index = 1;
    let cancel_name = indexed_name(CANCEL_TAKE0_TX, op_index);

    info!("Forcing member to cancel accept pegin transaction...");
    let tx = committee.members[op_index].dispatch_transaction_by_name(
        get_accept_pegin_pid(committee.committee_id(), slot_index),
        cancel_name.clone(),
    )?;

    info!("{} dispatched. Txid: {}", cancel_name, tx.compute_txid());

    thread::sleep(Duration::from_secs(1));
    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;

    Ok(())
}

pub fn cli_request_pegout() -> Result<()> {
    request_pegout()?;
    Ok(())
}

pub fn cli_advance_funds() -> Result<()> {
    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    advance_funds(&mut committee, user.public_key()?, slot_index, true)?;
    Ok(())
}

pub fn cli_advance_funds_twice() -> Result<()> {
    let (mut committee, mut user, _) = pegin_setup(2, NETWORK == Network::Regtest)?;

    // First advance should use funding UTXO
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    advance_funds(&mut committee, user.public_key()?, slot_index, true)?;

    // Second advance should use change UTXO and Operator Take UTXO
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    advance_funds(&mut committee, user.public_key()?, slot_index, true)?;

    Ok(())
}

pub fn cli_solidity_txs() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        info!("This example run faster with a client node with low fees. You can disable it setting HIGH_FEE_NODE_ENABLED to false.");
    }

    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;
    let ((slot_index, stream_value, accept_pegin_tx, request_pegin_tx), pegin_accepted) =
        request_and_accept_pegin_signed(&mut committee, &mut user)?;
    let op_index = advance_funds(&mut committee, user.public_key()?, slot_index, false)?;
    wait_for_kickoff(&committee, op_index, slot_index)?;

    // Committee Musig2 data for the user take, set up without dispatching it
    let user_take_tx = get_user_take_tx(
        stream_value,
        accept_pegin_tx.compute_txid(),
        user.public_key()?,
    );
    let user_take_sighash = calculate_taproot_key_path_sighash(
        &user_take_tx,
        0,
        &[
            accept_pegin_tx.output[0].clone(),
            accept_pegin_tx.output[1].clone(),
        ],
    )?;
    let pegout_accepted = committee.setup_user_take(
        user.public_key()?,
        slot_index,
        stream_value,
        TESTING_PEGOUT_ID.to_vec(),
        user_take_sighash.to_vec(),
    )?;

    let committee_agg_key = committee.public_key()?;
    let dispute_keys = committee.get_dispute_keys();
    let operator_count = committee
        .members
        .iter()
        .filter(|m| m.role == ParticipantRole::Prover)
        .count();
    let watchtower_count = committee
        .members
        .iter()
        .filter(|m| m.role == ParticipantRole::Verifier)
        .count();

    let committee_id = committee.committee_id();
    let accept_pegin_pid = get_accept_pegin_pid(committee_id, slot_index);
    let dispute_core_pid = get_dispute_core_pid(
        committee_id,
        &committee.members[op_index].keyring.take_pubkey.unwrap(),
    );
    let advance_funds_pid = get_advance_funds_pid(committee_id, slot_index);

    let op_take_name = indexed_name(OPERATOR_TAKE_TX, op_index);
    let op_won_name = indexed_name(OPERATOR_WON_TX, op_index);
    let reimb_name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot_index);
    let challenge_name = indexed_name(CHALLENGE_TX, slot_index);
    let reveal_name = indexed_name(REVEAL_INPUT_TX, slot_index);
    let input_not_revealed_name = indexed_name(INPUT_NOT_REVEALED_TX, slot_index);

    let named_txs: Vec<(&str, Transaction)> = vec![
        (REQUEST_PEGIN_TX, request_pegin_tx),
        (
            ADVANCE_FUNDS_TX,
            get_transaction(
                &committee.members[op_index],
                advance_funds_pid,
                ADVANCE_FUNDS_TX,
            )?,
        ),
        (
            ACCEPT_PEGIN_TX,
            get_transaction(
                &committee.members[op_index],
                accept_pegin_pid,
                ACCEPT_PEGIN_TX,
            )?,
        ),
        (
            &op_take_name,
            get_transaction(
                &committee.members[op_index],
                accept_pegin_pid,
                &op_take_name,
            )?,
        ),
        (
            &op_won_name,
            get_transaction(&committee.members[op_index], accept_pegin_pid, &op_won_name)?,
        ),
        (
            &reimb_name,
            get_transaction(&committee.members[op_index], dispute_core_pid, &reimb_name)?,
        ),
        (
            &challenge_name,
            get_transaction(
                &committee.members[op_index + 1],
                dispute_core_pid,
                &challenge_name,
            )?,
        ),
        (
            &reveal_name,
            get_transaction(&committee.members[op_index], dispute_core_pid, &reveal_name)?,
        ),
        (
            &input_not_revealed_name,
            get_transaction(
                &committee.members[op_index + 1],
                dispute_core_pid,
                &input_not_revealed_name,
            )?,
        ),
        (
            PROTOCOL_FUNDING_TX,
            get_transaction(
                &committee.members[op_index],
                dispute_core_pid,
                PROTOCOL_FUNDING_TX,
            )?,
        ),
        (
            OP_SELF_DISABLER_TX,
            get_transaction(
                &committee.members[op_index],
                dispute_core_pid,
                OP_SELF_DISABLER_TX,
            )?,
        ),
        (
            OP_INITIAL_DEPOSIT_TX,
            get_transaction(
                &committee.members[op_index],
                dispute_core_pid,
                OP_INITIAL_DEPOSIT_TX,
            )?,
        ),
        (
            WT_START_ENABLER_TX,
            get_transaction(
                &committee.members[op_index],
                dispute_core_pid,
                WT_START_ENABLER_TX,
            )?,
        ),
        (
            WT_SELF_DISABLER_TX,
            get_transaction(
                &committee.members[op_index],
                dispute_core_pid,
                WT_SELF_DISABLER_TX,
            )?,
        ),
    ];

    let export_txids = [
        REQUEST_PEGIN_TX,
        // ADVANCE_FUNDS_TX,
        ACCEPT_PEGIN_TX,
        // &op_take_name,
        // &op_won_name,
        &reimb_name,
        &challenge_name,
        &reveal_name,
        // &input_not_revealed_name,
        PROTOCOL_FUNDING_TX,
        OP_SELF_DISABLER_TX,
        OP_INITIAL_DEPOSIT_TX,
        WT_START_ENABLER_TX,
        WT_SELF_DISABLER_TX,
    ];

    let dispute_agg_key = committee.dispute_public_key()?;
    let operator_funding_utxo = committee
        .get_operator_funding_utxo(&committee.members[op_index].keyring.take_pubkey.unwrap())?;

    let take_keys: Vec<PublicKey> = committee
        .members
        .iter()
        .map(|m| m.keyring.take_pubkey.unwrap())
        .collect();

    let solidity_file = format_solidity_data_file(
        &committee_agg_key,
        &dispute_agg_key,
        &dispute_keys,
        &take_keys,
        &pegin_accepted,
        &pegout_accepted,
        &user.public_key()?,
        &TESTING_PEGOUT_ID,
        op_index,
        operator_count,
        watchtower_count,
        &operator_funding_utxo,
        &named_txs,
        &export_txids,
    );

    let output_path = match std::env::var("EXAMPLE_LOG_DIR") {
        Ok(log_dir) => std::path::PathBuf::from(log_dir).join("BitVMXCompatibilityData.sol"),
        Err(_) => {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../BitVMXCompatibilityData.sol")
        }
    };
    std::fs::write(&output_path, &solidity_file)?;
    info!("Written to: {}", output_path.display());
    Ok(())
}

fn get_transaction(member: &Member, protocol_id: Uuid, tx_name: &str) -> Result<Transaction> {
    member
        .bitvmx
        .get_transaction_by_name(protocol_id, tx_name.to_string())?;
    thread::sleep(std::time::Duration::from_millis(200));
    let tx = wait_until_msg!(&member.bitvmx, OutgoingBitVMXApiMessages::TransactionInfo(_, _, _tx) => _tx);
    Ok(tx)
}

pub fn cli_challenge(winner: Option<&String>) -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let op_wins = match winner {
        Some(val) if val == "op" => true,
        Some(val) if val == "wt" => false,
        _ => {
            error!("Please provide a winner: op/wt");
            return Ok(());
        }
    };

    let total_slots = match VERIFIER {
        DRPVerifier::Union => SLOT_ID_CHALLENGED + 1,
        _ => 1,
    };

    let (mut committee, mut user, _) = pegin_setup(total_slots, NETWORK == Network::Regtest)?;

    if VERIFIER == DRPVerifier::Union {
        // Accept slots until reach the challenged slot
        for _ in 0..SLOT_ID_CHALLENGED {
            request_and_accept_pegin(&mut committee, &mut user)?;
        }
    }

    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    let op_index = 1;
    challenge(
        &mut committee,
        op_index,
        slot_index,
        true,
        op_wins,
        ChallengeReason::funds_advanced(),
    )?;
    Ok(())
}

pub fn cli_challenge_reason(input: Option<&String>) -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    if input.is_none() {
        error!("Please provide a list of reasons separated by commas. `slot,pegout_id,operator_pubkey,funds_advanced`");
        return Ok(());
    }

    let reasons = input.unwrap();
    let slot = reasons.contains("slot");
    let pegout_id = reasons.contains("pegout_id");
    let operator_pubkey = reasons.contains("operator_pubkey");
    let funds_advanced = reasons.contains("funds_advanced");

    let challenge_reason = ChallengeReason {
        slot_index: slot,
        pegout_id,
        operator_pubkey,
        funds_advanced,
    };

    info!("Starting challenge with reason: {:?}", challenge_reason);

    let total_slots = match VERIFIER {
        DRPVerifier::Union => SLOT_ID_CHALLENGED + 1,
        _ => 1,
    };

    let (mut committee, mut user, _) = pegin_setup(total_slots, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    let op_index = 1;
    challenge(
        &mut committee,
        op_index,
        slot_index,
        true,
        false,
        challenge_reason,
    )?;
    Ok(())
}

pub fn cli_wt_disabler() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let (mut committee, mut user, _) = pegin_setup(2, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    // First challenge where WT are penalized. Operator 0 wins.
    let op_index = 0;
    challenge(
        &mut committee,
        op_index,
        slot_index,
        false,
        true,
        ChallengeReason::funds_advanced(),
    )?;
    let additional_blocks = 200;

    info!(
        "Starting mining {} blocks in loop to ensure challenges and DRP txs are dispatched...",
        additional_blocks
    );
    wait_for_blocks(
        &committee.bitcoin_client,
        get_blocks_to_wait() + additional_blocks as u32,
    )?;

    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    // Now Operator 1 is challenged
    // In this second challenge WTs are already penalized. WT_DISABLERs should be dispatched.
    let op_index = 1;
    challenge(
        &mut committee,
        op_index,
        slot_index,
        true,
        true,
        ChallengeReason::funds_advanced(),
    )?;

    Ok(())
}

pub fn cli_op_no_cosign() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    let op_index = 1;
    challenge(
        &mut committee,
        op_index,
        slot_index,
        false,
        true,
        ChallengeReason::funds_advanced(),
    )?;

    let blocks_to_wait = PEGIN_CONFIRMATIONS as u32 + 15; // Amount of blocks enough to allow WT to open a challenge but not enough to dispatch the OP_COSIGN_TX. Fine tunning may be required.
    info!("Mining {} blocks...", blocks_to_wait);
    wait_for_blocks(&committee.bitcoin_client, blocks_to_wait)?;

    // Shutdown operator to avoid him to respond to challenge with OP_COSIGN_TX
    committee.members[op_index].bitvmx.shutdown();

    // Amount of blocks enough to allow WT to dispatch OP_NO_COSIGN_TX and following TXs
    let blocks_to_wait = committee.settings.op_no_cosign_timelock + PEGIN_CONFIRMATIONS + 30;
    info!("Mining {} blocks...", blocks_to_wait);
    wait_for_blocks(&committee.bitcoin_client, blocks_to_wait as u32)?;

    Ok(())
}

pub fn cli_wt_no_challenge() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    let op_index = 1;

    challenge(
        &mut committee,
        op_index,
        slot_index,
        false,
        true,
        ChallengeReason::funds_advanced(),
    )?;

    let settings = committee.settings.clone();
    let confirmations = settings.pegin_confirmations as u32;
    let wts = watchtowers(&committee, op_index);
    let mut watcher = TxWatcher::default();

    // Each watchtower settles its challenge with CHALLENGE_SETTLED_TX when its WT_INIT_CHALLENGE_TX
    // is confirmed, the same moment the operator answers with OP_COSIGN_TX. The watchtower only
    // sends START_CH once OP_COSIGN_TX is confirmed, so shutting the watchtowers down as soon as
    // every CHALLENGE_SETTLED_TX is mined leaves the challenges initialized but never started.
    let fp_pid = get_full_penalization_pid(committee.committee_id());
    let settled: Vec<String> = wts
        .iter()
        .map(|wt| triple_indexed_name(CHALLENGE_SETTLED_TX, *wt, op_index, slot_index))
        .collect();
    let mut settled_txids = Vec::new();
    for name in &settled {
        settled_txids.push(watcher.txid(&committee.members[op_index], fp_pid, name)?);
    }
    let budget = kickoff_budget() + settings.challenge_not_settled_timelock as u32;
    watcher.wait_for_inclusion(&committee, op_index, &settled_txids, budget)?;
    shutdown_watchtowers(&committee, &wts);

    let reaction = 2 * confirmations + 10;
    let per_wt = |prefix: &str| -> Vec<String> {
        wts.iter()
            .map(|wt| double_indexed_name(prefix, *wt, op_index))
            .collect()
    };
    watcher.wait_for(
        &committee,
        op_index,
        &per_wt(WT_INIT_CHALLENGE_TX),
        reaction,
    )?;
    watcher.wait_for(&committee, op_index, &settled, reaction)?;
    watcher.wait_for(&committee, op_index, &per_wt(OP_COSIGN_TX), reaction)?;

    // The operator claims every unstarted challenge and wins it through its claim gate, which
    // consumes the watchtower's OP STOPPER in the reveal.
    watcher.wait_for(
        &committee,
        op_index,
        &per_wt(WT_NO_CHALLENGE_TX),
        settings.wt_no_challenge_timelock as u32 + reaction,
    )?;
    let op_gate_success: Vec<String> = per_wt(OP_CLAIM_GATE)
        .iter()
        .map(|gate| ClaimGate::tx_success(gate))
        .collect();
    watcher.wait_for(
        &committee,
        op_index,
        &op_gate_success,
        settings.claim_gate_timelock as u32 + 2 * reaction,
    )?;
    let won_challenge: Vec<String> = wts
        .iter()
        .map(|wt| triple_indexed_name(OP_WON_CHALLENGE_TX, *wt, op_index, slot_index))
        .collect();
    watcher.wait_for(&committee, op_index, &won_challenge, reaction)?;

    wait_for_reveal_claim(&committee, &mut watcher, op_index, slot_index)?;

    // Every challenge was settled, so no stopper may have been consumed by the timelock path.
    let no_settled: Vec<String> = wts
        .iter()
        .map(|wt| double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot_index, *wt))
        .filter(|name| watcher.seen(name))
        .collect();
    if !no_settled.is_empty() {
        anyhow::bail!(
            "{:?} mined although every challenge was settled",
            no_settled
        );
    }

    info!("WT no challenge test complete.");
    Ok(())
}

/// The watchtowers challenge the kickoff but go offline before they can answer the reveal with
/// WT_INIT_CHALLENGE_TX. Their challenges are never settled, so the operator consumes each OP
/// STOPPER with CHALLENGE_NO_SETTLED_TX and claims OPERATOR_WON_TX through the reveal claim gate.
pub fn cli_challenge_no_settled() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    let op_index = 1;

    challenge(
        &mut committee,
        op_index,
        slot_index,
        false,
        true,
        ChallengeReason::funds_advanced(),
    )?;

    let settings = committee.settings.clone();
    let reaction = 2 * settings.pegin_confirmations as u32 + 10;
    let wts = watchtowers(&committee, op_index);
    let mut watcher = TxWatcher::default();

    // The operator answers CHALLENGE_TX with REVEAL_INPUT_TX, and the watchtowers would answer
    // the reveal with WT_INIT_CHALLENGE_TX once it is confirmed. Shutting them down when
    // CHALLENGE_TX is reported leaves the challenge open and never settled.
    watcher.wait_for(
        &committee,
        op_index,
        &[indexed_name(CHALLENGE_TX, slot_index)],
        kickoff_budget(),
    )?;
    shutdown_watchtowers(&committee, &wts);

    watcher.wait_for(
        &committee,
        op_index,
        &[indexed_name(REVEAL_INPUT_TX, slot_index)],
        reaction,
    )?;
    let no_settled: Vec<String> = wts
        .iter()
        .map(|wt| double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot_index, *wt))
        .collect();
    watcher.wait_for(
        &committee,
        op_index,
        &no_settled,
        settings.challenge_not_settled_timelock as u32 + reaction,
    )?;

    wait_for_reveal_claim(&committee, &mut watcher, op_index, slot_index)?;

    info!("Challenge no settled test complete.");
    Ok(())
}

pub fn cli_input_not_revealed() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let (mut committee, mut user, _) = pegin_setup(1, NETWORK == Network::Regtest)?;
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;

    let op_index = 1;
    challenge(
        &mut committee,
        op_index,
        slot_index,
        false,
        false,
        ChallengeReason::funds_advanced(),
    )?;

    wait_for_kickoff(&committee, op_index, slot_index)?;

    // Kill operator client after some blocks to simulate offline behavior
    committee.members[op_index].bitvmx.shutdown();

    // Wait some blocks to be able to dispatch and mine INPUT_NOT_REVEALED_TX
    let blocks_to_wait = committee.settings.input_not_revealed_timelock as u32 + 50;
    wait_for_blocks(&committee.bitcoin_client, blocks_to_wait)?;

    Ok(())
}

pub fn cli_self_disablers() -> Result<()> {
    if HIGH_FEE_NODE_ENABLED {
        // Due to self disablers does not have speedup by now
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let committee = committee(&mut get_master_wallet()?)?;
    let committee_id = committee.committee_id();

    for member in committee.members {
        let dispute_core_pid =
            get_dispute_core_pid(committee_id, &member.keyring.take_pubkey.unwrap());

        let tx = member
            .dispatch_transaction_by_name(dispute_core_pid, WT_SELF_DISABLER_TX.to_string())?;
        info!(
            "Dispatched {} with txid: {}",
            WT_SELF_DISABLER_TX,
            tx.compute_txid()
        );

        if member.role == ParticipantRole::Prover {
            let tx = member
                .dispatch_transaction_by_name(dispute_core_pid, OP_SELF_DISABLER_TX.to_string())?;
            info!(
                "Dispatched {} with txid: {}",
                OP_SELF_DISABLER_TX,
                tx.compute_txid()
            );
        }
    }

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;
    Ok(())
}

pub fn cli_double_challenge() -> Result<()> {
    if true {
        error!("This example is not implemented yet.");
        error!("Challenge transaction should be handled in dispute core and reveal transaction should be dispatched.");
        return Ok(());
    }

    // NOTE: This example works better with a client node with low fees.
    // It require a fine timming to dispatch TXs and that's hard to reach if there is high fees
    if HIGH_FEE_NODE_ENABLED {
        info!("This example works better with a client node with low fees. Please disable HIGH_FEE_NODE_ENABLED and try again.");
        return Ok(());
    }

    let (mut committee, mut user, _) = pegin_setup(2, NETWORK == Network::Regtest)?;

    // Accept 2 pegins to have 2 operator take TXs to dispatch
    let (slot_index, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;
    (_, _, _, _) = request_and_accept_pegin(&mut committee, &mut user)?;

    let operator_id = 1;
    // Dispatch first reimbusement without advancing funds.
    info!(
        "Forcing member {} to first reimbursement transaction...",
        operator_id
    );
    committee.members[operator_id].dispatch_reimbursement(
        committee.committee_id(),
        slot_index,
        vec![0; 32],
    )?;

    // Wait some blocks to get INITIAL_SETUP and REIMBURSEMENT_TX mined
    wait_for_blocks(&committee.bitcoin_client, PEGIN_CONFIRMATIONS as u32 + 3)?;

    // Dispatch second reimbusement without advancing funds.
    info!(
        "Forcing member {} to second reimbursement transaction...",
        operator_id
    );
    let pegout_id = vec![0; 32]; // fake pegout id, it's trying to cheat
    committee.members[operator_id].dispatch_reimbursement(
        committee.committee_id(),
        slot_index + 1,
        pegout_id,
    )?;

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;
    Ok(())
}

pub fn cli_members_balance() -> Result<()> {
    let mut committee = Committee::new(STREAM_DENOMINATION, NETWORK)?;
    committee.setup_keys()?;

    info!("Members balances:");
    print_members_balances(committee.members.as_slice())?;
    Ok(())
}

pub fn cli_wallet_balance() -> Result<()> {
    let mut wallet = get_master_wallet()?;
    let address = wallet.wallet.receive_address()?;

    info!("Master Wallet info:");
    info!("Address: {}", address);

    print_balance(&wallet)?;
    Ok(())
}

pub fn cli_wallet_recover_funds() -> Result<()> {
    let mut wallet = get_master_wallet()?;
    let address = "tb1qnfgpa7wlmjs435x6nrpv7p6yrvwe8gkscwfv0q".to_string();

    info!("Master Wallet info:");
    print_balance(&wallet)?;

    wallet_recover_funds(&mut wallet, address)?;
    Ok(())
}

pub fn cli_members_recover_funds() -> Result<()> {
    let mut committee = Committee::new(STREAM_DENOMINATION, NETWORK)?;
    committee.setup_keys()?;

    let mut wallet = get_master_wallet()?;
    let address = wallet.wallet.receive_address()?;

    recover_funds(
        committee.members.as_slice(),
        address.to_string(),
        wallet.network(),
    )?;

    wait_for_blocks(&committee.bitcoin_client, 1)?;
    thread::sleep(Duration::from_secs(5)); // wait for the wallet to update

    info!("Balances after funds recovery:");
    print_members_balances(committee.members.as_slice())?;
    print_balance(&wallet)?;

    Ok(())
}

pub fn cli_user_recover_funds() -> Result<()> {
    let user = get_user()?;
    let mut master_wallet = get_master_wallet()?;
    let address = master_wallet.wallet.receive_address()?;

    info!("Master wallet balance before recovery:");
    print_balance(&master_wallet)?;

    recover_user_funds(&user, address.to_string())?;

    wait_for_blocks(&BitcoinWrapper::new(user.bitcoin_client, user.network), 1)?;
    thread::sleep(Duration::from_secs(5)); // wait for the wallet to update

    info!("Master wallet balance after recovery:");
    print_balance(&master_wallet)?;

    Ok(())
}

pub fn cli_fund_members() -> Result<()> {
    let mut committee = Committee::new(STREAM_DENOMINATION, NETWORK)?;
    committee.setup_keys()?;

    info!("Balances before funding:");
    print_members_balances(committee.members.as_slice())?;

    let mut wallet = get_master_wallet()?;

    let amount = 10_000;
    fund_members(&mut wallet, committee.members.as_slice(), amount)?;

    wait_for_blocks(&committee.bitcoin_client, 1)?;

    thread::sleep(Duration::from_secs(10)); // wait for the wallet to update
    info!("Balances after funding:");
    print_members_balances(committee.members.as_slice())?;

    print_balance(&wallet)?;
    Ok(())
}

pub fn committee(wallet: &mut MasterWallet) -> Result<Committee> {
    // A new package is created. A committee is selected. Union client requests the setup of the
    // corresponding keys and programs.
    let mut committee = Committee::new(STREAM_DENOMINATION, NETWORK)?;
    committee.setup_keys()?;

    info!("Balances before funding:");
    print_members_balances(committee.members.as_slice())?;

    let amount = committee.get_total_funds_value();
    fund_members(wallet, committee.members.as_slice(), amount)?;

    wait_for_blocks(&committee.bitcoin_client, 1)?;
    thread::sleep(Duration::from_secs(10)); // wait for the wallet to update

    info!("Balances after funding:");
    print_members_balances(committee.members.as_slice())?;

    committee.setup_dispute_protocols()?;

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;

    info!("Balances after dispute core protocol:");
    print_members_balances(committee.members.as_slice())?;

    info!("Committee setup complete.");
    confirm_to_continue();
    Ok(committee)
}

pub fn dispatch_wt_start_enabler(committee: &Committee) -> Result<()> {
    for member in committee.members.iter() {
        let protocol_id = get_dispute_core_pid(
            committee.committee_id(),
            &member.keyring.take_pubkey.unwrap(),
        );

        info!(
            "Dispatching transaction: {}, protocol id: {}",
            WT_START_ENABLER_TX, protocol_id,
        );

        member.dispatch_transaction_by_name(protocol_id, WT_START_ENABLER_TX.to_string())?;
    }

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;

    Ok(())
}

pub fn request_pegin(committee: &Committee, user: &mut User) -> Result<(Txid, u64, Transaction)> {
    let amount: u64 = STREAM_DENOMINATION;
    let committee_public_key = committee.public_key()?;
    let dispute_keys = committee.get_dispute_keys();
    let request_pegin_timelock = committee.settings.request_pegin_timelock;

    let (request_pegin_txid, request_pegin_tx) = user.request_pegin(
        &committee_public_key,
        amount,
        dispute_keys.as_slice(),
        request_pegin_timelock,
    )?;

    thread::sleep(Duration::from_secs(5)); // wait for the bitcoin node to update
    wait_for_blocks(
        &BitcoinWrapper::new_from_config(&user.config)?,
        get_blocks_to_wait(),
    )?;
    thread::sleep(Duration::from_secs(5)); // wait for the coordinator to update

    user.get_request_pegin_spv(request_pegin_txid)?;

    info!("Request pegin completed.");
    confirm_to_continue();
    Ok((request_pegin_txid, amount, request_pegin_tx))
}

pub fn request_and_accept_pegin(
    committee: &mut Committee,
    user: &mut User,
) -> Result<(usize, u64, Transaction, Transaction)> {
    Ok(request_and_accept_pegin_signed(committee, user)?.0)
}

/// Like `request_and_accept_pegin`, also returning each member accept peg-in nonce and partial signature.
pub fn request_and_accept_pegin_signed(
    committee: &mut Committee,
    user: &mut User,
) -> Result<((usize, u64, Transaction, Transaction), Vec<PegInAccepted>)> {
    let (request_pegin_txid, amount, request_pegin_tx) = request_pegin(committee, user)?;

    // This came from the contracts
    let rootstock_address = user.get_rsk_address();
    let reimbursement_pubkey = user.public_key()?;
    let accept_pegin_sighash = vec![0; 32]; // This should be replaced with the actual sighash of the accept peg-in tx
    let slot_index = get_and_increment_slot_index(); // This should be replaced with the actual slot index

    let pegin_accepted = committee.accept_pegin(
        committee.committee_id(),
        request_pegin_txid,
        amount,
        accept_pegin_sighash.clone(),
        slot_index,
        rootstock_address.clone(),
        reimbursement_pubkey.clone(),
        false,
    )?;

    let protocol_id = get_accept_pegin_pid(committee.committee_id(), slot_index);
    let accept_pegin_tx = committee.members[0]
        .dispatch_transaction_by_name(protocol_id, ACCEPT_PEGIN_TX.to_string())?;
    thread::sleep(Duration::from_secs(1));

    let accept_pegin_txid = accept_pegin_tx.compute_txid();

    info!("Accept peg-in TX dispatched. Txid: {}", accept_pegin_txid);
    print_link(NETWORK, accept_pegin_txid);

    if NETWORK == Network::Regtest || ask_user_confirmation("Dispatch speedup transaction?: ") {
        user.create_and_dispatch_speedup(
            OutPoint {
                txid: accept_pegin_txid.into(),
                vout: 2,
            },
            get_accept_pegin_fee()?,
        )?;
    }

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;
    committee.members[0].wait_for_spv_proof(accept_pegin_txid)?;

    info!("Pegin accepted and confirmed.");
    confirm_to_continue();
    Ok((
        (slot_index, amount, accept_pegin_tx, request_pegin_tx),
        pegin_accepted,
    ))
}

pub fn request_pegout() -> Result<()> {
    let (mut committee, mut user, _) = pegin_setup(1, true)?;
    let (slot_index, stream_value, accept_pegin_tx, _) =
        request_and_accept_pegin(&mut committee, &mut user)?;

    let user_pubkey = user.public_key()?;
    let pegout_id = vec![0; 32]; // This should be replaced with the actual peg-out ID

    // This is done in the contracts
    let user_take_tx = get_user_take_tx(stream_value, accept_pegin_tx.compute_txid(), user_pubkey);
    let user_take_sighash = calculate_taproot_key_path_sighash(
        &user_take_tx,
        0,
        &[
            accept_pegin_tx.output[0].clone(),
            accept_pegin_tx.output[1].clone(),
        ],
    )?;
    // End - This is done in the contracts

    let pegout_signature_hash = user_take_sighash; // This should be replaced with the actual peg-out signature hash

    let user_take_utxo = committee.request_pegout(
        user_pubkey,
        slot_index,
        stream_value,
        pegout_id,
        pegout_signature_hash.to_vec(),
    )?;

    info!("User take TX dispatched. Txid: {}", user_take_utxo.0);
    print_link(NETWORK, user_take_utxo.0);

    if NETWORK == Network::Regtest || ask_user_confirmation("Dispatch speedup transaction?: ") {
        user.create_and_dispatch_user_take_speedup(user_take_utxo.clone(), get_user_take_fee()?)?;
    }

    wait_for_blocks(&committee.bitcoin_client, get_blocks_to_wait())?;
    committee.members[0].wait_for_spv_proof(user_take_utxo.0)?;

    info!("Pegout request accepted and confirmed.");
    confirm_to_continue();
    Ok(())
}

fn advance_txid(committee: &Committee, operator: usize, slot: usize) -> Result<Txid> {
    let id = get_advance_funds_pid(committee.committee_id(), slot);
    let response = macros::wait_for_message_blocking(
        &committee.members[operator].bitvmx,
        |msg| matches!(msg, OutgoingBitVMXApiMessages::Variable(pid, name, _) if *pid == id && *name == FundsAdvanced::name()),
    )?;
    let OutgoingBitVMXApiMessages::Variable(_, _, VariableTypes::String(json)) = response else {
        anyhow::bail!("Expected funds advanced notification");
    };
    Ok(serde_json::from_str::<FundsAdvanced>(&json)?.txid)
}

fn wait_for_kickoff(committee: &Committee, operator: usize, slot: usize) -> Result<()> {
    let member = &committee.members[operator];
    let id = get_dispute_core_pid(
        committee.committee_id(),
        &member.keyring.take_pubkey.unwrap(),
    );
    let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
    // Allow for advance, deposit and kickoff inclusion in the example fee profile.
    let budget = (3 * get_blocks_to_wait()).max(PEGIN_CONFIRMATIONS as u32 + 20);
    for _ in 0..budget {
        committee.bitcoin_client.wait_for_blocks(1)?;
        member.bitvmx.get_transaction_by_name(id, name.clone())?;
        let response = macros::wait_for_message_blocking(&member.bitvmx, |msg| match msg {
            OutgoingBitVMXApiMessages::TransactionInfo(pid, tx_name, _) => {
                *pid == id && *tx_name == name
            }
            OutgoingBitVMXApiMessages::NotFound(pid, _) => *pid == id,
            _ => false,
        })?;
        if let OutgoingBitVMXApiMessages::TransactionInfo(_, _, tx) = response {
            if committee
                .bitcoin_client
                .get_raw_transaction_info(&tx.compute_txid())?
                .is_some_and(|info| info.confirmations.unwrap_or(0) > 0)
            {
                return Ok(());
            }
        }
    }
    anyhow::bail!("Timed out waiting for kickoff inclusion")
}

pub fn advance_funds(
    committee: &mut Committee,
    user_pubkey: PublicKey,
    slot_index: usize,
    should_wait: bool,
) -> Result<usize> {
    // This came from the contracts
    let pegout_id = TESTING_PEGOUT_ID.to_vec();

    // Get the selected operator's take public key (simulating what Union Client would provide)
    let operator_id = 1; // Placeholder for the actual operator ID
    let selected_operator_pubkey = committee.members[operator_id].keyring.take_pubkey.unwrap();

    committee.advance_funds(
        slot_index,
        user_pubkey,
        &pegout_id,
        selected_operator_pubkey,
        get_advance_funds_fee()?,
    )?;

    // Register this information with the info in AdvanceFundsRegistered event from RSK contract.
    let txid = advance_txid(committee, operator_id, slot_index)?;
    committee.advance_funds_registered(slot_index, &pegout_id, &selected_operator_pubkey, &txid)?;

    if should_wait {
        wait_for_blocks(
            &committee.bitcoin_client,
            get_blocks_to_wait() + committee.settings.long_timelock as u32 + 10,
        )?;

        committee.members[operator_id].wait_for_spv_proof(txid)?;
    }

    info!("Advance funds complete.");
    confirm_to_continue();
    Ok(operator_id)
}

fn challenge(
    committee: &mut Committee,
    operator_index: usize,
    slot_index: usize,
    should_wait: bool,
    op_wins: bool,
    chr: ChallengeReason,
) -> Result<usize> {
    info!("Forcing member 0 to dispatch invalid reimbursement transaction...");
    // Force member 0 to dispatch reimbursement without proper advancement setup
    let committee_id = committee.committee_id();
    let members_len = committee.members.len();

    let operator_pubkey = committee.members[operator_index]
        .keyring
        .take_pubkey
        .unwrap();

    let pegout_id: [u8; 32] = hex::decode(PEGOUT_ID_CHALLENGED) // Pegout ID should be get from contracts event.
        .unwrap()
        .try_into()
        .unwrap();

    let user_pubkey = committee.members[operator_index]
        .keyring
        .take_aggregated_key
        .unwrap(); // fake user pub key
    let wrong_operator_pubkey = committee.members[operator_index]
        .keyring
        .take_aggregated_key
        .unwrap(); // fake operator pubkey
    let wrong_pegout_id = vec![1; 32]; // fake pegout id
    let wrong_slot_index = slot_index + 1; // fake slot index

    // This operator is the one that will be challenged. So make advance funds with "correct" data.
    committee.members[operator_index].advance_funds(
        committee_id,
        slot_index,
        user_pubkey,
        pegout_id.to_vec(),
        operator_pubkey,
        get_advance_funds_fee()?,
    )?;

    // Force different challenge reasons for each WT to ensure all paths are tested
    let id = if chr.pegout_id {
        wrong_pegout_id.clone()
    } else {
        pegout_id.to_vec()
    };

    let slot = if chr.slot_index {
        wrong_slot_index
    } else {
        slot_index
    };

    let pubkey = if chr.operator_pubkey {
        wrong_operator_pubkey
    } else {
        operator_pubkey
    };

    for index in 0..members_len {
        if index == operator_index {
            continue;
        }

        // A wrong slot here, would be equivalent to a false trigger operator take
        committee.members[index].advance_funds(
            committee_id,
            slot,
            user_pubkey.clone(),
            pegout_id.to_vec(),
            pubkey,
            0,
        )?;
    }

    let txid = advance_txid(committee, operator_index, slot_index)?;
    committee.members[operator_index].advance_funds_registered(
        committee_id,
        slot_index,
        pegout_id.to_vec(),
        &operator_pubkey,
        &txid,
    )?;
    if !chr.funds_advanced {
        for (index, member) in committee.members.iter().enumerate() {
            if index != operator_index {
                member.advance_funds_registered(committee_id, slot, id.clone(), &pubkey, &txid)?;
            }
        }
    }

    set_drp_input(
        &committee,
        committee_id,
        members_len,
        operator_index,
        op_wins,
    )?;

    if should_wait {
        let additional_blocks = committee.settings.long_timelock + 1300;

        info!(
            "Starting mining {} blocks in loop to ensure challenges and DRP txs are dispatched...",
            additional_blocks
        );
        wait_for_blocks(
            &committee.bitcoin_client,
            get_blocks_to_wait() + additional_blocks as u32,
        )?;
    }

    info!("Challenge test complete.");
    Ok(operator_index)
}

fn set_drp_input(
    committee: &Committee,
    committee_id: Uuid,
    members_len: usize,
    op_index: usize,
    op_wins: bool,
) -> Result<()> {
    let operator = &committee.members[op_index];

    // Set DRP Operator input for each Watchtower
    for wt_index in 0..members_len {
        if wt_index == op_index {
            continue;
        }

        let drp_pid = get_dispute_channel_pid(committee_id, op_index, wt_index);

        match VERIFIER {
            DRPVerifier::Union => {
                info!("Setting DRP inputs for Watchtower {} and Operator {} for the union verifier. DRP PID: {}", wt_index, op_index, drp_pid);

                // Proover set the groth16 proof as input. This came from the job operator dispatcher. Only the operator should set it as input
                let proof_input = hex::decode(GROTH16_PROOF)?;

                // Operator is the only one that set the proof input.
                set_program_input(&operator.bitvmx, drp_pid, 2, proof_input)?;
            }
            DRPVerifier::Generic => {
                // name the variables in a way that can be indexed by word
                let signature = sign_winternitz_message(&hex::decode("00000000").unwrap(), 0);

                let dispute_core_pid = get_dispute_core_pid(
                    committee_id,
                    &committee.members[wt_index].keyring.take_pubkey.unwrap(),
                );

                info!("Setting DRP inputs for Watchtower {} and Operator {} for the generic verifier. Dispute Core PID: {}. DRP PID: {}", wt_index, op_index, dispute_core_pid, drp_pid);

                // Both, operator and watchtower should set this value
                operator.bitvmx.set_witness(
                    dispute_core_pid,
                    "previous_input_0".to_string(),
                    WitnessTypes::Winternitz(signature.clone()),
                )?;

                committee.members[wt_index].bitvmx.set_witness(
                    dispute_core_pid,
                    "previous_input_0".to_string(),
                    WitnessTypes::Winternitz(signature),
                )?;

                // Fake data generation. DO NOT USE IN PRODUCTION.
                let pub_key = derive_winternitz(4, 0);

                // name the variables in a way that can be indexed by word
                committee.members[wt_index].bitvmx.set_var(
                    dispute_core_pid,
                    &"previous_input_0".to_string(),
                    VariableTypes::WinternitzPubKey(pub_key),
                )?;

                let proof = "95cfdd232b91f19d503f5fbfed38fe37f168078a48e9ddff6a9f09678d8533052dca75754e3fe355a03fe3c641ba5635af4187818743703d246f1abe597f7b19ea2c5249a6cd8e88ef4bcf3ba580f6bb6270458d2a8f8c05c77926ac7b6d04ac652b5a03ad8645dbf54900b64d1203e638c4d9fb169c03e807d25e757f9cf326";
                let proof_input = hex::decode(proof).unwrap();

                // Operator is the only one that set the proof input.
                set_program_input(&operator.bitvmx, drp_pid, 2, proof_input)?;
            }
            DRPVerifier::Demo => {
                info!("Setting DRP inputs for Watchtower {} and Operator {} for the demo verifier. DRP PID: {}", wt_index, op_index, drp_pid);
                // Force someone to win
                let data = if op_wins {
                    "11111111".to_string()
                } else {
                    "00000000".to_string()
                };
                let input_pos = 0;

                let set_input_1 = VariableTypes::Input(hex::decode(data).unwrap());
                operator
                    .bitvmx
                    .set_var(drp_pid, &program_input(input_pos, None), set_input_1)?;
            }
        }
    }
    Ok(())
}

fn get_and_increment_slot_index() -> usize {
    unsafe {
        let current_index = SLOT_INDEX_COUNTER;
        SLOT_INDEX_COUNTER += 1;
        current_index
    }
}

fn confirm_to_continue() {
    if NETWORK == Network::Regtest {
        return;
    }

    if !ask_user_confirmation(
        format!("Running in {} network. Do you want to continue?", NETWORK).as_str(),
    ) {
        print!("Operation cancelled by user.\n");
        std::process::exit(0);
    }
}

fn get_master_wallet() -> Result<MasterWallet> {
    let wallet = MasterWallet::new(
        NETWORK,
        load_private_key_from_env(NETWORK),
        load_change_key_from_env(NETWORK),
    )?;
    Ok(wallet)
}

fn get_user() -> Result<User> {
    let id = if NETWORK == Network::Testnet {
        "testnet_user_1"
    } else if NETWORK == Network::Testnet4 {
        "testnet4_user_1"
    } else {
        "user_1"
    };

    let user = User::new(id)?;
    Ok(user)
}

fn pegin_setup(
    pegin_quantity: usize,
    set_user_speedup: bool,
) -> Result<(Committee, User, MasterWallet)> {
    let mut wallet = get_master_wallet()?;
    let committee = committee(&mut wallet)?;
    let mut user = get_user()?;

    let amount = STREAM_DENOMINATION + user.get_request_pegin_fees();

    fund_user_pegin_utxos(&mut wallet, &mut user, amount, pegin_quantity)?;
    if set_user_speedup {
        fund_user_speedup(
            &mut wallet,
            &mut user,
            get_accept_pegin_fee()? * (pegin_quantity * 2) as u64,
        )?;
    }

    Ok((committee, user, wallet))
}

fn get_user_take_fee() -> Result<u64, anyhow::Error> {
    match NETWORK {
        Network::Regtest => Ok(3000),
        Network::Testnet | Network::Testnet4 => Ok(300),
        _ => Err(anyhow::anyhow!("Unsupported network")),
    }
}

fn get_accept_pegin_fee() -> Result<u64, anyhow::Error> {
    match NETWORK {
        Network::Regtest => Ok(5000),
        Network::Testnet | Network::Testnet4 => Ok(300),
        _ => Err(anyhow::anyhow!("Unsupported network")),
    }
}

fn get_advance_funds_fee() -> Result<u64, anyhow::Error> {
    match NETWORK {
        Network::Regtest => Ok(3000),
        Network::Testnet | Network::Testnet4 => Ok(300),
        _ => Err(anyhow::anyhow!("Unsupported network")),
    }
}

fn get_blocks_to_wait() -> u32 {
    match NETWORK {
        Network::Regtest => {
            if HIGH_FEE_NODE_ENABLED {
                20 + PEGIN_CONFIRMATIONS as u32
            } else {
                2 + PEGIN_CONFIRMATIONS as u32
            }
        }
        Network::Testnet | Network::Testnet4 => 1,
        _ => Err(anyhow::anyhow!("Unsupported network")).unwrap(),
    }
}

fn wait_for_blocks(bitcoin_client: &BitcoinWrapper, mut blocks: u32) -> Result<()> {
    bitcoin_client.wait_for_blocks(blocks)?;

    if NETWORK != Network::Regtest {
        while ask_user_confirmation(
            format!("{} blocks waited. Wait for an extra block?: ", blocks).as_str(),
        ) {
            blocks += 1;
            bitcoin_client.wait_for_blocks(1)?;
        }
    }
    Ok(())
}

/// Watchtowers of a challenge against `op_index`: every other member.
fn watchtowers(committee: &Committee, op_index: usize) -> Vec<usize> {
    (0..committee.members.len())
        .filter(|index| *index != op_index)
        .collect()
}

fn shutdown_watchtowers(committee: &Committee, wts: &[usize]) {
    for wt_index in wts {
        info!("Shutting down watchtower {}", wt_index);
        committee.members[*wt_index].bitvmx.shutdown();
    }
}

/// Blocks to allow for the advance, deposit, kickoff and challenge inclusion.
fn kickoff_budget() -> u32 {
    (3 * get_blocks_to_wait()).max(PEGIN_CONFIRMATIONS as u32 + 20)
        + 2 * PEGIN_CONFIRMATIONS as u32
        + 20
}

/// Once every OP STOPPER of the reveal is consumed, the operator starts the reveal claim gate,
/// claims its SUCCESS after `claim_gate_timelock` and dispatches OPERATOR_WON_TX.
fn wait_for_reveal_claim(
    committee: &Committee,
    watcher: &mut TxWatcher,
    op_index: usize,
    slot_index: usize,
) -> Result<()> {
    let settings = &committee.settings;
    let reaction = 2 * settings.pegin_confirmations as u32 + 10;
    let gate = indexed_name(REVEAL_CLAIM_GATE, slot_index);
    watcher.wait_for(
        committee,
        op_index,
        &[ClaimGate::tx_start(&gate)],
        settings.challenge_not_settled_timelock as u32 + reaction,
    )?;
    watcher.wait_for(
        committee,
        op_index,
        &[ClaimGate::tx_success(&gate)],
        settings.claim_gate_timelock as u32 + reaction,
    )?;
    watcher.wait_for(
        committee,
        op_index,
        &[indexed_name(OPERATOR_WON_TX, op_index)],
        reaction,
    )
}

/// Tracks the protocol transactions a member reports as mined. Every protocol transaction with
/// the requested confirmations reaches the member client as `Transaction(pid, status, name)`, so
/// any transaction can be awaited by name, whichever protocol and node dispatches it.
#[derive(Default)]
struct TxWatcher {
    seen: HashSet<String>,
}

impl TxWatcher {
    fn seen(&self, name: &str) -> bool {
        self.seen.contains(name)
    }

    fn record(&mut self, message: &OutgoingBitVMXApiMessages) {
        if let OutgoingBitVMXApiMessages::Transaction(_, _, Some(name)) = message {
            if self.seen.insert(name.clone()) {
                info!("Mined {}", name);
            }
        }
    }

    fn drain(&mut self, member: &Member) -> Result<()> {
        while let Some((message, _)) = member.bitvmx.get_message()? {
            self.record(&message);
        }
        Ok(())
    }

    /// Mines one block at a time until `member` reports every name as mined.
    fn wait_for(
        &mut self,
        committee: &Committee,
        member: usize,
        names: &[String],
        max_blocks: u32,
    ) -> Result<()> {
        info!("Waiting up to {} blocks for {:?}", max_blocks, names);
        for _ in 0..=max_blocks {
            self.drain(&committee.members[member])?;
            if names.iter().all(|name| self.seen(name)) {
                return Ok(());
            }
            self.next_block(committee)?;
        }
        self.drain(&committee.members[member])?;
        let missing: Vec<&String> = names.iter().filter(|name| !self.seen(name)).collect();
        if missing.is_empty() {
            return Ok(());
        }
        anyhow::bail!(
            "Timed out after {} blocks waiting for {:?}",
            max_blocks,
            missing
        )
    }

    /// Mines one block at a time until every txid has at least one confirmation. Unlike
    /// `wait_for`, it does not wait for the protocol confirmations.
    fn wait_for_inclusion(
        &mut self,
        committee: &Committee,
        member: usize,
        txids: &[Txid],
        max_blocks: u32,
    ) -> Result<()> {
        info!(
            "Waiting up to {} blocks for {:?} inclusion",
            max_blocks, txids
        );
        for _ in 0..=max_blocks {
            self.drain(&committee.members[member])?;
            let mut included = true;
            for txid in txids {
                included &= committee
                    .bitcoin_client
                    .get_raw_transaction_info(txid)
                    .ok()
                    .flatten()
                    .is_some_and(|info| info.confirmations.unwrap_or(0) > 0);
            }
            if included {
                return Ok(());
            }
            self.next_block(committee)?;
        }
        anyhow::bail!(
            "Timed out after {} blocks waiting for {:?} inclusion",
            max_blocks,
            txids
        )
    }

    /// Txid of a protocol transaction, as built by `member`.
    fn txid(&mut self, member: &Member, pid: Uuid, name: &str) -> Result<Txid> {
        member
            .bitvmx
            .get_transaction_by_name(pid, name.to_string())?;
        loop {
            let message = member
                .bitvmx
                .wait_message(Some(macros::TIMEOUT_SECS), None)?;
            match message {
                OutgoingBitVMXApiMessages::TransactionInfo(id, tx_name, tx)
                    if id == pid && tx_name == name =>
                {
                    return Ok(tx.compute_txid());
                }
                OutgoingBitVMXApiMessages::NotFound(id, _) if id == pid => {
                    anyhow::bail!("{} not found in program {}", name, pid)
                }
                other => self.record(&other),
            }
        }
    }

    fn next_block(&self, committee: &Committee) -> Result<()> {
        committee.bitcoin_client.wait_for_blocks(1)?;
        // Let the nodes process the block news before checking again.
        thread::sleep(Duration::from_secs(1));
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct ChallengeReason {
    pub pegout_id: bool,
    pub operator_pubkey: bool,
    pub slot_index: bool,
    pub funds_advanced: bool,
}

impl ChallengeReason {
    fn none() -> Self {
        Self {
            pegout_id: false,
            operator_pubkey: false,
            slot_index: false,
            funds_advanced: false,
        }
    }

    // fn pegout_id() -> Self {
    //     let mut r = Self::none();
    //     r.pegout_id = true;
    //     r
    // }

    // fn operator_pubkey() -> Self {
    //     let mut r = Self::none();
    //     r.operator_pubkey = true;
    //     r
    // }

    // fn slot_index() -> Self {
    //     let mut r = Self::none();
    //     r.slot_index = true;
    //     r
    // }

    fn funds_advanced() -> Self {
        let mut r = Self::none();
        r.funds_advanced = true;
        r
    }

    // fn all() -> Self {
    //     ChallengeReason {
    //         pegout_id: true,
    //         operator_pubkey: true,
    //         slot_index: true,
    //         funds_advanced: true,
    //     }
    // }
}
