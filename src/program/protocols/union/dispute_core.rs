use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::types::ResultDisposition;
use crate::{
    bitvmx::Context,
    error_handling::{is_fatal, send_error_report, try_send_error_report},
    errors::BitVMXError,
    program::{
        participant::{ParticipantKeyDeclaration, ParticipantKeys, ParticipantRole, PublicKeyType},
        protocols::{
            claim::{ClaimGate, CLAIM_GATE_START, CLAIM_GATE_STOP, CLAIM_GATE_SUCCESS},
            dispute::{self, program_input_prev_prefix, program_input_prev_protocol},
            protocol_handler::{action_wins_prefix, ErrorNews, ProtocolContext, ProtocolHandler},
            union::{
                common::{
                    add_speedups, collect_input_signatures, create_transaction_reference,
                    double_indexed_name, estimate_fee, extract_double_index, extract_index,
                    extract_index_from_claim_gate, first_unspent_reveal_stopper,
                    get_accept_pegin_pid, get_dispatch_action, get_dispute_channel_pid,
                    get_dispute_core_pid, get_dispute_pair_key_name, get_full_penalization_pid,
                    get_initial_deposit_output_type, get_my_idx,
                    get_op_disabler_directory_output_value, get_reveal_output_value, indexed_name,
                    is_reveal_stopper_consumed, lazy_disabler_height, load_penalized_member,
                    reveal_challenge_settled_vout, reveal_claim_start_height,
                    reveal_op_stopper_vout, save_kickoff_height, save_reveal_stopper_consumed,
                    send_dispute_tx_notification, set_my_idx, triple_indexed_name,
                    unspendable_placeholder_output, InputSigningInfo, WinternitzData,
                    REVEAL_CLAIM_START_VOUT,
                },
                dispute_core_claim_gate::{
                    ClaimGateAction, CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                    CLAIM_GATE_START_STOP_LEAF, CLAIM_GATE_START_SUCCESS_LEAF,
                },
                dispute_transaction_tree::validate_member_count,
                scripts,
                types::*,
            },
        },
        variables::{PartialUtxo, VariableTypes, WitnessTypes},
        witness,
    },
    spv_proof::get_spv_proof,
    types::{
        ErrorReport, ErrorReportKind, ErrorScope, OutgoingBitVMXApiMessages, ProgramContext,
        PROGRAM_TYPE_ACCEPT_PEGIN, PROGRAM_TYPE_DISPUTE_CORE, PROGRAM_TYPE_DRP,
        PROGRAM_TYPE_FULL_PENALIZATION,
    },
};
use bitcoin::{Amount, OutPoint, PublicKey, ScriptBuf, Transaction, Txid, Witness};
use bitcoin_coordinator::{types::CoordinatorNews, MonitorTarget, NewsKind, TransactionStatus};
use bitcoin_scriptexec::scriptint_vec;
use core::result::Result::Ok;
use key_manager::winternitz::{message_bytes_length, WinternitzPublicKey, WinternitzType};
use key_manager::{key_type::BitcoinKeyType, winternitz::WinternitzSignature};
use protocol_builder::{
    builder::Protocol,
    graph::graph::GraphOptions,
    scripts::{
        check_aggregated_signature, op_return_script, timelock, verify_signature,
        verify_winternitz_signature_timelock, ProtocolScript, SignMode,
    },
    types::{
        connection::{InputSpec, OutputSpec},
        input::{SighashType, SpendMode},
        output::{AmountType, SpeedupData},
        InputArgs, OutputType, Utxo,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{error, info, warn};
use uuid::Uuid;

pub const PEGOUT_ID: &str = "PEGOUT_ID";
pub const PEGOUT_ID_KEY: &str = "PEGOUT_ID_KEY";
pub const PEGOUT_ID_KEY_WORDS: usize = 8; // Number of words the PEGOUT_ID_KEY is split into (32 bytes / 4 bytes per key)
pub const CHALLENGE_KEY: &str = "CHALLENGE_KEY";
pub const SLOT_ID_KEY: &str = "SLOT_ID_KEY";
const SLOT_ID_KEYS: &str = "SLOT_ID_KEYS";
const PEGOUT_ID_KEYS: &str = "PEGOUT_ID_KEYS";
const MEMBERS_SLOT_ID_KEYS: &str = "MEMBERS_SLOT_ID_KEYS";
const MEMBERS_PEGOUT_ID_KEYS: &str = "MEMBERS_PEGOUT_ID_KEYS";
const INIT_CHALLENGE_SLOT: &str = "INIT_CHALLENGE_SLOT";
/// What this watchtower decided at the kickoff of a slot, per slot.
const KICKOFF_DECISION: &str = "KICKOFF_DECISION";
/// `TWO_DISPUTE_PAIR_<slot>` is the other slot while `TWO_DISPUTE_PENALIZATION_TX` of the pair is
/// registered and not yet settled. Both slots of the pair carry it.
const TWO_DISPUTE_PAIR: &str = "TWO_DISPUTE_PAIR";
/// `TWO_DISPUTE_CONFIRMED_<min>_<max>`: the double reveal penalty of the pair was confirmed.
const TWO_DISPUTE_CONFIRMED: &str = "TWO_DISPUTE_CONFIRMED";
/// `TWO_DISPUTE_DONE_<slot>` is the other slot of a confirmed pair. It marks replays.
const TWO_DISPUTE_DONE: &str = "TWO_DISPUTE_DONE";
/// `TWO_DISPUTE_RELEASED_<min>_<max>`: the pair could not confirm, so it is never paired again.
const TWO_DISPUTE_RELEASED: &str = "TWO_DISPUTE_RELEASED";
/// `REVEAL_REACTED_<slot>`: the normal reaction to the reveal of the slot was committed.
const REVEAL_REACTED: &str = "REVEAL_REACTED";
const CLAIM_INIT_MINED: &str = "CLAIM_INIT_MINED";
const WT_START_ENABLER_DISPATCHED: &str = "WT_START_ENABLER_DISPATCHED";

pub const OP_COSIGN_SLOT_KEY: &str = "OP_COSIGN_SLOT_KEY";
pub const OP_COSIGN_PEGOUT_ID_KEY: &str = "OP_COSIGN_PEGOUT_ID_KEY";
pub const WT_COSIGN_SLOT_KEY: &str = "WT_COSIGN_SLOT_KEY";
pub const WT_COSIGN_PEGOUT_ID_KEY: &str = "WT_COSIGN_PEGOUT_ID_KEY";

const CLAIM_GATE_FEE: u64 = 335; // TODO: Validate this value

/// WT_NO_CHALLENGE_TX pays this multiple of the estimated fee for its inputs and outputs, so it
/// keeps a margin over the relay floor without taking the whole input value.
const WT_NO_CHALLENGE_FEE_MULTIPLIER: u64 = 4;

/// Fee of WT_NO_CHALLENGE_TX: a multiple of the estimated fee for its two inputs and its two
/// outputs (change and speedup) at 1 sat/vB. Every participant gets the same value.
fn wt_no_challenge_fee() -> u64 {
    WT_NO_CHALLENGE_FEE_MULTIPLIER * estimate_fee(2, 2, 1)
}

pub const OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF: usize = 0;
pub const OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF: usize = 1;
pub const OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF: usize = 2;
const RECOVER_DISPUTE_FUNDS_INPUT: usize = 0;
pub const WT_START_ENABLER_TX_DISABLER_LEAF: usize = 0;
// Leaf and input index of the PROTOCOL_FUNDING_TX outputs spent by the start enablers, initial deposit and self-disablers
pub const PROTOCOL_FUNDING_OWNER_LEAF: usize = 0;
const PROTOCOL_FUNDING_OWNER_INPUT: usize = 0;

// PROTOCOL_FUNDING_TX output layout. Every dispute core has the WT_START_ENABLER_TX output (0);
// an operator's core also has the OP_INITIAL_DEPOSIT_TX output (1). The speedup output follows
// them, so a watchtower's core has it one position earlier than an operator's. The change
// output, when added, is always the last one, so the speedup is not always the penultimate one.
const PROTOCOL_FUNDING_WT_START_ENABLER_VOUT: usize = 0;
const PROTOCOL_FUNDING_OP_INITIAL_DEPOSIT_VOUT: usize = 1;
const PROTOCOL_FUNDING_WT_SPEEDUP_VOUT: usize = 1;
const PROTOCOL_FUNDING_OP_SPEEDUP_VOUT: usize = 2;

/// Index of the speedup output of PROTOCOL_FUNDING_TX for a dispute core owned by a member with
/// this role.
fn protocol_funding_speedup_vout(role: &ParticipantRole) -> usize {
    match role {
        ParticipantRole::Prover => PROTOCOL_FUNDING_OP_SPEEDUP_VOUT,
        ParticipantRole::Verifier => PROTOCOL_FUNDING_WT_SPEEDUP_VOUT,
    }
}

const REVEAL_INPUT_TX_REVEAL_INDEX: usize = 0;
const REVEAL_INPUT_TX_REVEAL_LEAF: usize = 0;
const REVEAL_INPUT_TX_COMMITTEE_LEAF: usize = 1;

const WT_INIT_CHALLENGE_COSIGN_INDEX: usize = 0;
const WT_INIT_CHALLENGE_TX_COSIGN_LEAF: usize = 0;
const WT_INIT_CHALLENGE_TX_TIMELOCK_LEAF: usize = 1;
pub const WT_INIT_CHALLENGE_TX_COSIGN_DISABLER_LEAF: usize = 2;

const WT_INIT_CHALLENGE_COSIGN_VOUT: u32 = 0;
/// Output of WT_INIT_CHALLENGE_TX spent by CHALLENGE_SETTLED_TX. It only exists once the
/// watchtower has started the challenge.
const WT_INIT_CHALLENGE_SETTLED_ENABLER_VOUT: u32 = 1;
/// Output of OP_CLAIM_GATE_<wt>_<op>_SUCCESS spent by OP_WON_CHALLENGE_TX. Vout 0 is the
/// penalization action output.
const OP_CLAIM_SUCCESS_WON_CHALLENGE_VOUT: u32 = 1;

// REVEAL_INPUT_TX claim gate. The CLAIM_START output has a single leaf, spent by START. The
// CHALLENGE SETTLED outputs have a single leaf, spent by CHALLENGE_NO_SETTLED_TX.
const REVEAL_CLAIM_START_LEAF: usize = 0;
const REVEAL_CHALLENGE_NOT_SETTLED_LEAF: usize = 0;
const REVEAL_OP_STOPPER_LEAF: usize = 0;
/// Output of the reveal claim gate STOP transaction reserved for
/// OP_CLAIM_STOPPED_PENALIZATION_TX. The watchtower speedup follows it.
const REVEAL_CLAIM_STOP_ENABLER_VOUT: u32 = 0;
/// Output of the reveal claim gate SUCCESS transaction that enables OPERATOR_WON_TX.
const REVEAL_CLAIM_SUCCESS_WON_VOUT: u32 = 0;

// CLAIM_INIT_TX output layout. Vouts 0..=4 are produced by the two ClaimGate::new calls in
// create_claim_init: the WT gate adds the exclusive success output (0), its start output (1) and
// its stopper (2); the OP gate adds its start output (3) and its stopper (4). The two speedups
// are appended afterwards. Keep these in sync with ClaimGate::new.
const CLAIM_INIT_WT_STOPPER_VOUT: u32 = 2;
const CLAIM_INIT_OP_STOPPER_VOUT: u32 = 4;
const CLAIM_INIT_WT_SPEEDUP_OUTPUT_OFFSET_FROM_END: u32 = 2;
const CLAIM_INIT_OP_SPEEDUP_OUTPUT_OFFSET_FROM_END: u32 = 1;

const OP_COSIGN_INIT_CHALLENGE_INDEX: usize = 0;
const OP_COSIGN_TX_TIMELOCK_LEAF: usize = 0;

const COSIGN_SLOT_SIZE: usize = 4;
/// Message sizes in bytes of the Winternitz keys declared in a dispute core.
const SLOT_ID_SIZE: usize = 2; // u16 slot id
const PEGOUT_ID_WORD_SIZE: usize = 4;
const PEGOUT_ID_SIZE: usize = PEGOUT_ID_KEY_WORDS * PEGOUT_ID_WORD_SIZE;
const CHALLENGE_SIZE: usize = 1;

/// What this watchtower decided at the reimbursement kickoff of a slot.
#[derive(Debug, Clone, Copy, PartialEq)]
enum KickoffDecision {
    /// The kickoff was validated, so no challenge was sent.
    Valid,
    /// The kickoff was not validated and CHALLENGE_TX was dispatched.
    Rejected,
    /// The operator was already penalized, so a lazy disabler was dispatched instead.
    LazyDisabled,
}

impl KickoffDecision {
    fn to_number(self) -> u32 {
        match self {
            KickoffDecision::Valid => 0,
            KickoffDecision::Rejected => 1,
            KickoffDecision::LazyDisabled => 2,
        }
    }

    fn from_number(number: u32) -> Result<Self, BitVMXError> {
        match number {
            0 => Ok(KickoffDecision::Valid),
            1 => Ok(KickoffDecision::Rejected),
            2 => Ok(KickoffDecision::LazyDisabled),
            other => Err(BitVMXError::InvalidParameter(format!(
                "unknown kickoff decision {other}"
            ))),
        }
    }
}

/// Why a reveal registered no sub-dispute.
#[derive(Debug, PartialEq)]
enum SkipReason {
    /// This watchtower validated the kickoff.
    KickoffValid,
    /// The operator was already penalized at the kickoff.
    KickoffLazyDisabled,
    /// The pair's sub-dispute was already used for another slot.
    PairUsed { used_slot: u32 },
}

/// Result of trying to register the sub-dispute of a reveal.
#[derive(Debug, PartialEq)]
enum ChallengeOutcome {
    /// WT_INIT_CHALLENGE_TX is registered for `slot`, now or by an earlier delivery of the news.
    Registered { slot: usize },
    /// Nothing was registered, on purpose.
    Skipped(SkipReason),
}

/// What a watchtower registered in reaction to a reveal.
#[derive(Debug, PartialEq)]
enum RevealReaction {
    /// The operator is not penalized, so the reveal was challenged.
    Challenged,
    /// The operator is not penalized and the reveal deliberately registered no sub-dispute.
    Skipped(SkipReason),
    /// STOP_OP_WON_TX was registered.
    StopDispatched,
    /// STOP_OP_WON_TX could not be dispatched, so the reveal was challenged.
    ChallengeDispatched { stop_error: String },
}

/// Output types of the claim gate that starts at REVEAL_INPUT_TX. They are the same for every
/// slot of an operator.
#[derive(Clone)]
struct RevealOutputs {
    /// REVEAL_INPUT_TX vout 0. Key path: TWO_DISPUTE_PENALIZATION_TX and STOP_OP_WON_TX. Leaf:
    /// the operator after `challenge_not_settled_timelock`, spent by the gate START.
    claim_start: OutputType,
    /// START vout 0. Leaves: committee signature (STOP) and `claim_gate_timelock` (SUCCESS).
    start: OutputType,
    /// REVEAL_INPUT_TX OP STOPPER of a watchtower.
    op_stopper: OutputType,
    /// REVEAL_INPUT_TX CHALLENGE SETTLED output of a watchtower. Key path: CHALLENGE_SETTLED_TX.
    /// Leaf: CHALLENGE_NO_SETTLED_TX after `challenge_not_settled_timelock`.
    challenge_settled: OutputType,
    /// SUCCESS vout 0, spent by OPERATOR_WON_TX with the take aggregated key.
    won_enabler: OutputType,
}

enum DisputeCoreTxType {
    WtStartEnabler {
        wt_index: usize,
    },
    ProtocolFunding,
    OperatorDisablerDirectory {
        wt_index: usize,
        op_index: usize,
    },
    WatchtowerDisablerDirectory {
        wt_index: usize,
        op_index: usize,
    },
    OperatorTake {
        op_index: usize,
        slot_index: usize,
        block_height: Option<u32>,
    },
    OperatorWon {
        op_index: usize,
        slot_index: usize,
        block_height: Option<u32>,
    },
    Challenge {
        slot_index: usize,
        block_height: Option<u32>,
    },
    WatchtowerNoChallenge {
        wt_index: usize,
        op_index: usize,
        block_height: Option<u32>,
    },
    OperatorNoCosign {
        wt_index: usize,
        op_index: usize,
        block_height: Option<u32>,
    },
    OperatorCosign {
        wt_index: usize,
        op_index: usize,
    },
    ClaimInit {
        wt_index: usize,
        op_index: usize,
        block_height: Option<u32>,
    },
    RevealInput {
        slot_index: usize,
    },
    InputNotRevealed {
        slot_index: usize,
        block_height: Option<u32>,
    },
    WtStopperConsumer {
        wt_index: usize,
        op_index: usize,
        slot_index: usize,
    },
    TwoDisputePenalization {
        slot_index_prev: usize,
        slot_index_curr: usize,
    },
    PenalizationStopOperatorWon {
        wt_index: usize,
        op_index: usize,
        slot_index: usize,
    },
    ChallengeSettled {
        wt_index: usize,
        op_index: usize,
        slot_index: usize,
    },
    OperatorWonChallenge {
        wt_index: usize,
        op_index: usize,
        slot_index: usize,
    },
    OperatorClaimStoppedPenalization {
        wt_index: usize,
        op_index: usize,
        slot_index: usize,
    },
    PenalizationOperatorLazyDisabler {
        wt_index: usize,
        op_index: usize,
        slot_index: usize,
        block_height: Option<u32>,
    },
    PenalizationWatchtowerCosignDisabler {
        wt_index: usize,
        op_disabler_directory_index: usize,
        op_index: usize,
    },
    PenalizationWatchtowerDisabler {
        wt_index: usize,
        op_disabler_directory_index: usize,
        op_index: usize,
    },
}

impl DisputeCoreTxType {
    pub fn tx_name(&self) -> String {
        match self {
            DisputeCoreTxType::WtStartEnabler { .. } => WT_START_ENABLER_TX.to_string(),
            DisputeCoreTxType::ProtocolFunding => PROTOCOL_FUNDING_TX.to_string(),
            DisputeCoreTxType::OperatorDisablerDirectory { wt_index, op_index } => {
                double_indexed_name(OP_DISABLER_DIRECTORY_TX, *wt_index, *op_index)
            }
            DisputeCoreTxType::WatchtowerDisablerDirectory { wt_index, op_index } => {
                double_indexed_name(WT_DISABLER_DIRECTORY_TX, *wt_index, *op_index)
            }
            DisputeCoreTxType::OperatorTake { op_index, .. } => {
                indexed_name(OPERATOR_TAKE_TX, *op_index)
            }
            DisputeCoreTxType::OperatorWon { op_index, .. } => {
                indexed_name(OPERATOR_WON_TX, *op_index)
            }
            DisputeCoreTxType::Challenge { slot_index, .. } => {
                indexed_name(CHALLENGE_TX, *slot_index)
            }
            DisputeCoreTxType::WatchtowerNoChallenge {
                wt_index, op_index, ..
            } => double_indexed_name(WT_NO_CHALLENGE_TX, *wt_index, *op_index),
            DisputeCoreTxType::OperatorNoCosign {
                wt_index, op_index, ..
            } => double_indexed_name(OP_NO_COSIGN_TX, *wt_index, *op_index),
            DisputeCoreTxType::OperatorCosign { wt_index, op_index } => {
                double_indexed_name(OP_COSIGN_TX, *wt_index, *op_index)
            }
            DisputeCoreTxType::ClaimInit {
                wt_index, op_index, ..
            } => double_indexed_name(CLAIM_INIT_TX, *wt_index, *op_index),
            DisputeCoreTxType::RevealInput { slot_index } => {
                indexed_name(REVEAL_INPUT_TX, *slot_index)
            }
            DisputeCoreTxType::InputNotRevealed { slot_index, .. } => {
                indexed_name(INPUT_NOT_REVEALED_TX, *slot_index)
            }
            DisputeCoreTxType::WtStopperConsumer {
                wt_index,
                op_index,
                slot_index,
            } => triple_indexed_name(WT_STOPPER_CONSUMER_TX, *wt_index, *op_index, *slot_index),
            DisputeCoreTxType::TwoDisputePenalization {
                slot_index_prev,
                slot_index_curr,
            } => {
                let (min, max) = if slot_index_prev < slot_index_curr {
                    (*slot_index_prev, *slot_index_curr)
                } else {
                    (*slot_index_curr, *slot_index_prev)
                };
                double_indexed_name(TWO_DISPUTE_PENALIZATION_TX, min, max)
            }
            DisputeCoreTxType::PenalizationStopOperatorWon {
                wt_index,
                op_index,
                slot_index,
            } => triple_indexed_name(STOP_OP_WON_TX, *wt_index, *op_index, *slot_index),
            DisputeCoreTxType::ChallengeSettled {
                wt_index,
                op_index,
                slot_index,
            } => triple_indexed_name(CHALLENGE_SETTLED_TX, *wt_index, *op_index, *slot_index),
            DisputeCoreTxType::OperatorWonChallenge {
                wt_index,
                op_index,
                slot_index,
            } => triple_indexed_name(OP_WON_CHALLENGE_TX, *wt_index, *op_index, *slot_index),
            DisputeCoreTxType::OperatorClaimStoppedPenalization {
                wt_index,
                op_index,
                slot_index,
            } => triple_indexed_name(
                OP_CLAIM_STOPPED_PENALIZATION_TX,
                *wt_index,
                *op_index,
                *slot_index,
            ),
            DisputeCoreTxType::PenalizationOperatorLazyDisabler {
                wt_index,
                op_index,
                slot_index,
                ..
            } => triple_indexed_name(OP_LAZY_DISABLER_TX, *wt_index, *op_index, *slot_index),
            DisputeCoreTxType::PenalizationWatchtowerCosignDisabler {
                wt_index,
                op_disabler_directory_index,
                op_index,
            } => triple_indexed_name(
                WT_COSIGN_DISABLER_TX,
                *wt_index,
                *op_disabler_directory_index,
                *op_index,
            ),
            DisputeCoreTxType::PenalizationWatchtowerDisabler {
                wt_index,
                op_disabler_directory_index,
                op_index,
            } => triple_indexed_name(
                WT_DISABLER_TX,
                *wt_index,
                *op_disabler_directory_index,
                *op_index,
            ),
        }
    }

    pub fn block_height(&self) -> Option<u32> {
        match self {
            DisputeCoreTxType::OperatorTake { block_height, .. } => *block_height,
            DisputeCoreTxType::OperatorWon { block_height, .. } => *block_height,
            DisputeCoreTxType::Challenge { block_height, .. } => *block_height,
            DisputeCoreTxType::WatchtowerNoChallenge { block_height, .. } => *block_height,
            DisputeCoreTxType::OperatorNoCosign { block_height, .. } => *block_height,
            DisputeCoreTxType::InputNotRevealed { block_height, .. } => *block_height,
            DisputeCoreTxType::ClaimInit { block_height, .. } => *block_height,
            DisputeCoreTxType::PenalizationOperatorLazyDisabler { block_height, .. } => {
                *block_height
            }
            _ => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DisputeCoreProtocol {
    ctx: ProtocolContext,
}

impl ProtocolHandler for DisputeCoreProtocol {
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
        let committee = self.committee(context)?;
        Ok(vec![
            (
                TAKE_AGGREGATED_KEY.to_string(),
                committee.take_aggregated_key.clone(),
            ),
            (
                DISPUTE_AGGREGATED_KEY.to_string(),
                committee.dispute_aggregated_key.clone(),
            ),
        ])
    }

    fn generate_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &mut ProgramContext<BC>,
    ) -> Result<ParticipantKeyDeclaration, BitVMXError> {
        let committee = self.committee(context)?;
        let packet_size = committee.packet_size;
        let data = self.dispute_core_data(context)?;
        let mut keys = vec![];

        let speedup_key = context.key_manager.next_keypair(BitcoinKeyType::P2tr)?;

        keys.push((
            SPEEDUP_KEY.to_string(),
            PublicKeyType::Public(speedup_key.clone()),
        ));

        context.globals.set_var(
            &self.ctx.id,
            SPEEDUP_KEY,
            VariableTypes::PubKey(speedup_key),
        )?;

        let dispute_pair_keys =
            self.get_dispute_pair_keys(&context, data.committee_id, &committee.members)?;

        keys.extend(dispute_pair_keys);

        if self.is_prover(context)? {
            let slot_id_keys =
                self.load_or_create_slot_id_keys(&context, &data.committee_id, &committee)?;

            let pegout_id_keys =
                self.load_or_create_pegout_id_keys(&context, &data.committee_id, &committee)?;

            for slot_index in 0..packet_size as usize {
                keys.push((
                    indexed_name(PEGOUT_ID_KEY, slot_index).to_string(),
                    pegout_id_keys[slot_index].clone(),
                ));

                keys.push((
                    indexed_name(SLOT_ID_KEY, slot_index).to_string(),
                    slot_id_keys[slot_index].clone(),
                ));
            }

            // OP_COSIGN_PEGOUT_ID_KEY should be split in words size. Pegout ID has 32 bytes, then 8 keys of 4 bytes are needed.
            for word in 0..PEGOUT_ID_KEY_WORDS {
                keys.push((
                    double_indexed_name(OP_COSIGN_PEGOUT_ID_KEY, self.ctx.my_idx, word).to_string(),
                    PublicKeyType::Winternitz(
                        context
                            .key_manager
                            .next_winternitz(PEGOUT_ID_WORD_SIZE, WinternitzType::HASH160)?,
                    ),
                ));
            }
            keys.push((
                OP_COSIGN_SLOT_KEY.to_string(),
                PublicKeyType::Winternitz(
                    context
                        .key_manager
                        .next_winternitz(COSIGN_SLOT_SIZE, WinternitzType::HASH160)?,
                ),
            ));
        }

        for slot_index in 0..packet_size as usize {
            keys.push((
                indexed_name(CHALLENGE_KEY, slot_index),
                PublicKeyType::Winternitz(
                    context
                        .key_manager
                        .next_winternitz(CHALLENGE_SIZE, WinternitzType::HASH160)?,
                ),
            ));
        }

        if data.member_index == self.ctx.my_idx {
            for (member_index, member) in committee.members.iter().enumerate() {
                if member.role == ParticipantRole::Prover {
                    keys.push((
                        indexed_name(WT_COSIGN_SLOT_KEY, member_index),
                        PublicKeyType::Winternitz(
                            context
                                .key_manager
                                .next_winternitz(COSIGN_SLOT_SIZE, WinternitzType::HASH160)?,
                        ),
                    ));

                    // WT_COSIGN_PEGOUT_ID_KEY should be split in words size. Pegout ID has 32 bytes, then 8 keys of 4 bytes are needed.
                    for word in 0..PEGOUT_ID_KEY_WORDS {
                        keys.push((
                            double_indexed_name(WT_COSIGN_PEGOUT_ID_KEY, member_index, word)
                                .to_string(),
                            PublicKeyType::Winternitz(
                                context.key_manager.next_winternitz(
                                    PEGOUT_ID_WORD_SIZE,
                                    WinternitzType::HASH160,
                                )?,
                            ),
                        ));
                    }
                }
            }
        }

        ParticipantKeyDeclaration::new(keys, vec![])
    }

    fn build<BC: BitcoinCoordinatorApi>(
        &self,
        keys: Vec<ParticipantKeys>,
        _computed_aggregated: HashMap<String, PublicKey>,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        info!("Building DisputeCoreProtocol for program {}", self.ctx.id);

        set_my_idx(context, self.ctx.id, self.ctx.my_idx)?;
        let committee = self.committee(context)?;
        let dispute_core_data = self.dispute_core_data(context)?;

        validate_member_count(committee.members.len())?;

        self.set_requested_confirmations(context, committee.settings.pegin_confirmations)?;
        self.validate_keys(&keys, context, dispute_core_data.committee_id)?;

        self.set_drp_variables(context, dispute_core_data.committee_id, &committee, &keys)?;

        let mut protocol = self.load_or_create_protocol();
        let settings = &committee.settings;
        let member = &committee.members[dispute_core_data.member_index];
        let mut reimbursement_outputs = vec![];

        self.create_wt_start_enabler_output(&mut protocol, &dispute_core_data, &committee)?;

        let (
            mut init_challenge_cosign_outputs,
            mut claim_init_outputs,
            mut disabler_directory_output,
            mut op_cosign_outputs,
        ) = self.create_wt_start_enabler(
            &mut protocol,
            &dispute_core_data,
            &committee,
            &keys,
            settings,
        )?;

        let reveal_outputs =
            self.reveal_outputs(&committee, &keys, dispute_core_data.member_index)?;

        // If member is an operator create Operator initial deposit and dispute cores
        if member.role == ParticipantRole::Prover {
            self.create_op_initial_deposit(&mut protocol, &committee, &dispute_core_data)?;

            reimbursement_outputs =
                self.create_reimbursement_output(&dispute_core_data, &keys, &committee, &settings)?;

            for i in 0..committee.packet_size as usize {
                self.create_dispute_core(
                    &mut protocol,
                    &committee,
                    &dispute_core_data,
                    i,
                    &keys,
                    reimbursement_outputs[i].clone(),
                    context,
                    &reveal_outputs,
                    &settings,
                )?;

                self.create_two_dispute_penalization(&mut protocol, i, &committee)?;
            }
        }

        // Add speedup output
        protocol.add_transaction_output(
            &PROTOCOL_FUNDING_TX,
            &OutputType::segwit_key(
                SPEEDUP_VALUE,
                keys[dispute_core_data.member_index].get_public(SPEEDUP_KEY)?,
            )?,
        )?;

        // protocol_funding_tx relies on this position to build the speedup UTXO
        let speedup_vout = protocol_funding_speedup_vout(&member.role);
        let funding_outputs = protocol
            .transaction_by_name(&PROTOCOL_FUNDING_TX)?
            .output
            .len();
        if funding_outputs != speedup_vout + 1 {
            return Err(BitVMXError::InvalidParameter(format!(
                "{PROTOCOL_FUNDING_TX} speedup output is at vout {}, expected {speedup_vout}",
                funding_outputs - 1
            )));
        }

        protocol.compute_minimum_output_values()?;
        self.add_funding_change(&mut protocol, &member.dispute_key, &dispute_core_data)?;

        protocol.build(&context.key_manager, &self.ctx.protocol_name)?;
        info!("\n{}", protocol.visualize(GraphOptions::EdgeArrows)?);

        self.save_protocol(protocol)?;

        if member.role == ParticipantRole::Prover {
            self.save_op_utxos(
                context,
                &committee,
                &mut reimbursement_outputs,
                &reveal_outputs,
            )?;
        }

        self.save_wt_utxos(
            context,
            &committee,
            &dispute_core_data,
            &mut init_challenge_cosign_outputs,
            &mut claim_init_outputs,
            &mut disabler_directory_output,
            &mut op_cosign_outputs,
        )?;

        Ok(())
    }

    fn get_transaction_by_name<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!("Getting transaction by name: {}", name);
        if name == PROTOCOL_FUNDING_TX {
            Ok(self.protocol_funding_tx(context)?)
        } else if name == WT_START_ENABLER_TX {
            Ok(self.wt_start_enabler_tx(context)?)
        } else if name == OP_INITIAL_DEPOSIT_TX {
            Ok(self.sign_owner_input(name, context, true)?)
        } else if name.starts_with(REIMBURSEMENT_KICKOFF_TX) {
            super::kickoff::Hold::released(
                &self.ctx,
                &context.key_manager.storage(),
                extract_index(name, REIMBURSEMENT_KICKOFF_TX)?,
            )
        } else if name.starts_with(CHALLENGE_TX) {
            Ok(self.challenge_tx(name, context)?)
        } else if name.starts_with(REVEAL_INPUT_TX) {
            Ok(self.reveal_input_tx(name, context)?)
        } else if name.starts_with(INPUT_NOT_REVEALED_TX) {
            Ok(self.input_not_revealed_tx(name, context)?)
        } else if name.starts_with(RECOVER_DISPUTE_FUNDS_TX) {
            Ok(self.sign_owner_script_input(
                name,
                context,
                RECOVER_DISPUTE_FUNDS_INPUT,
                OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF,
                false,
            )?)
        } else if name == WT_SELF_DISABLER_TX || name == OP_SELF_DISABLER_TX {
            Ok(self.sign_owner_input(name, context, false)?)
        } else if name.starts_with(WT_INIT_CHALLENGE_TX) {
            Ok(self.wt_init_challenge_tx(name, context)?)
        } else if name.starts_with(CLAIM_INIT_TX) {
            Ok(self.claim_init_tx(name, context)?)
        } else if (name.starts_with(WT_CLAIM_GATE) || name.starts_with(OP_CLAIM_GATE))
            && name.ends_with(CLAIM_GATE_START)
        {
            let action = ClaimGateAction::Start;
            Ok(self.claim_gate_tx(context, name, &action.inputs(), action.with_speedup())?)
        } else if name.starts_with(CHALLENGE_NO_SETTLED_TX) {
            Ok(self.claim_gate_tx(context, name, &Self::challenge_no_settled_inputs(), true)?)
        } else if name.starts_with(REVEAL_CLAIM_GATE) && name.ends_with(CLAIM_GATE_START) {
            Ok(self.claim_gate_tx(context, name, &Self::reveal_claim_start_inputs(), true)?)
        } else if name.starts_with(REVEAL_CLAIM_GATE) && name.ends_with(CLAIM_GATE_SUCCESS) {
            Ok(self.claim_gate_tx(context, name, &Self::reveal_claim_success_inputs(), true)?)
        } else if name.starts_with(REVEAL_CLAIM_GATE) && name.contains(CLAIM_GATE_STOP) {
            // The last output is the speedup of the watchtower that owns this STOP
            let (_, wt_index) = Self::reveal_claim_gate_stop_indices(name)?;
            Ok(self.claim_gate_tx(
                context,
                name,
                &Self::reveal_claim_stop_inputs(),
                wt_index == self.ctx.my_idx,
            )?)
        } else {
            Err(BitVMXError::InvalidTransactionName(name.to_string()))
        }
    }

    fn notify_news<BC: BitcoinCoordinatorApi>(
        &self,
        tx_id: Txid,
        vout: Option<u32>,
        tx_status: TransactionStatus,
        context: String,
        program_context: &ProgramContext<BC>,
    ) -> Result<ResultDisposition, BitVMXError> {
        info!("Notified of transaction: {}. Context: {}", tx_id, context);

        let tx_name = self.get_transaction_name_by_id(tx_id)?;

        // The spend of an output this protocol subscribed to: `tx_id` is the spent output's
        // transaction and `tx_status` is the spender's. It never goes through the reveal path.
        if let Some(vout) = vout {
            self.handle_spend_news(program_context, &tx_name, vout, &tx_status)?;
            return Ok(ResultDisposition::Success);
        }

        info!(
            "DisputeCoreProtocol received news of transaction: {}, txid: {} with {} confirmations. Context: {}",
            tx_name, tx_id, tx_status.confirmations(), context
        );

        self.send_tree_tx_spv_notification(program_context, tx_id, &tx_name)?;

        if tx_name == WT_START_ENABLER_TX {
            self.send_owner_spv_notification(program_context, tx_id, UnionTxType::WtStartEnabler)?;
        } else if tx_name == OP_INITIAL_DEPOSIT_TX {
            self.send_owner_spv_notification(
                program_context,
                tx_id,
                UnionTxType::OpInitialDeposit,
            )?;
        } else if tx_name.starts_with(REIMBURSEMENT_KICKOFF_TX) {
            self.handle_reimbursement_kickoff_transaction(
                program_context,
                &tx_status,
                tx_id,
                &tx_name,
            )?;
        } else if tx_name.starts_with(CHALLENGE_TX) {
            let slot_index = extract_index(&tx_name, CHALLENGE_TX)?;
            let kickoff_txid = self.kickoff_txid(slot_index)?;

            self.send_dispute_spv_notification(
                program_context,
                tx_id,
                kickoff_txid,
                slot_index,
                DisputeTxType::Challenge,
            )?;

            self.handle_challenge_tx(program_context, slot_index, &tx_status)?;
        } else if tx_name.starts_with(REVEAL_INPUT_TX) {
            let slot_index = extract_index(&tx_name, REVEAL_INPUT_TX)?;
            let kickoff_txid = self.kickoff_txid(slot_index)?;
            self.send_dispute_spv_notification(
                program_context,
                tx_id,
                kickoff_txid,
                slot_index,
                DisputeTxType::InputRevealed,
            )?;

            // A penalized operator needs the stop of this reveal; a double reveal penalty adds
            // nothing once it is disabled, so the stop comes first.
            if self.penalized_operator_reveal(program_context)? {
                self.handle_reveal_input_tx(program_context, &tx_name, &tx_status)?;
            } else if !self.is_my_dispute_core(program_context)? {
                self.handle_watchtower_reveal(
                    program_context,
                    slot_index,
                    &tx_name,
                    &tx_status,
                    false,
                )?;
            } else if self.handle_double_reveal(program_context, slot_index)? {
                return Ok(ResultDisposition::Success);
            } else {
                self.handle_reveal_input_tx(program_context, &tx_name, &tx_status)?;
            }
        } else if tx_name.starts_with(TWO_DISPUTE_PENALIZATION_TX) {
            if !self.is_my_dispute_core(program_context)?
                && matches!(tx_status, TransactionStatus::Confirmed { .. })
            {
                let (first, second) = extract_double_index(&tx_name)?;
                self.confirm_pair(program_context, first, second)?;
            }
        } else if tx_name.starts_with(INPUT_NOT_REVEALED_TX) {
            let slot_index = extract_index(&tx_name, INPUT_NOT_REVEALED_TX)?;
            let kickoff_txid = self.kickoff_txid(slot_index)?;
            self.send_dispute_spv_notification(
                program_context,
                tx_id,
                kickoff_txid,
                slot_index,
                DisputeTxType::InputNotRevealed,
            )?;
            self.handle_input_not_revealed_tx(program_context, &tx_name, &tx_status)?;
        } else if tx_name.starts_with(CLAIM_INIT_TX) {
            self.handle_claim_init_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(WT_INIT_CHALLENGE_TX) {
            self.handle_wt_init_challenge(program_context, &tx_name, &tx_status)?;
        } else if tx_name.starts_with(OP_COSIGN_TX) {
            self.handle_op_cosign_tx(program_context, &tx_name, &tx_status)?;
        } else if tx_name.starts_with(WT_CLAIM_GATE) {
            self.handle_wt_claim_gate_txs(program_context, &tx_name, &tx_status)?;
        } else if tx_name.starts_with(OP_CLAIM_GATE) {
            self.handle_op_claim_gate_txs(program_context, &tx_name, &tx_status)?;
        } else if tx_name.starts_with(CHALLENGE_NO_SETTLED_TX) {
            self.handle_challenge_no_settled_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(REVEAL_CLAIM_GATE) {
            self.handle_reveal_claim_gate_txs(program_context, &tx_name, &tx_status)?;
        } else if tx_name.starts_with(OP_NO_COSIGN_TX) {
            self.handle_op_no_cosign_tx(program_context, &tx_name)?;
        } else if tx_name.starts_with(WT_NO_CHALLENGE_TX) {
            self.handle_wt_no_challenge_tx(program_context, &tx_name)?;
        }

        Ok(ResultDisposition::Success)
    }

    fn notify_error_news<BC: BitcoinCoordinatorApi>(
        &self,
        error_news: ErrorNews,
        program_context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        match error_news {
            ErrorNews::Monitor(news) => {
                if let (MonitorTarget::SpendingUtxo(outpoint), NewsKind::ProbablyUnreachableUTXO) =
                    (&news.target, &news.kind)
                {
                    self.handle_unreachable_claim_start(program_context, outpoint)?;
                }
            }
            ErrorNews::Coordinator(CoordinatorNews::DispatchError { txid, .. }) => {
                self.handle_two_dispute_dispatch_error(program_context, txid)?;
            }
            ErrorNews::Coordinator(_) => {}
        }
        Ok(())
    }

    fn notify_external_news<BC: BitcoinCoordinatorApi>(
        &self,
        tx_id: Txid,
        _vout: Option<u32>,
        _tx_status: TransactionStatus,
        context: String,
        program_context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        info!(
            "Notified of external transaction: {}, Context: {}",
            tx_id, context
        );

        let (pid, name) = match Context::from_string(&context)? {
            Context::Protocol(program_id, name) => (program_id, name),
            _ => {
                return Err(BitVMXError::InvalidParameter(
                    "Expected Context::Protocol".to_string(),
                ))
            }
        };

        let protocol = self.load_protocol_by_name(&name, pid)?;
        let tx_name = protocol.get_transaction_name_by_id(tx_id)?;

        info!("Notified of external transaction: {}", tx_name);

        if tx_name.starts_with(&action_wins_prefix(&ParticipantRole::Prover)) {
            self.handle_action_wins(program_context, &tx_name, ParticipantRole::Prover, pid)?;
        } else if tx_name.starts_with(&action_wins_prefix(&ParticipantRole::Verifier)) {
            self.handle_action_wins(program_context, &tx_name, ParticipantRole::Verifier, pid)?;
        } else if tx_name == dispute::START_CH {
            self.handle_start_challenge(program_context, pid)?;
        }

        Ok(())
    }

    fn setup_complete<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        // This is called after the protocol is built and ready to be used
        info!(
            id = self.ctx.my_idx,
            "DisputeCoreProtocol {} setup complete", self.ctx.id
        );

        // Automatically get and dispatch the PROTOCOL_FUNDING_TX transaction
        if self.is_my_dispute_core(program_context)? {
            self.dispatch(program_context, DisputeCoreTxType::ProtocolFunding)?;
            // WT_START_ENABLER_TX is dispatched on demand, the first time this watchtower
            // needs to spend one of its outputs (see dispatch_wt_start_enabler_if_needed).
        } else {
            info!(
                id = self.ctx.my_idx,
                "Not my dispute_core, skipping dispatch of {} transaction", PROTOCOL_FUNDING_TX
            );
        }

        Ok(())
    }
}

/// Value of the change output of WT_NO_CHALLENGE_TX: its inputs (the challenge funds and the
/// operator claim gate stopper) minus the speedup output and the fixed fee.
fn wt_no_challenge_change_value(challenge_cost: u64) -> Result<u64, BitVMXError> {
    let change = challenge_cost
        .checked_add(CLAIM_GATE_FEE)
        .and_then(|value| value.checked_add(dust_value()))
        .and_then(|value| value.checked_sub(SPEEDUP_VALUE))
        .and_then(|value| value.checked_sub(wt_no_challenge_fee()))
        .ok_or_else(|| {
            BitVMXError::InvalidParameter(
                "challenge cost cannot cover the WT_NO_CHALLENGE_TX outputs and fee".to_string(),
            )
        })?;

    if change < dust_value() {
        return Err(BitVMXError::InvalidParameter(format!(
            "WT_NO_CHALLENGE_TX change {change} is below the dust value"
        )));
    }

    Ok(change)
}

/// Dispute key of the operator named by a double indexed transaction name, such as
/// WT_NO_CHALLENGE_TX_<wt>_<op> or OP_COSIGN_TX_<wt>_<op>.
fn named_operator_dispute_key(
    committee: &Committee,
    tx_name: &str,
) -> Result<PublicKey, BitVMXError> {
    let (_, op_index) = extract_double_index(tx_name)?;
    committee
        .members
        .get(op_index)
        .map(|member| member.dispute_key)
        .ok_or_else(|| {
            BitVMXError::InvalidParameter(format!("Operator {op_index} not in the committee"))
        })
}

/// Speedup UTXO of a transaction the operator dispatches (WT_NO_CHALLENGE_TX, OP_COSIGN_TX): its
/// last output, locked to the operator dispute key.
fn last_output_speedup(tx: &Transaction, op_dispute_key: &PublicKey) -> Utxo {
    Utxo::new(
        tx.compute_txid(),
        (tx.output.len() - 1) as u32,
        SPEEDUP_VALUE,
        op_dispute_key,
    )
}

/// Whether the member dispatching a WT claim gate STOP can bump it.
///
/// The WT gate's only stopper key is the operator's speedup key, and the STOP transaction's last
/// output pays that key, so only the operator owns an output to spend in a CPFP. Every other
/// non-owner dispatches the STOP without speedup data.
fn wt_claim_gate_stop_has_speedup(my_idx: usize, op_index: usize) -> bool {
    my_idx == op_index
}

impl DisputeCoreProtocol {
    pub fn new(ctx: ProtocolContext) -> Self {
        Self { ctx }
    }

    fn create_wt_start_enabler_output(
        &self,
        protocol: &mut Protocol,
        dispute_core_data: &DisputeCoreData,
        committee: &Committee,
    ) -> Result<(), BitVMXError> {
        let watchtower_dispute_key = &committee.members[dispute_core_data.member_index].dispute_key;
        let take_aggregated_key = &committee.take_aggregated_key;
        let funding_utxo = dispute_core_data.funding_utxo.clone();

        // Connect the PROTOCOL_FUNDING_TX transaction to the operator funding transaction.
        // Create the funding transaction reference
        create_transaction_reference(protocol, &FUNDING_TX, &mut [funding_utxo.clone()].to_vec())?;

        // The operator_utxo must be of type P2WPKH
        protocol.add_connection(
            "funds",
            &FUNDING_TX,
            (funding_utxo.1 as usize).into(),
            &PROTOCOL_FUNDING_TX,
            InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::None),
            None,
            Some(funding_utxo.0),
        )?;

        // Only the owner of this dispute core can complete the spends of this output: the leaf
        // requires the committee signature, which binds it to these two transactions, and the
        // owner's signature, made at dispatch. The key path is never signed.
        let owner_leaf =
            scripts::aggregated_and_member_script(take_aggregated_key, watchtower_dispute_key)?;

        // Connect the initial deposit transaction to the PROTOCOL_FUNDING_TX transaction.
        protocol.add_connection(
            "initial_deposit",
            &PROTOCOL_FUNDING_TX,
            OutputSpec::Auto(OutputType::taproot(
                AmountType::Auto,
                take_aggregated_key,
                &[owner_leaf],
            )?),
            &WT_START_ENABLER_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: PROTOCOL_FUNDING_OWNER_LEAF,
                },
            ),
            None,
            None,
        )?;

        // Connect the self-disabler (recover funds) transaction.
        protocol.add_connection(
            "self_disabler",
            &PROTOCOL_FUNDING_TX,
            OutputSpec::Index(PROTOCOL_FUNDING_WT_START_ENABLER_VOUT),
            &WT_SELF_DISABLER_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: PROTOCOL_FUNDING_OWNER_LEAF,
                },
            ),
            None,
            None,
        )?;

        protocol.add_transaction_output(
            &WT_SELF_DISABLER_TX,
            &OutputType::segwit_key(AmountType::Recover, watchtower_dispute_key)?,
        )?;

        return Ok(());
    }

    fn is_challengeable_operator(
        &self,
        data: &DisputeCoreData,
        committee: &Committee,
        op_index: usize,
    ) -> bool {
        committee.members[op_index].role == ParticipantRole::Prover && data.member_index != op_index
    }

    fn create_wt_start_enabler(
        &self,
        protocol: &mut Protocol,
        data: &DisputeCoreData,
        committee: &Committee,
        keys: &Vec<ParticipantKeys>,
        settings: &PacketSettings,
    ) -> Result<
        (
            Vec<Option<OutputType>>,
            Vec<Option<ClaimInitOutputs>>,
            OutputType,
            Vec<Option<OutputType>>,
        ),
        BitVMXError,
    > {
        let wt_speedup_key = keys[data.member_index].get_public(SPEEDUP_KEY)?;
        let wt_dispute_key = &committee.members[data.member_index].dispute_key;
        let mut init_challenge_cosign_outputs: Vec<Option<OutputType>> = vec![];
        let mut op_cosign_outputs: Vec<Option<OutputType>> = vec![];
        let challenge_cost = dispute::DEFAULT_PROTOCOL_COST;
        // Fail the setup early if WT_NO_CHALLENGE_TX could not carry its change output.
        wt_no_challenge_change_value(challenge_cost)?;

        // First output block of WT_START_ENABLER_TX: one output per member, funding
        // WT_INIT_CHALLENGE_TX for every member that is an operator other than the owner of this
        // dispute core. Skipped members still get an output so the block always holds exactly one
        // entry per member.
        for op_index in 0..committee.members.len() {
            if !self.is_challengeable_operator(data, committee, op_index) {
                protocol.add_transaction_output(
                    WT_START_ENABLER_TX,
                    &OutputType::taproot(AmountType::Auto, wt_dispute_key, &vec![])?,
                )?;

                init_challenge_cosign_outputs.push(None);
                op_cosign_outputs.push(None);
                continue;
            }

            let op_dispute_key = &committee.members[op_index].dispute_key;

            let wt_cosign_slot_key = keys[data.member_index]
                .get_winternitz(&indexed_name(WT_COSIGN_SLOT_KEY, op_index))?;

            let mut wt_cosign_pegout_id_keys = vec![];
            let mut op_cosign_pegout_id_keys = vec![];
            for word in 0..PEGOUT_ID_KEY_WORDS {
                let wt_key_name = double_indexed_name(WT_COSIGN_PEGOUT_ID_KEY, op_index, word);
                wt_cosign_pegout_id_keys
                    .push(keys[data.member_index].get_winternitz(&wt_key_name)?);

                let op_key_name = double_indexed_name(OP_COSIGN_PEGOUT_ID_KEY, op_index, word);
                op_cosign_pegout_id_keys.push(keys[op_index].get_winternitz(&op_key_name)?);
            }

            let mut scripts = vec![];
            for slot in 0..committee.packet_size as usize {
                let op_slot_id_key =
                    keys[op_index].get_winternitz(&indexed_name(SLOT_ID_KEY, slot))?;

                let op_pegout_id_key =
                    keys[op_index].get_winternitz(&indexed_name(PEGOUT_ID_KEY, slot))?;

                // Verify the OP's slot and pegout witnesses and the WT's matching cosignatures.
                let mut s = scripts::init_challenge_script(
                    wt_dispute_key,
                    self.get_sign_mode(data.member_index),
                    slot as u32,
                    op_index,
                    &op_slot_id_key,
                    op_pegout_id_key,
                    &wt_cosign_slot_key,
                    &wt_cosign_pegout_id_keys,
                )?;

                // Validate slot id in the script. It's used to extract the leaf index when detected a transaction spending the WT_START_ENABLER_TX output, to know which slot is being challenged.
                s.set_assert_leaf_id(slot as u32);
                scripts.push(s);
            }

            let init_challenge_name =
                double_indexed_name(WT_INIT_CHALLENGE_TX, data.member_index, op_index);
            let op_cosign_name = double_indexed_name(OP_COSIGN_TX, data.member_index, op_index);
            let op_no_cosign_name =
                double_indexed_name(OP_NO_COSIGN_TX, data.member_index, op_index);
            let wt_no_challenge_name =
                double_indexed_name(WT_NO_CHALLENGE_TX, data.member_index, op_index);

            // The internal key is the dispute aggregated key and its key path is intentionally
            // never signed: WT_INIT_CHALLENGE_TX can only spend this output through a slot leaf,
            // which needs the slot and pegout ID signatures that the operator reveals.
            protocol.add_connection(
                "init_challenge",
                WT_START_ENABLER_TX,
                OutputType::taproot(
                    AmountType::Auto,
                    &committee.dispute_aggregated_key,
                    &scripts,
                )?
                .into(),
                &init_challenge_name,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
                None,
                None,
            )?;

            let op_cosign_slot_key = keys[op_index].get_winternitz(OP_COSIGN_SLOT_KEY)?;
            let cosign_script = scripts::cosign_script(
                &committee.dispute_aggregated_key,
                op_dispute_key,
                op_index,
                op_cosign_slot_key,
                wt_cosign_slot_key,
                &op_cosign_pegout_id_keys,
                &wt_cosign_pegout_id_keys,
            )?;

            let verify_dispute_aggregated =
                verify_signature(&committee.dispute_aggregated_key, SignMode::Aggregate)?;

            let op_no_cosign_timelock_script = scripts::op_no_cosign_timelock_script(
                settings.op_no_cosign_timelock,
                &committee.dispute_aggregated_key,
                &wt_dispute_key,
            );

            // The internal key is the dispute aggregated key and its key path is intentionally
            // never signed: every spender below uses a script path, whose leaf the committee
            // presigns for exactly one transaction.
            let init_challenge_output = OutputType::taproot(
                AmountType::Auto,
                &committee.dispute_aggregated_key,
                &vec![
                    cosign_script,
                    op_no_cosign_timelock_script,
                    verify_dispute_aggregated.clone(),
                ],
            )?;

            protocol.add_connection(
                "op_cosign",
                &init_challenge_name,
                init_challenge_output.clone().into(),
                &op_cosign_name,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 0 }),
                None,
                None,
            )?;

            init_challenge_cosign_outputs.push(Some(init_challenge_output));

            // NOTE: DRP consumes leaf 1 hardcoded.
            let verify_wt_signature =
                verify_signature(wt_dispute_key, self.get_sign_mode(data.member_index))?;

            let wt_not_challenge_timelock_script = timelock(
                settings.wt_no_challenge_timelock,
                &committee.dispute_aggregated_key,
                SignMode::Aggregate,
            );

            let op_cosign_output = OutputType::taproot(
                challenge_cost,
                wt_dispute_key,
                &vec![wt_not_challenge_timelock_script, verify_wt_signature],
            )?;

            op_cosign_outputs.push(Some(op_cosign_output.clone()));

            protocol.add_connection(
                "wt_no_challenge",
                &op_cosign_name,
                op_cosign_output.into(),
                &wt_no_challenge_name,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
                Some(settings.wt_no_challenge_timelock),
                None,
            )?;

            // OP NO COSIGN TX. The remaining input, consuming the WT claim gate stopper, is added
            // by create_claim_init.
            protocol.add_connection(
                "op_no_cosign",
                &init_challenge_name,
                OutputSpec::Index(0),
                &op_no_cosign_name,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: WT_INIT_CHALLENGE_TX_TIMELOCK_LEAF,
                    },
                ),
                Some(settings.op_no_cosign_timelock),
                None,
            )?;

            // Vout 1 enables CHALLENGE_SETTLED_TX (FullPenalization), which spends it by key path
            // together with the CHALLENGE SETTLED output of the operator's reveal. It only
            // exists once the watchtower has started the challenge.
            protocol.add_transaction_output(
                &init_challenge_name,
                &Self::committee_key_path_output(committee)?,
            )?;

            // Keep the spendable output at vout 0 and the WT speedup last. These markers
            // are part of the transaction before fees, txids and signatures are computed.
            protocol.add_transaction_output(
                &init_challenge_name,
                &Self::dispute_transaction_marker(*b"WS", data.member_index, op_index)?,
            )?;
            protocol.add_transaction_output(
                &op_cosign_name,
                &Self::dispute_transaction_marker(*b"OS", data.member_index, op_index)?,
            )?;
            // The operator dispatches OP_COSIGN_TX at the relay-floor fee, so this last output is
            // its only fee-bump path.
            protocol.add_transaction_output(
                &op_cosign_name,
                &OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[op_index].dispute_key)?,
            )?;

            protocol.add_transaction_output(
                &init_challenge_name,
                &OutputType::segwit_key(SPEEDUP_VALUE, &wt_speedup_key)?,
            )?;
        }

        // Second output block of WT_START_ENABLER_TX: one output per member funding
        // CLAIM_INIT_TX, which carries both claim gates. Same skip rule as the first block.
        let mut claim_init_outputs: Vec<Option<ClaimInitOutputs>> = vec![];

        for op_index in 0..committee.members.len() {
            if !self.is_challengeable_operator(data, committee, op_index) {
                protocol.add_transaction_output(
                    WT_START_ENABLER_TX,
                    &OutputType::taproot(
                        AmountType::Auto,
                        &committee.dispute_aggregated_key,
                        &vec![],
                    )?,
                )?;

                claim_init_outputs.push(None);
                continue;
            }

            claim_init_outputs.push(Some(self.create_claim_init(
                protocol,
                data,
                committee,
                keys,
                settings,
                op_index,
                challenge_cost,
            )?));
        }

        let op_count = committee
            .members
            .iter()
            .filter(|m| m.role == ParticipantRole::Prover)
            .count() as u64;

        let wt_disabler_directory_fee = estimate_fee(2, op_count as usize * 2 + 1, 1);

        let disabler_directory_funds_output = OutputType::taproot(
            SPEEDUP_VALUE * op_count * 2 as u64 + wt_disabler_directory_fee,
            &committee.dispute_aggregated_key,
            &[],
        )?;
        protocol.add_transaction_output(&WT_START_ENABLER_TX, &disabler_directory_funds_output)?;

        // Add speedup output
        protocol.add_transaction_output(
            &WT_START_ENABLER_TX,
            &OutputType::segwit_key(SPEEDUP_VALUE, &wt_speedup_key)?,
        )?;

        Ok((
            init_challenge_cosign_outputs,
            claim_init_outputs,
            disabler_directory_funds_output,
            op_cosign_outputs,
        ))
    }

    /// Dust output that only the committee can spend, through the key path of the dispute
    /// aggregated key.
    fn committee_key_path_output(committee: &Committee) -> Result<OutputType, BitVMXError> {
        Ok(OutputType::taproot(
            dust_value(),
            &committee.dispute_aggregated_key,
            &[],
        )?)
    }

    fn dispute_transaction_marker(
        prefix: [u8; 2],
        wt_index: usize,
        op_index: usize,
    ) -> Result<OutputType, BitVMXError> {
        let index_byte = |index| {
            u8::try_from(index).map_err(|_| {
                BitVMXError::InvalidParameter(format!(
                    "Dispute transaction member index {index} does not fit in uint8"
                ))
            })
        };
        let payload = vec![
            prefix[0],
            prefix[1],
            index_byte(wt_index)?,
            index_byte(op_index)?,
        ];
        Ok(OutputType::segwit_unspendable(
            op_return_script(payload)?.get_script().clone(),
        )?)
    }

    /// Creates CLAIM_INIT_TX_<wt>_<op>, spending a WT_START_ENABLER_TX output locked to the
    /// dispute aggregated key. It holds the WT and OP claim gates plus the two stopper outputs
    /// consumed by OP_NO_COSIGN_TX and WT_NO_CHALLENGE_TX, and ends with a speedup output for the
    /// watchtower followed by one for the operator.
    fn create_claim_init(
        &self,
        protocol: &mut Protocol,
        data: &DisputeCoreData,
        committee: &Committee,
        keys: &Vec<ParticipantKeys>,
        settings: &PacketSettings,
        op_index: usize,
        challenge_cost: u64,
    ) -> Result<ClaimInitOutputs, BitVMXError> {
        let wt_speedup_key = keys[data.member_index].get_public(SPEEDUP_KEY)?;
        let op_speedup_key = keys[op_index].get_public(SPEEDUP_KEY)?;

        let claim_init_name = double_indexed_name(CLAIM_INIT_TX, data.member_index, op_index);
        let op_no_cosign_name = double_indexed_name(OP_NO_COSIGN_TX, data.member_index, op_index);
        let wt_no_challenge_name =
            double_indexed_name(WT_NO_CHALLENGE_TX, data.member_index, op_index);
        let wt_claim_name = double_indexed_name(WT_CLAIM_GATE, data.member_index, op_index);
        let op_claim_name = double_indexed_name(OP_CLAIM_GATE, data.member_index, op_index);

        protocol.add_connection(
            "claim_init",
            WT_START_ENABLER_TX,
            OutputType::taproot(AmountType::Auto, &committee.dispute_aggregated_key, &vec![])?
                .into(),
            &claim_init_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::All {
                    key_path_sign: SignMode::Aggregate,
                },
            ),
            None,
            None,
        )?;

        let key_pair_name = get_dispute_pair_key_name(data.member_index, op_index);
        let key_pair = keys[data.member_index].get_public(&key_pair_name)?;

        // Create WT claim gate
        let wt_claim_gate = ClaimGate::new(
            protocol,
            &claim_init_name,
            &wt_claim_name,
            (wt_speedup_key, self.get_sign_mode(data.member_index)),
            &committee.dispute_aggregated_key,
            CLAIM_GATE_FEE,
            dust_value(),
            vec![op_speedup_key],
            Some(vec![key_pair]),
            settings.claim_gate_timelock,
            1, // Single output to connect to FullPenalization
            vec![Self::dispute_transaction_marker(
                *b"WW",
                data.member_index,
                op_index,
            )?],
            true,
            None,
        )?;

        if wt_claim_gate.stoppers.len() != 1 {
            return Err(BitVMXError::InvalidParameter(
                "Expected exactly one stopper output in WT claim gate".to_string(),
            ));
        }

        // Create OP claim gate
        let op_claim_gate = ClaimGate::new(
            protocol,
            &claim_init_name,
            &op_claim_name,
            (op_speedup_key, self.get_sign_mode(op_index)),
            &committee.dispute_aggregated_key,
            CLAIM_GATE_FEE,
            dust_value(),
            vec![wt_speedup_key],
            Some(vec![key_pair]),
            settings.claim_gate_timelock,
            1, // Single output to connect to FullPenalization
            vec![
                // Vout 1 enables OP_WON_CHALLENGE_TX (FullPenalization), which lets the operator
                // consume the OP STOPPER of this watchtower in its reveal.
                Self::committee_key_path_output(committee)?,
                Self::dispute_transaction_marker(*b"OW", data.member_index, op_index)?,
            ],
            false,
            wt_claim_gate.exclusive_success_vout,
        )?;

        if op_claim_gate.stoppers.len() != 1 {
            return Err(BitVMXError::InvalidParameter(
                "Expected exactly one stopper output in OP claim gate".to_string(),
            ));
        }

        // OP NO COSIGN TX. Consumes the WT claim gate stopper so the OP can no longer be stopped
        // by it. Input 0 comes from WT_INIT_CHALLENGE_TX and is added by create_wt_start_enabler.
        protocol.add_connection(
            "op_no_cosign",
            &claim_init_name,
            OutputSpec::Index(wt_claim_gate.vout + 1),
            &op_no_cosign_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                },
            ),
            None,
            None,
        )?;

        protocol.add_transaction_output(
            &op_no_cosign_name,
            &OutputType::segwit_unspendable(op_return_script(vec![])?.get_script().clone())?,
        )?;

        // WT NO CHALLENGE TX
        protocol.add_connection(
            "wt_no_challenge",
            &claim_init_name,
            OutputSpec::Index(op_claim_gate.vout + 1),
            &wt_no_challenge_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                },
            ),
            None,
            None,
        )?;

        // The challenge funds go back to the watchtower, minus a fixed fee. The last output is a
        // speedup for the operator, who dispatches this transaction.
        protocol.add_transaction_output(
            &wt_no_challenge_name,
            &OutputType::segwit_key(
                wt_no_challenge_change_value(challenge_cost)?,
                &committee.members[data.member_index].dispute_key,
            )?,
        )?;
        protocol.add_transaction_output(
            &wt_no_challenge_name,
            &OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[op_index].dispute_key)?,
        )?;

        // Speedup outputs are kept last so their vouts can be derived relative to the output
        // count. The watchtower output precedes the operator output.
        protocol.add_transaction_output(
            &claim_init_name,
            &OutputType::segwit_key(SPEEDUP_VALUE, wt_speedup_key)?,
        )?;
        protocol.add_transaction_output(
            &claim_init_name,
            &OutputType::segwit_key(SPEEDUP_VALUE, op_speedup_key)?,
        )?;

        Ok(ClaimInitOutputs {
            wt_stopper: wt_claim_gate.stoppers[0].clone(),
            op_stopper: op_claim_gate.stoppers[0].clone(),
        })
    }

    fn create_op_initial_deposit(
        &self,
        protocol: &mut Protocol,
        committee: &Committee,
        dispute_core_data: &DisputeCoreData,
    ) -> Result<(), BitVMXError> {
        let operator_dispute_key = &committee.members[dispute_core_data.member_index].dispute_key;
        let take_aggregated_key = &committee.take_aggregated_key;
        // Only the operator can complete the spends of this output: the leaf requires the
        // committee signature, which binds it to these two transactions, and the operator's
        // signature, made at dispatch. The key path is never signed.
        let owner_leaf =
            scripts::aggregated_and_member_script(take_aggregated_key, operator_dispute_key)?;

        // Connect the initial deposit transaction to the PROTOCOL_FUNDING_TX transaction.
        protocol.add_connection(
            "initial_deposit",
            &PROTOCOL_FUNDING_TX,
            OutputSpec::Auto(OutputType::taproot(
                AmountType::Auto,
                take_aggregated_key,
                &[owner_leaf],
            )?),
            &OP_INITIAL_DEPOSIT_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: PROTOCOL_FUNDING_OWNER_LEAF,
                },
            ),
            None,
            None,
        )?;

        // Connect the self-disabler (recover funds) transaction.
        protocol.add_connection(
            "self_disabler",
            &PROTOCOL_FUNDING_TX,
            OutputSpec::Index(PROTOCOL_FUNDING_OP_INITIAL_DEPOSIT_VOUT),
            &OP_SELF_DISABLER_TX,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: PROTOCOL_FUNDING_OWNER_LEAF,
                },
            ),
            None,
            None,
        )?;

        protocol.add_transaction_output(
            &OP_SELF_DISABLER_TX,
            &OutputType::segwit_key(AmountType::Recover, operator_dispute_key)?,
        )?;

        Ok(())
    }

    fn create_reimbursement_output(
        &self,
        dispute_core_data: &DisputeCoreData,
        keys: &Vec<ParticipantKeys>,
        committee: &Committee,
        settings: &PacketSettings,
    ) -> Result<Vec<OutputType>, BitVMXError> {
        let mut outputs = vec![];
        let member_count = keys.len();
        let owner_index = dispute_core_data.member_index;

        if keys.len() != committee.members.len() {
            return Err(BitVMXError::InvalidList(
                "Keys length does not match committee members length".to_string(),
            ));
        }

        for slot_index in 0..committee.packet_size {
            let mut scripts = vec![];
            let key_name = indexed_name(CHALLENGE_KEY, slot_index as usize);

            for member_index in 0..member_count {
                // If this is the operator owning the dispute core, we use a long timelock for the operator take transaction,
                // otherwise a short one for the challenge transaction.
                let script = if member_index == owner_index {
                    timelock(
                        settings.long_timelock,
                        &committee.members[member_index].dispute_key.clone(),
                        self.get_sign_mode(member_index),
                    )
                } else {
                    verify_winternitz_signature_timelock(
                        settings.short_timelock,
                        &committee.dispute_aggregated_key,
                        CHALLENGE_KEY,
                        keys[member_index].get_winternitz(&key_name)?,
                        SignMode::Aggregate,
                    )?
                };
                scripts.push(script);
            }

            outputs.push(OutputType::taproot(
                AmountType::Auto,
                &committee.take_aggregated_key,
                scripts.as_slice(),
            )?)
        }

        Ok(outputs)
    }

    fn create_dispute_core<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut Protocol,
        committee: &Committee,
        dispute_core_data: &DisputeCoreData,
        dispute_core_index: usize,
        keys: &Vec<ParticipantKeys>,
        reimbursement_output: OutputType,
        context: &ProgramContext<BC>,
        reveal_outputs: &RevealOutputs,
        settings: &PacketSettings,
    ) -> Result<(), BitVMXError> {
        // Operator keys
        let operator_keys = keys[dispute_core_data.member_index].clone();
        let operator_dispute_key = &committee.members[dispute_core_data.member_index].dispute_key;

        // Aggregated keys
        let dispute_aggregated_key = &committee.dispute_aggregated_key;

        // Pegout ID key
        let pegout_id_name = indexed_name(PEGOUT_ID_KEY, dispute_core_index);
        let pegout_id_key = operator_keys.get_winternitz(&pegout_id_name)?;

        // TX names
        let reimbursement_kickoff = indexed_name(REIMBURSEMENT_KICKOFF_TX, dispute_core_index);
        let challenge = indexed_name(CHALLENGE_TX, dispute_core_index);
        let reveal_input = indexed_name(REVEAL_INPUT_TX, dispute_core_index);
        let input_not_revealed = indexed_name(INPUT_NOT_REVEALED_TX, dispute_core_index);

        let start_reimbursement = scripts::verify_winternitz(
            dispute_aggregated_key,
            SignMode::Aggregate,
            &pegout_id_name,
            pegout_id_key,
        )?;

        let validate_dispute_key = protocol_builder::scripts::verify_signature(
            dispute_aggregated_key,
            SignMode::Aggregate,
        )?;

        // Only the owner can recover an unused deposit output, through this leaf
        let recover_dispute_funds =
            scripts::aggregated_and_member_script(dispute_aggregated_key, operator_dispute_key)?;

        // Save the output scripts by dispute_core_index. They will be used in FullPenalizationProtocol
        context.globals.set_var(
            &self.ctx.id,
            &indexed_name(OP_INITIAL_DEPOSIT_OUT_SCRIPT, dispute_core_index),
            VariableTypes::String(serde_json::to_string(&[
                &start_reimbursement,
                &validate_dispute_key,
                &recover_dispute_funds,
            ])?),
        )?;

        // The internal key is the committee dispute key and its key path is never signed. The output can
        // only be spent through its leaves: the reimbursement leaf (kickoff only), the operator disabler
        // leaf and the recovery leaf (owner only, RECOVER_DISPUTE_FUNDS_TX).
        protocol.add_connection(
            "start_dispute_core",
            &OP_INITIAL_DEPOSIT_TX,
            get_initial_deposit_output_type(
                AmountType::Auto,
                dispute_aggregated_key,
                &[
                    start_reimbursement,
                    validate_dispute_key,
                    recover_dispute_funds,
                ],
            )?
            .into(),
            &reimbursement_kickoff,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF,
                },
            ),
            None,
            None,
        )?;

        // Return the unused deposit output to the operator's dispute key
        let recover_name = indexed_name(RECOVER_DISPUTE_FUNDS_TX, dispute_core_index);
        protocol.add_connection(
            "recover_dispute_funds",
            &OP_INITIAL_DEPOSIT_TX,
            OutputSpec::Index(dispute_core_index),
            &recover_name,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF,
                },
            ),
            None,
            None,
        )?;
        protocol.add_transaction_output(
            &recover_name,
            &OutputType::segwit_key(AmountType::Recover, operator_dispute_key)?,
        )?;

        protocol.add_connection(
            "challenge",
            &reimbursement_kickoff,
            reimbursement_output.into(),
            &challenge,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
            Some(settings.short_timelock),
            None,
        )?;

        let key_name = &indexed_name(SLOT_ID_KEY, dispute_core_index);
        let slot_id_key = operator_keys.get_winternitz(key_name)?;
        let reveal_script = protocol_builder::scripts::verify_winternitz_signatures_aux(
            &operator_dispute_key,
            &vec![(key_name, slot_id_key)],
            self.get_sign_mode(dispute_core_data.member_index),
            false,
            None,
        )?;

        let not_reveal_script = protocol_builder::scripts::timelock(
            settings.input_not_revealed_timelock,
            &committee.dispute_aggregated_key,
            SignMode::Aggregate,
        );

        protocol.add_connection(
            "reveal_input",
            &challenge,
            OutputType::taproot(
                AmountType::Auto,
                dispute_aggregated_key,
                &[reveal_script, not_reveal_script],
            )?
            .into(),
            &reveal_input,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
            None,
            None,
        )?;

        self.create_reveal_claim_gate(
            protocol,
            committee,
            keys,
            dispute_core_index,
            dispute_core_data.member_index,
            settings,
            reveal_outputs,
        )?;

        protocol.add_connection(
            "input_not_revealed",
            &challenge,
            OutputSpec::Index(0),
            &input_not_revealed,
            InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
            Some(settings.input_not_revealed_timelock),
            None,
        )?;

        self.add_dispute_core_speedup_outputs(
            protocol,
            keys,
            dispute_core_index,
            dispute_core_data.member_index,
            committee,
        )?;

        Ok(())
    }

    /// Output types of the claim gate that starts at REVEAL_INPUT_TX for operator `op_index`.
    fn reveal_outputs(
        &self,
        committee: &Committee,
        keys: &Vec<ParticipantKeys>,
        op_index: usize,
    ) -> Result<RevealOutputs, BitVMXError> {
        let settings = &committee.settings;
        let aggregated = &committee.dispute_aggregated_key;
        let op_speedup_key = keys[op_index].get_public(SPEEDUP_KEY)?;
        let fee_and_dust = CLAIM_GATE_FEE + dust_value();

        // OPERATOR_WON_TX belongs to AcceptPegin, which signs with the take aggregated key. The
        // value keeps the amount the previous reveal output contributed to OPERATOR_WON_TX.
        let won_enabler = OutputType::taproot(
            get_reveal_output_value(committee.members.len()),
            aggregated,
            &[verify_signature(
                &committee.take_aggregated_key,
                SignMode::Aggregate,
            )?],
        )?;
        let won_value = won_enabler.get_value_or_err()?.to_sat();

        // SUCCESS pays the won enabler and the operator speedup.
        let start = OutputType::taproot(
            fee_and_dust + won_value,
            aggregated,
            &[
                check_aggregated_signature(aggregated, SignMode::Aggregate),
                timelock(
                    settings.claim_gate_timelock,
                    aggregated,
                    SignMode::Aggregate,
                ),
            ],
        )?;

        // START pays its output and the operator speedup. Only the operator signs the leaf, and
        // only after the timelock. The key path stays with the committee.
        let claim_start = OutputType::taproot(
            2 * fee_and_dust + won_value,
            aggregated,
            &[timelock(
                settings.challenge_not_settled_timelock,
                op_speedup_key,
                self.get_sign_mode(op_index),
            )],
        )?;

        let op_stopper = OutputType::taproot(
            fee_and_dust,
            aggregated,
            &[check_aggregated_signature(aggregated, SignMode::Aggregate)],
        )?;

        let challenge_settled = OutputType::taproot(
            dust_value(),
            aggregated,
            &[timelock(
                settings.challenge_not_settled_timelock,
                aggregated,
                SignMode::Aggregate,
            )],
        )?;

        Ok(RevealOutputs {
            claim_start,
            start,
            op_stopper,
            challenge_settled,
            won_enabler,
        })
    }

    /// Adds to REVEAL_INPUT_TX_<slot> the claim gate that enables OPERATOR_WON_TX:
    ///
    /// - vout 0, CLAIM_START, spent by the gate START after `challenge_not_settled_timelock`;
    /// - one OP STOPPER per member. While one is unspent, its watchtower can stop a started claim
    ///   with STOP_<wt>;
    /// - one CHALLENGE SETTLED output per member. CHALLENGE_NO_SETTLED_TX_<slot>_<wt> spends it
    ///   after `challenge_not_settled_timelock`, together with the OP STOPPER of that watchtower.
    ///   Its key path is spent by CHALLENGE_SETTLED_TX (FullPenalization) once the watchtower has
    ///   started a challenge.
    ///
    /// The entries of the operator itself in both groups are unspendable placeholders, so each
    /// group holds exactly one output per member. The operator speedup is added afterwards and
    /// stays last.
    fn create_reveal_claim_gate(
        &self,
        protocol: &mut Protocol,
        committee: &Committee,
        keys: &Vec<ParticipantKeys>,
        slot_index: usize,
        op_index: usize,
        settings: &PacketSettings,
        outputs: &RevealOutputs,
    ) -> Result<(), BitVMXError> {
        let reveal_input = indexed_name(REVEAL_INPUT_TX, slot_index);
        let gate = indexed_name(REVEAL_CLAIM_GATE, slot_index);
        let start = ClaimGate::tx_start(&gate);
        let success = ClaimGate::tx_success(&gate);
        let op_speedup_key = keys[op_index].get_public(SPEEDUP_KEY)?;
        let members = committee.members.len();
        let stopper_index = |wt_index: usize| {
            u8::try_from(wt_index).map_err(|_| {
                BitVMXError::InvalidParameter(format!(
                    "Member index {wt_index} does not fit in a claim gate stopper index"
                ))
            })
        };

        if protocol
            .transaction_by_name(&reveal_input)
            .map(|tx| tx.output.len())
            .unwrap_or(0)
            != REVEAL_CLAIM_START_VOUT
        {
            return Err(BitVMXError::InvalidParameter(format!(
                "{reveal_input} must have no outputs before its claim gate is added"
            )));
        }

        protocol.add_connection(
            "reveal_claim_start",
            &reveal_input,
            outputs.claim_start.clone().into(),
            &start,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: REVEAL_CLAIM_START_LEAF,
                },
            ),
            Some(settings.challenge_not_settled_timelock),
            None,
        )?;
        protocol.add_transaction_output(&start, &outputs.start)?;

        // OP STOPPERS
        for wt_index in 0..members {
            if wt_index == op_index {
                protocol
                    .add_transaction_output(&reveal_input, &unspendable_placeholder_output()?)?;
                continue;
            }

            let stop = ClaimGate::tx_stop(&gate, stopper_index(wt_index)?);
            protocol.add_connection(
                "reveal_op_stopper",
                &reveal_input,
                outputs.op_stopper.clone().into(),
                &stop,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: REVEAL_OP_STOPPER_LEAF,
                    },
                ),
                None,
                None,
            )?;
            protocol.add_connection(
                "reveal_claim_stop",
                &start,
                OutputSpec::Index(0),
                &stop,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::All {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;
            // Vout 0 pays the watchtower's dispute key and is reserved for
            // OP_CLAIM_STOPPED_PENALIZATION_TX (FullPenalization), which only knows the members'
            // dispute keys. The last output is the watchtower's speedup, so bumping STOP never
            // spends the enabler.
            protocol.add_transaction_output(
                &stop,
                &OutputType::segwit_key(SPEEDUP_VALUE, &committee.members[wt_index].dispute_key)?,
            )?;
            protocol.add_transaction_output(
                &stop,
                &OutputType::segwit_key(SPEEDUP_VALUE, keys[wt_index].get_public(SPEEDUP_KEY)?)?,
            )?;
        }

        // CHALLENGE SETTLED outputs
        for wt_index in 0..members {
            if wt_index == op_index {
                protocol
                    .add_transaction_output(&reveal_input, &unspendable_placeholder_output()?)?;
                continue;
            }

            let no_settled = double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot_index, wt_index);
            protocol.add_transaction_output(&reveal_input, &outputs.challenge_settled)?;

            // Input 0: the OP STOPPER of the watchtower
            protocol.add_connection(
                "challenge_not_settled_stopper",
                &reveal_input,
                OutputSpec::Index(reveal_op_stopper_vout(wt_index)),
                &no_settled,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: REVEAL_OP_STOPPER_LEAF,
                    },
                ),
                None,
                None,
            )?;
            // Input 1: the CHALLENGE SETTLED output, after its timelock
            protocol.add_connection(
                "challenge_not_settled",
                &reveal_input,
                OutputSpec::Index(reveal_challenge_settled_vout(members, wt_index)),
                &no_settled,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: REVEAL_CHALLENGE_NOT_SETTLED_LEAF,
                    },
                ),
                Some(settings.challenge_not_settled_timelock),
                None,
            )?;
            // The operator dispatches it, so the only output is its speedup.
            protocol.add_transaction_output(
                &no_settled,
                &OutputType::segwit_key(SPEEDUP_VALUE, op_speedup_key)?,
            )?;
        }

        let outputs_count = protocol.transaction_by_name(&reveal_input)?.output.len();
        if outputs_count != reveal_challenge_settled_vout(members, members) {
            return Err(BitVMXError::InvalidParameter(format!(
                "{reveal_input} has {outputs_count} outputs after its claim gate, expected {}",
                reveal_challenge_settled_vout(members, members)
            )));
        }

        // SUCCESS, valid `claim_gate_timelock` blocks after START if no watchtower stopped it.
        protocol.add_connection(
            "reveal_claim_success",
            &start,
            OutputSpec::Index(0),
            &success,
            InputSpec::Auto(
                SighashType::taproot_all(),
                SpendMode::Script {
                    leaf: CLAIM_GATE_START_SUCCESS_LEAF,
                },
            ),
            Some(settings.claim_gate_timelock),
            None,
        )?;
        protocol.add_transaction_output(&success, &outputs.won_enabler)?;
        protocol.add_transaction_output(
            &success,
            &OutputType::segwit_key(SPEEDUP_VALUE, op_speedup_key)?,
        )?;
        protocol.add_transaction_output(
            &start,
            &OutputType::segwit_key(SPEEDUP_VALUE, op_speedup_key)?,
        )?;

        Ok(())
    }

    fn create_two_dispute_penalization(
        &self,
        protocol: &mut Protocol,
        dispute_core_index: usize,
        committee: &Committee,
    ) -> Result<(), BitVMXError> {
        let last_reveal = indexed_name(REVEAL_INPUT_TX, dispute_core_index);

        if dispute_core_index == 0 {
            // No previous reveal transaction to connect to.
            return Ok(());
        }

        for i in 0..dispute_core_index {
            let prev_reveal = indexed_name(REVEAL_INPUT_TX, i);
            let two_dispute_penalization =
                double_indexed_name(TWO_DISPUTE_PENALIZATION_TX, i, dispute_core_index);

            protocol.add_connection(
                "prev_reveal",
                &prev_reveal,
                OutputSpec::Index(0),
                &two_dispute_penalization,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            protocol.add_connection(
                "last_reveal",
                &last_reveal,
                OutputSpec::Index(0),
                &two_dispute_penalization,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::KeyOnly {
                        key_path_sign: SignMode::Aggregate,
                    },
                ),
                None,
                None,
            )?;

            add_speedups(protocol, &two_dispute_penalization, committee)?;
        }

        Ok(())
    }

    fn add_dispute_core_speedup_outputs(
        &self,
        protocol: &mut Protocol,
        keys: &Vec<ParticipantKeys>,
        dispute_core_index: usize,
        operator_index: usize,
        committee: &Committee,
    ) -> Result<(), BitVMXError> {
        let reimbursement_kickoff = indexed_name(REIMBURSEMENT_KICKOFF_TX, dispute_core_index);
        let challenge = indexed_name(CHALLENGE_TX, dispute_core_index);
        let reveal_input = indexed_name(REVEAL_INPUT_TX, dispute_core_index);
        let input_not_revealed = indexed_name(INPUT_NOT_REVEALED_TX, dispute_core_index);
        let operator_speedup_key = keys[operator_index].get_public(SPEEDUP_KEY)?;

        // Add a speedup output to the initial_deposit transaction when the last initial deposit
        // output has been added.
        if dispute_core_index == (committee.packet_size - 1) as usize {
            // Operator output for disabler directory
            // NOTE: packet_size taproot outputs plus 1 P2WPKH speedup output.
            let directory_fee = estimate_fee(2, committee.packet_size as usize + 1, 1);
            let disabler_directory_amount = committee.packet_size as u64 * get_op_disabler_directory_output_value(committee.members.len()) // The other half of SPEEDUP_VALUE came from REVEAL_INPUT_TX
                    + SPEEDUP_VALUE
                    + directory_fee;
            protocol.add_transaction_output(
                &OP_INITIAL_DEPOSIT_TX,
                &OutputType::taproot(
                    disabler_directory_amount,
                    &committee.dispute_aggregated_key,
                    &[],
                )?,
            )?;

            protocol.add_transaction_output(
                &OP_INITIAL_DEPOSIT_TX,
                &OutputType::segwit_key(AmountType::Auto, operator_speedup_key)?,
            )?;
        }

        // Add a speedup output to the reimbursement_kickoff transaction.
        protocol.add_transaction_output(
            &reimbursement_kickoff,
            &OutputType::segwit_key(AmountType::Auto, operator_speedup_key)?,
        )?;

        for i in 0..keys.len() {
            // Challenge outputs are CPFP speedups.
            let speedup_output =
                OutputType::segwit_key(AmountType::Auto, keys[i].get_public(SPEEDUP_KEY)?)?;
            protocol.add_transaction_output(&challenge, &speedup_output)?;

            // These outputs enable each member's WT_STOPPER_CONSUMER_TX, so lock them
            // with the member dispute keys.
            protocol.add_transaction_output(
                &input_not_revealed,
                &OutputType::segwit_key(AmountType::Auto, &committee.members[i].dispute_key)?,
            )?;
        }

        // Add a speedup output to the reveal_input transaction.
        protocol.add_transaction_output(
            &reveal_input,
            &OutputType::segwit_key(AmountType::Auto, operator_speedup_key)?,
        )?;

        Ok(())
    }

    fn add_funding_change(
        &self,
        protocol: &mut Protocol,
        member_change_key: &PublicKey,
        dispute_core_data: &DisputeCoreData,
    ) -> Result<(), BitVMXError> {
        // Add a change output to the PROTOCOL_FUNDING_TX transaction
        let funding_amount = dispute_core_data.funding_utxo.2.unwrap();
        let tx = protocol.transaction_by_name(&PROTOCOL_FUNDING_TX)?;
        let fees = estimate_fee(1, tx.output.len() + 1, 1);
        let mut total_cost = 0;

        for i in 0..tx.output.len() {
            total_cost += tx.output[i].value.to_sat();
        }

        let change = self.checked_sub(funding_amount, total_cost + fees)?;

        if change > dust_value() {
            info!(
                "Adding change output of {} sats to {} transaction. Change exceeds dust value: {} sats",
                change, PROTOCOL_FUNDING_TX, dust_value()
            );
            protocol
                .add_transaction_output(
                    &PROTOCOL_FUNDING_TX,
                    &OutputType::segwit_key(change, member_change_key)?,
                )
                .map_err(|e| BitVMXError::ProtocolBuilderError(e))?;
        }

        Ok(())
    }

    fn protocol_funding_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let tx_name = PROTOCOL_FUNDING_TX;
        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            tx_name,
            &vec![InputSigningInfo::SignEdcsa {
                input_index: 0,
                key_manager: context.key_manager.as_ref(),
            }],
        )?;

        let tx = protocol.transaction_to_send(&tx_name, &args)?;

        // The speedup output position depends on the owner's role, and the change output after
        // it is optional.
        let committee = self.committee(context)?;
        let owner_index = self.dispute_core_data(context)?.member_index;
        let owner = committee.members.get(owner_index).ok_or_else(|| {
            BitVMXError::InvalidParameter(format!("Member {owner_index} not in the committee"))
        })?;
        let speedup_vout = protocol_funding_speedup_vout(&owner.role);

        let speedup_value = tx
            .output
            .get(speedup_vout)
            .map(|output| output.value.to_sat());
        if speedup_value != Some(SPEEDUP_VALUE) {
            return Err(BitVMXError::InvalidParameter(format!(
                "{tx_name} output {speedup_vout} is not the speedup output (value {speedup_value:?})"
            )));
        }

        let txid = tx.compute_txid();
        let speedup_key = self.my_speedup_key(context)?;
        let speedup_utxo = Utxo::new(txid, speedup_vout as u32, SPEEDUP_VALUE, &speedup_key);

        Ok((tx, Some(speedup_utxo.into())))
    }

    pub(super) fn reimbursement_kickoff_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        let leaf_index = 0;
        let slot_index = extract_index(name, REIMBURSEMENT_KICKOFF_TX)?;
        info!(id = self.ctx.my_idx, "Loading {} tx", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::ScriptSpend {
                input_index: 0,
                script_index: leaf_index,
                winternitz_data: Some(WinternitzData {
                    data: self.pegout_id(context, slot_index)?,
                    key_name: indexed_name(PEGOUT_ID_KEY, slot_index),
                    key_type: WinternitzType::HASH160,
                    key_manager: context.key_manager.as_ref(),
                }),
            }],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {} tx", name);

        let txid = tx.compute_txid();
        let speedup_key = self.my_speedup_key(context)?;
        let speedup_vout = (tx.output.len() - 1) as u32;
        let speedup_utxo = Utxo::new(txid, speedup_vout, SPEEDUP_VALUE, &speedup_key);

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::ScriptSpend {
                input_index: 0,
                script_index: self.ctx.my_idx,
                winternitz_data: Some(WinternitzData {
                    data: vec![1u8],
                    key_name: CHALLENGE_KEY.to_string(),
                    key_type: WinternitzType::HASH160,
                    key_manager: context.key_manager.as_ref(),
                }),
            }],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {} tx", name);

        // Speedup data
        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            1 + self.ctx.my_idx as u32,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn wt_init_challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let (_, op_index) = extract_double_index(name)?;

        let protocol = self.load_protocol()?;
        let slot_index = self.get_number(
            context,
            &self.ctx.id,
            &indexed_name(INIT_CHALLENGE_SLOT, op_index),
        )? as usize;
        let input_index = 0;

        // Prepare signatures
        let wt_dispute_key_signature = protocol
            .input_taproot_script_spend_signature(name, input_index, slot_index)?
            .unwrap();

        let script = protocol.get_script_to_spend(name, input_index as u32, slot_index as u32)?;
        let wt_key_name = indexed_name(WT_COSIGN_SLOT_KEY, op_index);

        let key = script.get_key(&wt_key_name).ok_or_else(|| {
                BitVMXError::InvalidParameter(format!(
                    "Winternitz key '{}' not found in script. Tx name: {}. Input index: {}. Script index: {}",
                    wt_key_name, name, input_index, slot_index
                ))
            })?;

        let wt_slot_id_signature = context.key_manager.sign_winternitz_message_by_index(
            (slot_index as u32).to_be_bytes().as_slice(),
            WinternitzType::HASH160,
            key.derivation_index(),
        )?;

        // Create input arguments
        let mut input_args = InputArgs::new_taproot_script_args(slot_index);

        // Get OP slot key signature
        let op_slot_key_signature = context
            .witness
            .get_witness(
                &self.ctx.id,
                &double_indexed_name(SLOT_ID_KEY, op_index, slot_index),
            )?
            .unwrap()
            .winternitz()?;

        // Get OP Pegout Id signature
        let witness = context
            .witness
            .get_witness(
                &self.ctx.id,
                &double_indexed_name(PEGOUT_ID_KEY, op_index, slot_index),
            )?
            .ok_or_else(|| {
                BitVMXError::InvalidParameter(format!(
                    "No pegout ID witness for operator {} slot {}",
                    op_index, slot_index
                ))
            })?;

        let op_pegout_id_signature = witness.winternitz()?;
        let pegout_id = witness.winternitz()?.message_bytes();
        info!("Pegout ID: {:?}", pegout_id);

        let wt_pegout_id_signatures = self.sign_pegout_id_words(
            context,
            &script,
            WT_COSIGN_PEGOUT_ID_KEY,
            op_index,
            &self.vec_to_words(&pegout_id),
        )?;

        // Signatures are reversed in sign_pegout_id_words
        for sig in wt_pegout_id_signatures {
            input_args.push_winternitz_signature(sig);
        }

        input_args.push_winternitz_signature(op_pegout_id_signature);
        input_args.push_winternitz_signature(op_slot_key_signature);
        input_args.push_winternitz_signature(wt_slot_id_signature);
        input_args.push_taproot_signature(wt_dispute_key_signature)?;
        input_args.push_slice(scriptint_vec(slot_index as i64).as_slice());

        let tx = protocol.transaction_to_send(&name, &[input_args])?;
        info!(id = self.ctx.my_idx, "Signed {} tx", name);

        // Speedup data
        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            tx.output.len() as u32 - 1,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
    }

    /// Signs CLAIM_INIT_TX. Its single input is a key path spend with the dispute aggregated key.
    /// The speedup UTXO is selected for the local participant: the watchtower output is followed
    /// by the operator output.
    fn claim_init_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let mut protocol = self.load_protocol()?;
        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::KeySpend { input_index: 0 }],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        let (wt_index, op_index) = extract_double_index(name)?;
        let output_count = u32::try_from(tx.output.len())
            .map_err(|_| BitVMXError::InvalidParameter(format!("Too many outputs in {}", name)))?;
        if output_count < CLAIM_INIT_WT_SPEEDUP_OUTPUT_OFFSET_FROM_END {
            return Err(BitVMXError::InvalidParameter(format!(
                "{} must contain WT and OP speedup outputs",
                name
            )));
        }

        let speedup_vout = if self.ctx.my_idx == wt_index {
            output_count - CLAIM_INIT_WT_SPEEDUP_OUTPUT_OFFSET_FROM_END
        } else if self.ctx.my_idx == op_index {
            output_count - CLAIM_INIT_OP_SPEEDUP_OUTPUT_OFFSET_FROM_END
        } else {
            return Err(BitVMXError::InvalidParameter(format!(
                "Member {} cannot speed up {} for watchtower {} and operator {}",
                self.ctx.my_idx, name, wt_index, op_index
            )));
        };

        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            speedup_vout,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn sign_pegout_id_words<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        script: &ProtocolScript,
        key_prefix: &str,
        op_index: usize,
        pegout_id_words: &Vec<u32>,
    ) -> Result<Vec<WinternitzSignature>, BitVMXError> {
        let mut signatures = vec![];

        for word in (0..PEGOUT_ID_KEY_WORDS).rev() {
            let key_name = double_indexed_name(key_prefix, op_index, word);

            let key = script.get_key(&key_name).ok_or_else(|| {
                BitVMXError::InvalidParameter(format!(
                    "Winternitz key '{}' not found in script.",
                    key_name
                ))
            })?;

            let signature = context.key_manager.sign_winternitz_message_by_index(
                pegout_id_words[word].to_be_bytes().as_ref(),
                WinternitzType::HASH160,
                key.derivation_index(),
            )?;

            signatures.push(signature);
        }
        Ok(signatures)
    }

    fn vec_to_words(&self, data: &Vec<u8>) -> Vec<u32> {
        data.chunks(4)
            .map(|chunk| {
                let mut word = [0u8; 4];
                word[..chunk.len()].copy_from_slice(chunk);
                u32::from_be_bytes(word)
            })
            .collect()
    }

    fn get_number<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        pid: &Uuid,
        var_name: &str,
    ) -> Result<u32, BitVMXError> {
        Ok(context.globals.get_var(pid, var_name)?.unwrap().number()?)
    }

    fn set_number<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        pid: &Uuid,
        var_name: &str,
        value: u32,
    ) -> Result<(), BitVMXError> {
        context
            .globals
            .set_var(pid, var_name, VariableTypes::Number(value))
    }

    fn dispute_core_data<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<DisputeCoreData, BitVMXError> {
        let data = context
            .globals
            .get_var(&self.ctx.id, &DisputeCoreData::name())?
            .unwrap()
            .string()?;

        let data: DisputeCoreData = serde_json::from_str(&data)?;
        Ok(data)
    }

    fn committee<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Committee, BitVMXError> {
        let committee_id = self.committee_id(context)?;

        let committee = context
            .globals
            .get_var(&committee_id, &Committee::name())?
            .unwrap()
            .string()?;

        let committee: Committee = serde_json::from_str(&committee)?;
        Ok(committee)
    }

    fn is_prover<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<bool, BitVMXError> {
        match self.committee(context)?.members[self.ctx.my_idx].role {
            ParticipantRole::Prover => Ok(true),
            _ => Ok(false),
        }
    }

    fn my_speedup_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PublicKey, BitVMXError> {
        Ok(context
            .globals
            .get_var(&self.ctx.id, SPEEDUP_KEY)?
            .unwrap()
            .pubkey()?)
    }

    // fn my_dispute_key<BC: BitcoinCoordinatorApi>(&self, context: &ProgramContext<BC>) -> Result<PublicKey, BitVMXError> {
    //     let committee = self.committee(context)?;
    //     Ok(committee.members[self.ctx.my_idx].dispute_key.clone())
    // }

    fn committee_id<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Uuid, BitVMXError> {
        Ok(self.dispute_core_data(context)?.committee_id)
    }

    fn monitored_member_take_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<PublicKey, BitVMXError> {
        let committee = self.committee(context)?;
        let data = self.dispute_core_data(context)?;
        Ok(committee.members[data.member_index].take_key)
    }

    fn funds_advanced<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_id: usize,
    ) -> Result<Option<AdvanceFundsRegistered>, BitVMXError> {
        let committee_id = self.committee_id(context)?;
        let funds_advanced_key = AdvanceFundsRegistered::name(slot_id);

        match context
            .globals
            .get_var(&committee_id, &funds_advanced_key)?
        {
            Some(funds_advanced_var) => {
                Ok(Some(serde_json::from_str(&funds_advanced_var.string()?)?))
            }
            None => Ok(None),
        }
    }

    fn get_reveal_in_progress<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<Option<u32>, BitVMXError> {
        match context.globals.get_var(&self.ctx.id, REVEAL_IN_PROGRESS)? {
            Some(var) => Ok(Some(var.number()?)),
            None => Ok(None),
        }
    }

    fn set_reveal_in_progress<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<(), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Setting reimbursement in progress for slot index: {}", slot_index
        );

        program_context.globals.set_var(
            &self.ctx.id,
            REVEAL_IN_PROGRESS,
            VariableTypes::Number(slot_index as u32),
        )
    }

    fn handle_wt_claim_gate_txs<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);

        let (wt_index, op_index) = extract_index_from_claim_gate(tx_name)?;

        if tx_name.ends_with(CLAIM_GATE_START) {
            if self.is_my_dispute_core(context)? {
                let committee = self.committee(context)?;
                let settings = committee.settings;
                let blocks = self.get_dispatch_height(tx_status, settings.claim_gate_timelock)?;
                self.dispatch_claim_gate(
                    context,
                    ClaimGateAction::Success {
                        block_height: Some(blocks),
                    },
                    WT_CLAIM_GATE,
                    op_index,
                )?;
            } else {
                self.dispatch_claim_gate(
                    context,
                    ClaimGateAction::Stop {
                        with_speedup: wt_claim_gate_stop_has_speedup(self.ctx.my_idx, op_index),
                    },
                    WT_CLAIM_GATE,
                    op_index,
                )?;
            }
        } else if tx_name.contains(CLAIM_GATE_STOP) {
            info!(
                id = self.ctx.my_idx,
                "Claim stopped for watchtower: {}", wt_index
            );
        } else if tx_name.ends_with(CLAIM_GATE_SUCCESS) {
            self.dispatch(
                context,
                DisputeCoreTxType::OperatorDisablerDirectory { wt_index, op_index },
            )?;
        } else {
            error!(
                id = self.ctx.my_idx,
                "Unknown claim gate transaction name: {}", tx_name
            );
        }

        Ok(())
    }

    fn get_drp_op_index<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        pid: Uuid,
        wt_index: usize,
    ) -> Result<Option<usize>, BitVMXError> {
        let committee_id = self.committee_id(context)?;
        let committee = self.committee(context)?;

        // Look for the operator index that matches the DisputeChannel program ID in the context
        let maybe_index = committee
            .members
            .iter()
            .enumerate()
            .find(|(op_index, _)| get_dispute_channel_pid(committee_id, *op_index, wt_index) == pid)
            .map(|(op_index, _)| op_index);

        Ok(maybe_index)
    }

    fn handle_start_challenge<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        pid: Uuid,
    ) -> Result<(), BitVMXError> {
        info!("Handling start challenge. PID: {}", pid);

        // Need to load my_idx from storage because self.ctx.my_idx has my index on DRP
        let my_idx = get_my_idx(context, self.ctx.id)?;
        let wt_index = self.dispute_core_data(context)?.member_index;

        if wt_index == my_idx {
            info!("Start challenge triggered by watchtower for PID {}. Ignoring since I'm the watchtower.", pid);
            return Ok(());
        }

        let drp_op_index = match self.get_drp_op_index(context, pid, wt_index)? {
            Some(index) => index,
            None => {
                error!("PID {} do not match DisputeChannel program", pid);
                return Ok(());
            }
        };

        info!(
            "DisputeChannel operator index for PID {} is {}",
            pid, drp_op_index
        );

        self.cancel_dispatch(
            context,
            &double_indexed_name(WT_NO_CHALLENGE_TX, wt_index, drp_op_index),
            None,
        );
        Ok(())
    }

    fn handle_action_wins<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        role: ParticipantRole,
        pid: Uuid,
    ) -> Result<(), BitVMXError> {
        // Need to load my_idx from storage because self.ctx.my_idx has my index on DRP
        let my_idx = get_my_idx(context, self.ctx.id)?;

        info!(
            id = my_idx,
            "Handling wins action {}. PID: {}", tx_name, pid
        );

        let wt_index = self.dispute_core_data(context)?.member_index;
        let drp_op_index = match self.get_drp_op_index(context, pid, wt_index)? {
            Some(index) => index,
            None => {
                error!("PID {} do not match DisputeChannel program", pid);
                return Ok(());
            }
        };

        info!(
            "DisputeChannel operator index for PID {} is {}",
            pid, drp_op_index
        );

        if role == ParticipantRole::Prover {
            if my_idx == drp_op_index {
                self.dispatch_claim_gate(
                    context,
                    ClaimGateAction::Start,
                    OP_CLAIM_GATE,
                    drp_op_index,
                )?;
            }
        } else if role == ParticipantRole::Verifier {
            if my_idx == wt_index {
                self.dispatch_claim_gate(
                    context,
                    ClaimGateAction::Start,
                    WT_CLAIM_GATE,
                    drp_op_index,
                )?;
            }
        }

        Ok(())
    }

    fn handle_op_no_cosign_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);
        let (_, op_index) = extract_double_index(tx_name)?;

        if self.is_my_dispute_core(context)? {
            self.dispatch_claim_gate(context, ClaimGateAction::Start, WT_CLAIM_GATE, op_index)?;
        }

        Ok(())
    }

    fn handle_wt_no_challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);
        let (_, op_index) = extract_double_index(tx_name)?;

        if op_index == self.ctx.my_idx {
            self.dispatch_claim_gate(context, ClaimGateAction::Start, OP_CLAIM_GATE, op_index)?;
        }

        Ok(())
    }

    fn handle_op_claim_gate_txs<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);

        let (wt_index, op_index) = extract_index_from_claim_gate(tx_name)?;

        if tx_name.ends_with(CLAIM_GATE_START) {
            if self.ctx.my_idx == op_index {
                let committee = self.committee(context)?;
                let settings = committee.settings;
                let blocks = self.get_dispatch_height(tx_status, settings.claim_gate_timelock)?;
                self.dispatch_claim_gate(
                    context,
                    ClaimGateAction::Success {
                        block_height: Some(blocks),
                    },
                    OP_CLAIM_GATE,
                    op_index,
                )?;
            } else {
                self.dispatch_claim_gate(
                    context,
                    ClaimGateAction::Stop {
                        with_speedup: self.ctx.my_idx == wt_index,
                    },
                    OP_CLAIM_GATE,
                    op_index,
                )?;
            }
        } else if tx_name.contains(CLAIM_GATE_STOP) {
            info!(
                id = self.ctx.my_idx,
                "Claim stopped for operator: {}", op_index
            );
        } else if tx_name.ends_with(CLAIM_GATE_SUCCESS) {
            self.dispatch(
                context,
                DisputeCoreTxType::WatchtowerDisablerDirectory { wt_index, op_index },
            )?;

            // The operator won the challenge of this watchtower: consume the OP STOPPER the
            // watchtower holds in the challenged reveal. The slot is the one the operator
            // cosigned (see dispatch_op_cosign).
            if self.ctx.my_idx == op_index {
                match context.globals.get_var(&self.ctx.id, INIT_CHALLENGE_SLOT)? {
                    Some(slot) => self.dispatch(
                        context,
                        DisputeCoreTxType::OperatorWonChallenge {
                            wt_index,
                            op_index,
                            slot_index: slot.number()? as usize,
                        },
                    )?,
                    None => warn!(
                        id = self.ctx.my_idx,
                        "No challenged slot recorded for watchtower {}, not dispatching {}",
                        wt_index,
                        OP_WON_CHALLENGE_TX
                    ),
                }
            }
        } else {
            error!(
                id = self.ctx.my_idx,
                "Unknown claim gate transaction name: {}", tx_name
            );
        }

        Ok(())
    }

    fn claim_gate_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
        signing_infos: &Vec<InputSigningInfo>,
        with_speedup: bool,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let mut protocol = self.load_protocol()?;
        let args = collect_input_signatures(&mut protocol, name, signing_infos)?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        let speedup_utxo: Option<SpeedupData> = if with_speedup {
            Some(
                Utxo::new(
                    tx.compute_txid(),
                    tx.output.len() as u32 - 1,
                    SPEEDUP_VALUE,
                    &self.my_speedup_key(context)?,
                )
                .into(),
            )
        } else {
            None
        };

        Ok((tx, speedup_utxo))
    }

    fn get_dispatch_height(
        &self,
        tx_status: &TransactionStatus,
        timelock: u16,
    ) -> Result<u32, BitVMXError> {
        let TransactionStatus::Confirmed { block_height, .. } = tx_status else {
            return Err(BitVMXError::InvalidParameter(
                "TransactionStatus is not confirmed".to_string(),
            ));
        };

        Ok(block_height + timelock as u32)
    }

    fn dispatch_claim_gate<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        action: ClaimGateAction,
        prefix: &str,
        op_index: usize,
    ) -> Result<(), BitVMXError> {
        let data = self.dispute_core_data(context)?;
        let base = double_indexed_name(prefix, data.member_index, op_index);
        let tx_name = action.tx_name(&base);
        info!(id = self.ctx.my_idx, "Claim gate dispatching {}", tx_name);

        let (tx, speedup) =
            self.claim_gate_tx(context, &tx_name, &action.inputs(), action.with_speedup())?;

        self.log_and_dispatch(
            context,
            &tx_name,
            tx,
            speedup,
            action.block_height(),
            self.ctx.id,
        )?;

        Ok(())
    }

    fn handle_op_cosign_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);
        let committee = self.committee(context)?;
        let settings = committee.settings;
        let (wt_index, op_index) = extract_double_index(tx_name)?;

        let protocol = self.load_protocol()?;
        self.decode_witness_for_tx(
            tx_name,
            OP_COSIGN_INIT_CHALLENGE_INDEX as u32,
            context,
            tx_status.tx_or_err()?,
            Some(WT_INIT_CHALLENGE_TX_COSIGN_LEAF as u32),
            Some(protocol),
            None,
        )?;

        let witness = context
            .witness
            .get_witness(&self.ctx.id, &indexed_name(OP_COSIGN_SLOT_KEY, op_index))?
            .unwrap();

        // Re set witness with _0 postfix due to it's a single value
        context.witness.set_witness(
            &self.ctx.id,
            &double_indexed_name(OP_COSIGN_SLOT_KEY, op_index, 0),
            witness.clone(),
        )?;

        if self.is_my_dispute_core(context)? {
            self.cancel_dispatch(
                context,
                &double_indexed_name(OP_NO_COSIGN_TX, wt_index, op_index),
                None,
            );

            let drp_pid =
                get_dispute_channel_pid(self.committee_id(context)?, op_index, self.ctx.my_idx);
            let drp_protocol = self.load_protocol_by_name(PROGRAM_TYPE_DRP, drp_pid)?;

            let (tx, speedup) = drp_protocol.get_transaction_by_name(dispute::START_CH, context)?;

            self.log_and_dispatch(context, dispute::START_CH, tx, speedup, None, drp_pid)?;
        } else if op_index == self.ctx.my_idx {
            let block_height =
                Some(self.get_dispatch_height(tx_status, settings.wt_no_challenge_timelock)?);
            let data = self.dispute_core_data(context)?;

            self.dispatch(
                context,
                DisputeCoreTxType::WatchtowerNoChallenge {
                    wt_index: data.member_index,
                    op_index,
                    block_height,
                },
            )?;
        }

        Ok(())
    }

    fn claim_init_mined_key(op_index: usize) -> String {
        indexed_name(CLAIM_INIT_MINED, op_index)
    }

    fn is_claim_init_mined<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        protocol_id: &Uuid,
        op_index: usize,
    ) -> Result<bool, BitVMXError> {
        Ok(context
            .globals
            .get_var(protocol_id, &Self::claim_init_mined_key(op_index))?
            .unwrap_or_else(|| VariableTypes::Bool(false))
            .bool()?)
    }

    fn is_wt_start_enabler_dispatched<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        wt_dispute_core_id: &Uuid,
    ) -> Result<bool, BitVMXError> {
        Ok(context
            .globals
            .get_var(wt_dispute_core_id, WT_START_ENABLER_DISPATCHED)?
            .unwrap_or_else(|| VariableTypes::Bool(false))
            .bool()?)
    }

    /// Dispatches this watchtower's WT_START_ENABLER_TX the first time one of its outputs is
    /// needed. Returns the block height at which the spending transactions should be dispatched:
    /// one block later when WT_START_ENABLER_TX was just dispatched, None (now) otherwise.
    fn dispatch_wt_start_enabler_if_needed<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        wt_dispute_core_id: &Uuid,
        tx_status: &TransactionStatus,
    ) -> Result<Option<u32>, BitVMXError> {
        if self.is_wt_start_enabler_dispatched(context, wt_dispute_core_id)? {
            return Ok(None);
        }

        self.dispatch(
            context,
            DisputeCoreTxType::WtStartEnabler {
                wt_index: self.ctx.my_idx,
            },
        )?;

        context.globals.set_var(
            wt_dispute_core_id,
            WT_START_ENABLER_DISPATCHED,
            VariableTypes::Bool(true),
        )?;

        // Delay one block to ensure WT_START_ENABLER_TX is dispatched first
        Ok(Some(self.get_dispatch_height(tx_status, 1)?))
    }

    /// Only the owner of a transaction committed in the dispute transaction tree
    /// notifies its L2. An operator's transactions live in the WT's dispute core,
    /// so ownership is determined by the transaction's pair indices.
    fn send_tree_tx_spv_notification<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_id: Txid,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        let (owner_index, tx_type) = if tx_name.starts_with(WT_INIT_CHALLENGE_TX) {
            let (wt_index, _) = extract_double_index(tx_name)?;
            (wt_index, UnionTxType::WtInitChallenge)
        } else if tx_name.starts_with(OP_COSIGN_TX) {
            let (_, op_index) = extract_double_index(tx_name)?;
            (op_index, UnionTxType::OpCosign)
        } else if tx_name.starts_with(WT_CLAIM_GATE) && tx_name.ends_with(CLAIM_GATE_SUCCESS) {
            let (wt_index, _) = extract_index_from_claim_gate(tx_name)?;
            (wt_index, UnionTxType::WtClaimSuccess)
        } else if tx_name.starts_with(OP_CLAIM_GATE) && tx_name.ends_with(CLAIM_GATE_SUCCESS) {
            let (_, op_index) = extract_index_from_claim_gate(tx_name)?;
            (op_index, UnionTxType::OpClaimSuccess)
        } else {
            return Ok(());
        };

        if owner_index != self.ctx.my_idx {
            return Ok(());
        }

        // These transactions apply to the pair rather than a specific slot.
        self.send_union_spv_notification(context, tx_id, 0, tx_type)
    }

    /// Notifies the L2 about a mined transaction that is not bound to a slot
    /// (e.g. WT_START_ENABLER_TX, OP_INITIAL_DEPOSIT_TX). Only the member owning this
    /// dispute core sends the notification.
    fn send_owner_spv_notification<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_id: Txid,
        tx_type: UnionTxType,
    ) -> Result<(), BitVMXError> {
        if !self.is_my_dispute_core(context)? {
            return Ok(());
        }

        self.send_union_spv_notification(context, tx_id, 0, tx_type)
    }

    fn handle_claim_init_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        let (_, op_index) = extract_double_index(tx_name)?;

        context.globals.set_var(
            &self.ctx.id,
            &Self::claim_init_mined_key(op_index),
            VariableTypes::Bool(true),
        )?;

        info!(
            id = self.ctx.my_idx,
            "Recorded {} as mined for operator {} in protocol {}", tx_name, op_index, self.ctx.id
        );

        Ok(())
    }

    fn wt_no_challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![
                InputSigningInfo::ScriptSpend {
                    input_index: 0,
                    script_index: OP_COSIGN_TX_TIMELOCK_LEAF,
                    winternitz_data: None,
                },
                InputSigningInfo::ScriptSpend {
                    input_index: 1,
                    script_index: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                    winternitz_data: None,
                },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        // The operator dispatches this transaction, so it keeps the speedup output.
        let committee = self.committee(context)?;
        let op_dispute_key = named_operator_dispute_key(&committee, name)?;
        let speedup = last_output_speedup(&tx, &op_dispute_key);

        Ok((tx, Some(speedup.into())))
    }

    fn handle_wt_init_challenge<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);

        let committee = self.committee(context)?;
        let settings = committee.settings;
        let data = self.dispute_core_data(context)?;
        let (_, op_index) = extract_double_index(tx_name)?;

        if self.is_my_dispute_core(context)? {
            let block_height =
                Some(self.get_dispatch_height(tx_status, settings.op_no_cosign_timelock)?);
            self.dispatch(
                context,
                DisputeCoreTxType::OperatorNoCosign {
                    wt_index: data.member_index,
                    op_index,
                    block_height,
                },
            )?;

            // The challenge is on chain: settle it against the reveal, so the operator cannot
            // consume my OP STOPPER with CHALLENGE_NO_SETTLED_TX and has to win the challenge.
            // It must confirm within `challenge_not_settled_timelock` blocks of the reveal.
            let slot_index = self.get_number(
                context,
                &self.ctx.id,
                &indexed_name(INIT_CHALLENGE_SLOT, op_index),
            )? as usize;
            self.dispatch(
                context,
                DisputeCoreTxType::ChallengeSettled {
                    wt_index: data.member_index,
                    op_index,
                    slot_index,
                },
            )?;
            return Ok(());
        }

        if self.handle_penalized_watchtower(context, &data, op_index)? {
            info!(
                id = self.ctx.my_idx,
                "Watchtower already penalized for member index: {}, skipping OP_COSIGN dispatch",
                data.member_index
            );
            return Ok(());
        }

        if op_index == self.ctx.my_idx {
            if !self.is_claim_init_mined(context, &self.ctx.id, op_index)? {
                info!(
                id = self.ctx.my_idx,
                "CLAIM_INIT_TX is not mined for operator {}, dispatching it with the operator speedup",
                op_index
            );
                self.dispatch(
                    context,
                    DisputeCoreTxType::ClaimInit {
                        wt_index: data.member_index,
                        op_index,
                        block_height: None,
                    },
                )?;
            }

            // OP should save WT cosign data from the witness, and then dispatch OP_COSIGN tx
            self.dispatch_op_cosign(context, tx_name, tx_status, data.member_index, op_index)?;
        }

        Ok(())
    }

    fn dispatch_op_cosign<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
        wt_index: usize,
        op_index: usize,
    ) -> Result<(), BitVMXError> {
        // Leaf i of the spent output is the init challenge script of slot i. These lookups read
        // this node's own data, so their errors propagate.
        let protocol = self.load_protocol()?;
        let mut leaves = vec![];
        for slot in 0..self.committee(context)?.packet_size {
            let leaf_script = protocol.get_script_to_spend(
                tx_name,
                WT_INIT_CHALLENGE_COSIGN_INDEX as u32,
                slot,
            )?;
            let (names, sizes) = leaf_winternitz_keys(&leaf_script)?;
            leaves.push((leaf_script, names, sizes));
        }

        // Find the slot leaf the witness spends by comparing it with the leaf scripts, and decode the
        // Winternitz signatures it reveals. None if it spends none of them.
        let challenge = tx_status.tx_or_err()?;
        let spent_leaf = challenge
            .input
            .get(WT_INIT_CHALLENGE_COSIGN_INDEX)
            .and_then(|input| {
                // The watchtower's signature is the only one on this input, so it can add an annex.
                // Bitcoin removes the annex before running the leaf script; rejecting it here would
                // leave an honest operator unable to answer a valid challenge.
                let witness = match input.witness.taproot_annex() {
                    Some(_) => {
                        let items = input.witness.to_vec();
                        Witness::from_slice(&items[..items.len() - 1])
                    }
                    None => input.witness.clone(),
                };
                leaves
                    .iter()
                    .enumerate()
                    .find_map(|(slot, (leaf_script, names, sizes))| {
                        decode_leaf_winternitz_witness(
                            &witness,
                            leaf_script.get_script(),
                            sizes.clone(),
                        )
                        .map(|signatures| (slot, names, signatures))
                    })
            });
        let Some((slot, names, signatures)) = spent_leaf else {
            let detail = format!(
                "{}: witness is not a decodable spend of any slot leaf, so it carries no watchtower cosign data and OP_COSIGN_TX cannot be built",
                tx_name
            );
            error!(id = self.ctx.my_idx, "{}", detail);
            send_error_report(
                &context.broker_channel,
                &context.components_config.l2,
                ErrorReport::new(
                    ErrorScope::Program(self.ctx.id),
                    ErrorReportKind::UndecodableWitness {
                        txid: challenge.compute_txid(),
                    },
                    Some(detail),
                ),
            );
            return Ok(());
        };
        for (name, signature) in names.iter().zip(signatures) {
            context
                .witness
                .set_witness(&self.ctx.id, name, WitnessTypes::Winternitz(signature))?;
        }

        info!(
            id = self.ctx.my_idx,
            "Decoded witness for {}, slot: {}", tx_name, slot
        );

        // It's OK to save the leaf data directly (without indexing it) because this OP could be challenged by this WT just once.
        // This protocol should not handle WT_INIT_CHALLENGE TXs from others OPs.
        self.set_number(context, &self.ctx.id, INIT_CHALLENGE_SLOT, slot as u32)?;

        self.dispatch(
            context,
            DisputeCoreTxType::OperatorCosign { wt_index, op_index },
        )?;

        Ok(())
    }

    fn handle_penalized_watchtower<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        data: &DisputeCoreData,
        op_index: usize,
    ) -> Result<bool, BitVMXError> {
        // op_index is the OP that is being challenged by the WT that is probably penalized.
        match load_penalized_member(
            context,
            data.committee_id,
            data.member_index,
            ParticipantRole::Verifier,
        )? {
            Some(penalized_member) => {
                info!(
                    id = self.ctx.my_idx,
                    "Watchtower already penalized for member index: {}, skipping OP_COSIGN dispatch",
                    data.member_index
                );

                self.dispatch(
                    context,
                    DisputeCoreTxType::PenalizationWatchtowerDisabler {
                        wt_index: penalized_member.member_index,
                        op_disabler_directory_index: penalized_member.challenger_index,
                        op_index,
                    },
                )?;

                self.dispatch(
                    context,
                    DisputeCoreTxType::PenalizationWatchtowerCosignDisabler {
                        wt_index: penalized_member.member_index,
                        op_disabler_directory_index: penalized_member.challenger_index,
                        op_index,
                    },
                )?;

                return Ok(true);
            }
            None => {
                return Ok(false);
            }
        }
    }

    // Input 0 spends the WT_INIT_CHALLENGE timelock leaf: the committee signature presigned
    // during setup plus the watchtower signature made now. Input 1 (the claim gate stopper)
    // comes from the presigned signatures.
    fn op_no_cosign_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let mut protocol = self.load_protocol()?;
        let (wt_index, _) = extract_double_index(name)?;
        let dispatcher_dispute_key = self.dispatcher_dispute_key(context, wt_index, name)?;

        let mut args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::ScriptSpend {
                input_index: 1,
                script_index: CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF,
                winternitz_data: None,
            }],
        )?;

        let timelock_input = self.aggregated_and_member_signature_args(
            &mut protocol,
            context,
            name,
            0,
            WT_INIT_CHALLENGE_TX_TIMELOCK_LEAF,
            &dispatcher_dispute_key,
        )?;
        args.insert(0, timelock_input);

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        Ok((tx, None))
    }

    fn op_cosign_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);
        let mut protocol = self.load_protocol()?;
        let input_index = OP_COSIGN_INIT_CHALLENGE_INDEX;

        // This value is saved in handle_wt_init_challenge when OP receives WT_INIT_CHALLENGE tx
        let slot_index = self.get_number(context, &self.ctx.id, INIT_CHALLENGE_SLOT)? as usize;
        let (_, op_index) = extract_double_index(name)?;

        // Prepare signatures
        let op_dispute_key = self.dispatcher_dispute_key(context, op_index, name)?;
        let aggregated_signature = protocol
            .input_taproot_script_spend_signature(
                name,
                input_index,
                WT_INIT_CHALLENGE_TX_COSIGN_LEAF,
            )?
            .ok_or_else(|| BitVMXError::MissingInputSignature {
                tx_name: name.to_string(),
                input_index,
                script_index: Some(WT_INIT_CHALLENGE_TX_COSIGN_LEAF),
            })?;
        let sighash = protocol
            .get_hashed_message(
                name,
                input_index as u32,
                WT_INIT_CHALLENGE_TX_COSIGN_LEAF as u32,
            )?
            .ok_or_else(|| BitVMXError::MissingInputSignature {
                tx_name: name.to_string(),
                input_index,
                script_index: Some(WT_INIT_CHALLENGE_TX_COSIGN_LEAF),
            })?;
        let op_dispute_key_signature = bitcoin::taproot::Signature {
            signature: context
                .key_manager
                .sign_schnorr_message(&sighash, &op_dispute_key)?,
            sighash_type: aggregated_signature.sighash_type,
        };

        let script = protocol.get_script_to_spend(
            name,
            input_index as u32,
            WT_INIT_CHALLENGE_TX_COSIGN_LEAF as u32,
        )?;

        let op_key_name = indexed_name(OP_COSIGN_SLOT_KEY, op_index);

        let key = script.get_key(&op_key_name).ok_or_else(|| {
                BitVMXError::InvalidParameter(format!(
                    "Winternitz key '{}' not found in script. Tx name: {}. Input index: {}. Script index: {}",
                    op_key_name, name, input_index, slot_index
                ))
            })?;

        // Get WT slot index signature
        let wt_slot_witness = context
            .witness
            .get_witness(&self.ctx.id, &indexed_name(WT_COSIGN_SLOT_KEY, op_index))?
            .unwrap();

        let wt_slot = wt_slot_witness.winternitz()?.message_bytes();
        let wt_slot_index_signature = wt_slot_witness.winternitz()?;

        // OP Cosign slot
        let op_slot_index_signature = context.key_manager.sign_winternitz_message_by_index(
            &wt_slot,
            WinternitzType::HASH160,
            key.derivation_index(),
        )?;

        // Create input arguments
        let mut input_args =
            InputArgs::new_taproot_script_args(WT_INIT_CHALLENGE_TX_COSIGN_LEAF as usize);

        for word in (0..PEGOUT_ID_KEY_WORDS).rev() {
            let wt_key_name = double_indexed_name(WT_COSIGN_PEGOUT_ID_KEY, op_index, word);
            let wt_witness = context
                .witness
                .get_witness(&self.ctx.id, &wt_key_name)?
                .unwrap();

            let wt_word = wt_witness.winternitz()?.message_bytes();
            let wt_word_signature = wt_witness.winternitz()?;

            let op_key_name = double_indexed_name(OP_COSIGN_PEGOUT_ID_KEY, op_index, word);
            let key = script.get_key(&op_key_name).ok_or_else(|| {
                BitVMXError::InvalidParameter(format!(
                    "Winternitz key '{}' not found in script. Tx name: {}. Input index: {}. Script index: {}",
                    op_key_name, name, input_index, slot_index
                ))
            })?;

            // OP Cosign pegout ID word signature
            let op_word_cosign_signature = context.key_manager.sign_winternitz_message_by_index(
                &wt_word,
                WinternitzType::HASH160,
                key.derivation_index(),
            )?;

            input_args.push_winternitz_signature(wt_word_signature);
            input_args.push_winternitz_signature(op_word_cosign_signature);
        }

        input_args.push_winternitz_signature(wt_slot_index_signature);
        input_args.push_winternitz_signature(op_slot_index_signature);
        // The operator signature goes before the aggregated one, which is checked first by the leaf
        input_args.push_taproot_signature(op_dispute_key_signature)?;
        input_args.push_taproot_signature(aggregated_signature)?;

        let tx = protocol.transaction_to_send(&name, &[input_args])?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        // The operator dispatches this transaction, so it keeps the speedup output.
        let committee = self.committee(context)?;
        let speedup = last_output_speedup(&tx, &named_operator_dispute_key(&committee, name)?);

        Ok((tx, Some(speedup.into())))
    }

    fn handle_reveal_input_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        let slot_index = extract_index(&tx_name, REVEAL_INPUT_TX)?;
        info!(
            id = self.ctx.my_idx,
            "Handling reveal input tx for slot {}", slot_index
        );

        if self.is_my_dispute_core(context)? {
            // Operator won scenario. OPERATOR_WON_TX needs the reveal claim gate to succeed, and
            // the claim can be stopped while an OP STOPPER is unspent. Schedule, for every
            // watchtower, the CHALLENGE_NO_SETTLED_TX that consumes its stopper once
            // `challenge_not_settled_timelock` has passed. The claim starts when all of them are
            // mined (see handle_challenge_no_settled_tx).
            let committee = self.committee(context)?;
            // The claim START is valid from this height on, whichever way the stoppers are
            // consumed, so it is kept for a claim that starts after winning challenges.
            self.set_number(
                context,
                &self.ctx.id,
                &indexed_name(REVEAL_HEIGHT, slot_index),
                self.get_dispatch_height(tx_status, 0)?,
            )?;
            let block_height = self.get_dispatch_height(
                tx_status,
                committee.settings.challenge_not_settled_timelock,
            )?;
            info!(
                id = self.ctx.my_idx,
                "This is my dispute_core, scheduling {} for slot {} at height {}",
                CHALLENGE_NO_SETTLED_TX,
                slot_index,
                block_height
            );

            for wt_index in 0..committee.members.len() {
                if wt_index == self.ctx.my_idx {
                    continue;
                }
                let name = double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot_index, wt_index);
                let (tx, speedup) =
                    self.claim_gate_tx(context, &name, &Self::challenge_no_settled_inputs(), true)?;
                self.log_and_dispatch(
                    context,
                    &name,
                    tx,
                    speedup,
                    Some(block_height),
                    self.ctx.id,
                )?;
            }

            return Ok(());
        }

        self.cancel_dispatch(
            context,
            &indexed_name(INPUT_NOT_REVEALED_TX, slot_index),
            None,
        );

        let data = self.dispute_core_data(context)?;

        // WT: stop the operator's win if it is already penalized, otherwise challenge the reveal.
        let reaction = self.react_to_penalized_reveal(
            context,
            &data,
            slot_index,
            |ignore_kickoff_decision| {
                self.challenge_reveal(
                    context,
                    tx_name,
                    tx_status,
                    slot_index,
                    &data,
                    ignore_kickoff_decision,
                )
            },
        )?;
        info!(
            id = self.ctx.my_idx,
            "Reaction to the reveal of slot {}: {:?}", slot_index, reaction
        );

        Ok(())
    }

    fn challenge_no_settled_inputs() -> Vec<InputSigningInfo<'static>> {
        vec![
            InputSigningInfo::ScriptSpend {
                input_index: 0,
                script_index: REVEAL_OP_STOPPER_LEAF,
                winternitz_data: None,
            },
            InputSigningInfo::ScriptSpend {
                input_index: 1,
                script_index: REVEAL_CHALLENGE_NOT_SETTLED_LEAF,
                winternitz_data: None,
            },
        ]
    }

    fn reveal_claim_start_inputs() -> Vec<InputSigningInfo<'static>> {
        vec![InputSigningInfo::ScriptSpend {
            input_index: 0,
            script_index: REVEAL_CLAIM_START_LEAF,
            winternitz_data: None,
        }]
    }

    fn reveal_claim_success_inputs() -> Vec<InputSigningInfo<'static>> {
        vec![InputSigningInfo::ScriptSpend {
            input_index: 0,
            script_index: CLAIM_GATE_START_SUCCESS_LEAF,
            winternitz_data: None,
        }]
    }

    fn reveal_claim_stop_inputs() -> Vec<InputSigningInfo<'static>> {
        vec![
            InputSigningInfo::ScriptSpend {
                input_index: 0,
                script_index: REVEAL_OP_STOPPER_LEAF,
                winternitz_data: None,
            },
            InputSigningInfo::ScriptSpend {
                input_index: 1,
                script_index: CLAIM_GATE_START_STOP_LEAF,
                winternitz_data: None,
            },
        ]
    }

    /// CHALLENGE_NO_SETTLED_TX_<slot>_<wt> consumed the OP STOPPER of the watchtower. Every member
    /// records it: a watchtower will not try to stop a claim with a stopper it no longer has, and
    /// the operator starts the reveal claim gate once no watchtower can stop it.
    fn handle_challenge_no_settled_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        // The name ends with <slot>_<wt>
        let (slot_index, wt_index) = extract_double_index(tx_name)?;
        save_reveal_stopper_consumed(context, self.ctx.id, slot_index, wt_index)?;

        if self.is_my_dispute_core(context)? {
            self.start_reveal_claim_if_unstoppable(context, slot_index)?;
        }
        Ok(())
    }

    /// Operator: dispatches REVEAL_CLAIM_GATE_<slot>_START once the OP STOPPER of every
    /// watchtower is consumed, either by CHALLENGE_NO_SETTLED_TX or by OP_WON_CHALLENGE_TX. It is
    /// targeted at the height where its `challenge_not_settled_timelock` is met.
    fn start_reveal_claim_if_unstoppable<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<(), BitVMXError> {
        let committee = self.committee(context)?;
        if let Some(wt_index) = first_unspent_reveal_stopper(
            context,
            self.ctx.id,
            slot_index,
            committee.members.len(),
            self.ctx.my_idx,
        )? {
            info!(
                id = self.ctx.my_idx,
                "OP STOPPER of watchtower {} is still unspent for slot {}, not starting the claim",
                wt_index,
                slot_index
            );
            return Ok(());
        }

        let block_height = reveal_claim_start_height(
            context,
            self.ctx.id,
            slot_index,
            committee.settings.challenge_not_settled_timelock,
        )?;
        let name = ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, slot_index));
        let (tx, speedup) =
            self.claim_gate_tx(context, &name, &Self::reveal_claim_start_inputs(), true)?;
        self.log_and_dispatch(context, &name, tx, speedup, block_height, self.ctx.id)
    }

    /// Reveal claim gate of the operator that owns this dispute core.
    ///
    /// - START: the operator schedules SUCCESS `claim_gate_timelock` blocks later. Every other
    ///   member that has not seen its own OP STOPPER consumed dispatches its STOP: the operator
    ///   started the claim without settling with it.
    /// - STOP_<wt>: the operator cancels SUCCESS. The watchtower that stopped the claim dispatches
    ///   CLAIM_INIT_TX if needed and OP_CLAIM_STOPPED_PENALIZATION_TX, which leads to the
    ///   operator's penalization.
    /// - SUCCESS: the operator dispatches OPERATOR_WON_TX.
    fn handle_reveal_claim_gate_txs<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        info!(id = self.ctx.my_idx, "Handling {}", tx_name);

        let slot_index = Self::reveal_claim_gate_slot(tx_name)?;
        let gate = indexed_name(REVEAL_CLAIM_GATE, slot_index);
        let is_operator = self.is_my_dispute_core(context)?;

        if tx_name.ends_with(CLAIM_GATE_START) {
            if is_operator {
                let committee = self.committee(context)?;
                let block_height =
                    self.get_dispatch_height(tx_status, committee.settings.claim_gate_timelock)?;
                let name = ClaimGate::tx_success(&gate);
                let (tx, speedup) =
                    self.claim_gate_tx(context, &name, &Self::reveal_claim_success_inputs(), true)?;
                self.log_and_dispatch(
                    context,
                    &name,
                    tx,
                    speedup,
                    Some(block_height),
                    self.ctx.id,
                )?;
            } else {
                // The START spends output 0 of the reveal: a pending double reveal penalty of
                // this slot can no longer confirm.
                self.reconcile_pair(context, slot_index)?;
                if !is_reveal_stopper_consumed(context, self.ctx.id, slot_index, self.ctx.my_idx)? {
                    let name = ClaimGate::tx_stop(&gate, Self::stopper_index(self.ctx.my_idx)?);
                    info!(
                        id = self.ctx.my_idx,
                        "Reveal claim of slot {} started with my OP STOPPER unspent, dispatching {}",
                        slot_index,
                        name
                    );
                    let (tx, speedup) = self.claim_gate_tx(
                        context,
                        &name,
                        &Self::reveal_claim_stop_inputs(),
                        true,
                    )?;
                    self.log_and_dispatch(context, &name, tx, speedup, None, self.ctx.id)?;
                }
            }
        } else if tx_name.ends_with(CLAIM_GATE_SUCCESS) {
            if is_operator {
                self.dispatch(
                    context,
                    DisputeCoreTxType::OperatorWon {
                        op_index: self.ctx.my_idx,
                        slot_index,
                        block_height: None,
                    },
                )?;
            }
        } else if tx_name.contains(CLAIM_GATE_STOP) {
            let (_, wt_index) = Self::reveal_claim_gate_stop_indices(tx_name)?;
            info!(
                id = self.ctx.my_idx,
                "Reveal claim of slot {} stopped by watchtower {}", slot_index, wt_index
            );

            if is_operator {
                self.cancel_dispatch(context, &ClaimGate::tx_success(&gate), None);
            } else if wt_index == self.ctx.my_idx {
                self.dispatch_op_claim_stopped_penalization(context, tx_status, slot_index)?;
            }
        } else {
            error!(
                id = self.ctx.my_idx,
                "Unknown reveal claim gate transaction name: {}", tx_name
            );
        }

        Ok(())
    }

    /// Watchtower: after stopping the reveal claim of the operator that owns this dispute core,
    /// consumes the WT stopper of its CLAIM_INIT_TX with OP_CLAIM_STOPPED_PENALIZATION_TX, so the
    /// operator cannot stop the watchtower's claim. FullPenalization starts that claim when the
    /// transaction is mined.
    fn dispatch_op_claim_stopped_penalization<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_status: &TransactionStatus,
        slot_index: usize,
    ) -> Result<(), BitVMXError> {
        let data = self.dispute_core_data(context)?;
        let wt_index = self.ctx.my_idx;
        let op_index = data.member_index;
        let committee = self.committee(context)?;
        let wt_dispute_core_id =
            get_dispute_core_pid(data.committee_id, &committee.members[wt_index].take_key);

        if !self.is_claim_init_mined(context, &wt_dispute_core_id, op_index)? {
            // CLAIM_INIT_TX spends a WT_START_ENABLER_TX output
            let block_height =
                self.dispatch_wt_start_enabler_if_needed(context, &wt_dispute_core_id, tx_status)?;
            self.dispatch(
                context,
                DisputeCoreTxType::ClaimInit {
                    wt_index,
                    op_index,
                    block_height,
                },
            )?;
        }

        self.dispatch(
            context,
            DisputeCoreTxType::OperatorClaimStoppedPenalization {
                wt_index,
                op_index,
                slot_index,
            },
        )
    }

    fn stopper_index(wt_index: usize) -> Result<u8, BitVMXError> {
        u8::try_from(wt_index).map_err(|_| {
            BitVMXError::InvalidParameter(format!(
                "Member index {wt_index} does not fit in a claim gate stopper index"
            ))
        })
    }

    /// Slot and watchtower of a REVEAL_CLAIM_GATE_<slot>_STOP_<wt> transaction name.
    fn reveal_claim_gate_stop_indices(tx_name: &str) -> Result<(usize, usize), BitVMXError> {
        let slot_index = Self::reveal_claim_gate_slot(tx_name)?;
        let wt_index = tx_name
            .rsplit_once(&format!("_{CLAIM_GATE_STOP}_"))
            .and_then(|(_, wt_index)| wt_index.parse::<usize>().ok())
            .ok_or_else(|| {
                BitVMXError::InvalidTransactionName(format!(
                    "'{tx_name}' is not a {REVEAL_CLAIM_GATE} STOP transaction"
                ))
            })?;
        Ok((slot_index, wt_index))
    }

    /// Slot of a REVEAL_CLAIM_GATE_<slot>_<START|STOP_<wt>|SUCCESS> transaction name.
    fn reveal_claim_gate_slot(tx_name: &str) -> Result<usize, BitVMXError> {
        tx_name
            .strip_prefix(REVEAL_CLAIM_GATE)
            .and_then(|rest| rest.strip_prefix('_'))
            .and_then(|rest| rest.split('_').next())
            .and_then(|slot| slot.parse::<usize>().ok())
            .ok_or_else(|| {
                BitVMXError::InvalidTransactionName(format!(
                    "'{tx_name}' is not a {REVEAL_CLAIM_GATE} transaction"
                ))
            })
    }

    fn handle_input_not_revealed_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        // INPUT_NOT_REVEALED_TX belongs to the challenged operator's dispute core. Every other
        // committee member acts as a verifier and dispatches CLAIM_INIT_TX plus the
        // WT_STOPPER_CONSUMER_TX for its watchtower/operator/slot tuple.
        if self.is_my_dispute_core(context)? {
            return Ok(());
        }

        let data = self.dispute_core_data(context)?;
        let wt_index = self.ctx.my_idx;
        let op_index = data.member_index;
        let committee = self.committee(context)?;
        let wt_dispute_core_id =
            get_dispute_core_pid(data.committee_id, &committee.members[wt_index].take_key);

        if !self.is_claim_init_mined(context, &wt_dispute_core_id, op_index)? {
            // CLAIM_INIT_TX spends a WT_START_ENABLER_TX output
            let block_height =
                self.dispatch_wt_start_enabler_if_needed(context, &wt_dispute_core_id, tx_status)?;
            self.dispatch(
                context,
                DisputeCoreTxType::ClaimInit {
                    wt_index,
                    op_index,
                    block_height,
                },
            )?;
        }

        self.dispatch(
            context,
            DisputeCoreTxType::WtStopperConsumer {
                wt_index,
                op_index,
                slot_index: extract_index(tx_name, INPUT_NOT_REVEALED_TX)?,
            },
        )
    }

    fn dispatch_init_challenge<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
        slot_index: usize,
        data: &DisputeCoreData,
    ) -> Result<ChallengeOutcome, BitVMXError> {
        // WT: save data and dispatch WT_INIT_CHALLENGE_TX
        let committee = self.committee(context)?;
        let wt_dispute_core_id = get_dispute_core_pid(
            data.committee_id,
            &committee.members[self.ctx.my_idx].take_key,
        );

        // A pair has one sub-dispute: its signing key can be used once. INIT_CHALLENGE_SLOT is
        // written in the same step as the registration, so a committed value, also one written
        // before this guard existed, is positive evidence that the pair was used.
        let slot_name = indexed_name(INIT_CHALLENGE_SLOT, data.member_index);
        if let Some(used) = context.globals.get_var(&wt_dispute_core_id, &slot_name)? {
            let used_slot = used.number()?;
            if used_slot as usize == slot_index {
                // The same reveal delivered again.
                return Ok(ChallengeOutcome::Registered { slot: slot_index });
            }
            info!(
                id = self.ctx.my_idx,
                "The sub-dispute against operator {} was used for slot {}, not challenging slot {}",
                data.member_index,
                used_slot,
                slot_index
            );
            self.report_non_fatal(
                context,
                format!(
                    "the sub-dispute of this pair was already used for slot {used_slot}, reveal of slot {slot_index} not challenged"
                ),
            );
            return Ok(ChallengeOutcome::Skipped(SkipReason::PairUsed {
                used_slot,
            }));
        }

        // Save data to sign init challenge in wt own dispute core
        // Save SLOT index indexed by OPERATOR_INDEX, so we can have multiple challenges in parallel if needed.
        self.set_number(
            context,
            &wt_dispute_core_id,
            &indexed_name(INIT_CHALLENGE_SLOT, data.member_index),
            slot_index as u32,
        )?;

        let protocol = self.load_protocol()?;
        self.decode_witness_for_tx(
            tx_name,
            REVEAL_INPUT_TX_REVEAL_INDEX as u32,
            context,
            tx_status.tx_or_err()?,
            Some(REVEAL_INPUT_TX_REVEAL_LEAF as u32),
            Some(protocol),
            None,
        )?;

        let key_name = &indexed_name(SLOT_ID_KEY, slot_index);
        let witness = context
            .witness
            .get_witness(&self.ctx.id, key_name)?
            .unwrap();

        let key_name = double_indexed_name(SLOT_ID_KEY, data.member_index, slot_index);
        // Save witness in WT dispute core, indexed by operator index, so we can have multiple challenges in parallel if needed.
        context
            .witness
            .set_witness(&wt_dispute_core_id, &key_name, witness)?;

        // CLAIM_INIT_TX and WT_INIT_CHALLENGE_TX spend WT_START_ENABLER_TX outputs
        let block_height =
            self.dispatch_wt_start_enabler_if_needed(context, &wt_dispute_core_id, tx_status)?;

        // Load wt dispute core and dispatch init challenge tx
        self.dispatch(
            context,
            DisputeCoreTxType::ClaimInit {
                wt_index: self.ctx.my_idx,
                op_index: data.member_index,
                block_height,
            },
        )?;

        let protocol = self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, wt_dispute_core_id)?;

        let init_challenge_name =
            double_indexed_name(WT_INIT_CHALLENGE_TX, self.ctx.my_idx, data.member_index);

        let (tx, speedup) = protocol.get_transaction_by_name(&init_challenge_name, context)?;

        self.log_and_dispatch(
            context,
            &init_challenge_name,
            tx,
            speedup,
            block_height,
            wt_dispute_core_id,
        )?;

        Ok(ChallengeOutcome::Registered { slot: slot_index })
    }

    fn kickoff_decision<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<Option<KickoffDecision>, BitVMXError> {
        context
            .globals
            .get_var(&self.ctx.id, &indexed_name(KICKOFF_DECISION, slot_index))?
            .map(|var| KickoffDecision::from_number(var.number()?))
            .transpose()
    }

    fn set_kickoff_decision<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        decision: KickoffDecision,
    ) -> Result<(), BitVMXError> {
        self.set_number(
            context,
            &self.ctx.id,
            &indexed_name(KICKOFF_DECISION, slot_index),
            decision.to_number(),
        )
    }

    /// Best effort: a report that cannot be sent never changes the outcome.
    fn report_non_fatal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        message: String,
    ) {
        if let Err(e) = try_send_error_report(
            &context.broker_channel,
            &context.components_config.l2,
            ErrorReport::new(
                ErrorScope::Program(self.ctx.id),
                ErrorReportKind::NonFatal,
                Some(message),
            ),
        ) {
            warn!(id = self.ctx.my_idx, "Failed to send a report: {:?}", e);
        }
    }

    /// Registers the sub-dispute of a reveal, unless this watchtower validated the kickoff.
    /// `ignore_kickoff_decision` is for a reveal of an operator that is already penalized: it is
    /// guilty whatever this node decided at the kickoff.
    fn challenge_reveal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx_status: &TransactionStatus,
        slot_index: usize,
        data: &DisputeCoreData,
        ignore_kickoff_decision: bool,
    ) -> Result<ChallengeOutcome, BitVMXError> {
        self.challenge_reveal_with(context, slot_index, ignore_kickoff_decision, || {
            self.dispatch_init_challenge(context, tx_name, tx_status, slot_index, data)
        })
    }

    /// `challenge_reveal` with the registration of the sub-dispute as a parameter.
    fn challenge_reveal_with<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        ignore_kickoff_decision: bool,
        register: impl FnOnce() -> Result<ChallengeOutcome, BitVMXError>,
    ) -> Result<ChallengeOutcome, BitVMXError> {
        if !ignore_kickoff_decision {
            let decision = match self.kickoff_decision(context, slot_index)? {
                Some(decision) => decision,
                None => {
                    // This node took no decision at the kickoff (offline, or upgraded since), so
                    // the evidence available now is the best it has. An error is retried and never
                    // counts as valid.
                    let kickoff_name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot_index);
                    let kickoff_status = context
                        .bitcoin_coordinator
                        .get_transaction(self.kickoff_txid(slot_index)?)?;
                    let decision = if self.validate_reimbursement(
                        context,
                        slot_index,
                        &kickoff_status,
                        &kickoff_name,
                    )? {
                        KickoffDecision::Valid
                    } else {
                        KickoffDecision::Rejected
                    };
                    self.set_kickoff_decision(context, slot_index, decision)?;
                    decision
                }
            };
            let reason = match decision {
                KickoffDecision::Rejected => None,
                KickoffDecision::Valid => Some(SkipReason::KickoffValid),
                KickoffDecision::LazyDisabled => Some(SkipReason::KickoffLazyDisabled),
            };
            if let Some(reason) = reason {
                info!(
                    id = self.ctx.my_idx,
                    "Reveal of slot {} on a kickoff this node did not reject ({:?}), not challenging",
                    slot_index,
                    decision
                );
                if decision == KickoffDecision::Valid {
                    self.report_non_fatal(
                        context,
                        format!(
                            "reveal of slot {slot_index} on a validated kickoff: not challenged"
                        ),
                    );
                }
                return Ok(ChallengeOutcome::Skipped(reason));
            }
        }

        register()
    }

    /// Reaction of a watchtower to a reveal. When the operator is penalized, STOP_OP_WON_TX is
    /// registered; if it cannot be built or registered, the failed attempt is removed from the
    /// coordinator and the reveal is challenged instead. `challenge` registers the challenge; its
    /// argument says to ignore this node's kickoff decision. Any error from it propagates, and a
    /// fallback that registered nothing is an error too, so the reaction is retried and never
    /// reports success without the protection a penalized operator requires. For an operator that
    /// is not penalized a deliberate skip is a successful reaction.
    fn react_to_penalized_reveal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        data: &DisputeCoreData,
        slot_index: usize,
        challenge: impl FnOnce(bool) -> Result<ChallengeOutcome, BitVMXError>,
    ) -> Result<RevealReaction, BitVMXError> {
        let penalized_member = match load_penalized_member(
            context,
            data.committee_id,
            data.member_index,
            ParticipantRole::Prover,
        )? {
            Some(penalized_member) => penalized_member,
            None => {
                return Ok(match challenge(false)? {
                    ChallengeOutcome::Registered { .. } => RevealReaction::Challenged,
                    ChallengeOutcome::Skipped(reason) => RevealReaction::Skipped(reason),
                });
            }
        };

        info!(
            id = self.ctx.my_idx,
            "Operator already penalized for member index: {}, dispatching STOP_OP_WON_TX",
            data.member_index
        );

        let tx_type = DisputeCoreTxType::PenalizationStopOperatorWon {
            wt_index: penalized_member.challenger_index,
            op_index: penalized_member.member_index,
            slot_index,
        };
        let tx_name = tx_type.tx_name();

        let stop_error = match self.register_stop_op_won(context, &tx_type)? {
            None => return Ok(RevealReaction::StopDispatched),
            Some(stop_error) => stop_error,
        };

        error!(
            id = self.ctx.my_idx,
            "{} could not be dispatched for operator {} slot {}: {}. Challenging the reveal instead",
            tx_name,
            penalized_member.member_index,
            slot_index,
            stop_error
        );
        // Best effort: the report may repeat on every retry of this reaction.
        if let Err(e) = try_send_error_report(
            &context.broker_channel,
            &context.components_config.l2,
            ErrorReport::new(
                ErrorScope::Program(self.ctx.id),
                ErrorReportKind::NonFatal,
                Some(format!(
                    "{tx_name} could not be dispatched, the reveal is challenged instead: {stop_error}"
                )),
            ),
        ) {
            warn!(
                id = self.ctx.my_idx,
                "Failed to report the {} failure: {:?}", tx_name, e
            );
        }

        // The operator is penalized, so this fallback stands for the stop: it only counts if it
        // registered the challenge of this very reveal.
        match challenge(true)? {
            ChallengeOutcome::Registered { slot } if slot == slot_index => {
                Ok(RevealReaction::ChallengeDispatched {
                    stop_error: stop_error.to_string(),
                })
            }
            outcome => Err(BitVMXError::RevealUnprotected {
                op_index: penalized_member.member_index,
                slot: slot_index,
                reason: format!(
                    "{tx_name} failed ({stop_error}) and no challenge was registered ({outcome:?})"
                ),
            }),
        }
    }

    /// Builds and registers STOP_OP_WON_TX. `Ok(None)` means it is registered. `Ok(Some(error))` means
    /// it could not be built or registered for a reason that is not fatal; a failed registration was
    /// cancelled under the context it was made with, so no partial registration is left behind.
    /// Fatal errors, and a failure to cancel, are returned as `Err`.
    fn register_stop_op_won<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_type: &DisputeCoreTxType,
    ) -> Result<Option<BitVMXError>, BitVMXError> {
        let tx_name = tx_type.tx_name();
        let (tx, speedup, program_id) = match self.transaction_for(context, tx_type) {
            Ok(built) => built,
            Err(e) if is_fatal(&e) => return Err(e),
            Err(e) => return Ok(Some(e)),
        };
        let txid = tx.compute_txid();

        let error = match self.log_and_dispatch(
            context,
            &tx_name,
            tx,
            speedup,
            tx_type.block_height(),
            program_id,
        ) {
            Ok(()) => return Ok(None),
            Err(e) if is_fatal(&e) => return Err(e),
            Err(e) => e,
        };

        context.bitcoin_coordinator.cancel(
            &[MonitorTarget::Transaction(txid)],
            &Context::ProgramId(program_id).to_string()?,
        )?;

        Ok(Some(error))
    }

    fn handle_challenge_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        if self.is_my_dispute_core(context)? {
            info!(
                id = self.ctx.my_idx,
                "This is my dispute_core, checking for operator take dispatch for slot {}",
                slot_index
            );

            self.cancel_operator_take(context, slot_index);
            self.dispatch(context, DisputeCoreTxType::RevealInput { slot_index })?;
        } else {
            // Schedule input not revealed dispatch transaction
            let committee = self.committee(context)?;
            let settings = committee.settings;
            let block_height =
                Some(self.get_dispatch_height(tx_status, settings.input_not_revealed_timelock)?);

            self.dispatch(
                context,
                DisputeCoreTxType::InputNotRevealed {
                    slot_index,
                    block_height,
                },
            )?;
        }

        Ok(())
    }

    fn cancel_operator_take<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) {
        let tx_name = indexed_name(OPERATOR_TAKE_TX, self.ctx.my_idx);

        let committee_id = match self.committee_id(context) {
            Ok(id) => id,
            Err(e) => {
                warn!(
                id = self.ctx.my_idx,
                "Failed to get committee ID, cannot cancel operator take for slot {}. Error: {}",
                slot_index,
                e
            );
                return;
            }
        };

        let pid = get_accept_pegin_pid(committee_id, slot_index);

        self.cancel_dispatch(context, &tx_name, Some((PROGRAM_TYPE_ACCEPT_PEGIN, pid)));
    }

    fn reveal_input_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);
        let mut protocol = self.load_protocol()?;
        let slot_index = extract_index(name, REVEAL_INPUT_TX)? as u16;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::ScriptSpend {
                input_index: REVEAL_INPUT_TX_REVEAL_INDEX,
                script_index: REVEAL_INPUT_TX_REVEAL_LEAF,
                winternitz_data: Some(WinternitzData {
                    data: slot_index.to_be_bytes().to_vec(),
                    key_name: indexed_name(SLOT_ID_KEY, slot_index as usize),
                    key_type: WinternitzType::HASH160,
                    key_manager: context.key_manager.as_ref(),
                }),
            }],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        // Speedup data
        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            tx.output.len() as u32 - 1,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn input_not_revealed_tx<BC: BitcoinCoordinatorApi>(
        &self,
        name: &str,
        _context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", name);

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            name,
            &vec![InputSigningInfo::ScriptSpend {
                input_index: 0,
                script_index: REVEAL_INPUT_TX_COMMITTEE_LEAF,
                winternitz_data: None,
            }],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;
        info!(id = self.ctx.my_idx, "Signed {}", name);

        Ok((tx, None))
    }

    fn get_slot_var<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
        slot_index: usize,
    ) -> Result<Option<usize>, BitVMXError> {
        match context
            .globals
            .get_var(&self.ctx.id, &indexed_name(name, slot_index))?
        {
            Some(var) => Ok(Some(var.number()? as usize)),
            None => Ok(None),
        }
    }

    fn set_slot_var<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
        slot_index: usize,
        value: usize,
    ) -> Result<(), BitVMXError> {
        self.set_number(
            context,
            &self.ctx.id,
            &indexed_name(name, slot_index),
            value as u32,
        )
    }

    fn pair_record_name(name: &str, first: usize, second: usize) -> String {
        double_indexed_name(name, first.min(second), first.max(second))
    }

    fn has_pair_record<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
        first: usize,
        second: usize,
    ) -> Result<bool, BitVMXError> {
        Ok(context
            .globals
            .get_var(&self.ctx.id, &Self::pair_record_name(name, first, second))?
            .is_some())
    }

    fn set_pair_record<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
        first: usize,
        second: usize,
    ) -> Result<(), BitVMXError> {
        self.set_number(
            context,
            &self.ctx.id,
            &Self::pair_record_name(name, first, second),
            1,
        )
    }

    fn two_dispute_name(first: usize, second: usize) -> String {
        Self::pair_record_name(TWO_DISPUTE_PENALIZATION_TX, first, second)
    }

    /// Chain status of `TWO_DISPUTE_PENALIZATION_TX` of the pair. A failed read is an error.
    fn two_dispute_status<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        first: usize,
        second: usize,
    ) -> Result<TransactionStatus, BitVMXError> {
        let txid = self.get_transaction_id_by_name(&Self::two_dispute_name(first, second))?;
        Ok(context.bitcoin_coordinator.get_transaction(txid)?)
    }

    /// The reveal of the slot and its status, which must be confirmed.
    fn confirmed_reveal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<(String, TransactionStatus), BitVMXError> {
        let name = indexed_name(REVEAL_INPUT_TX, slot_index);
        let txid = self.get_transaction_id_by_name(&name)?;
        let status = context.bitcoin_coordinator.get_transaction(txid)?;
        if !matches!(status, TransactionStatus::Confirmed { .. }) {
            return Err(BitVMXError::InvalidTransactionStatus(format!(
                "{name} is not confirmed yet"
            )));
        }
        Ok((name, status))
    }

    /// Watchtower: reaction to the reveal of an operator that is not penalized. The operator's
    /// first reveal is the reveal in progress and gets the normal reaction. A second reveal is a
    /// double reveal: it is penalized by registering `TWO_DISPUTE_PENALIZATION_TX` and both slots
    /// are tracked as a pair until the penalty is settled. If the penalty cannot confirm, the pair
    /// is released and its reveals get the normal reaction again (`release_pair`).
    fn handle_watchtower_reveal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        tx_name: &str,
        tx_status: &TransactionStatus,
        strict: bool,
    ) -> Result<(), BitVMXError> {
        if self
            .get_slot_var(context, TWO_DISPUTE_DONE, slot_index)?
            .is_some()
        {
            info!(
                id = self.ctx.my_idx,
                "The reveal of slot {} was penalized as a double reveal already", slot_index
            );
            return Ok(());
        }
        if self
            .get_slot_var(context, TWO_DISPUTE_PAIR, slot_index)?
            .is_some()
        {
            return self.reconcile_pair(context, slot_index);
        }

        match self
            .get_reveal_in_progress(context)?
            .map(|slot| slot as usize)
        {
            None => {
                self.set_reveal_in_progress(context, slot_index)?;
                self.react_to_reveal_once(context, slot_index, tx_name, tx_status)
            }
            Some(in_progress) if in_progress == slot_index => {
                self.react_to_reveal_once(context, slot_index, tx_name, tx_status)
            }
            Some(in_progress) => {
                if self.has_pair_record(context, TWO_DISPUTE_RELEASED, in_progress, slot_index)?
                    || if strict {
                        self.reveal_claim_started_checked(context, in_progress)?
                    } else {
                        self.reveal_claim_started(context, in_progress)
                    }
                {
                    // The penalty of this pair cannot confirm, so this reveal stands on its own.
                    info!(
                        id = self.ctx.my_idx,
                        "Not penalizing slots {} and {} as a double reveal",
                        in_progress,
                        slot_index
                    );
                    self.set_reveal_in_progress(context, slot_index)?;
                    self.react_to_reveal_once(context, slot_index, tx_name, tx_status)
                } else {
                    self.register_two_dispute(context, in_progress, slot_index)
                }
            }
        }
    }

    /// The normal reaction (stop or challenge), committed once per reveal.
    fn react_to_reveal_once<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        tx_name: &str,
        tx_status: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        if self
            .get_slot_var(context, REVEAL_REACTED, slot_index)?
            .is_some()
        {
            return Ok(());
        }
        self.handle_reveal_input_tx(context, tx_name, tx_status)?;
        self.set_slot_var(context, REVEAL_REACTED, slot_index, 1)
    }

    /// Registers the double reveal penalty. The pair records and the spend subscriptions are
    /// written in the same step, and an error leaves nothing behind, so success always means the
    /// penalty is registered.
    fn register_two_dispute<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        first: usize,
        second: usize,
    ) -> Result<(), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Reveals of slots {} and {} are a double reveal, dispatching the penalty",
            first,
            second
        );
        self.dispatch(
            context,
            DisputeCoreTxType::TwoDisputePenalization {
                slot_index_prev: first,
                slot_index_curr: second,
            },
        )?;
        self.set_slot_var(context, TWO_DISPUTE_PAIR, first, second)?;
        self.set_slot_var(context, TWO_DISPUTE_PAIR, second, first)?;
        context
            .globals
            .unset_var(&self.ctx.id, REVEAL_IN_PROGRESS)?;

        // The pair is only protected while output 0 of both reveals can be spent by the penalty.
        let monitor_context = Context::ProgramId(self.ctx.id).to_string()?;
        for slot in [first, second] {
            let txid = self.get_transaction_id_by_name(&indexed_name(REVEAL_INPUT_TX, slot))?;
            context.bitcoin_coordinator.monitor(
                &[MonitorTarget::SpendingUtxo(OutPoint {
                    txid,
                    vout: REVEAL_CLAIM_START_VOUT as u32,
                })],
                monitor_context.clone(),
                self.requested_confirmations(context),
            )?;
        }

        // The reveal that arrived now is covered by the penalty, not by its own reaction.
        self.cancel_dispatch(context, &indexed_name(INPUT_NOT_REVEALED_TX, second), None);
        Ok(())
    }

    /// Settles a pending pair of this slot: confirmed penalty, or a pair that cannot confirm.
    /// Anything unclear keeps the pair, and a failed read is an error that keeps the state.
    fn reconcile_pair<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<(), BitVMXError> {
        let Some(other) = self.get_slot_var(context, TWO_DISPUTE_PAIR, slot_index)? else {
            return Ok(());
        };
        if matches!(
            self.two_dispute_status(context, slot_index, other)?,
            TransactionStatus::Confirmed { .. }
        ) {
            return self.confirm_pair(context, slot_index, other);
        }
        if self.reveal_claim_started_checked(context, slot_index)?
            || self.reveal_claim_started_checked(context, other)?
        {
            return self.release_pair(context, slot_index, other);
        }
        Ok(())
    }

    /// The penalty is confirmed: the double reveal is recorded and reported. The operator is not
    /// recorded as penalized, because the graph does not lead from this penalty to its disablers.
    fn confirm_pair<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        first: usize,
        second: usize,
    ) -> Result<(), BitVMXError> {
        if self.has_pair_record(context, TWO_DISPUTE_CONFIRMED, first, second)? {
            return Ok(());
        }
        self.set_pair_record(context, TWO_DISPUTE_CONFIRMED, first, second)?;
        self.set_slot_var(context, TWO_DISPUTE_DONE, first, second)?;
        self.set_slot_var(context, TWO_DISPUTE_DONE, second, first)?;
        for slot in [first, second] {
            context
                .globals
                .unset_var(&self.ctx.id, &indexed_name(TWO_DISPUTE_PAIR, slot))?;
        }
        if let Some(in_progress) = self.get_reveal_in_progress(context)? {
            if in_progress as usize == first || in_progress as usize == second {
                context
                    .globals
                    .unset_var(&self.ctx.id, REVEAL_IN_PROGRESS)?;
            }
        }
        info!(
            id = self.ctx.my_idx,
            "Double reveal penalized for slots {} and {}", first, second
        );
        self.report_non_fatal(
            context,
            format!("double reveal penalized for slots {first} and {second}"),
        );
        Ok(())
    }

    /// The penalty of the pair cannot confirm. The pair is dropped and never paired again, and its
    /// reveals get the protection they would have had on their own, unless their own output 0 is
    /// known to be spent. An error leaves the state as it was.
    fn release_pair<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        first: usize,
        second: usize,
    ) -> Result<(), BitVMXError> {
        if self.get_slot_var(context, TWO_DISPUTE_PAIR, first)? != Some(second) {
            return Ok(());
        }
        info!(
            id = self.ctx.my_idx,
            "The penalty of slots {} and {} cannot confirm, releasing them", first, second
        );
        for slot in [first, second] {
            context
                .globals
                .unset_var(&self.ctx.id, &indexed_name(TWO_DISPUTE_PAIR, slot))?;
        }
        self.set_pair_record(context, TWO_DISPUTE_RELEASED, first, second)?;
        self.cancel_dispatch(context, &Self::two_dispute_name(first, second), None);

        for slot in [first.min(second), first.max(second)] {
            if self.reveal_claim_started_checked(context, slot)? {
                continue;
            }
            let (name, status) = self.confirmed_reveal(context, slot)?;
            self.handle_watchtower_reveal(context, slot, &name, &status, true)?;
        }
        Ok(())
    }

    /// News of the spend of output 0 of a reveal this protocol subscribed to.
    fn handle_spend_news<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        vout: u32,
        spender: &TransactionStatus,
    ) -> Result<(), BitVMXError> {
        if vout != REVEAL_CLAIM_START_VOUT as u32
            || !tx_name.starts_with(REVEAL_INPUT_TX)
            || self.is_my_dispute_core(context)?
            || !matches!(spender, TransactionStatus::Confirmed { .. })
        {
            return Ok(());
        }
        let slot_index = extract_index(tx_name, REVEAL_INPUT_TX)?;
        let Some(other) = self.get_slot_var(context, TWO_DISPUTE_PAIR, slot_index)? else {
            return Ok(());
        };
        let two_dispute =
            self.get_transaction_id_by_name(&Self::two_dispute_name(slot_index, other))?;
        if spender.tx_or_err()?.compute_txid() == two_dispute {
            self.confirm_pair(context, slot_index, other)
        } else {
            self.release_pair(context, slot_index, other)
        }
    }

    /// Output 0 of a reveal is already spent and its spender is not in a block the indexer has.
    fn handle_unreachable_claim_start<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        outpoint: &OutPoint,
    ) -> Result<(), BitVMXError> {
        if outpoint.vout != REVEAL_CLAIM_START_VOUT as u32 || self.is_my_dispute_core(context)? {
            return Ok(());
        }
        let Ok(tx_name) = self.get_transaction_name_by_id(outpoint.txid) else {
            return Ok(());
        };
        if !tx_name.starts_with(REVEAL_INPUT_TX) {
            return Ok(());
        }
        let slot_index = extract_index(&tx_name, REVEAL_INPUT_TX)?;
        let Some(other) = self.get_slot_var(context, TWO_DISPUTE_PAIR, slot_index)? else {
            return Ok(());
        };
        match self.two_dispute_status(context, slot_index, other)? {
            TransactionStatus::Confirmed { .. } => self.confirm_pair(context, slot_index, other),
            // Its news is coming.
            TransactionStatus::InMempool => Ok(()),
            // Unsure means protect the surviving reveal: an extra normal reaction is idempotent.
            TransactionStatus::NotFound => self.release_pair(context, slot_index, other),
        }
    }

    /// The penalty transaction of a pair could not be dispatched: it protects nothing.
    fn handle_two_dispute_dispatch_error<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        txid: Txid,
    ) -> Result<(), BitVMXError> {
        let Ok(tx_name) = self.get_transaction_name_by_id(txid) else {
            return Ok(());
        };
        if !tx_name.starts_with(TWO_DISPUTE_PENALIZATION_TX) || self.is_my_dispute_core(context)? {
            return Ok(());
        }
        let (first, second) = extract_double_index(&tx_name)?;
        if self.get_slot_var(context, TWO_DISPUTE_PAIR, first)? != Some(second) {
            return Ok(());
        }
        // The news is a snapshot: the current state of the penalty decides.
        match self.two_dispute_status(context, first, second)? {
            TransactionStatus::Confirmed { .. } => self.confirm_pair(context, first, second),
            TransactionStatus::InMempool => Ok(()),
            TransactionStatus::NotFound => self.release_pair(context, first, second),
        }
    }

    /// The reveal of a watchtower's view of another operator whose operator is already penalized.
    fn penalized_operator_reveal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<bool, BitVMXError> {
        if self.is_my_dispute_core(context)? {
            return Ok(false);
        }
        let data = self.dispute_core_data(context)?;
        Ok(load_penalized_member(
            context,
            data.committee_id,
            data.member_index,
            ParticipantRole::Prover,
        )?
        .is_some())
    }

    /// Positive evidence that output 0 of the reveal of `slot_index` is spent: its claim START is
    /// in a block. Anything else, a failed read included, counts as unspent, so the double reveal
    /// is still penalized.
    /// Like `reveal_claim_started`, for recovery of a pending pair: a failed read is an error and
    /// leaves the state as it was, instead of counting as unspent.
    fn reveal_claim_started_checked<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<bool, BitVMXError> {
        let name = ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, slot_index));
        let txid = self.get_transaction_id_by_name(&name)?;
        Ok(matches!(
            context.bitcoin_coordinator.get_transaction(txid)?,
            TransactionStatus::Confirmed { .. }
        ))
    }

    fn reveal_claim_started<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> bool {
        let name = ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, slot_index));
        let Ok(txid) = self.get_transaction_id_by_name(&name) else {
            return false;
        };
        matches!(
            context.bitcoin_coordinator.get_transaction(txid),
            Ok(TransactionStatus::Confirmed { .. })
        )
    }

    fn handle_double_reveal<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<bool, BitVMXError> {
        let reveal_in_progress = self.get_reveal_in_progress(context)?;
        if reveal_in_progress.is_none() {
            info!(
                id = self.ctx.my_idx,
                "No reveal in progress, setting slot index: {} as in progress", slot_index
            );
            self.set_reveal_in_progress(context, slot_index)?;
            return Ok(false);
        } else {
            let previous = reveal_in_progress.unwrap();
            if self.reveal_claim_started(context, previous as usize) {
                // The penalty spends output 0 of both reveals, so it can no longer confirm. The
                // earlier reveal is settled: this one is handled as the reveal in progress.
                info!(
                    id = self.ctx.my_idx,
                    "Output 0 of the reveal of slot {} is spent, not penalizing a double reveal for slot {}",
                    previous,
                    slot_index
                );
                self.set_reveal_in_progress(context, slot_index)?;
                return Ok(false);
            }

            info!(
                id = self.ctx.my_idx,
                "Reveal already in progress for slot index: {}, dispatching double reveal penalization for slots {} and {}",
                reveal_in_progress.unwrap(),
                reveal_in_progress.unwrap(),
                slot_index
            );

            self.dispatch(
                context,
                DisputeCoreTxType::TwoDisputePenalization {
                    slot_index_prev: reveal_in_progress.unwrap() as usize,
                    slot_index_curr: slot_index,
                },
            )?;

            info!(id = self.ctx.my_idx, "Cleaning REVEAL_IN_PROGRESS");
            // Asumming the penalization tx was dispatched and mined,
            context
                .globals
                .unset_var(&self.ctx.id, REVEAL_IN_PROGRESS)?;

            return Ok(true);
        }
    }

    fn two_dispute_penalization_tx(
        &self,
        mut slot_index_prev: usize,
        mut slot_index_last: usize,
    ) -> Result<(Transaction, Option<SpeedupData>, String), BitVMXError> {
        if slot_index_last < slot_index_prev {
            (slot_index_last, slot_index_prev) = (slot_index_prev, slot_index_last);
        }

        let name = double_indexed_name(
            TWO_DISPUTE_PENALIZATION_TX,
            slot_index_prev,
            slot_index_last,
        );

        let mut protocol = self.load_protocol()?;

        let args = collect_input_signatures(
            &mut protocol,
            &name,
            &vec![
                InputSigningInfo::KeySpend { input_index: 0 },
                InputSigningInfo::KeySpend { input_index: 1 },
            ],
        )?;

        let tx = protocol.transaction_to_send(&name, &args)?;

        Ok((tx, None, name))
    }

    fn handle_reimbursement_kickoff_transaction<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_status: &TransactionStatus,
        tx_id: Txid,
        tx_name: &str,
    ) -> Result<(), BitVMXError> {
        info!("Handling kickoff txid: {}. Name: {}", tx_id, tx_name);

        // Extract slot_index from transaction name
        let slot_index = extract_index(tx_name, REIMBURSEMENT_KICKOFF_TX)?;
        info!("Extracted slot index: {}", slot_index);

        let committee = self.committee(context)?;
        let settings = committee.settings;

        // Keep the confirmed height so lazy disablers (dispatched from here or when the operator is
        // penalized later) are scheduled once the kickoff output timelock has elapsed.
        let kickoff_height = self.get_dispatch_height(tx_status, 0)?;
        save_kickoff_height(context, &self.ctx.id, slot_index, kickoff_height)?;

        if self.is_my_dispute_core(context)? {
            info!("My dispute_core. Dispatch OP Take for slot: {}", slot_index);

            // Handle operator take if needed
            let block_height = self.get_dispatch_height(tx_status, settings.long_timelock + 1)?;
            self.dispatch(
                context,
                DisputeCoreTxType::OperatorTake {
                    op_index: self.ctx.my_idx,
                    slot_index,
                    block_height: Some(block_height),
                },
            )?;
        } else {
            info!("Not my dispute_core, checking lazy disabler and challenge");

            if self.check_op_lazy_disabler(context, slot_index, kickoff_height)? {
                info!("Dispatched lazy disabler for slot: {}", slot_index);
                self.set_kickoff_decision(context, slot_index, KickoffDecision::LazyDisabled)?;
            } else if !self.validate_reimbursement(context, slot_index, tx_status, tx_name)? {
                info!("Dispatching challenge for slot: {}", slot_index);
                self.set_kickoff_decision(context, slot_index, KickoffDecision::Rejected)?;
                self.dispatch(
                    context,
                    DisputeCoreTxType::Challenge {
                        slot_index,
                        block_height: Some(
                            self.get_dispatch_height(tx_status, settings.short_timelock)?,
                        ),
                    },
                )?;
            } else {
                self.set_kickoff_decision(context, slot_index, KickoffDecision::Valid)?;
            }
        }

        self.send_union_spv_notification(
            context,
            tx_id,
            slot_index,
            UnionTxType::ReimbursementKickoff,
        )?;

        Ok(())
    }

    fn validate_reimbursement<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        tx_status: &TransactionStatus,
        tx_name: &str,
    ) -> Result<bool, BitVMXError> {
        // Handle challenge if needed
        let funds_advanced_var = self.funds_advanced(context, slot_index)?;
        let data = self.dispute_core_data(context)?;
        let committee = self.committee(context)?;
        let wt_dispute_core_id = get_dispute_core_pid(
            data.committee_id,
            &committee.members[self.ctx.my_idx].take_key,
        );

        // Operational lookups: any failure here propagates and never counts as "not validated"
        let protocol = self.load_protocol()?;
        let leaf_script = protocol.get_script_to_spend(
            tx_name,
            0,
            OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF as u32,
        )?;
        let (names, sizes) = leaf_winternitz_keys(&leaf_script)?;

        // Only the witness content decides if the kickoff revealed a decodable pegout ID
        let kickoff = tx_status.tx_or_err()?;
        let signatures = kickoff.input.first().and_then(|input| {
            decode_leaf_winternitz_witness(&input.witness, leaf_script.get_script(), sizes)
        });
        let Some(signatures) = signatures else {
            warn!(
                "{}: kickoff witness does not reveal a decodable pegout ID; treating as not validated",
                tx_name
            );
            return Ok(false);
        };
        for (name, signature) in names.iter().zip(signatures) {
            context
                .witness
                .set_witness(&self.ctx.id, name, WitnessTypes::Winternitz(signature))?;
        }

        let witness = context
            .witness
            .get_witness_or_err(&self.ctx.id, &indexed_name(PEGOUT_ID_KEY, slot_index))?;

        let pegout_id = witness.winternitz()?.message_bytes();

        // Save witness in WT dispute core, indexed by operator index, so we can have multiple challenges in parallel if needed.
        context.witness.set_witness(
            &wt_dispute_core_id,
            &double_indexed_name(PEGOUT_ID_KEY, data.member_index, slot_index),
            witness,
        )?;

        // After saving the witness, check if need to initialize challenge
        if funds_advanced_var.is_none() {
            info!("Funds advanced is none");
            // If funds were not advanced, we need to challenge the transaction
            return Ok(false);
        }

        let funds_advanced = funds_advanced_var.unwrap();

        // Compare if the monitored operator is the selected one
        if funds_advanced.operator_pubkey != self.monitored_member_take_key(context)? {
            info!("Unauthorized operator detected.");
            return Ok(false);
        }

        if funds_advanced.pegout_id != pegout_id {
            info!(
                "Pegout ID mismatch. Expected: {:?}. Found on witness: {:?}",
                funds_advanced.pegout_id, pegout_id
            );
            return Ok(false);
        }

        info!("Reimbursement kickoff transaction validated successfully.");
        Ok(true)
    }

    fn check_op_lazy_disabler<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
        kickoff_height: u32,
    ) -> Result<bool, BitVMXError> {
        let data = self.dispute_core_data(context)?;
        let short_timelock = self.committee(context)?.settings.short_timelock;

        // Check if operator is already penalized
        match load_penalized_member(
            context,
            data.committee_id,
            data.member_index,
            ParticipantRole::Prover,
        )? {
            Some(penalized_member) => {
                info!(
                    id = self.ctx.my_idx,
                    "Operator already penalized for member index: {}, skipping CHALLENGE_TX dispatch",
                    data.member_index
                );

                self.dispatch(
                    context,
                    DisputeCoreTxType::PenalizationOperatorLazyDisabler {
                        wt_index: penalized_member.challenger_index,
                        op_index: penalized_member.member_index,
                        slot_index,
                        block_height: Some(lazy_disabler_height(kickoff_height, short_timelock)),
                    },
                )?;

                return Ok(true);
            }
            None => {
                return Ok(false);
            }
        }
    }

    fn send_union_spv_notification<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        txid: Txid,
        slot_index: usize,
        tx_type: UnionTxType,
    ) -> Result<(), BitVMXError> {
        let proof = match context.bitcoin_coordinator.get_confirming_block(txid) {
            Ok(Some(block)) => Some(get_spv_proof(txid, block)?),
            Ok(None) => {
                warn!("Transaction {txid} is not confirmed yet, skipping SPV proof");
                None
            }
            Err(e) => {
                warn!(
                    "Failed to retrieve transaction info for txid {}: {:?}",
                    txid, e
                );
                None
            }
        };

        let response = UnionSPVNotification {
            txid,
            committee_id: self.dispute_core_data(context)?.committee_id,
            slot_index,
            spv_proof: proof,
            tx_type: tx_type.clone(),
        };

        let data = serde_json::to_string(&OutgoingBitVMXApiMessages::Variable(
            self.ctx.id,
            UnionSPVNotification::name(),
            VariableTypes::String(serde_json::to_string(&response)?),
        ))?;

        info!(
            id = self.ctx.my_idx,
            "Sending {:#?} SPV data: {}", tx_type, data
        );

        context
            .broker_channel
            .send_service(&context.components_config.l2, data)?;

        Ok(())
    }

    fn kickoff_txid(&self, slot_index: usize) -> Result<Txid, BitVMXError> {
        Ok(self.get_transaction_id_by_name(&indexed_name(REIMBURSEMENT_KICKOFF_TX, slot_index))?)
    }

    fn send_dispute_spv_notification<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        txid: Txid,
        kickoff_txid: Txid,
        slot_index: usize,
        tx_type: DisputeTxType,
    ) -> Result<(), BitVMXError> {
        send_dispute_tx_notification(
            context,
            self.ctx.id,
            self.ctx.my_idx,
            txid,
            kickoff_txid,
            self.dispute_core_data(context)?.committee_id,
            slot_index,
            tx_type,
        )
    }

    fn dispatch<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_type: DisputeCoreTxType,
    ) -> Result<(), BitVMXError> {
        let tx_name = tx_type.tx_name();
        info!(
            id = self.ctx.my_idx,
            "Dispatch {} from protocol {}", tx_name, self.ctx.id
        );
        let (tx, speedup, program_id) = self.transaction_for(context, &tx_type)?;

        self.log_and_dispatch(
            context,
            &tx_name,
            tx,
            speedup,
            tx_type.block_height(),
            program_id,
        )
    }

    /// Builds the transaction of `tx_type` and the program that must be notified when it is mined.
    /// Nothing is registered with the coordinator.
    fn transaction_for<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_type: &DisputeCoreTxType,
    ) -> Result<(Transaction, Option<SpeedupData>, Uuid), BitVMXError> {
        let tx_name = tx_type.tx_name();
        let mut program_id = self.ctx.id;

        let (tx, speedup) = match tx_type {
            DisputeCoreTxType::ProtocolFunding => self.protocol_funding_tx(context)?,
            DisputeCoreTxType::Challenge { .. } => self.challenge_tx(&tx_name.clone(), context)?,
            DisputeCoreTxType::WatchtowerNoChallenge { .. } => {
                self.wt_no_challenge_tx(&tx_name, context)?
            }
            DisputeCoreTxType::OperatorNoCosign { .. } => {
                self.op_no_cosign_tx(&tx_name, context)?
            }
            DisputeCoreTxType::OperatorCosign { .. } => self.op_cosign_tx(&tx_name, context)?,
            DisputeCoreTxType::WtStartEnabler { wt_index }
            | DisputeCoreTxType::ClaimInit { wt_index, .. } => {
                let wt_index = *wt_index;
                let dispute_core_data = self.dispute_core_data(context)?;
                let committee = self.committee(context)?;
                let pid = get_dispute_core_pid(
                    dispute_core_data.committee_id,
                    &committee.members[wt_index].take_key,
                );
                let protocol = self.load_protocol_by_name(PROGRAM_TYPE_DISPUTE_CORE, pid)?;
                program_id = pid;
                protocol.get_transaction_by_name(&tx_name, context)?
            }
            DisputeCoreTxType::RevealInput { .. } => self.reveal_input_tx(&tx_name, context)?,
            DisputeCoreTxType::InputNotRevealed { .. } => {
                self.input_not_revealed_tx(&tx_name, context)?
            }
            DisputeCoreTxType::TwoDisputePenalization {
                slot_index_prev,
                slot_index_curr,
                ..
            } => {
                let (tx, speedup, _) =
                    self.two_dispute_penalization_tx(*slot_index_prev, *slot_index_curr)?;
                (tx, speedup)
            }
            DisputeCoreTxType::WtStopperConsumer { .. }
            | DisputeCoreTxType::ChallengeSettled { .. }
            | DisputeCoreTxType::OperatorWonChallenge { .. }
            | DisputeCoreTxType::OperatorClaimStoppedPenalization { .. }
            | DisputeCoreTxType::PenalizationStopOperatorWon { .. }
            | DisputeCoreTxType::PenalizationOperatorLazyDisabler { .. }
            | DisputeCoreTxType::PenalizationWatchtowerDisabler { .. }
            | DisputeCoreTxType::OperatorDisablerDirectory { .. }
            | DisputeCoreTxType::WatchtowerDisablerDirectory { .. }
            | DisputeCoreTxType::PenalizationWatchtowerCosignDisabler { .. } => {
                let dispute_core_data: DisputeCoreData = self.dispute_core_data(context)?;
                let pid = get_full_penalization_pid(dispute_core_data.committee_id);
                let protocol = self.load_protocol_by_name(PROGRAM_TYPE_FULL_PENALIZATION, pid)?;
                program_id = pid; // Update program_id so it notify the correct program when TX is mined
                protocol.get_transaction_by_name(&tx_name, context)?
            }
            DisputeCoreTxType::OperatorTake { slot_index, .. }
            | DisputeCoreTxType::OperatorWon { slot_index, .. } => {
                let dispute_core_data: DisputeCoreData = self.dispute_core_data(context)?;
                let pid = get_accept_pegin_pid(dispute_core_data.committee_id, *slot_index);
                let protocol = self.load_protocol_by_name(PROGRAM_TYPE_ACCEPT_PEGIN, pid)?;
                program_id = pid; // Update program_id so it notify the correct program when TX is mined
                protocol.get_transaction_by_name(&tx_name, context)?
            }
        };

        Ok((tx, speedup, program_id))
    }

    fn wt_start_enabler_tx<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(
            id = self.ctx.my_idx,
            "Loading {} for DisputeCore", WT_START_ENABLER_TX
        );

        let mut protocol = self.load_protocol()?;

        let owner_key = self.owner_dispute_key(context, WT_START_ENABLER_TX)?;
        let args = self.aggregated_and_member_signature_args(
            &mut protocol,
            context,
            WT_START_ENABLER_TX,
            PROTOCOL_FUNDING_OWNER_INPUT,
            PROTOCOL_FUNDING_OWNER_LEAF,
            &owner_key,
        )?;

        let tx = protocol.transaction_to_send(WT_START_ENABLER_TX, &[args])?;
        info!(id = self.ctx.my_idx, "Signed {}", WT_START_ENABLER_TX);

        // Speedup data
        let speedup_utxo = Utxo::new(
            tx.compute_txid(),
            tx.output.len() as u32 - 1,
            SPEEDUP_VALUE,
            &self.my_speedup_key(context)?,
        );

        Ok((tx, Some(speedup_utxo.into())))
    }

    fn is_my_dispute_core<BC: BitcoinCoordinatorApi>(
        &self,
        program_context: &ProgramContext<BC>,
    ) -> Result<bool, BitVMXError> {
        let dispute_core_data = self.dispute_core_data(program_context)?;
        Ok(dispute_core_data.member_index == self.ctx.my_idx)
    }

    fn save_op_utxos<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee: &Committee,
        reimbursement_outputs: &mut Vec<OutputType>,
        reveal_outputs: &RevealOutputs,
    ) -> Result<(), BitVMXError> {
        let protocol = self.load_or_create_protocol();
        let dispute_aggregated_key = &committee.dispute_aggregated_key;
        let op_index = self.dispute_core_data(context)?.member_index;

        for i in 0..committee.packet_size as usize {
            let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, i);
            let reimbursement_kickoff_tx: &Transaction = protocol.transaction_by_name(&name)?;

            let reimbursement_output_index = 0;
            let reimbursement_output_value =
                reimbursement_kickoff_tx.output[reimbursement_output_index].value;
            reimbursement_outputs[i].set_value(reimbursement_output_value.clone());

            let operator_take_utxo = (
                reimbursement_kickoff_tx.compute_txid(),
                reimbursement_output_index as u32,
                Some(reimbursement_output_value.to_sat()),
                Some(reimbursement_outputs[i].clone()),
            );

            let name = indexed_name(REVEAL_INPUT_TX, i);
            let reveal_tx = protocol.transaction_by_name(&name)?;
            let reveal_txid = reveal_tx.compute_txid();
            let reveal_utxo =
                |vout: usize, output: &OutputType| -> Result<PartialUtxo, BitVMXError> {
                    let value = output.get_value_or_err()?;
                    if reveal_tx.output.get(vout).map(|out| out.value) != Some(value) {
                        return Err(BitVMXError::InvalidParameter(format!(
                            "{name} output {vout} does not hold the expected {value}"
                        )));
                    }
                    Ok((
                        reveal_txid,
                        vout as u32,
                        Some(value.to_sat()),
                        Some(output.clone()),
                    ))
                };

            // Spent by key path by TWO_DISPUTE_PENALIZATION_TX and STOP_OP_WON_TX
            context.globals.set_var(
                &self.ctx.id,
                &indexed_name(REVEAL_CLAIM_START_UTXO, i),
                VariableTypes::Utxo(reveal_utxo(
                    REVEAL_CLAIM_START_VOUT,
                    &reveal_outputs.claim_start,
                )?),
            )?;

            let members = committee.members.len();
            for wt_index in 0..members {
                if wt_index == op_index {
                    continue;
                }
                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(REVEAL_OP_STOPPER_UTXO, i, wt_index),
                    VariableTypes::Utxo(reveal_utxo(
                        reveal_op_stopper_vout(wt_index),
                        &reveal_outputs.op_stopper,
                    )?),
                )?;
                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(REVEAL_CHALLENGE_SETTLED_UTXO, i, wt_index),
                    VariableTypes::Utxo(reveal_utxo(
                        reveal_challenge_settled_vout(members, wt_index),
                        &reveal_outputs.challenge_settled,
                    )?),
                )?;
            }

            // Output of each STOP, spent by OP_CLAIM_STOPPED_PENALIZATION_TX
            for wt_index in 0..members {
                if wt_index == op_index {
                    continue;
                }
                let stop_name = ClaimGate::tx_stop(
                    &indexed_name(REVEAL_CLAIM_GATE, i),
                    u8::try_from(wt_index).map_err(|_| {
                        BitVMXError::InvalidParameter(format!(
                            "Member index {wt_index} does not fit in a claim gate stopper index"
                        ))
                    })?,
                );
                let stop_tx = protocol.transaction_by_name(&stop_name)?;
                let stop_output = OutputType::segwit_key(
                    SPEEDUP_VALUE,
                    &committee.members[wt_index].dispute_key,
                )?;
                if stop_tx.output.len() != 2
                    || stop_tx.output[REVEAL_CLAIM_STOP_ENABLER_VOUT as usize]
                        .value
                        .to_sat()
                        != SPEEDUP_VALUE
                    || &stop_tx.output[REVEAL_CLAIM_STOP_ENABLER_VOUT as usize].script_pubkey
                        != stop_output.get_script_pubkey()
                {
                    return Err(BitVMXError::InvalidParameter(format!(
                        "{stop_name} must have a {SPEEDUP_VALUE} sat output for the watchtower's dispute key at vout {REVEAL_CLAIM_STOP_ENABLER_VOUT}, followed by its speedup"
                    )));
                }
                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(REVEAL_CLAIM_STOP_UTXO, i, wt_index),
                    VariableTypes::Utxo((
                        stop_tx.compute_txid(),
                        REVEAL_CLAIM_STOP_ENABLER_VOUT,
                        Some(SPEEDUP_VALUE),
                        Some(stop_output),
                    )),
                )?;
            }

            // OPERATOR_WON_TX spends the SUCCESS transaction of the reveal claim gate
            let success_name = ClaimGate::tx_success(&indexed_name(REVEAL_CLAIM_GATE, i));
            let success_tx = protocol.transaction_by_name(&success_name)?;
            let won_value = reveal_outputs.won_enabler.get_value_or_err()?;
            if success_tx.output[REVEAL_CLAIM_SUCCESS_WON_VOUT as usize].value != won_value {
                return Err(BitVMXError::InvalidParameter(format!(
                    "{success_name} output {REVEAL_CLAIM_SUCCESS_WON_VOUT} does not hold the expected {won_value}"
                )));
            }
            let operator_won_utxo = (
                success_tx.compute_txid(),
                REVEAL_CLAIM_SUCCESS_WON_VOUT,
                Some(won_value.to_sat()),
                Some(reveal_outputs.won_enabler.clone()),
            );

            context.globals.set_var(
                &self.ctx.id,
                &indexed_name(OPERATOR_TAKE_ENABLER, i),
                VariableTypes::Utxo(operator_take_utxo.clone()),
            )?;

            context.globals.set_var(
                &self.ctx.id,
                &indexed_name(OPERATOR_WON_ENABLER, i),
                VariableTypes::Utxo(operator_won_utxo.clone()),
            )?;

            let input_not_revealed_name = indexed_name(INPUT_NOT_REVEALED_TX, i);
            let input_not_revealed_tx = protocol.transaction_by_name(&input_not_revealed_name)?;

            for member_index in 0..committee.members.len() {
                let output = &input_not_revealed_tx.output[member_index];
                let output_type = OutputType::segwit_key(
                    output.value.to_sat(),
                    &committee.members[member_index].dispute_key,
                )?;

                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(INPUT_NOT_REVEALED_ENABLER, i, member_index),
                    VariableTypes::Utxo((
                        input_not_revealed_tx.compute_txid(),
                        member_index as u32,
                        Some(output.value.to_sat()),
                        Some(output_type),
                    )),
                )?;
            }
        }

        // NOTE: Should we save the whole UTXOS as in reimbursement_kickoff_utxos?
        // Maybe we should improve reimbursement_kickoff_utxos to be a vector of TXIDs, and save just once the amount and the output type
        // - Reimbursement: Multiples TXIDs with same amount and output type
        // - Initial Deposit: Single TXID and amount, with different output script. (output script is save in create_dispute_core function)

        // Save initial deposit txid and output amount
        let initial_deposit_tx: &Transaction =
            protocol.transaction_by_name(OP_INITIAL_DEPOSIT_TX)?;
        let initial_deposit_txid = initial_deposit_tx.compute_txid();
        let output_value = initial_deposit_tx.output[0].value.to_sat();
        info!(
            id = self.ctx.my_idx,
            "Saving initial deposit txid: {} and amount: {}", initial_deposit_txid, output_value
        );

        context.globals.set_var(
            &self.ctx.id,
            OP_INITIAL_DEPOSIT_TXID,
            VariableTypes::String(initial_deposit_txid.to_string()),
        )?;

        context.globals.set_var(
            &self.ctx.id,
            OP_INITIAL_DEPOSIT_AMOUNT,
            VariableTypes::Amount(output_value),
        )?;

        let op_disabler_directory_outout = committee.packet_size as usize;
        let output_value = initial_deposit_tx.output[op_disabler_directory_outout]
            .value
            .to_sat();

        let op_disabler_directory_utxo = (
            initial_deposit_txid,
            op_disabler_directory_outout as u32,
            Some(output_value),
            Some(OutputType::taproot(
                output_value,
                dispute_aggregated_key,
                &[],
            )?),
        );

        info!("Saving op disabler utxo: {:?}", op_disabler_directory_utxo);
        context.globals.set_var(
            &self.ctx.id,
            &OP_DISABLER_DIRECTORY_UTXO,
            VariableTypes::Utxo(op_disabler_directory_utxo),
        )?;

        Ok(())
    }

    fn save_wt_utxos<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee: &Committee,
        data: &DisputeCoreData,
        init_challenge_cosign_outputs: &mut Vec<Option<OutputType>>,
        claim_init_outputs: &mut Vec<Option<ClaimInitOutputs>>,
        disabler_directory_output: &mut OutputType,
        op_cosign_outputs: &mut Vec<Option<OutputType>>,
    ) -> Result<(), BitVMXError> {
        let protocol = self.load_or_create_protocol();

        let wt_start_enabler_tx = protocol.transaction_by_name(WT_START_ENABLER_TX)?;
        let wt_start_enabler_txid = wt_start_enabler_tx.compute_txid();

        // WT_START_ENABLER_TX holds two blocks of one output per member: the WT_INIT_CHALLENGE_TX
        // funding outputs followed by the CLAIM_INIT_TX funding outputs.
        let disabler_directory_vout = committee.members.len() * 2;
        let output_value = wt_start_enabler_tx.output[disabler_directory_vout]
            .value
            .to_sat();
        disabler_directory_output.set_value(Amount::from_sat(output_value));

        let disabler_directory_utxo = (
            wt_start_enabler_txid,
            disabler_directory_vout as u32,
            Some(output_value),
            Some(disabler_directory_output.clone()),
        );

        context.globals.set_var(
            &self.ctx.id,
            &WT_DISABLER_DIRECTORY_UTXO,
            VariableTypes::Utxo(disabler_directory_utxo),
        )?;

        let claim_success_output =
            ClaimGate::output_from_aggregated(&committee.dispute_aggregated_key, dust_value())?;

        let mut init_challenge_utxos: Vec<Option<PartialUtxo>> = vec![];
        let mut claim_init_utxos: Vec<Option<ClaimInitUtxos>> = vec![];
        let mut op_cosign_utxos = vec![];

        for (op_index, member) in committee.members.clone().iter().enumerate() {
            if member.role == ParticipantRole::Prover && data.member_index != op_index {
                let wt_claim_name = double_indexed_name(WT_CLAIM_GATE, data.member_index, op_index);
                let op_claim_name = double_indexed_name(OP_CLAIM_GATE, data.member_index, op_index);

                let op_success = format!("{}_SUCCESS", op_claim_name);
                let wt_success = format!("{}_SUCCESS", wt_claim_name);

                let wt_success_tx = protocol.transaction_by_name(&wt_success)?;
                let wt_success_txid = wt_success_tx.compute_txid();

                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(
                        WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO,
                        data.member_index,
                        op_index,
                    ),
                    VariableTypes::Utxo((
                        wt_success_txid,
                        0,
                        Some(dust_value()),
                        Some(claim_success_output.clone()),
                    )),
                )?;

                let op_success_tx = protocol.transaction_by_name(&op_success)?;
                let op_success_txid = op_success_tx.compute_txid();
                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(
                        OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO,
                        data.member_index,
                        op_index,
                    ),
                    VariableTypes::Utxo((
                        op_success_txid,
                        0,
                        Some(dust_value()),
                        Some(claim_success_output.clone()),
                    )),
                )?;

                // Enabler outputs of CHALLENGE_SETTLED_TX and OP_WON_CHALLENGE_TX
                let enabler_output = Self::committee_key_path_output(committee)?;
                let enabler_utxo = |tx_name: &str,
                                    tx: &Transaction,
                                    vout: u32|
                 -> Result<PartialUtxo, BitVMXError> {
                    let script = enabler_output.get_script_pubkey();
                    let found = tx.output.get(vout as usize);
                    if found.map(|out| (&out.script_pubkey, out.value.to_sat()))
                        != Some((script, dust_value()))
                    {
                        return Err(BitVMXError::InvalidParameter(format!(
                            "{tx_name} output {vout} is not the expected committee enabler output"
                        )));
                    }
                    Ok((
                        tx.compute_txid(),
                        vout,
                        Some(dust_value()),
                        Some(enabler_output.clone()),
                    ))
                };

                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(
                        OP_WON_CHALLENGE_ENABLER_UTXO,
                        data.member_index,
                        op_index,
                    ),
                    VariableTypes::Utxo(enabler_utxo(
                        &op_success,
                        op_success_tx,
                        OP_CLAIM_SUCCESS_WON_CHALLENGE_VOUT,
                    )?),
                )?;

                let wt_init_challenge =
                    double_indexed_name(WT_INIT_CHALLENGE_TX, data.member_index, op_index);
                context.globals.set_var(
                    &self.ctx.id,
                    &double_indexed_name(
                        CHALLENGE_SETTLED_ENABLER_UTXO,
                        data.member_index,
                        op_index,
                    ),
                    VariableTypes::Utxo(enabler_utxo(
                        &wt_init_challenge,
                        protocol.transaction_by_name(&wt_init_challenge)?,
                        WT_INIT_CHALLENGE_SETTLED_ENABLER_VOUT,
                    )?),
                )?;

                let claim_init = double_indexed_name(CLAIM_INIT_TX, data.member_index, op_index);
                let claim_init_txid = protocol.transaction_by_name(&claim_init)?.compute_txid();

                let stoppers = claim_init_outputs[op_index].clone().unwrap();

                let wt_stopper: PartialUtxo = (
                    claim_init_txid,
                    CLAIM_INIT_WT_STOPPER_VOUT,
                    Some(stoppers.wt_stopper.get_value_or_err()?.to_sat()),
                    Some(stoppers.wt_stopper),
                );

                let op_stopper: PartialUtxo = (
                    claim_init_txid,
                    CLAIM_INIT_OP_STOPPER_VOUT,
                    Some(stoppers.op_stopper.get_value_or_err()?.to_sat()),
                    Some(stoppers.op_stopper),
                );

                claim_init_utxos.push(Some(ClaimInitUtxos {
                    wt_stopper,
                    op_stopper,
                }));

                let wt_init_challenge =
                    double_indexed_name(WT_INIT_CHALLENGE_TX, data.member_index, op_index);
                let wt_init_challenge_tx = protocol.transaction_by_name(&wt_init_challenge)?;
                let wt_init_challenge_txid = wt_init_challenge_tx.compute_txid();

                let mut cosign_output = init_challenge_cosign_outputs[op_index].clone().unwrap();
                let cosign_output_value =
                    wt_init_challenge_tx.output[WT_INIT_CHALLENGE_COSIGN_VOUT as usize].value;

                cosign_output.set_value(cosign_output_value);

                init_challenge_utxos.push(Some((
                    wt_init_challenge_txid,
                    WT_INIT_CHALLENGE_COSIGN_VOUT,
                    Some(cosign_output_value.to_sat()),
                    Some(cosign_output),
                )));

                let op_cosign = double_indexed_name(OP_COSIGN_TX, data.member_index, op_index);
                let op_cosign_tx = protocol.transaction_by_name(&op_cosign)?;
                let op_cosign_txid = op_cosign_tx.compute_txid();
                let op_cosign_output = op_cosign_outputs[op_index].clone().unwrap();
                let op_cosign_vout = 0;
                op_cosign_utxos.push(Some((
                    op_cosign_txid,
                    op_cosign_vout,
                    Some(op_cosign_output.get_value_or_err()?.to_sat()),
                    Some(op_cosign_output),
                )));
            } else {
                init_challenge_utxos.push(None);
                claim_init_utxos.push(None);
                op_cosign_utxos.push(None);
            }
        }

        context.globals.set_var(
            &self.ctx.id,
            &WT_INIT_CHALLENGE_UTXOS,
            VariableTypes::String(serde_json::to_string(&init_challenge_utxos)?),
        )?;

        context.globals.set_var(
            &self.ctx.id,
            &CLAIM_INIT_UTXOS,
            VariableTypes::String(serde_json::to_string(&claim_init_utxos)?),
        )?;

        context.globals.set_var(
            &self.ctx.id,
            &OP_COSIGN_UTXOS,
            VariableTypes::String(serde_json::to_string(&op_cosign_utxos)?),
        )?;

        Ok(())
    }

    fn pegout_id<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        slot_index: usize,
    ) -> Result<Vec<u8>, BitVMXError> {
        let key = indexed_name(PEGOUT_ID, slot_index);
        context
            .globals
            .get_var(&self.ctx.id, &key)?
            .ok_or_else(|| {
                BitVMXError::InvalidParameter(format!(
                    "Key {} not set in uuid: {}",
                    key, self.ctx.id
                ))
            })?
            .input()
    }

    fn sign_owner_input<BC: BitcoinCoordinatorApi>(
        &self,
        tx_name: &str,
        context: &ProgramContext<BC>,
        with_speedup: bool,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        self.sign_owner_script_input(
            tx_name,
            context,
            PROTOCOL_FUNDING_OWNER_INPUT,
            PROTOCOL_FUNDING_OWNER_LEAF,
            with_speedup,
        )
    }

    fn load_or_create_slot_id_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: &Uuid,
        committee: &Committee,
    ) -> Result<Vec<PublicKeyType>, BitVMXError> {
        let mut slot_id_keys: Vec<PublicKeyType> =
            match context.globals.get_var(&committee_id, SLOT_ID_KEYS)? {
                Some(var) => serde_json::from_str(&var.string()?)?,
                None => Vec::new(),
            };

        // Load SLOT_ID_KEYS if they were previously generated
        // If not present, generate and store them
        if slot_id_keys.is_empty() {
            for _ in 0..committee.packet_size as usize {
                slot_id_keys.push(PublicKeyType::Winternitz(
                    context
                        .key_manager
                        .next_winternitz(SLOT_ID_SIZE, WinternitzType::HASH160)?, // Sign 2 bytes of u16 slot id.
                ));
            }

            context.globals.set_var(
                committee_id,
                SLOT_ID_KEYS,
                VariableTypes::String(serde_json::to_string(&slot_id_keys)?),
            )?;
        } else if slot_id_keys.len() != committee.packet_size as usize {
            return Err(BitVMXError::InvalidParameter(format!(
                "Expected {} slot_id_keys but found {}",
                committee.packet_size,
                slot_id_keys.len()
            )));
        }

        Ok(slot_id_keys)
    }

    fn load_or_create_pegout_id_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: &Uuid,
        committee: &Committee,
    ) -> Result<Vec<PublicKeyType>, BitVMXError> {
        let mut pegout_id_keys: Vec<PublicKeyType> =
            match context.globals.get_var(&committee_id, PEGOUT_ID_KEYS)? {
                Some(var) => serde_json::from_str(&var.string()?)?,
                None => Vec::new(),
            };

        if pegout_id_keys.is_empty() {
            for _ in 0..committee.packet_size as usize {
                pegout_id_keys.push(PublicKeyType::Winternitz(
                    context
                        .key_manager
                        .next_winternitz(PEGOUT_ID_SIZE, WinternitzType::HASH160)?,
                ));
            }

            context.globals.set_var(
                committee_id,
                PEGOUT_ID_KEYS,
                VariableTypes::String(serde_json::to_string(&pegout_id_keys)?),
            )?;
        } else if pegout_id_keys.len() != committee.packet_size as usize {
            return Err(BitVMXError::InvalidParameter(format!(
                "Expected {} pegout_id_keys but found {}",
                committee.packet_size,
                pegout_id_keys.len()
            )));
        }
        Ok(pegout_id_keys)
    }

    fn get_dispute_pair_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
        members: &Vec<MemberData>,
    ) -> Result<Vec<(String, PublicKeyType)>, BitVMXError> {
        let mut keys = Vec::new();
        let prover = members[self.ctx.my_idx].role == ParticipantRole::Prover;

        for member_index in 0..members.len() {
            if self.ctx.my_idx == member_index {
                continue;
            }

            if prover || members[member_index].role == ParticipantRole::Prover {
                let name = get_dispute_pair_key_name(self.ctx.my_idx, member_index);
                let key = context
                    .globals
                    .get_var(&committee_id, &name)?
                    .ok_or_else(|| {
                        BitVMXError::InvalidParameter(format!(
                            "Dispute pair key {} not found",
                            name
                        ))
                    })?
                    .pubkey()?;

                keys.push((name, PublicKeyType::Public(key)));
            }
        }

        Ok(keys)
    }

    fn saved_members_keys<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
        saved_var: &str,
    ) -> Result<Vec<Vec<WinternitzPublicKey>>, BitVMXError> {
        match context.globals.get_var(&committee_id, saved_var)? {
            Some(var) => {
                let members_keys: Vec<Vec<WinternitzPublicKey>> =
                    serde_json::from_str(&var.string()?)?;
                Ok(members_keys)
            }
            None => Ok(vec![]),
        }
    }

    /// Winternitz keys, and their sizes in bytes, that a member declares in a dispute core.
    fn expected_winternitz_keys(
        committee: &Committee,
        member_index: usize,
        core_owner: usize,
    ) -> Vec<(String, usize)> {
        let packet_size = committee.packet_size as usize;
        let mut keys = vec![];

        if committee.members[member_index].role == ParticipantRole::Prover {
            for slot_index in 0..packet_size {
                keys.push((indexed_name(PEGOUT_ID_KEY, slot_index), PEGOUT_ID_SIZE));
                keys.push((indexed_name(SLOT_ID_KEY, slot_index), SLOT_ID_SIZE));
            }
            for word in 0..PEGOUT_ID_KEY_WORDS {
                keys.push((
                    double_indexed_name(OP_COSIGN_PEGOUT_ID_KEY, member_index, word),
                    PEGOUT_ID_WORD_SIZE,
                ));
            }
            keys.push((OP_COSIGN_SLOT_KEY.to_string(), COSIGN_SLOT_SIZE));
        }

        for slot_index in 0..packet_size {
            keys.push((indexed_name(CHALLENGE_KEY, slot_index), CHALLENGE_SIZE));
        }

        if member_index == core_owner {
            for (prover_index, member) in committee.members.iter().enumerate() {
                if member.role == ParticipantRole::Prover {
                    keys.push((
                        indexed_name(WT_COSIGN_SLOT_KEY, prover_index),
                        COSIGN_SLOT_SIZE,
                    ));
                    for word in 0..PEGOUT_ID_KEY_WORDS {
                        keys.push((
                            double_indexed_name(WT_COSIGN_PEGOUT_ID_KEY, prover_index, word),
                            PEGOUT_ID_WORD_SIZE,
                        ));
                    }
                }
            }
        }

        keys
    }

    fn validate_keys<BC: BitcoinCoordinatorApi>(
        &self,
        keys: &Vec<ParticipantKeys>,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
    ) -> Result<(), BitVMXError> {
        let committee = self.committee(context)?;

        if keys.len() != committee.members.len() {
            return Err(BitVMXError::InvalidParameter(format!(
                "Keys length {} does not match committee members length {}",
                keys.len(),
                committee.members.len()
            )));
        }

        // Every Winternitz key must have the size its name implies
        let core_owner = self.dispute_core_data(context)?.member_index;
        for (member_index, member_keys) in keys.iter().enumerate() {
            for (name, message_size) in
                Self::expected_winternitz_keys(&committee, member_index, core_owner)
            {
                member_keys
                    .get_winternitz(&name)?
                    .validate_for(message_size, WinternitzType::HASH160)
                    .map_err(|error| {
                        BitVMXError::InvalidParameter(format!(
                            "Winternitz key {} of member {}: {}",
                            name, member_index, error
                        ))
                    })?;
            }
        }

        // A mismatch fails this core's setup, without blaming the prover that sent it
        self.validate_committee_wide_keys(
            keys,
            context,
            committee_id,
            &committee,
            SLOT_ID_KEY,
            MEMBERS_SLOT_ID_KEYS,
        )?;
        self.validate_committee_wide_keys(
            keys,
            context,
            committee_id,
            &committee,
            PEGOUT_ID_KEY,
            MEMBERS_PEGOUT_ID_KEYS,
        )?;

        Ok(())
    }

    /// Checks that each prover's `key_name` keys match the ones saved under `saved_var`.
    fn validate_committee_wide_keys<BC: BitcoinCoordinatorApi>(
        &self,
        keys: &[ParticipantKeys],
        context: &ProgramContext<BC>,
        committee_id: Uuid,
        committee: &Committee,
        key_name: &str,
        saved_var: &str,
    ) -> Result<(), BitVMXError> {
        let mut saved_keys = self.saved_members_keys(context, committee_id, saved_var)?;

        // If no keys are saved yet, save the current ones
        if saved_keys.is_empty() {
            for member_index in 0..committee.members.len() {
                let mut member_keys: Vec<WinternitzPublicKey> = vec![];
                if committee.members[member_index].role == ParticipantRole::Prover {
                    for slot_index in 0..committee.packet_size as usize {
                        info!(
                            "Saving {} for member {} slot {}",
                            key_name, member_index, slot_index
                        );
                        member_keys.push(
                            keys[member_index]
                                .get_winternitz(&indexed_name(key_name, slot_index))?
                                .clone(),
                        );
                    }
                }
                saved_keys.push(member_keys);
            }

            context.globals.set_var(
                &committee_id,
                saved_var,
                VariableTypes::String(serde_json::to_string(&saved_keys)?),
            )?;
            return Ok(());
        }

        if saved_keys.len() != committee.members.len() {
            return Err(BitVMXError::InvalidParameter(format!(
                "Saved {} length {} does not match committee members length {}",
                key_name,
                saved_keys.len(),
                committee.members.len()
            )));
        }

        // Validate current keys against saved ones
        for member_index in 0..committee.members.len() {
            if committee.members[member_index].role == ParticipantRole::Prover {
                if saved_keys[member_index].len() != committee.packet_size as usize {
                    return Err(BitVMXError::InvalidParameter(format!(
                        "Saved {} length for member {} does not match committee packet size: {} vs {}",
                        key_name,
                        member_index,
                        saved_keys[member_index].len(),
                        committee.packet_size
                    )));
                }

                for slot_index in 0..committee.packet_size as usize {
                    info!(
                        "Comparing {} for member {} slot {}",
                        key_name, member_index, slot_index
                    );
                    let current_key: &WinternitzPublicKey =
                        keys[member_index].get_winternitz(&indexed_name(key_name, slot_index))?;
                    let saved_key = &saved_keys[member_index][slot_index];
                    if current_key != saved_key {
                        return Err(BitVMXError::InvalidParameter(format!(
                            "{} mismatch for member {} slot {}: current key {} does not match saved key {}",
                            key_name,
                            member_index,
                            slot_index,
                            hex::encode(current_key.to_bytes()),
                            hex::encode(saved_key.to_bytes())
                        )));
                    }
                }
            }
        }

        Ok(())
    }

    // Dispute key of the member that must sign at dispatch. Only that member may dispatch.
    fn dispatcher_dispute_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        member_index: usize,
        name: &str,
    ) -> Result<PublicKey, BitVMXError> {
        if member_index != self.ctx.my_idx {
            return Err(BitVMXError::InvalidParameter(format!(
                "{} must be dispatched by member {}, not by member {}",
                name, member_index, self.ctx.my_idx
            )));
        }

        Ok(self.committee(context)?.members[member_index]
            .dispute_key
            .clone())
    }

    // Dispute key of the owner of this dispute core, who must be the dispatching member
    fn owner_dispute_key<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        name: &str,
    ) -> Result<PublicKey, BitVMXError> {
        let member_index = self.dispute_core_data(context)?.member_index;
        self.dispatcher_dispute_key(context, member_index, name)
    }

    // Witness for a leaf presigned with the aggregated key and a member key made now:
    // [member signature, aggregated signature]. The aggregated signature goes last because
    // the leaf checks it first.
    fn aggregated_and_member_signature_args<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut Protocol,
        context: &ProgramContext<BC>,
        name: &str,
        input_index: usize,
        leaf: usize,
        member_key: &PublicKey,
    ) -> Result<InputArgs, BitVMXError> {
        let missing_signature = || BitVMXError::MissingInputSignature {
            tx_name: name.to_string(),
            input_index,
            script_index: Some(leaf),
        };

        let aggregated_signature = protocol
            .input_taproot_script_spend_signature(name, input_index, leaf)?
            .ok_or_else(missing_signature)?;
        let sighash = protocol
            .get_hashed_message(name, input_index as u32, leaf as u32)?
            .ok_or_else(missing_signature)?;
        let member_signature = context
            .key_manager
            .sign_schnorr_message(&sighash, member_key)?;

        let mut args = InputArgs::new_taproot_script_args(leaf);
        args.push_taproot_signature(bitcoin::taproot::Signature {
            signature: member_signature,
            sighash_type: aggregated_signature.sighash_type,
        })?;
        args.push_taproot_signature(aggregated_signature)?;

        Ok(args)
    }

    // Owner-signed script spend of one input: [owner signature, aggregated signature]. Only the owner of this
    // dispute core can build it.
    fn sign_owner_script_input<BC: BitcoinCoordinatorApi>(
        &self,
        tx_name: &str,
        context: &ProgramContext<BC>,
        input_index: usize,
        leaf: usize,
        with_speedup: bool,
    ) -> Result<(Transaction, Option<SpeedupData>), BitVMXError> {
        info!(id = self.ctx.my_idx, "Loading {} for DisputeCore", tx_name);

        let mut protocol = self.load_protocol()?;

        let owner_key = self.owner_dispute_key(context, tx_name)?;
        let args = self.aggregated_and_member_signature_args(
            &mut protocol,
            context,
            tx_name,
            input_index,
            leaf,
            &owner_key,
        )?;

        let tx = protocol.transaction_to_send(tx_name, &[args])?;
        let speedout = if with_speedup {
            Some(SpeedupData::new(Utxo::new(
                tx.compute_txid(),
                (tx.output.len() - 1) as u32,
                SPEEDUP_VALUE,
                &self.my_speedup_key(context)?,
            )))
        } else {
            None
        };

        Ok((tx, speedout))
    }

    fn get_sign_mode(&self, index: usize) -> SignMode {
        if index == self.ctx.my_idx {
            SignMode::Single
        } else {
            SignMode::Skip
        }
    }

    // Set DRP variables for union-verifier.yaml
    fn set_drp_variables<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        committee_id: Uuid,
        committee: &Committee,
        keys: &Vec<ParticipantKeys>,
    ) -> Result<(), BitVMXError> {
        // Per input should set:
        // - Prev protocol
        // - Prefix
        // - Pub keys per word

        // # input_4
        // # pegout id
        //   - size: 32
        //     owner: prover_prev

        // # input_5
        // # slot id
        //   - size: 4
        //     owner: prover_prev

        let mut drp_pairs = vec![];
        let data = self.dispute_core_data(context)?;

        if data.member_index == self.ctx.my_idx {
            // So my role is WT
            for (op_index, member) in committee.members.iter().enumerate() {
                if op_index == self.ctx.my_idx {
                    continue;
                }

                if member.role == ParticipantRole::Prover {
                    drp_pairs.push((self.ctx.my_idx, op_index));
                }
            }
        } else {
            if self.is_prover(context)? {
                drp_pairs.push((data.member_index, self.ctx.my_idx));
            }
        }

        for (wt_index, op_index) in drp_pairs {
            let drp_pid = get_dispute_channel_pid(committee_id, op_index, wt_index);

            // input_4: pegout id
            // Set prev protocol
            context.globals.set_var(
                &drp_pid,
                &program_input_prev_protocol(4),
                VariableTypes::Uuid(self.ctx.id),
            )?;

            // Set input prefix
            context.globals.set_var(
                &drp_pid,
                &program_input_prev_prefix(4),
                VariableTypes::String(format!(
                    "{}_",
                    indexed_name(OP_COSIGN_PEGOUT_ID_KEY, op_index)
                )),
            )?;

            // Set pegout id keys
            for word in 0..PEGOUT_ID_KEY_WORDS {
                let key_name = &double_indexed_name(OP_COSIGN_PEGOUT_ID_KEY, op_index, word);

                let key = keys[op_index].get_winternitz(key_name)?;

                context.globals.set_var(
                    &self.ctx.id,
                    key_name,
                    VariableTypes::WinternitzPubKey(key.clone()),
                )?;
            }

            // input_4: slot id
            // Set prev protocol
            context.globals.set_var(
                &drp_pid,
                &program_input_prev_protocol(5),
                VariableTypes::Uuid(self.ctx.id),
            )?;

            // Set input prefix
            context.globals.set_var(
                &drp_pid,
                &program_input_prev_prefix(5),
                VariableTypes::String(format!("{}_", indexed_name(OP_COSIGN_SLOT_KEY, op_index))),
            )?;

            let key = keys[op_index].get_winternitz(OP_COSIGN_SLOT_KEY)?;

            // Set slot id key
            context.globals.set_var(
                &self.ctx.id,
                &double_indexed_name(OP_COSIGN_SLOT_KEY, op_index, 0),
                VariableTypes::WinternitzPubKey(key.clone()),
            )?;
        }

        Ok(())
    }

    fn log_and_dispatch<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        tx: Transaction,
        speedup: Option<SpeedupData>,
        block_height: Option<u32>,
        program_id: Uuid,
    ) -> Result<(), BitVMXError> {
        let txid = tx.compute_txid();

        // Dispatch the transaction through the bitcoin coordinator
        context.bitcoin_coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(program_id).to_string()?,
            block_height,
            self.requested_confirmations(context),
        )?;

        info!(
            id = self.ctx.my_idx,
            "{} {} with txid: {}. Block height: {:?}",
            tx_name,
            get_dispatch_action(block_height),
            txid,
            block_height
        );

        Ok(())
    }

    fn get_txid(&self, tx_name: &str, protocol_info: Option<(&str, Uuid)>) -> Option<Txid> {
        let protocol = match protocol_info {
            Some((protocol_type, pid)) => {
                let ptype = match self.load_protocol_by_name(protocol_type, pid) {
                    Ok(ptype) => ptype,
                    Err(e) => {
                        warn!(
                            "Unable to load protocol by name. {}. {:?}",
                            protocol_type, e
                        );
                        return None;
                    }
                };
                ptype.load_protocol()
            }
            None => self.load_protocol(),
        };

        if protocol.is_err() {
            warn!(
                "Unable to get Txid. Tx name: {}. {:?}",
                tx_name,
                protocol.err()
            );
            return None;
        }
        let protocol = protocol.unwrap();
        let result = protocol.transaction_by_name(tx_name);
        let txid = match result {
            Ok(tx) => Some(tx.compute_txid()),
            Err(e) => {
                warn!("Error retrieving transaction for {}: {:?}", tx_name, e);
                None
            }
        };
        txid
    }

    fn cancel_dispatch<BC: BitcoinCoordinatorApi>(
        &self,
        context: &ProgramContext<BC>,
        tx_name: &str,
        protocol_info: Option<(&str, Uuid)>,
    ) {
        let pid = match protocol_info {
            Some((_, pid)) => pid,
            None => self.ctx.id,
        };
        info!("Cancel dispatch of {} for PID {}", tx_name, pid);

        let txid = match self.get_txid(tx_name, protocol_info) {
            Some(txid) => txid,
            None => {
                warn!(
                    "Transaction name {} has no associated txid for cancellation",
                    tx_name
                );
                return;
            }
        };
        info!("Cancelling dispatch of {} for txid {}", tx_name, txid);

        // The coordinator only cancels under the context the transaction was dispatched with.
        let dispatch_context = match Context::ProgramId(pid).to_string() {
            Ok(dispatch_context) => dispatch_context,
            Err(e) => {
                warn!(
                    "Failed to build the context to cancel txid {}: {:?}",
                    txid, e
                );
                return;
            }
        };

        context
            .bitcoin_coordinator
            .cancel(&[MonitorTarget::Transaction(txid)], &dispatch_context)
            .unwrap_or_else(|e| {
                warn!("Failed to cancel monitoring for txid {}: {:?}", txid, e);
            });
    }
}

// Names and message sizes of the Winternitz keys checked by `leaf_script`, in witness order
fn leaf_winternitz_keys(
    leaf_script: &ProtocolScript,
) -> Result<(Vec<String>, Vec<usize>), BitVMXError> {
    let mut names = vec![];
    let mut sizes = vec![];
    for key in leaf_script.get_keys().iter().rev() {
        names.push(key.name().to_string());
        sizes.push(message_bytes_length(
            key.key_type().winternitz_message_size()?,
        ));
    }
    Ok((names, sizes))
}

// Winternitz signatures revealed by a witness that spends `leaf_script`. None if the witness is not a
// spend of that leaf, or if it holds no decodable signatures.
fn decode_leaf_winternitz_witness(
    witness: &Witness,
    leaf_script: &ScriptBuf,
    sizes: Vec<usize>,
) -> Option<Vec<key_manager::winternitz::WinternitzSignature>> {
    let items: Vec<&[u8]> = witness.iter().collect();
    if items.len() < 2 {
        return None;
    }
    // No annex is used in these transactions
    if items.last().and_then(|item| item.first()) == Some(&0x50) {
        return None;
    }
    if items[items.len() - 2] != leaf_script.as_bytes() {
        return None;
    }

    witness::decode_witness(sizes, WinternitzType::HASH160, witness.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::protocols::protocol_handler::{new_protocol_type, ProtocolType};
    use crate::program::protocols::union::common::{load_kickoff_height, save_penalized_member};
    use crate::test_utils::{TestProgramContextEnv, TestStorageDir};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{taproot::LeafVersion, ScriptBuf, Sequence, TxOut, XOnlyPublicKey};

    fn test_key(byte: u8) -> PublicKey {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::new(secret.public_key(&secp))
    }

    #[test]
    fn tree_tx_notifications_only_reach_the_transaction_owner_l2() {
        let committee_id = Uuid::new_v4();
        for my_index in 0..3 {
            let env = TestProgramContextEnv::new("dispute-tree-notifications").unwrap();
            let dir = TestStorageDir::new("dispute-tree-notification-protocol");
            let mut expected = Vec::new();
            // Member 2 is a dedicated WT; member 0 also acts as WT for member 1.
            for (wt_index, op_index) in [(2, 0), (0, 1)] {
                let id = Uuid::new_v4();
                let handler = DisputeCoreProtocol::new(ProtocolContext::new(
                    id,
                    PROGRAM_TYPE_DISPUTE_CORE,
                    my_index,
                    dir.storage(),
                ));
                let data = DisputeCoreData {
                    committee_id,
                    member_index: wt_index,
                    funding_utxo: ("00".repeat(32).parse().unwrap(), 0, None, None),
                };
                env.context
                    .globals
                    .set_var(
                        &id,
                        &DisputeCoreData::name(),
                        VariableTypes::String(serde_json::to_string(&data).unwrap()),
                    )
                    .unwrap();

                let wt_gate = double_indexed_name(WT_CLAIM_GATE, wt_index, op_index);
                let op_gate = double_indexed_name(OP_CLAIM_GATE, wt_index, op_index);
                for (index, (name, owner, tx_type)) in [
                    (
                        double_indexed_name(WT_INIT_CHALLENGE_TX, wt_index, op_index),
                        wt_index,
                        UnionTxType::WtInitChallenge,
                    ),
                    (
                        double_indexed_name(OP_COSIGN_TX, wt_index, op_index),
                        op_index,
                        UnionTxType::OpCosign,
                    ),
                    (
                        ClaimGate::tx_success(&wt_gate),
                        wt_index,
                        UnionTxType::WtClaimSuccess,
                    ),
                    (
                        ClaimGate::tx_success(&op_gate),
                        op_index,
                        UnionTxType::OpClaimSuccess,
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let txid = format!("{:064x}", wt_index * 4 + index + 1)
                        .parse()
                        .unwrap();
                    handler
                        .send_tree_tx_spv_notification(&env.context, txid, &name)
                        .unwrap();
                    if owner == my_index {
                        expected.push((id, txid, tx_type));
                    }
                }

                // Gate start/stop and non-tree transactions must not emit tree events.
                for name in [
                    ClaimGate::tx_start(&wt_gate),
                    ClaimGate::tx_stop(&wt_gate, 0),
                    ClaimGate::tx_start(&op_gate),
                    ClaimGate::tx_stop(&op_gate, 0),
                    double_indexed_name(CLAIM_INIT_TX, wt_index, op_index),
                ] {
                    handler
                        .send_tree_tx_spv_notification(
                            &env.context,
                            "ff".repeat(32).parse().unwrap(),
                            &name,
                        )
                        .unwrap();
                }
            }

            let messages = env.l2_messages().unwrap();
            assert_eq!(messages.len(), expected.len(), "member {my_index}");
            for (message, (id, txid, tx_type)) in messages.into_iter().zip(expected) {
                let OutgoingBitVMXApiMessages::Variable(
                    program_id,
                    name,
                    VariableTypes::String(json),
                ) = message
                else {
                    panic!("unexpected L2 message: {message:?}");
                };
                assert_eq!(program_id, id);
                assert_eq!(name, UnionSPVNotification::name());
                let notification: UnionSPVNotification = serde_json::from_str(&json).unwrap();
                assert_eq!(notification.txid, txid);
                assert_eq!(notification.committee_id, committee_id);
                assert_eq!(notification.tx_type, tx_type);
                assert_eq!(notification.slot_index, 0);
                assert!(notification.spv_proof.is_none());
            }
        }
    }

    #[test]
    fn dispute_markers_use_four_bytes_and_reject_index_overflow() {
        for prefix in [*b"WS", *b"OS", *b"WW", *b"OW"] {
            let output = DisputeCoreProtocol::dispute_transaction_marker(prefix, 0, 255).unwrap();
            assert_eq!(output.get_value_or_err().unwrap(), Amount::ZERO);
            assert_eq!(
                output.get_script_pubkey().as_bytes(),
                &[0x6a, 4, prefix[0], prefix[1], 0, 255]
            );
            assert!(DisputeCoreProtocol::dispute_transaction_marker(prefix, 256, 0).is_err());
            assert!(DisputeCoreProtocol::dispute_transaction_marker(prefix, 0, 256).is_err());
        }
    }

    // Graph of the watchtower 2 start enabler, with operators 0 and 1. The environment and
    // storage directory are returned so they outlive the protocol.
    fn wt_start_enabler_fixture() -> (TestProgramContextEnv, TestStorageDir, Protocol, Committee) {
        let parts = wt_start_enabler_parts();
        (parts.env, parts.dir, parts.protocol, parts.committee)
    }

    struct WtStartEnablerParts {
        env: TestProgramContextEnv,
        dir: TestStorageDir,
        protocol: Protocol,
        committee: Committee,
        keys: Vec<ParticipantKeys>,
        data: DisputeCoreData,
        id: Uuid,
    }

    fn wt_start_enabler_parts() -> WtStartEnablerParts {
        let env = TestProgramContextEnv::new("dispute-marker-outputs").unwrap();
        let dir = TestStorageDir::new("dispute-marker-protocol");
        let id = Uuid::new_v4();
        let handler = DisputeCoreProtocol::new(ProtocolContext::new(
            id,
            PROGRAM_TYPE_DISPUTE_CORE,
            2,
            dir.storage(),
        ));
        let committee = Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: test_key(i + 1),
                    dispute_key: test_key(i + 4),
                })
                .collect(),
            take_aggregated_key: test_key(7),
            // A registered aggregated key, so the graph can be built and its sighashes computed
            dispute_aggregated_key: {
                let signer = env
                    .context
                    .key_manager
                    .next_keypair(BitcoinKeyType::P2tr)
                    .unwrap();
                env.context
                    .key_manager
                    .new_musig2_session(vec![signer, test_key(20)], signer)
                    .unwrap()
            },
            packet_size: 1,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let wots = |size| {
            PublicKeyType::Winternitz(
                env.context
                    .key_manager
                    .next_winternitz(size, WinternitzType::HASH160)
                    .unwrap(),
            )
        };
        let mut keys = Vec::new();
        for member_index in 0..3 {
            let mut mapping = vec![(
                SPEEDUP_KEY.to_string(),
                PublicKeyType::Public(test_key(9 + member_index as u8)),
            )];
            if member_index < 2 {
                mapping.push((indexed_name(SLOT_ID_KEY, 0), wots(4)));
                mapping.push((indexed_name(PEGOUT_ID_KEY, 0), wots(32)));
                mapping.push((OP_COSIGN_SLOT_KEY.to_string(), wots(4)));
                for word in 0..PEGOUT_ID_KEY_WORDS {
                    mapping.push((
                        double_indexed_name(OP_COSIGN_PEGOUT_ID_KEY, member_index, word),
                        wots(4),
                    ));
                }
            } else {
                for op_index in 0..2 {
                    mapping.push((indexed_name(WT_COSIGN_SLOT_KEY, op_index), wots(4)));
                    for word in 0..PEGOUT_ID_KEY_WORDS {
                        mapping.push((
                            double_indexed_name(WT_COSIGN_PEGOUT_ID_KEY, op_index, word),
                            wots(4),
                        ));
                    }
                    mapping.push((
                        get_dispute_pair_key_name(2, op_index),
                        PublicKeyType::Public(test_key(12 + op_index as u8)),
                    ));
                }
            }
            keys.push(ParticipantKeys::new(mapping, vec![]).unwrap());
        }
        let data = DisputeCoreData {
            committee_id: Uuid::new_v4(),
            member_index: 2,
            funding_utxo: ("00".repeat(32).parse().unwrap(), 0, None, None),
        };
        let mut protocol = Protocol::new(PROGRAM_TYPE_DISPUTE_CORE);
        protocol.add_transaction(WT_START_ENABLER_TX).unwrap();
        handler
            .create_wt_start_enabler(&mut protocol, &data, &committee, &keys, &committee.settings)
            .unwrap();

        WtStartEnablerParts {
            env,
            dir,
            protocol,
            committee,
            keys,
            data,
            id,
        }
    }

    #[test]
    fn challenge_and_cosign_graph_outputs_include_markers() {
        let (_env, _dir, protocol, _committee) = wt_start_enabler_fixture();
        for op_index in 0..2 {
            // (name, marker prefix, output count, marker vout, is claim gate success)
            let cases = [
                (
                    double_indexed_name(WT_INIT_CHALLENGE_TX, 2, op_index),
                    *b"WS",
                    4,
                    2,
                    false,
                ),
                (
                    double_indexed_name(OP_COSIGN_TX, 2, op_index),
                    *b"OS",
                    3,
                    1,
                    false,
                ),
                (
                    ClaimGate::tx_success(&double_indexed_name(WT_CLAIM_GATE, 2, op_index)),
                    *b"WW",
                    3,
                    1,
                    true,
                ),
                (
                    ClaimGate::tx_success(&double_indexed_name(OP_CLAIM_GATE, 2, op_index)),
                    *b"OW",
                    4,
                    2,
                    true,
                ),
            ];
            for (name, prefix, count, marker_vout, is_success) in cases {
                let tx = protocol.transaction_by_name(&name).unwrap();
                assert_eq!(tx.output.len(), count, "{name}");
                assert!(tx.output[0].script_pubkey.is_p2tr());
                // WT_INIT_CHALLENGE_TX and the OP claim gate SUCCESS carry at vout 1 the dust
                // enabler of CHALLENGE_SETTLED_TX and OP_WON_CHALLENGE_TX: committee key path only
                if marker_vout == 2 {
                    assert_eq!(
                        tx.output[1],
                        bitcoin::TxOut {
                            value: Amount::from_sat(dust_value()),
                            script_pubkey: DisputeCoreProtocol::committee_key_path_output(
                                &_committee
                            )
                            .unwrap()
                            .get_script_pubkey()
                            .clone(),
                        },
                        "{name}"
                    );
                }
                assert_eq!(tx.output[marker_vout].value, Amount::ZERO);
                assert_eq!(
                    tx.output[marker_vout].script_pubkey.as_bytes(),
                    &[0x6a, 4, prefix[0], prefix[1], 2, op_index as u8]
                );
                assert_eq!(tx.output.last().unwrap().value.to_sat(), SPEEDUP_VALUE);
                assert!(tx.output.last().unwrap().script_pubkey.is_p2wpkh());
                if is_success {
                    let minimum_fee = protocol_builder::graph::estimate::estimate_min_relay_fee(
                        &tx,
                        &name,
                        &protocol.inputs(&name).unwrap(),
                        1,
                        5,
                    )
                    .unwrap();
                    assert!(
                        CLAIM_GATE_FEE >= minimum_fee,
                        "{name}: {CLAIM_GATE_FEE} < {minimum_fee}"
                    );
                }
            }
        }
        assert!(protocol
            .transaction_by_name(&double_indexed_name(WT_INIT_CHALLENGE_TX, 2, 2))
            .is_err());
    }

    #[test]
    fn wt_init_challenge_output_is_bound_to_its_presigned_spenders() {
        let (_env, _dir, protocol, committee) = wt_start_enabler_fixture();
        let aggregated = XOnlyPublicKey::from(committee.dispute_aggregated_key).serialize();

        for op_index in 0..2 {
            let init_challenge = double_indexed_name(WT_INIT_CHALLENGE_TX, 2, op_index);
            let script_pubkey = protocol
                .transaction_by_name(&init_challenge)
                .unwrap()
                .output[0]
                .script_pubkey
                .clone();

            for (name, leaf) in [
                (
                    double_indexed_name(OP_COSIGN_TX, 2, op_index),
                    WT_INIT_CHALLENGE_TX_COSIGN_LEAF,
                ),
                (
                    double_indexed_name(OP_NO_COSIGN_TX, 2, op_index),
                    WT_INIT_CHALLENGE_TX_TIMELOCK_LEAF,
                ),
            ] {
                let input = &protocol.inputs(&name).unwrap()[0];
                assert!(
                    matches!(input.spend_mode(), SpendMode::Script { leaf: l } if *l == leaf),
                    "{name}: {}",
                    input.spend_mode()
                );

                let OutputType::Taproot {
                    internal_key,
                    leaves,
                    ..
                } = input.output_type().unwrap()
                else {
                    panic!("{name}: not a taproot output");
                };
                assert_eq!(*internal_key, committee.dispute_aggregated_key);
                assert_eq!(leaves.len(), 3);

                // Leaves 0 and 1 check the aggregated key first, leaf 2 is unchanged
                let x_only = |key: &PublicKey| XOnlyPublicKey::from(*key).serialize();
                let cosign = leaves[0].get_script().as_bytes();
                let mut prefix = vec![0x20];
                prefix.extend_from_slice(&aggregated);
                prefix.push(0xad);
                assert!(cosign.starts_with(&prefix), "{name}: cosign leaf");
                let operator = x_only(&committee.members[op_index].dispute_key);
                assert_eq!(&cosign[prefix.len() + 1..prefix.len() + 33], &operator);
                assert_eq!(cosign[prefix.len() + 33], 0xad);

                let timelock = leaves[1].get_script().as_bytes();
                let watchtower = x_only(&committee.members[2].dispute_key);
                let mut suffix = vec![0xad, 0x20];
                suffix.extend_from_slice(&watchtower);
                suffix.push(0xac);
                let csv = timelock.windows(2).position(|w| w == [0xb2, 0x75]).unwrap();
                assert_eq!(
                    &timelock[csv + 2..],
                    [&[0x20][..], &aggregated, &suffix].concat().as_slice(),
                    "{name}: timelock leaf"
                );

                let mut disabler = vec![0x20];
                disabler.extend_from_slice(&aggregated);
                disabler.push(0xac);
                assert_eq!(leaves[2].get_script().as_bytes(), disabler.as_slice());
            }

            let op_cosign = double_indexed_name(OP_COSIGN_TX, 2, op_index);
            let spent = protocol.inputs(&op_cosign).unwrap()[0]
                .output_type()
                .unwrap()
                .clone();
            assert_eq!(spent.get_script_pubkey(), &script_pubkey);
            assert_no_member_key_path(&protocol, &committee, &op_cosign, 0);
        }
    }

    // Asserts that no member's dispute key controls the key path of the output spent by input
    // `input_index` of `spender`, and that nothing in the graph spends that output through its key path.
    fn assert_no_member_key_path(
        protocol: &Protocol,
        committee: &Committee,
        spender: &str,
        input_index: usize,
    ) {
        let output = protocol.inputs(spender).unwrap()[input_index]
            .output_type()
            .unwrap()
            .clone();
        let script_pubkey = output.get_script_pubkey().clone();
        let spend_info = output.get_taproot_spend_info().unwrap().unwrap();
        let secp = Secp256k1::new();
        for (index, member) in committee.members.iter().enumerate() {
            let member_output = ScriptBuf::new_p2tr(
                &secp,
                XOnlyPublicKey::from(member.dispute_key),
                spend_info.merkle_root(),
            );
            assert_ne!(script_pubkey, member_output, "{spender}: member {index}");
        }

        for name in protocol.transaction_names() {
            for input in protocol.inputs(&name).unwrap() {
                let spends_output = input
                    .output_type()
                    .map(|output| output.get_script_pubkey() == &script_pubkey)
                    .unwrap_or(false);
                if spends_output {
                    assert!(
                        matches!(
                            input.spend_mode(),
                            SpendMode::Script { .. }
                                | SpendMode::Scripts { .. }
                                | SpendMode::ScriptsOnly
                        ),
                        "{name}: {}",
                        input.spend_mode()
                    );
                }
            }
        }
    }

    #[test]
    fn wt_init_challenge_spends_an_output_that_no_member_key_controls() {
        let (_env, _dir, protocol, committee) = wt_start_enabler_fixture();

        for op_index in 0..2 {
            let name = double_indexed_name(WT_INIT_CHALLENGE_TX, 2, op_index);
            let input = &protocol.inputs(&name).unwrap()[WT_INIT_CHALLENGE_COSIGN_INDEX];
            assert!(
                input.spend_mode().is_scripts_only(),
                "{name}: {}",
                input.spend_mode()
            );

            let OutputType::Taproot {
                internal_key,
                leaves,
                ..
            } = input.output_type().unwrap()
            else {
                panic!("{name}: not a taproot output");
            };
            assert_eq!(*internal_key, committee.dispute_aggregated_key);
            assert_eq!(leaves.len(), committee.packet_size as usize);

            assert_no_member_key_path(&protocol, &committee, &name, WT_INIT_CHALLENGE_COSIGN_INDEX);
        }
    }

    // Operator 0 handling watchtower 2's dispute core from wt_start_enabler_fixture. The graph is
    // stored unsigned and CLAIM_INIT_TX is recorded as mined, so handling WT_INIT_CHALLENGE_TX only
    // decodes the challenge and then builds OP_COSIGN_TX.
    struct OperatorChallengeFixture {
        env: TestProgramContextEnv,
        _dir: TestStorageDir,
        protocol: Protocol,
        operator: DisputeCoreProtocol,
    }

    fn operator_challenge_fixture() -> OperatorChallengeFixture {
        let (env, dir, protocol, committee) = wt_start_enabler_fixture();
        let id = Uuid::new_v4();
        let data = DisputeCoreData {
            committee_id: Uuid::new_v4(),
            member_index: 2,
            funding_utxo: ("00".repeat(32).parse().unwrap(), 0, None, None),
        };
        let globals = &env.context.globals;
        globals
            .set_var(
                &id,
                &DisputeCoreData::name(),
                VariableTypes::String(serde_json::to_string(&data).unwrap()),
            )
            .unwrap();
        globals
            .set_var(
                &data.committee_id,
                &Committee::name(),
                VariableTypes::String(serde_json::to_string(&committee).unwrap()),
            )
            .unwrap();
        globals
            .set_var(
                &id,
                &DisputeCoreProtocol::claim_init_mined_key(0),
                VariableTypes::Bool(true),
            )
            .unwrap();

        let operator = DisputeCoreProtocol::new(ProtocolContext::new(
            id,
            PROGRAM_TYPE_DISPUTE_CORE,
            0,
            dir.storage(),
        ));
        operator.save_protocol(protocol.clone()).unwrap();

        OperatorChallengeFixture {
            env,
            _dir: dir,
            protocol,
            operator,
        }
    }

    impl OperatorChallengeFixture {
        // WT_INIT_CHALLENGE_TX_2_<op_index> confirmed with `witness` on its only input
        fn challenge(&self, op_index: usize, witness: Witness) -> TransactionStatus {
            let name = double_indexed_name(WT_INIT_CHALLENGE_TX, 2, op_index);
            let mut tx = self.protocol.transaction_by_name(&name).unwrap().clone();
            tx.input[WT_INIT_CHALLENGE_COSIGN_INDEX].witness = witness;
            TransactionStatus::new(tx, 100, "00".repeat(32).parse().unwrap(), 1)
        }

        // Script path witness for slot leaf `slot` of WT_INIT_CHALLENGE_TX_2_<op_index>, laid out like
        // wt_init_challenge_tx: one Winternitz signature per leaf key, the watchtower signature, the
        // slot and then the leaf script and control block. Returns the signed messages by key name.
        fn slot_leaf_witness(
            &self,
            op_index: usize,
            slot: u32,
        ) -> (Witness, Vec<(String, Vec<u8>)>) {
            let name = double_indexed_name(WT_INIT_CHALLENGE_TX, 2, op_index);
            let leaf = self.protocol.get_script_to_spend(&name, 0, slot).unwrap();
            let mut args = InputArgs::new_taproot_script_args(slot as usize);
            let mut messages = vec![];
            for (index, key) in leaf.get_keys().iter().rev().enumerate() {
                let size = message_bytes_length(key.key_type().winternitz_message_size().unwrap());
                let message = vec![index as u8 + 1; size];
                args.push_winternitz_signature(
                    self.env
                        .context
                        .key_manager
                        .sign_winternitz_message_by_index(
                            &message,
                            WinternitzType::HASH160,
                            key.derivation_index(),
                        )
                        .unwrap(),
                );
                messages.push((key.name().to_string(), message));
            }

            let control_block = self.protocol.inputs(&name).unwrap()[0]
                .output_type()
                .unwrap()
                .get_taproot_spend_info()
                .unwrap()
                .unwrap()
                .control_block(&(leaf.get_script().clone(), LeafVersion::TapScript))
                .unwrap();
            let mut items: Vec<Vec<u8>> = args.iter().cloned().collect();
            items.push(vec![1u8; 64]);
            items.push(scriptint_vec(slot as i64));
            items.push(leaf.get_script().to_bytes());
            items.push(control_block.serialize());
            (Witness::from_slice(&items), messages)
        }
    }

    #[test]
    fn wt_init_challenge_without_decodable_cosign_data_is_not_answered() {
        let fixture = operator_challenge_fixture();
        let context = &fixture.env.context;
        let name = double_indexed_name(WT_INIT_CHALLENGE_TX, 2, 0);

        let (valid, _) = fixture.slot_leaf_witness(0, 0);
        let items: Vec<Vec<u8>> = valid.iter().map(|item| item.to_vec()).collect();
        let (other_operator_leaf, _) = fixture.slot_leaf_witness(1, 0);
        let cases = [
            ("key path", Witness::from_slice(&[vec![1u8; 64]])),
            ("empty", Witness::new()),
            (
                "garbage",
                Witness::from_slice(&[vec![1u8], vec![2u8], vec![3u8]]),
            ),
            (
                "slot leaf with too few signature elements",
                Witness::from_slice(&items[items.len() - 4..]),
            ),
            ("another operator's slot leaf", other_operator_leaf),
        ];

        for (index, (label, witness)) in cases.into_iter().enumerate() {
            fixture
                .operator
                .handle_wt_init_challenge(context, &name, &fixture.challenge(0, witness))
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));

            assert!(
                context.bitcoin_coordinator.dispatched().is_empty(),
                "{label}: nothing is dispatched"
            );
            assert!(
                context
                    .globals
                    .get_var(&fixture.operator.ctx.id, INIT_CHALLENGE_SLOT)
                    .unwrap()
                    .is_none(),
                "{label}: no challenged slot is recorded"
            );
            assert!(
                context
                    .witness
                    .get_witness(
                        &fixture.operator.ctx.id,
                        &indexed_name(WT_COSIGN_SLOT_KEY, 0)
                    )
                    .unwrap()
                    .is_none(),
                "{label}: no watchtower cosign data is stored"
            );

            let challenge_txid = fixture
                .protocol
                .transaction_by_name(&name)
                .unwrap()
                .compute_txid();
            // L2 messages accumulate across cases: one report per case so far
            let messages = fixture.env.l2_messages().unwrap();
            assert_eq!(messages.len(), index + 1, "{label}: {messages:?}");
            assert!(
                matches!(
                    messages.last(),
                    Some(OutgoingBitVMXApiMessages::Error(ErrorReport {
                        scope: ErrorScope::Program(program_id),
                        kind: ErrorReportKind::UndecodableWitness { txid },
                        detail: Some(_),
                    })) if *program_id == fixture.operator.ctx.id && *txid == challenge_txid
                ),
                "{label}: L2 gets an UndecodableWitness report: {messages:?}"
            );
        }
    }

    #[test]
    fn wt_init_challenge_slot_leaf_witness_is_decoded_and_answered() {
        // Bitcoin removes an annex before running the leaf script, so the operator ignores it too
        for (label, with_annex) in [("slot leaf", false), ("slot leaf with an annex", true)] {
            let fixture = operator_challenge_fixture();
            let context = &fixture.env.context;
            let name = double_indexed_name(WT_INIT_CHALLENGE_TX, 2, 0);
            let (witness, messages) = fixture.slot_leaf_witness(0, 0);
            let witness = if with_annex {
                let mut items = witness.to_vec();
                items.push(vec![0x50, 1]);
                Witness::from_slice(&items)
            } else {
                witness
            };

            // The operator goes on to build OP_COSIGN_TX, which in this unsigned graph stops at the
            // missing committee signature of the cosign leaf
            let err = fixture
                .operator
                .handle_wt_init_challenge(context, &name, &fixture.challenge(0, witness))
                .unwrap_err();
            assert!(
                matches!(
                    &err,
                    BitVMXError::ProtocolBuilderError(
                        protocol_builder::errors::ProtocolBuilderError::GraphBuildingError(
                            protocol_builder::errors::GraphError::MissingSignature
                        )
                    )
                ),
                "{label}: {err:?}"
            );

            assert_eq!(
                fixture
                    .operator
                    .get_number(context, &fixture.operator.ctx.id, INIT_CHALLENGE_SLOT)
                    .unwrap(),
                0,
                "{label}"
            );
            assert!(
                fixture.env.l2_messages().unwrap().is_empty(),
                "{label}: nothing is reported to L2"
            );
            for (key_name, message) in messages {
                let stored = context
                    .witness
                    .get_witness_or_err(&fixture.operator.ctx.id, &key_name)
                    .unwrap();
                assert_eq!(
                    stored.winternitz().unwrap().message_bytes(),
                    message,
                    "{label}: {key_name}"
                );
            }
        }
    }

    #[test]
    fn wt_no_challenge_returns_change_and_ends_with_operator_speedup() {
        let (_env, _dir, protocol, committee) = wt_start_enabler_fixture();
        let challenge_cost = dispute::DEFAULT_PROTOCOL_COST;

        for op_index in 0..2 {
            let name = double_indexed_name(WT_NO_CHALLENGE_TX, 2, op_index);
            let tx = protocol.transaction_by_name(&name).unwrap();
            let inputs = protocol.inputs(&name).unwrap();

            // Outputs: change to the watchtower dispute key, then the operator speedup last.
            assert_eq!(tx.output.len(), 2, "{name}");
            let change = &tx.output[0];
            let wt_dispute_key = committee.members[2].dispute_key;
            assert!(change.script_pubkey.is_p2wpkh());
            assert_eq!(
                change.script_pubkey,
                ScriptBuf::new_p2wpkh(&wt_dispute_key.wpubkey_hash().unwrap()),
                "{name}"
            );
            assert_eq!(
                change.value.to_sat(),
                wt_no_challenge_change_value(challenge_cost).unwrap()
            );
            assert!(change.value.to_sat() >= dust_value());
            let speedup = tx.output.last().unwrap();
            let op_dispute_key = committee.members[op_index].dispute_key;
            assert_eq!(
                speedup.script_pubkey,
                ScriptBuf::new_p2wpkh(&op_dispute_key.wpubkey_hash().unwrap()),
                "{name}"
            );
            assert_eq!(speedup.value.to_sat(), SPEEDUP_VALUE);
            assert!(tx.output.iter().all(|output| output.value > Amount::ZERO));

            // The input values are the fixed ones the change was computed from.
            let input_values: Vec<u64> = inputs
                .iter()
                .map(|input| {
                    input
                        .output_type()
                        .unwrap()
                        .get_value_or_err()
                        .unwrap()
                        .to_sat()
                })
                .collect();
            assert_eq!(input_values[0], challenge_cost, "{name}");
            assert_eq!(input_values[1], CLAIM_GATE_FEE + dust_value(), "{name}");
            let output_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(
                input_values.iter().sum::<u64>() - output_sum,
                wt_no_challenge_fee(),
                "{name}"
            );

            // The fee follows the built transaction's input and output counts, and stays well
            // above the builder's relay floor for this shape.
            assert_eq!(
                wt_no_challenge_fee(),
                4 * estimate_fee(tx.input.len(), tx.output.len(), 1),
                "{name}"
            );
            assert_eq!(wt_no_challenge_fee(), 1072, "{name}");
            let minimum_fee =
                protocol_builder::graph::estimate::estimate_min_relay_fee(tx, &name, &inputs, 1, 5)
                    .unwrap();
            assert!(wt_no_challenge_fee() >= 3 * minimum_fee, "{name}");

            // The spend paths and the timelock are unchanged.
            assert!(matches!(inputs[0].spend_mode(), SpendMode::ScriptsOnly));
            assert!(matches!(
                inputs[1].spend_mode(),
                SpendMode::Script { leaf } if *leaf == CLAIM_GATE_INIT_STOPPER_COMMITTEE_LEAF
            ));
            assert_eq!(
                tx.input[0].sequence,
                Sequence::from_height(committee.settings.wt_no_challenge_timelock)
            );
            assert_eq!(tx.input.len(), 2);

            // The dispatcher takes the speedup key from the operator named in the transaction.
            assert_eq!(
                named_operator_dispute_key(&committee, &name).unwrap(),
                op_dispute_key
            );
        }
        assert!(named_operator_dispute_key(
            &committee,
            &double_indexed_name(WT_NO_CHALLENGE_TX, 2, 3)
        )
        .is_err());
    }

    #[test]
    fn wt_no_challenge_change_value_is_checked() {
        let cost = dispute::DEFAULT_PROTOCOL_COST;
        assert_eq!(
            wt_no_challenge_change_value(cost).unwrap(),
            cost + CLAIM_GATE_FEE + dust_value() - SPEEDUP_VALUE - wt_no_challenge_fee()
        );

        // The smallest cost that still leaves a change output at the dust value.
        let exact =
            dust_value() + SPEEDUP_VALUE + wt_no_challenge_fee() - CLAIM_GATE_FEE - dust_value();
        assert_eq!(wt_no_challenge_change_value(exact).unwrap(), dust_value());
        assert!(wt_no_challenge_change_value(exact - 1).is_err());
        assert!(wt_no_challenge_change_value(0).is_err());
        assert!(wt_no_challenge_change_value(u64::MAX).is_err());
    }

    #[test]
    fn last_output_speedup_is_the_last_output_for_the_operator_key() {
        let op_key = test_key(5);
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(SPEEDUP_VALUE),
                    script_pubkey: ScriptBuf::new_p2wpkh(&op_key.wpubkey_hash().unwrap()),
                },
            ],
        };
        let utxo = last_output_speedup(&tx, &op_key);
        assert_eq!(utxo.txid, tx.compute_txid());
        assert_eq!(utxo.vout, 1);
        assert_eq!(utxo.amount, SPEEDUP_VALUE);
        assert_eq!(utxo.pub_key, op_key);
    }

    #[test]
    fn op_cosign_keeps_its_outputs_and_ends_with_the_operator_speedup() {
        let mut parts = wt_start_enabler_parts();
        let protocol = &mut parts.protocol;
        protocol.compute_minimum_output_values().unwrap();
        let committee = &parts.committee;

        for op_index in 0..2 {
            let name = double_indexed_name(OP_COSIGN_TX, 2, op_index);
            let tx = protocol.transaction_by_name(&name).unwrap();
            let inputs = protocol.inputs(&name).unwrap();
            let no_challenge = double_indexed_name(WT_NO_CHALLENGE_TX, 2, op_index);
            let no_challenge_input = &protocol.inputs(&no_challenge).unwrap()[0];

            // The output spent by WT_NO_CHALLENGE_TX stays at vout 0, then the marker, then the
            // operator speedup.
            assert_eq!(tx.output.len(), 3, "{name}");
            assert_eq!(
                tx.output[0].script_pubkey,
                *no_challenge_input
                    .output_type()
                    .unwrap()
                    .get_script_pubkey(),
                "{name}"
            );
            assert!(tx.output[0].script_pubkey.is_p2tr());
            assert_eq!(
                tx.output[0].value,
                no_challenge_input
                    .output_type()
                    .unwrap()
                    .get_value_or_err()
                    .unwrap(),
                "{name}"
            );
            assert_eq!(tx.output[1].value, Amount::ZERO);
            assert_eq!(
                tx.output[1].script_pubkey.as_bytes(),
                &[0x6a, 4, b'O', b'S', 2, op_index as u8]
            );
            let speedup = &tx.output[2];
            assert_eq!(
                speedup.script_pubkey,
                ScriptBuf::new_p2wpkh(
                    &committee.members[op_index]
                        .dispute_key
                        .wpubkey_hash()
                        .unwrap()
                ),
                "{name}"
            );
            assert_eq!(speedup.value.to_sat(), SPEEDUP_VALUE);

            // The fee stays at what the builder sizes for the transaction: no margin on top.
            assert_eq!(tx.input.len(), 1);
            let input_value = inputs[0]
                .output_type()
                .unwrap()
                .get_value_or_err()
                .unwrap()
                .to_sat();
            let output_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
            let minimum_fee = protocol_builder::graph::estimate::estimate_min_relay_fee(
                tx, &name, &inputs, 1, 10,
            )
            .unwrap();
            assert_eq!(input_value - output_sum, minimum_fee, "{name}");
            assert_eq!(
                input_value,
                protocol
                    .transaction_by_name(&double_indexed_name(WT_INIT_CHALLENGE_TX, 2, op_index))
                    .unwrap()
                    .output[0]
                    .value
                    .to_sat(),
                "{name}"
            );

            // The cosign leaf is still the spend path, and OP_NO_COSIGN_TX still spends the
            // timelock leaf of the same output.
            assert!(matches!(
                inputs[0].spend_mode(),
                SpendMode::Script { leaf } if *leaf == WT_INIT_CHALLENGE_TX_COSIGN_LEAF
            ));
            let no_cosign = double_indexed_name(OP_NO_COSIGN_TX, 2, op_index);
            let no_cosign_inputs = protocol.inputs(&no_cosign).unwrap();
            assert!(matches!(
                no_cosign_inputs[0].spend_mode(),
                SpendMode::Script { leaf } if *leaf == WT_INIT_CHALLENGE_TX_TIMELOCK_LEAF
            ));
            assert_eq!(
                protocol.transaction_by_name(&no_cosign).unwrap().input[0].sequence,
                Sequence::from_height(committee.settings.op_no_cosign_timelock)
            );
        }
    }

    #[test]
    fn last_output_speedup_covers_op_cosign() {
        let parts = wt_start_enabler_parts();
        for op_index in 0..2 {
            let name = double_indexed_name(OP_COSIGN_TX, 2, op_index);
            let tx = parts.protocol.transaction_by_name(&name).unwrap();
            let key = named_operator_dispute_key(&parts.committee, &name).unwrap();
            assert_eq!(key, parts.committee.members[op_index].dispute_key);
            let utxo = last_output_speedup(tx, &key);
            assert_eq!(utxo.txid, tx.compute_txid());
            assert_eq!(utxo.vout, 2);
            assert_eq!(utxo.amount, SPEEDUP_VALUE);
            assert_eq!(utxo.pub_key, key);
        }
    }

    /// Dispatches OP_COSIGN_TX through the operator's dispatch path, with the signatures it
    /// consumes staged by hand, and checks what the coordinator receives.
    #[test]
    fn op_cosign_dispatch_registers_the_speedup_output() {
        use bitcoin::secp256k1::{Keypair, Message};
        use bitcoin::sighash::TapSighashType;
        use protocol_builder::types::input::Signature;

        for op_index in 0..2usize {
            let mut parts = wt_start_enabler_parts();
            let context = &parts.env.context;
            let committee = parts.committee.clone();
            let name = double_indexed_name(OP_COSIGN_TX, 2, op_index);
            let id = parts.id;

            // Operator's own dispute key, and the committee key the leaf checks first.
            let secp = Secp256k1::new();
            context
                .key_manager
                .import_secret_key(
                    &format!("{:02x}", op_index as u8 + 4).repeat(32),
                    bitcoin::Network::Regtest,
                )
                .unwrap();
            let aggregated =
                Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[8; 32]).unwrap());

            parts.protocol.compute_minimum_output_values().unwrap();
            parts
                .protocol
                .build(&context.key_manager, PROGRAM_TYPE_DISPUTE_CORE)
                .unwrap();
            let sighash = parts
                .protocol
                .get_hashed_message(&name, 0, WT_INIT_CHALLENGE_TX_COSIGN_LEAF as u32)
                .unwrap()
                .unwrap();
            parts
                .protocol
                .update_input_signatures(
                    &name,
                    0,
                    vec![Some(Signature::Taproot(bitcoin::taproot::Signature {
                        signature: secp.sign_schnorr_no_aux_rand(
                            &Message::from_digest(*sighash.as_ref()),
                            &aggregated,
                        ),
                        sighash_type: TapSighashType::All,
                    }))],
                )
                .unwrap();
            parts.protocol.save(parts.dir.storage()).unwrap();

            // Data the operator's handler reads for this watchtower's dispute core.
            let globals = &context.globals;
            globals
                .set_var(
                    &id,
                    &DisputeCoreData::name(),
                    VariableTypes::String(serde_json::to_string(&parts.data).unwrap()),
                )
                .unwrap();
            globals
                .set_var(
                    &parts.data.committee_id,
                    &Committee::name(),
                    VariableTypes::String(serde_json::to_string(&committee).unwrap()),
                )
                .unwrap();
            globals
                .set_var(&id, INIT_CHALLENGE_SLOT, VariableTypes::Number(0))
                .unwrap();
            let wt_sign = |key_name: &str, message: &[u8]| {
                let key = parts.keys[2].get_winternitz(key_name).unwrap();
                context
                    .key_manager
                    .sign_winternitz_message_by_index(
                        message,
                        WinternitzType::HASH160,
                        key.derivation_index().unwrap(),
                    )
                    .unwrap()
            };
            context
                .witness
                .set_witness(
                    &id,
                    &indexed_name(WT_COSIGN_SLOT_KEY, op_index),
                    WitnessTypes::Winternitz(wt_sign(
                        &indexed_name(WT_COSIGN_SLOT_KEY, op_index),
                        &[1, 2, 3, 4],
                    )),
                )
                .unwrap();
            for word in 0..PEGOUT_ID_KEY_WORDS {
                let key_name = double_indexed_name(WT_COSIGN_PEGOUT_ID_KEY, op_index, word);
                context
                    .witness
                    .set_witness(
                        &id,
                        &key_name,
                        WitnessTypes::Winternitz(wt_sign(&key_name, &[5, 6, 7, word as u8])),
                    )
                    .unwrap();
            }

            let operator = DisputeCoreProtocol::new(ProtocolContext::new(
                id,
                PROGRAM_TYPE_DISPUTE_CORE,
                op_index,
                parts.dir.storage(),
            ));
            operator
                .dispatch(
                    context,
                    DisputeCoreTxType::OperatorCosign {
                        wt_index: 2,
                        op_index,
                    },
                )
                .unwrap();

            let dispatched = context.bitcoin_coordinator.dispatched();
            assert_eq!(dispatched.len(), 1, "{name}");
            let tx = &dispatched[0].tx;
            assert_eq!(
                tx.compute_txid(),
                parts
                    .protocol
                    .transaction_by_name(&name)
                    .unwrap()
                    .compute_txid()
            );
            let speedup = dispatched[0]
                .speedup_data
                .as_ref()
                .expect("OP_COSIGN_TX is registered with speedup data")
                .utxo
                .as_ref()
                .unwrap();
            assert_eq!(speedup.txid, tx.compute_txid());
            assert_eq!(speedup.vout, (tx.output.len() - 1) as u32);
            assert_eq!(speedup.vout, 2);
            assert_eq!(speedup.amount, SPEEDUP_VALUE);
            assert_eq!(speedup.pub_key, committee.members[op_index].dispute_key);
            assert_eq!(
                tx.output[2].script_pubkey,
                ScriptBuf::new_p2wpkh(&speedup.pub_key.wpubkey_hash().unwrap())
            );
        }
    }

    #[test]
    fn wt_claim_gate_stop_speedup_belongs_to_the_operator() {
        let op_index = 2;
        assert!(wt_claim_gate_stop_has_speedup(op_index, op_index));
        for member in (0..5).filter(|m| *m != op_index) {
            assert!(!wt_claim_gate_stop_has_speedup(member, op_index));
        }
    }

    /// The WT claim gate STOP pays its speedup output to the operator's speedup key, which is the
    /// only member the dispatch flag allows to use it.
    #[test]
    fn wt_claim_gate_stop_last_output_pays_the_operator_speedup_key() {
        let claim_init = "CLAIM_INIT";
        let mut protocol = Protocol::new("wt_gate_stop_output");
        protocol.add_transaction(claim_init).unwrap();

        let wt_speedup = test_key(1);
        let op_speedup = test_key(2);
        let aggregated = test_key(3);
        let key_pair = test_key(4);

        ClaimGate::new(
            &mut protocol,
            claim_init,
            "WT_CLAIM",
            (&wt_speedup, SignMode::Single),
            &aggregated,
            CLAIM_GATE_FEE,
            dust_value(),
            vec![&op_speedup],
            Some(vec![&key_pair]),
            10,
            1,
            vec![],
            true,
            None,
        )
        .unwrap();

        let stop = protocol
            .transaction_by_name(&ClaimGate::tx_stop("WT_CLAIM", 0))
            .unwrap();
        let last = stop.output.last().unwrap();
        assert_eq!(
            last.script_pubkey,
            ScriptBuf::new_p2wpkh(&op_speedup.wpubkey_hash().unwrap())
        );
        assert_eq!(last.value.to_sat(), SPEEDUP_VALUE);
    }

    /// Guards the hard coded CLAIM_INIT_TX output layout against the order in which
    /// ClaimGate::new appends outputs to its `from` transaction. create_claim_init builds this
    /// exact sequence, and save_wt_utxos then reads the stoppers back by index.
    #[test]
    fn claim_init_output_layout() {
        let claim_init = "CLAIM_INIT";
        let mut protocol = Protocol::new("claim_init_layout");
        protocol.add_transaction(claim_init).unwrap();

        let wt_speedup = test_key(1);
        let op_speedup = test_key(2);
        let aggregated = test_key(3);
        let key_pair = test_key(4);

        let wt_claim_gate = ClaimGate::new(
            &mut protocol,
            claim_init,
            "WT_CLAIM",
            (&wt_speedup, SignMode::Single),
            &aggregated,
            CLAIM_GATE_FEE,
            dust_value(),
            vec![&op_speedup],
            Some(vec![&key_pair]),
            10,
            1,
            vec![],
            true,
            None,
        )
        .unwrap();

        let op_claim_gate = ClaimGate::new(
            &mut protocol,
            claim_init,
            "OP_CLAIM",
            (&op_speedup, SignMode::Single),
            &aggregated,
            CLAIM_GATE_FEE,
            dust_value(),
            vec![&wt_speedup],
            Some(vec![&key_pair]),
            10,
            1,
            vec![],
            false,
            wt_claim_gate.exclusive_success_vout,
        )
        .unwrap();

        let wt_speedup_output = OutputType::segwit_key(SPEEDUP_VALUE, &wt_speedup).unwrap();
        protocol
            .add_transaction_output(claim_init, &wt_speedup_output)
            .unwrap();
        protocol
            .add_transaction_output(
                claim_init,
                &OutputType::segwit_key(SPEEDUP_VALUE, &op_speedup).unwrap(),
            )
            .unwrap();

        assert_eq!(
            wt_claim_gate.vout as u32 + 1,
            CLAIM_INIT_WT_STOPPER_VOUT,
            "WT stopper vout"
        );
        assert_eq!(
            op_claim_gate.vout as u32 + 1,
            CLAIM_INIT_OP_STOPPER_VOUT,
            "OP stopper vout"
        );

        let outputs = &protocol.transaction_by_name(claim_init).unwrap().output;
        assert_eq!(outputs.len(), 7, "CLAIM_INIT_TX output count");
        assert_eq!(
            outputs[outputs.len() - CLAIM_INIT_WT_SPEEDUP_OUTPUT_OFFSET_FROM_END as usize]
                .script_pubkey,
            *wt_speedup_output.get_script_pubkey(),
            "WT speedup is not the last output, the OP speedup follows it"
        );
        assert_eq!(
            outputs[outputs.len() - CLAIM_INIT_OP_SPEEDUP_OUTPUT_OFFSET_FROM_END as usize]
                .script_pubkey,
            *OutputType::segwit_key(SPEEDUP_VALUE, &op_speedup)
                .unwrap()
                .get_script_pubkey(),
            "OP speedup follows the WT speedup"
        );
    }

    /// Two provers (members 0 and 1) and a dedicated watchtower (member 2).
    fn union_committee(packet_size: u32) -> Committee {
        Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: test_key(i + 1),
                    dispute_key: test_key(i + 4),
                })
                .collect(),
            take_aggregated_key: test_key(7),
            dispute_aggregated_key: test_key(8),
            packet_size,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        }
    }

    /// The context of committee member `my_idx`, with the committee and its dispute pair keys.
    fn committee_node(
        name: &str,
        committee_id: Uuid,
        committee: &Committee,
        my_idx: usize,
    ) -> TestProgramContextEnv {
        let env = TestProgramContextEnv::new(&format!("{name}-{my_idx}")).unwrap();
        env.context
            .globals
            .set_var(
                &committee_id,
                &Committee::name(),
                VariableTypes::String(serde_json::to_string(committee).unwrap()),
            )
            .unwrap();
        let is_prover = |index: usize| committee.members[index].role == ParticipantRole::Prover;
        for other in 0..committee.members.len() {
            if other != my_idx && (is_prover(my_idx) || is_prover(other)) {
                env.context
                    .globals
                    .set_var(
                        &committee_id,
                        &get_dispute_pair_key_name(my_idx, other),
                        VariableTypes::PubKey(test_key(20 + other as u8)),
                    )
                    .unwrap();
            }
        }
        env
    }

    /// Member `my_idx`'s handler for the dispute core of `committee_id` owned by `owner`.
    fn dispute_core(
        env: &TestProgramContextEnv,
        dir: &TestStorageDir,
        committee_id: Uuid,
        owner: usize,
        my_idx: usize,
    ) -> DisputeCoreProtocol {
        let id = Uuid::new_v4();
        let data = DisputeCoreData {
            committee_id,
            member_index: owner,
            funding_utxo: ("00".repeat(32).parse().unwrap(), 0, None, None),
        };
        env.context
            .globals
            .set_var(
                &id,
                &DisputeCoreData::name(),
                VariableTypes::String(serde_json::to_string(&data).unwrap()),
            )
            .unwrap();
        DisputeCoreProtocol::new(ProtocolContext::new(
            id,
            PROGRAM_TYPE_DISPUTE_CORE,
            my_idx,
            dir.storage(),
        ))
    }

    /// Three members of one committee, each with its own context and key manager.
    struct CommitteeNodes {
        committee_id: Uuid,
        nodes: Vec<TestProgramContextEnv>,
        dir: TestStorageDir,
    }

    impl CommitteeNodes {
        fn new(name: &str, committee: &Committee) -> Self {
            let committee_id = Uuid::new_v4();
            let nodes = (0..committee.members.len())
                .map(|my_idx| committee_node(name, committee_id, committee, my_idx))
                .collect();
            let dir = TestStorageDir::new(&format!("{name}-protocol"));
            Self {
                committee_id,
                nodes,
                dir,
            }
        }

        /// The keys every member declares, with `generate_keys`, in the core owned by `owner`.
        fn declarations(&mut self, owner: usize) -> Vec<ParticipantKeys> {
            let (committee_id, dir) = (self.committee_id, &self.dir);
            self.nodes
                .iter_mut()
                .enumerate()
                .map(|(my_idx, env)| {
                    let handler = dispute_core(env, dir, committee_id, owner, my_idx);
                    ParticipantKeys::from(handler.generate_keys(&mut env.context).unwrap())
                })
                .collect()
        }

        /// Validates `keys` for the core owned by `owner` as `my_idx` does in `build`.
        fn validate(
            &self,
            my_idx: usize,
            owner: usize,
            keys: &Vec<ParticipantKeys>,
        ) -> Result<(), BitVMXError> {
            let env = &self.nodes[my_idx];
            dispute_core(env, &self.dir, self.committee_id, owner, my_idx).validate_keys(
                keys,
                &env.context,
                self.committee_id,
            )
        }

        fn new_wots(&self, my_idx: usize, message_size: usize) -> WinternitzPublicKey {
            self.nodes[my_idx]
                .context
                .key_manager
                .next_winternitz(message_size, WinternitzType::HASH160)
                .unwrap()
        }
    }

    fn set_wots(keys: &mut [ParticipantKeys], member: usize, name: &str, key: WinternitzPublicKey) {
        assert!(keys[member]
            .mapping
            .insert(name.to_string(), PublicKeyType::Winternitz(key))
            .is_some());
    }

    /// Edits a key through its serialized form.
    fn edited_key(
        key: &WinternitzPublicKey,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> WinternitzPublicKey {
        let mut value = serde_json::to_value(key).unwrap();
        edit(&mut value);
        serde_json::from_value(value).unwrap()
    }

    fn assert_rejected(result: Result<(), BitVMXError>, expected: &str) {
        assert!(
            matches!(&result, Err(BitVMXError::InvalidParameter(message)) if message.contains(expected)),
            "expected an error about {expected}, got {result:?}"
        );
    }

    /// A prover must declare the same pegout id keys in every dispute core.
    #[test]
    fn dispute_cores_reject_a_prover_declaring_another_pegout_id_key() {
        let committee = union_committee(2);
        let mut nodes = CommitteeNodes::new("dispute-pegout-id-keys", &committee);

        // Member 2 checks every core; the first saves the committee-wide keys
        for owner in [0, 1] {
            let honest = nodes.declarations(owner);
            nodes.validate(2, owner, &honest).unwrap();
        }

        // Prover 0 declares another pegout id key for slot 1 in the watchtower's core
        let mut keys = nodes.declarations(2);
        let other_key = nodes.new_wots(0, PEGOUT_ID_SIZE);
        set_wots(&mut keys, 0, &indexed_name(PEGOUT_ID_KEY, 1), other_key);
        assert_rejected(nodes.validate(2, 2, &keys), PEGOUT_ID_KEY);

        // Slot id keys stay checked the same way
        let mut keys = nodes.declarations(2);
        let other_key = nodes.new_wots(1, SLOT_ID_SIZE);
        set_wots(&mut keys, 1, &indexed_name(SLOT_ID_KEY, 0), other_key);
        assert_rejected(nodes.validate(2, 2, &keys), SLOT_ID_KEY);
    }

    /// Every node accepts the keys every member generates, in every core.
    #[test]
    fn dispute_cores_accept_the_keys_members_generate() {
        let mut all_provers = union_committee(2);
        for member in all_provers.members.iter_mut() {
            member.role = ParticipantRole::Prover;
        }
        for (name, committee, owners) in [
            (
                "dispute-honest-keys-all-provers",
                all_provers,
                vec![0, 1, 2],
            ),
            (
                "dispute-honest-keys-mixed",
                union_committee(3),
                vec![2, 0, 1],
            ),
        ] {
            let mut nodes = CommitteeNodes::new(name, &committee);
            for owner in owners {
                let honest = nodes.declarations(owner);
                for my_idx in 0..committee.members.len() {
                    nodes
                        .validate(my_idx, owner, &honest)
                        .unwrap_or_else(|error| {
                            panic!("{name}: owner {owner}, node {my_idx}: {error:?}")
                        });
                }
            }
        }
    }

    /// Winternitz keys of another size or shape are rejected, even in the first core a node checks.
    #[test]
    fn dispute_cores_reject_winternitz_keys_of_the_wrong_shape() {
        let committee = union_committee(1);
        let pegout_id_key = indexed_name(PEGOUT_ID_KEY, 0);
        let malformations: [fn(&CommitteeNodes, &WinternitzPublicKey) -> WinternitzPublicKey; 4] = [
            |_, key| {
                edited_key(key, |value| {
                    let hashes = value["hashes"].as_array_mut().unwrap();
                    hashes.push(hashes[0].clone());
                    value["extra_data"]["checksum_size"] = serde_json::json!(5);
                })
            },
            |_, key| {
                edited_key(key, |value| {
                    value["hashes"].as_array_mut().unwrap().truncate(10);
                })
            },
            |nodes, _| nodes.new_wots(0, PEGOUT_ID_SIZE - 1),
            |nodes, _| {
                nodes.nodes[0]
                    .context
                    .key_manager
                    .next_winternitz(PEGOUT_ID_SIZE, WinternitzType::SHA256)
                    .unwrap()
            },
        ];

        for (case, malformed) in malformations.iter().enumerate() {
            // A new committee each time: no core has saved the committee-wide keys yet
            let mut nodes = CommitteeNodes::new(&format!("dispute-key-shapes-{case}"), &committee);
            let mut keys = nodes.declarations(0);
            let declared = keys[0].get_winternitz(&pegout_id_key).unwrap().clone();
            set_wots(&mut keys, 0, &pegout_id_key, malformed(&nodes, &declared));
            assert_rejected(
                nodes.validate(2, 0, &keys),
                &format!("Winternitz key {pegout_id_key}"),
            );
        }

        // A missing key is rejected as well
        let mut nodes = CommitteeNodes::new("dispute-key-shapes-missing", &committee);
        let mut keys = nodes.declarations(1);
        keys[2].mapping.remove(&indexed_name(CHALLENGE_KEY, 0));
        assert!(nodes.validate(2, 1, &keys).is_err());
    }

    // PROTOCOL_FUNDING_TX outputs 0 and 1 spent by the start enablers, the initial deposit
    // and the self-disablers. The take aggregated key is a real two-signer MuSig2 aggregate
    // (two key managers), so the stored aggregated signatures are the ones that setup stores,
    // produced by the same signing code.
    struct OwnerSpendFixture {
        env: TestProgramContextEnv,
        _other_signer_env: TestProgramContextEnv,
        storage: std::rc::Rc<storage_backend::storage::Storage>,
        _dir: TestStorageDir,
        id: Uuid,
        committee_id: Uuid,
        protocol: Protocol,
        committee: Committee,
    }

    impl OwnerSpendFixture {
        fn handler(&self, my_idx: usize) -> DisputeCoreProtocol {
            DisputeCoreProtocol::new(ProtocolContext::new(
                self.id,
                self.protocol.name(),
                my_idx,
                self.storage.clone(),
            ))
        }

        // Transactions that spend PROTOCOL_FUNDING_TX through the owner leaf
        fn spenders(&self, owner_index: usize) -> Vec<&'static str> {
            let mut names = vec![WT_START_ENABLER_TX, WT_SELF_DISABLER_TX];
            if self.committee.members[owner_index].role == ParticipantRole::Prover {
                names.extend([OP_INITIAL_DEPOSIT_TX, OP_SELF_DISABLER_TX]);
            }
            names
        }
    }

    fn owner_spend_fixture(owner_index: usize) -> OwnerSpendFixture {
        owner_spend_fixture_funded(owner_index, 10_000_000)
    }

    fn owner_spend_fixture_funded(owner_index: usize, funding_amount: u64) -> OwnerSpendFixture {
        let env = TestProgramContextEnv::new("dispute-owner-spend").unwrap();
        let dir = TestStorageDir::new("dispute-owner-spend-protocol");
        let storage = dir.storage();
        let key = || {
            env.context
                .key_manager
                .next_keypair(BitcoinKeyType::P2tr)
                .unwrap()
        };
        // Distinct take and dispute aggregated keys, and distinct member keys
        let other_signer_env = TestProgramContextEnv::new("dispute-owner-spend-signer").unwrap();
        let committee_signer = key();
        let other_signer = other_signer_env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let take_aggregated_key = env
            .context
            .key_manager
            .new_musig2_session(vec![committee_signer, other_signer], committee_signer)
            .unwrap();
        assert_eq!(
            take_aggregated_key,
            other_signer_env
                .context
                .key_manager
                .new_musig2_session(vec![committee_signer, other_signer], other_signer)
                .unwrap()
        );
        let committee = Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: key(),
                    dispute_key: key(),
                })
                .collect(),
            take_aggregated_key,
            dispute_aggregated_key: key(),
            packet_size: 1,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let committee_id = Uuid::new_v4();
        let id = get_dispute_core_pid(committee_id, &committee.members[owner_index].take_key);
        let protocol_name = format!("{PROGRAM_TYPE_DISPUTE_CORE}_{id}");
        let speedup_key = key();
        let data = DisputeCoreData {
            committee_id,
            member_index: owner_index,
            funding_utxo: (
                "00".repeat(32).parse().unwrap(),
                0,
                Some(funding_amount),
                Some(OutputType::segwit_key(funding_amount, &key()).unwrap()),
            ),
        };
        let globals = &env.context.globals;
        globals
            .set_var(
                &id,
                &DisputeCoreData::name(),
                VariableTypes::String(serde_json::to_string(&data).unwrap()),
            )
            .unwrap();
        globals
            .set_var(
                &committee_id,
                &Committee::name(),
                VariableTypes::String(serde_json::to_string(&committee).unwrap()),
            )
            .unwrap();
        globals
            .set_var(&id, SPEEDUP_KEY, VariableTypes::PubKey(speedup_key))
            .unwrap();

        let mut fixture = OwnerSpendFixture {
            env,
            _other_signer_env: other_signer_env,
            storage,
            _dir: dir,
            id,
            committee_id,
            protocol: Protocol::new(&protocol_name),
            committee,
        };
        let handler = fixture.handler(owner_index);
        let member = fixture.committee.members[owner_index].clone();
        let take_aggregated_key = fixture.committee.take_aggregated_key;
        let mut protocol = Protocol::new(&protocol_name);
        let transaction_outputs = |protocol: &mut Protocol, name: &str| {
            protocol
                .add_transaction_output(
                    name,
                    &OutputType::segwit_key(20_000, &speedup_key).unwrap(),
                )
                .unwrap();
            protocol
                .add_transaction_output(
                    name,
                    &OutputType::segwit_key(SPEEDUP_VALUE, &speedup_key).unwrap(),
                )
                .unwrap();
        };

        handler
            .create_wt_start_enabler_output(&mut protocol, &data, &fixture.committee)
            .unwrap();
        transaction_outputs(&mut protocol, WT_START_ENABLER_TX);
        if member.role == ParticipantRole::Prover {
            handler
                .create_op_initial_deposit(&mut protocol, &fixture.committee, &data)
                .unwrap();
            transaction_outputs(&mut protocol, OP_INITIAL_DEPOSIT_TX);
        }
        protocol
            .add_transaction_output(
                PROTOCOL_FUNDING_TX,
                &OutputType::segwit_key(SPEEDUP_VALUE, &speedup_key).unwrap(),
            )
            .unwrap();
        protocol.compute_minimum_output_values().unwrap();
        handler
            .add_funding_change(&mut protocol, &member.dispute_key, &data)
            .unwrap();
        protocol
            .build(&fixture.env.context.key_manager, &protocol_name)
            .unwrap();

        // The committee's setup signing: nonces, partial signatures, aggregated signature
        let key_manager = &fixture.env.context.key_manager;
        let other_key_manager = &fixture._other_signer_env.context.key_manager;
        for name in fixture.spenders(owner_index) {
            let message_id = protocol_builder::types::output::MessageId::new_string_id(
                name,
                PROTOCOL_FUNDING_OWNER_INPUT as u32,
                PROTOCOL_FUNDING_OWNER_LEAF as u32,
            );
            let sighash = protocol
                .get_hashed_message(
                    name,
                    PROTOCOL_FUNDING_OWNER_INPUT as u32,
                    PROTOCOL_FUNDING_OWNER_LEAF as u32,
                )
                .unwrap()
                .unwrap();
            other_key_manager
                .generate_nonce(
                    &message_id,
                    sighash.as_ref().to_vec(),
                    &take_aggregated_key,
                    &protocol_name,
                    None,
                )
                .unwrap();
        }
        let my_nonces = key_manager
            .get_my_pub_nonces(&take_aggregated_key, &protocol_name)
            .unwrap();
        let other_nonces = other_key_manager
            .get_my_pub_nonces(&take_aggregated_key, &protocol_name)
            .unwrap();
        key_manager
            .aggregate_nonces(
                &take_aggregated_key,
                &protocol_name,
                HashMap::from([(other_signer, other_nonces)]),
            )
            .unwrap();
        other_key_manager
            .aggregate_nonces(
                &take_aggregated_key,
                &protocol_name,
                HashMap::from([(committee_signer, my_nonces)]),
            )
            .unwrap();
        let other_partials = other_key_manager
            .get_my_partial_signatures(&take_aggregated_key, &protocol_name)
            .unwrap();
        key_manager
            .save_partial_signatures_multi(
                &take_aggregated_key,
                &protocol_name,
                HashMap::from([(other_signer, other_partials)]),
            )
            .unwrap();
        protocol.sign(key_manager, &protocol_name).unwrap();
        for name in fixture.spenders(owner_index) {
            assert!(protocol
                .input_taproot_script_spend_signature(
                    name,
                    PROTOCOL_FUNDING_OWNER_INPUT,
                    PROTOCOL_FUNDING_OWNER_LEAF
                )
                .unwrap()
                .is_some());
        }
        handler.save_protocol(protocol.clone()).unwrap();
        fixture.protocol = protocol;
        fixture
    }

    #[test]
    fn first_advance_uses_the_dispute_core_member_index() {
        let mut fixture = owner_spend_fixture(1);
        let deposit = fixture
            .protocol
            .transaction_by_name(OP_INITIAL_DEPOSIT_TX)
            .unwrap()
            .compute_txid();
        super::super::kickoff::tests::check_advance_news(
            &mut fixture.env,
            fixture.storage.clone(),
            fixture.committee_id,
            fixture.committee.members[1].take_key,
            deposit,
        );
        let dispatched = fixture.env.context.bitcoin_coordinator.dispatched();
        assert!(execute_owner_input(&fixture, &dispatched[0].tx));
    }

    #[test]
    fn protocol_funding_outputs_are_bound_to_their_owner() {
        // Operator-owned core: both outputs. Watchtower-owned core: only the start enabler pair.
        for owner_index in [0, 2] {
            let fixture = owner_spend_fixture(owner_index);
            let committee = &fixture.committee;
            let owner_key = committee.members[owner_index].dispute_key;
            let secp = Secp256k1::new();
            let funding = fixture
                .protocol
                .transaction_by_name(PROTOCOL_FUNDING_TX)
                .unwrap();

            // Expected output scripts, built here from the independent definitions
            let expected_script_pubkey = |leaf_owner: &PublicKey| {
                let leaf = scripts::aggregated_and_member_script(
                    &committee.take_aggregated_key,
                    leaf_owner,
                )
                .unwrap();
                let spend_info = protocol_builder::scripts::build_taproot_spend_info(
                    &secp,
                    &XOnlyPublicKey::from(committee.take_aggregated_key),
                    &[leaf],
                )
                .unwrap();
                ScriptBuf::new_p2tr_tweaked(spend_info.output_key())
            };
            let old_key_path_only = |aggregated: &PublicKey| {
                let spend_info = protocol_builder::scripts::build_taproot_spend_info(
                    &secp,
                    &XOnlyPublicKey::from(*aggregated),
                    &[],
                )
                .unwrap();
                ScriptBuf::new_p2tr_tweaked(spend_info.output_key())
            };

            let spenders = fixture.spenders(owner_index);
            assert_eq!(spenders.len(), if owner_index == 0 { 4 } else { 2 });
            for (vout, names) in [(0usize, &spenders[0..2]), (1, &spenders[2..])] {
                if names.is_empty() {
                    assert_eq!(owner_index, 2);
                    assert!(fixture
                        .protocol
                        .transaction_by_name(OP_INITIAL_DEPOSIT_TX)
                        .is_err());
                    assert!(fixture
                        .protocol
                        .transaction_by_name(OP_SELF_DISABLER_TX)
                        .is_err());
                    continue;
                }
                let script_pubkey = funding.output[vout].script_pubkey.clone();
                assert_eq!(script_pubkey, expected_script_pubkey(&owner_key));
                // Not the old key-path-only outputs, not the dispute aggregated key, not
                // another member's leaf
                assert_ne!(
                    script_pubkey,
                    old_key_path_only(&committee.dispute_aggregated_key)
                );
                assert_ne!(
                    script_pubkey,
                    old_key_path_only(&committee.take_aggregated_key)
                );
                for (index, member) in committee.members.iter().enumerate() {
                    if index != owner_index {
                        assert_ne!(script_pubkey, expected_script_pubkey(&member.dispute_key));
                    }
                }

                for name in names {
                    let input = &fixture.protocol.inputs(name).unwrap()[0];
                    assert!(
                        matches!(input.spend_mode(), SpendMode::Script { leaf }
                            if *leaf == PROTOCOL_FUNDING_OWNER_LEAF),
                        "{name}: {}",
                        input.spend_mode()
                    );
                    let OutputType::Taproot {
                        internal_key,
                        leaves,
                        ..
                    } = input.output_type().unwrap()
                    else {
                        panic!("{name}: not a taproot output");
                    };
                    assert_eq!(*internal_key, committee.take_aggregated_key);
                    assert_eq!(leaves.len(), 1);
                    let x_only = |key: &PublicKey| XOnlyPublicKey::from(*key).serialize();
                    assert_eq!(
                        leaves[0].get_script().as_bytes(),
                        [
                            &[0x20][..],
                            &x_only(&committee.take_aggregated_key),
                            &[0xad, 0x20],
                            &x_only(&owner_key),
                            &[0xac],
                        ]
                        .concat()
                        .as_slice(),
                        "{name}"
                    );
                }
            }

            // Nothing in the graph spends these outputs through the key path
            for name in fixture.protocol.transaction_names() {
                for input in fixture.protocol.inputs(&name).unwrap() {
                    let spends_funding_output = input
                        .output_type()
                        .map(|output| {
                            funding
                                .output
                                .iter()
                                .take(2)
                                .any(|out| out.script_pubkey == *output.get_script_pubkey())
                        })
                        .unwrap_or(false);
                    if spends_funding_output && name != PROTOCOL_FUNDING_TX {
                        assert!(
                            input.spend_mode().is_script(),
                            "{name}: {}",
                            input.spend_mode()
                        );
                    }
                }
            }
        }
    }

    // Executes input 0 of the dispatched transaction against its real previous output
    fn execute_owner_input(fixture: &OwnerSpendFixture, tx: &Transaction) -> bool {
        use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
        use bitcoin_scriptexec::{Exec, ExecCtx, Options, TxTemplate};

        let funding = fixture
            .protocol
            .transaction_by_name(PROTOCOL_FUNDING_TX)
            .unwrap();
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output.txid, funding.compute_txid());
        let prevout = funding.output[tx.input[0].previous_output.vout as usize].clone();

        let items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|i| i.to_vec()).collect();
        assert_eq!(items.len(), 4, "[owner sig, aggregated sig, leaf, control]");
        let script = ScriptBuf::from_bytes(items[2].clone());
        let control_block = ControlBlock::decode(&items[3]).unwrap();
        // The leaf and control block commit to the real previous output
        let output_key =
            XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).unwrap();
        assert!(control_block.verify_taproot_commitment(&Secp256k1::new(), output_key, &script));

        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let mut exec = Exec::new(
            ExecCtx::Tapscript,
            Options::default(),
            TxTemplate {
                tx: tx.clone(),
                prevouts: vec![prevout],
                input_idx: 0,
                taproot_annex_scriptleaf: Some((leaf_hash, None)),
            },
            script,
            vec![items[0].clone(), items[1].clone()],
        )
        .unwrap();
        while exec.exec_next().is_ok() {}
        exec.result().unwrap().success
    }

    #[test]
    fn protocol_funding_speedup_utxo_matches_the_owner_role() {
        // Operator-owned core (initial deposit output, speedup at 2) and watchtower-owned core
        // (no initial deposit output, speedup at 1), with and without the change output.
        for (owner_index, expected_vout) in [
            (0, PROTOCOL_FUNDING_OP_SPEEDUP_VOUT),
            (2, PROTOCOL_FUNDING_WT_SPEEDUP_VOUT),
        ] {
            let with_change = owner_spend_fixture(owner_index);
            let funding = with_change
                .protocol
                .transaction_by_name(PROTOCOL_FUNDING_TX)
                .unwrap();
            assert_eq!(funding.output.len(), expected_vout + 2, "{owner_index}");

            // Funding that leaves exactly dust_value() of change, so no change output is added
            let outputs_value: u64 = funding.output[..=expected_vout]
                .iter()
                .map(|output| output.value.to_sat())
                .sum();
            let funding_amount =
                outputs_value + estimate_fee(1, expected_vout + 2, 1) + dust_value();
            let without_change = owner_spend_fixture_funded(owner_index, funding_amount);

            for (fixture, outputs) in [
                (&with_change, expected_vout + 2),
                (&without_change, expected_vout + 1),
            ] {
                let (tx, speedup) = fixture
                    .handler(owner_index)
                    .get_transaction_by_name(PROTOCOL_FUNDING_TX, &fixture.env.context)
                    .unwrap();
                assert_eq!(tx.output.len(), outputs, "{owner_index}");

                let utxo = speedup.unwrap().utxo.unwrap();
                assert_eq!(utxo.txid, tx.compute_txid());
                assert_eq!(utxo.vout as usize, expected_vout, "{owner_index}");
                assert_eq!(utxo.amount, SPEEDUP_VALUE);
                let speedup_output = &tx.output[expected_vout];
                assert_eq!(speedup_output.value.to_sat(), SPEEDUP_VALUE);
                assert_eq!(
                    &speedup_output.script_pubkey,
                    OutputType::segwit_key(SPEEDUP_VALUE, &utxo.pub_key)
                        .unwrap()
                        .get_script_pubkey(),
                    "{owner_index}"
                );
            }
        }
    }

    #[test]
    fn only_the_owner_can_dispatch_the_protocol_funding_spends() {
        let fixture = owner_spend_fixture(0);
        let owner = fixture.handler(0);
        let other_member = fixture.handler(1);
        let watchtower = fixture.handler(2);
        let context = &fixture.env.context;
        let funding = fixture
            .protocol
            .transaction_by_name(PROTOCOL_FUNDING_TX)
            .unwrap();

        for name in fixture.spenders(0) {
            // Owner: the returned transaction is valid against its real previous output
            let (tx, _) = owner.get_transaction_by_name(name, context).unwrap();
            assert!(execute_owner_input(&fixture, &tx), "{name}");

            // Another member's dispute key signature instead of the owner's is rejected
            let sighash = fixture
                .protocol
                .clone()
                .get_hashed_message(name, 0, PROTOCOL_FUNDING_OWNER_LEAF as u32)
                .unwrap()
                .unwrap();
            for member in [1, 2] {
                let signature = context
                    .key_manager
                    .sign_schnorr_message(&sighash, &fixture.committee.members[member].dispute_key)
                    .unwrap();
                let mut forged = tx.clone();
                let mut items: Vec<Vec<u8>> =
                    forged.input[0].witness.iter().map(|i| i.to_vec()).collect();
                items[0] = bitcoin::taproot::Signature {
                    signature,
                    sighash_type: bitcoin::TapSighashType::All,
                }
                .to_vec();
                forged.input[0].witness = bitcoin::Witness::from_slice(&items);
                assert!(
                    !execute_owner_input(&fixture, &forged),
                    "{name}: signature of member {member}"
                );
            }

            // Non-owner nodes get no transaction
            for node in [&other_member, &watchtower] {
                let err = node.get_transaction_by_name(name, context).unwrap_err();
                assert!(
                    matches!(&err, BitVMXError::InvalidParameter(message)
                        if message.contains("must be dispatched by member 0")),
                    "{name}: {err:?}"
                );
            }

            // The fee covers the measured vsize at the minimum relay feerate
            let fee = funding.output[tx.input[0].previous_output.vout as usize]
                .value
                .to_sat()
                - tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
            assert!(fee >= tx.vsize() as u64, "{name}: fee {fee} < vsize");
        }
    }

    // Operator-owned dispute core with two slots and a real two-signer MuSig2 dispute aggregate
    // (two key managers). Setup's signing runs over every aggregated message of the graph, so the
    // stored aggregated signatures are the ones that setup stores.
    const DEPOSIT_SLOTS: usize = 2;
    const TEST_PEGOUT_ID: [u8; 32] = [7; 32];
    const TEST_DISABLER_TX: &str = "TEST_OP_DISABLER_TX";

    struct DepositFixture {
        env: TestProgramContextEnv,
        _other_signer_env: TestProgramContextEnv,
        storage: std::rc::Rc<storage_backend::storage::Storage>,
        _dir: TestStorageDir,
        id: Uuid,
        committee_id: Uuid,
        protocol: Protocol,
        committee: Committee,
        keys: Vec<ParticipantKeys>,
    }

    impl DepositFixture {
        fn handler(&self, my_idx: usize) -> DisputeCoreProtocol {
            DisputeCoreProtocol::new(ProtocolContext::new(
                self.id,
                PROGRAM_TYPE_DISPUTE_CORE,
                my_idx,
                self.storage.clone(),
            ))
        }

        fn pegout_key(&self, slot: usize) -> WinternitzPublicKey {
            self.keys[0]
                .get_winternitz(&indexed_name(PEGOUT_ID_KEY, slot))
                .unwrap()
                .clone()
        }
    }

    fn deposit_fixture() -> DepositFixture {
        let env = TestProgramContextEnv::new("dispute-deposit").unwrap();
        let other_signer_env = TestProgramContextEnv::new("dispute-deposit-signer").unwrap();
        let dir = TestStorageDir::new("dispute-deposit-protocol");
        let storage = dir.storage();
        let key_manager = &env.context.key_manager;
        let key = || key_manager.next_keypair(BitcoinKeyType::P2tr).unwrap();
        let wots = |size| {
            PublicKeyType::Winternitz(
                key_manager
                    .next_winternitz(size, WinternitzType::HASH160)
                    .unwrap(),
            )
        };

        let signer = key();
        let other_signer = other_signer_env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let dispute_aggregated_key = key_manager
            .new_musig2_session(vec![signer, other_signer], signer)
            .unwrap();
        other_signer_env
            .context
            .key_manager
            .new_musig2_session(vec![signer, other_signer], other_signer)
            .unwrap();

        let committee = Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: key(),
                    dispute_key: key(),
                })
                .collect(),
            take_aggregated_key: key(),
            dispute_aggregated_key,
            packet_size: DEPOSIT_SLOTS as u32,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let keys: Vec<ParticipantKeys> = (0..3)
            .map(|member| {
                let mut mapping = vec![(SPEEDUP_KEY.to_string(), PublicKeyType::Public(key()))];
                for slot in 0..DEPOSIT_SLOTS {
                    mapping.push((indexed_name(CHALLENGE_KEY, slot), wots(1)));
                    if member == 0 {
                        mapping.push((indexed_name(SLOT_ID_KEY, slot), wots(4)));
                        mapping.push((indexed_name(PEGOUT_ID_KEY, slot), wots(32)));
                    }
                }
                ParticipantKeys::new(mapping, vec![]).unwrap()
            })
            .collect();

        let id = Uuid::new_v4();
        let committee_id = Uuid::new_v4();
        let funding_amount = 100_000_000;
        let data = DisputeCoreData {
            committee_id,
            member_index: 0,
            funding_utxo: (
                "00".repeat(32).parse().unwrap(),
                0,
                Some(funding_amount),
                Some(OutputType::segwit_key(funding_amount, &key()).unwrap()),
            ),
        };
        let globals = &env.context.globals;
        globals
            .set_var(
                &id,
                &DisputeCoreData::name(),
                VariableTypes::String(serde_json::to_string(&data).unwrap()),
            )
            .unwrap();
        globals
            .set_var(
                &committee_id,
                &Committee::name(),
                VariableTypes::String(serde_json::to_string(&committee).unwrap()),
            )
            .unwrap();
        globals
            .set_var(
                &id,
                SPEEDUP_KEY,
                VariableTypes::PubKey(*keys[0].get_public(SPEEDUP_KEY).unwrap()),
            )
            .unwrap();
        for slot in 0..DEPOSIT_SLOTS {
            globals
                .set_var(
                    &id,
                    &indexed_name(PEGOUT_ID, slot),
                    VariableTypes::Input(TEST_PEGOUT_ID.to_vec()),
                )
                .unwrap();
        }

        let mut fixture = DepositFixture {
            env,
            _other_signer_env: other_signer_env,
            storage,
            _dir: dir,
            id,
            committee_id,
            protocol: Protocol::new(PROGRAM_TYPE_DISPUTE_CORE),
            committee,
            keys,
        };

        let owner = fixture.handler(0);
        let committee = fixture.committee.clone();
        let settings = committee.settings.clone();
        let mut protocol = Protocol::new(PROGRAM_TYPE_DISPUTE_CORE);
        create_transaction_reference(
            &mut protocol,
            &FUNDING_TX,
            &mut vec![data.funding_utxo.clone()],
        )
        .unwrap();
        protocol
            .add_connection(
                "funds",
                &FUNDING_TX,
                (data.funding_utxo.1 as usize).into(),
                &OP_INITIAL_DEPOSIT_TX,
                InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::None),
                None,
                Some(data.funding_utxo.0),
            )
            .unwrap();
        let reimbursement_outputs = owner
            .create_reimbursement_output(&data, &fixture.keys, &committee, &settings)
            .unwrap();
        let reveal_outputs = owner
            .reveal_outputs(&committee, &fixture.keys, data.member_index)
            .unwrap();
        for (slot, reimbursement_output) in reimbursement_outputs.iter().enumerate() {
            owner
                .create_dispute_core(
                    &mut protocol,
                    &committee,
                    &data,
                    slot,
                    &fixture.keys,
                    reimbursement_output.clone(),
                    &fixture.env.context,
                    &reveal_outputs,
                    &settings,
                )
                .unwrap();
        }
        // Spends slot 0's deposit output through the operator disabler leaf, like OP_DISABLER_TX
        protocol
            .add_connection(
                "test_disabler",
                &OP_INITIAL_DEPOSIT_TX,
                OutputSpec::Index(0),
                TEST_DISABLER_TX,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::Script {
                        leaf: OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF,
                    },
                ),
                None,
                None,
            )
            .unwrap();
        protocol
            .add_transaction_output(
                TEST_DISABLER_TX,
                &OutputType::segwit_key(AmountType::Recover, &committee.members[0].dispute_key)
                    .unwrap(),
            )
            .unwrap();
        protocol.compute_minimum_output_values().unwrap();
        protocol
            .build(&fixture.env.context.key_manager, PROGRAM_TYPE_DISPUTE_CORE)
            .unwrap();

        // The committee's setup signing over every aggregated message. The reveal claim gate
        // has committee key path spends, so key path messages need their taproot tweak.
        committee_sign(
            &mut protocol,
            PROGRAM_TYPE_DISPUTE_CORE,
            &committee.dispute_aggregated_key,
            &signer,
            &fixture.env.context.key_manager,
            &other_signer,
            &fixture._other_signer_env.context.key_manager,
        );
        owner.save_protocol(protocol.clone()).unwrap();
        fixture.protocol = protocol;
        fixture
    }

    // Executes input `input` of `tx` against the real previous output, through its script path
    fn execute_script_input(protocol: &Protocol, tx: &Transaction, input: usize) -> bool {
        use bitcoin::taproot::{ControlBlock, TapLeafHash};
        use bitcoin_scriptexec::{Exec, ExecCtx, Options, TxTemplate};

        let previous = protocol
            .transaction_by_name(
                &protocol
                    .transaction_names()
                    .into_iter()
                    .find(|name| {
                        protocol.transaction_by_name(name).unwrap().compute_txid()
                            == tx.input[input].previous_output.txid
                    })
                    .expect("previous transaction in the graph"),
            )
            .unwrap();
        let prevout = previous.output[tx.input[input].previous_output.vout as usize].clone();

        let items: Vec<Vec<u8>> = tx.input[input].witness.iter().map(|i| i.to_vec()).collect();
        let script = ScriptBuf::from_bytes(items[items.len() - 2].clone());
        let control_block = ControlBlock::decode(&items[items.len() - 1]).unwrap();
        // The leaf and control block commit to the real previous output
        let output_key =
            XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).unwrap();
        assert!(control_block.verify_taproot_commitment(&Secp256k1::new(), output_key, &script));

        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let mut exec = Exec::new(
            ExecCtx::Tapscript,
            Options::default(),
            TxTemplate {
                tx: tx.clone(),
                prevouts: vec![prevout],
                input_idx: input,
                taproot_annex_scriptleaf: Some((leaf_hash, None)),
            },
            script,
            items[..items.len() - 2].to_vec(),
        )
        .unwrap();
        while exec.exec_next().is_ok() {}
        exec.result().unwrap().success
    }

    // Executes script path input `input` of `tx`, whose inputs all spend outputs of the graph
    fn execute_graph_input(protocol: &Protocol, tx: &Transaction, input: usize) -> bool {
        use bitcoin::taproot::{ControlBlock, TapLeafHash};
        use bitcoin_scriptexec::{Exec, ExecCtx, Options, TxTemplate};

        let names = protocol.transaction_names();
        let prevouts: Vec<bitcoin::TxOut> = tx
            .input
            .iter()
            .map(|txin| {
                names
                    .iter()
                    .map(|name| protocol.transaction_by_name(name).unwrap())
                    .find(|previous| previous.compute_txid() == txin.previous_output.txid)
                    .expect("previous transaction in the graph")
                    .output[txin.previous_output.vout as usize]
                    .clone()
            })
            .collect();

        let items: Vec<Vec<u8>> = tx.input[input].witness.iter().map(|i| i.to_vec()).collect();
        let script = ScriptBuf::from_bytes(items[items.len() - 2].clone());
        let control_block = ControlBlock::decode(&items[items.len() - 1]).unwrap();
        let output_key =
            XOnlyPublicKey::from_slice(&prevouts[input].script_pubkey.as_bytes()[2..]).unwrap();
        assert!(control_block.verify_taproot_commitment(&Secp256k1::new(), output_key, &script));

        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let mut exec = Exec::new(
            ExecCtx::Tapscript,
            Options::default(),
            TxTemplate {
                tx: tx.clone(),
                prevouts,
                input_idx: input,
                taproot_annex_scriptleaf: Some((leaf_hash, None)),
            },
            script,
            items[..items.len() - 2].to_vec(),
        )
        .unwrap();
        while exec.exec_next().is_ok() {}
        exec.result().unwrap().success
    }

    fn txout(output: &OutputType) -> bitcoin::TxOut {
        bitcoin::TxOut {
            value: output.get_value_or_err().unwrap(),
            script_pubkey: output.get_script_pubkey().clone(),
        }
    }

    // Fee paid by `name`, whose inputs all spend outputs of the graph, against the relay minimum
    fn assert_pays_relay_fee(protocol: &Protocol, name: &str) {
        let tx = protocol.transaction_by_name(name).unwrap();
        let names = protocol.transaction_names();
        let input_value: u64 = tx
            .input
            .iter()
            .map(|txin| {
                names
                    .iter()
                    .map(|name| protocol.transaction_by_name(name).unwrap())
                    .find(|previous| previous.compute_txid() == txin.previous_output.txid)
                    .expect("previous transaction in the graph")
                    .output[txin.previous_output.vout as usize]
                    .value
                    .to_sat()
            })
            .sum();
        let output_value: u64 = tx.output.iter().map(|out| out.value.to_sat()).sum();
        let minimum_fee = protocol_builder::graph::estimate::estimate_min_relay_fee(
            tx,
            name,
            &protocol.inputs(name).unwrap(),
            1,
            5,
        )
        .unwrap();
        assert!(
            input_value >= output_value + minimum_fee,
            "{name}: inputs {input_value} < outputs {output_value} + fee {minimum_fee}"
        );
    }

    #[test]
    fn reveal_outputs_are_the_claim_start_the_stoppers_and_the_settled_outputs() {
        let fixture = deposit_fixture();
        let committee = &fixture.committee;
        let members = committee.members.len();
        let owner = fixture.handler(0);
        let op_index = owner
            .dispute_core_data(&fixture.env.context)
            .unwrap()
            .member_index;
        let outputs = owner
            .reveal_outputs(committee, &fixture.keys, op_index)
            .unwrap();
        let placeholder = unspendable_placeholder_output().unwrap();
        assert_eq!(
            placeholder.get_value_or_err().unwrap().to_sat(),
            dust_value()
        );
        assert!(placeholder.get_script_pubkey().is_p2tr());

        for slot in 0..committee.packet_size as usize {
            let name = indexed_name(REVEAL_INPUT_TX, slot);
            let reveal = fixture.protocol.transaction_by_name(&name).unwrap();

            // CLAIM_START, one OP STOPPER and one CHALLENGE SETTLED per member, operator speedup
            assert_eq!(reveal.output.len(), 2 * members + 2, "{name}");
            assert_eq!(
                reveal.output[REVEAL_CLAIM_START_VOUT],
                txout(&outputs.claim_start)
            );
            for member in 0..members {
                let (stopper, settled) = if member == op_index {
                    (&placeholder, &placeholder)
                } else {
                    (&outputs.op_stopper, &outputs.challenge_settled)
                };
                assert_eq!(
                    reveal.output[reveal_op_stopper_vout(member)],
                    txout(stopper),
                    "{name} stopper {member}"
                );
                assert_eq!(
                    reveal.output[reveal_challenge_settled_vout(members, member)],
                    txout(settled),
                    "{name} settled {member}"
                );
            }
            assert!(reveal.output.last().unwrap().script_pubkey.is_p2wpkh());

            // The CLAIM_START output still funds the committee key path spenders
            assert!(
                outputs.claim_start.get_value_or_err().unwrap().to_sat()
                    >= get_reveal_output_value(members)
            );
        }
    }

    #[test]
    fn reveal_claim_gate_spend_paths_execute_and_wait_for_their_timelocks() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let committee = &fixture.committee;
        let settings = &committee.settings;
        let members = committee.members.len();
        let owner = fixture.handler(0);
        let op_index = owner.dispute_core_data(context).unwrap().member_index;
        let outputs = owner
            .reveal_outputs(committee, &fixture.keys, op_index)
            .unwrap();
        let not_settled = bitcoin::Sequence::from_height(settings.challenge_not_settled_timelock);
        let claim_gate = bitcoin::Sequence::from_height(settings.claim_gate_timelock);
        assert_eq!(settings.challenge_not_settled_timelock, 30);
        assert_eq!(settings.claim_gate_timelock, 18);

        let slot = 1;
        let reveal_txid = fixture
            .protocol
            .transaction_by_name(&indexed_name(REVEAL_INPUT_TX, slot))
            .unwrap()
            .compute_txid();
        let gate = indexed_name(REVEAL_CLAIM_GATE, slot);

        // START: the operator alone, only after challenge_not_settled_timelock
        let start_name = ClaimGate::tx_start(&gate);
        let (start, speedup) = owner.get_transaction_by_name(&start_name, context).unwrap();
        assert!(speedup.is_some());
        assert_eq!(start.input.len(), 1);
        assert_eq!(
            start.input[0].previous_output,
            bitcoin::OutPoint::new(reveal_txid, REVEAL_CLAIM_START_VOUT as u32)
        );
        assert_eq!(start.input[0].sequence, not_settled);
        assert!(execute_graph_input(&fixture.protocol, &start, 0));
        assert_eq!(start.output.len(), 2);
        assert_eq!(start.output[0], txout(&outputs.start));
        assert_eq!(start.output[1].value.to_sat(), SPEEDUP_VALUE);
        assert_pays_relay_fee(&fixture.protocol, &start_name);
        let start_txid = start.compute_txid();

        // The leaf is the timelock followed by the operator signature and nothing else
        let leaf = fixture
            .protocol
            .get_script_to_spend(&start_name, 0, REVEAL_CLAIM_START_LEAF as u32)
            .unwrap();
        assert_eq!(
            leaf.get_script(),
            timelock(
                settings.challenge_not_settled_timelock,
                fixture.keys[op_index].get_public(SPEEDUP_KEY).unwrap(),
                SignMode::Single,
            )
            .get_script()
        );

        // SUCCESS: claim_gate_timelock after START, pays the won enabler
        let success_name = ClaimGate::tx_success(&gate);
        let (success, speedup) = owner
            .get_transaction_by_name(&success_name, context)
            .unwrap();
        assert!(speedup.is_some());
        assert_eq!(success.input.len(), 1);
        assert_eq!(
            success.input[0].previous_output,
            bitcoin::OutPoint::new(start_txid, 0)
        );
        assert_eq!(success.input[0].sequence, claim_gate);
        assert!(execute_graph_input(&fixture.protocol, &success, 0));
        assert_eq!(success.output.len(), 2);
        assert_eq!(
            success.output[REVEAL_CLAIM_SUCCESS_WON_VOUT as usize],
            txout(&outputs.won_enabler)
        );
        assert_eq!(
            success.output[0].value.to_sat(),
            get_reveal_output_value(members)
        );
        assert_pays_relay_fee(&fixture.protocol, &success_name);

        for wt_index in 0..members {
            let no_settled_name = double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot, wt_index);
            let stop_name = ClaimGate::tx_stop(&gate, wt_index as u8);
            if wt_index == op_index {
                assert!(fixture
                    .protocol
                    .transaction_by_name(&no_settled_name)
                    .is_err());
                assert!(fixture.protocol.transaction_by_name(&stop_name).is_err());
                continue;
            }
            let stopper =
                bitcoin::OutPoint::new(reveal_txid, reveal_op_stopper_vout(wt_index) as u32);

            // CHALLENGE_NO_SETTLED_TX: the stopper, plus the settled output after its timelock
            let (no_settled, speedup) = owner
                .get_transaction_by_name(&no_settled_name, context)
                .unwrap();
            assert!(speedup.is_some());
            assert_eq!(no_settled.input.len(), 2);
            assert_eq!(
                no_settled.input[1].previous_output,
                bitcoin::OutPoint::new(
                    reveal_txid,
                    reveal_challenge_settled_vout(members, wt_index) as u32
                )
            );
            assert_eq!(no_settled.input[1].sequence, not_settled);
            assert_eq!(no_settled.input[0].previous_output, stopper);
            assert!(execute_graph_input(&fixture.protocol, &no_settled, 0));
            assert!(execute_graph_input(&fixture.protocol, &no_settled, 1));
            assert_eq!(no_settled.output.len(), 1);
            assert_eq!(no_settled.output[0].value.to_sat(), SPEEDUP_VALUE);
            assert_eq!(
                no_settled.output[0].script_pubkey,
                *OutputType::segwit_key(
                    SPEEDUP_VALUE,
                    fixture.keys[op_index].get_public(SPEEDUP_KEY).unwrap()
                )
                .unwrap()
                .get_script_pubkey()
            );
            assert_pays_relay_fee(&fixture.protocol, &no_settled_name);

            // STOP_<wt>: the same stopper plus the START output, paying the watchtower
            let stop = fixture.protocol.transaction_by_name(&stop_name).unwrap();
            assert_eq!(stop.input.len(), 2);
            assert_eq!(stop.input[0].previous_output, stopper);
            assert_eq!(
                stop.input[1].previous_output,
                bitcoin::OutPoint::new(start_txid, 0)
            );
            // The penalization enabler for the watchtower's dispute key, then its speedup
            assert_eq!(stop.output.len(), 2);
            assert_eq!(
                stop.output[REVEAL_CLAIM_STOP_ENABLER_VOUT as usize],
                txout(
                    &OutputType::segwit_key(
                        SPEEDUP_VALUE,
                        &committee.members[wt_index].dispute_key
                    )
                    .unwrap()
                )
            );
            assert_eq!(
                stop.output[1],
                txout(
                    &OutputType::segwit_key(
                        SPEEDUP_VALUE,
                        fixture.keys[wt_index].get_public(SPEEDUP_KEY).unwrap()
                    )
                    .unwrap()
                )
            );
            assert_pays_relay_fee(&fixture.protocol, &stop_name);
        }
    }

    // Dispatches of the transaction `name` of the fixture graph: (target block height)
    fn dispatches_of(fixture: &DepositFixture, name: &str) -> Vec<Option<u32>> {
        let txid = fixture
            .protocol
            .transaction_by_name(name)
            .unwrap()
            .compute_txid();
        fixture
            .env
            .context
            .bitcoin_coordinator
            .dispatched()
            .into_iter()
            .filter(|dispatch| dispatch.tx.compute_txid() == txid)
            .map(|dispatch| dispatch.target_block_height)
            .collect()
    }

    fn confirmed_at(fixture: &DepositFixture, name: &str, height: u32) -> TransactionStatus {
        let tx = fixture.protocol.transaction_by_name(name).unwrap().clone();
        TransactionStatus::new(tx, height, "00".repeat(32).parse().unwrap(), 1)
    }

    #[test]
    fn an_unchallenged_reveal_consumes_every_stopper_before_the_claim_starts() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let settings = &fixture.committee.settings;
        let members = fixture.committee.members.len();
        let operator = fixture.handler(0);
        let slot = 0;
        let reveal_name = indexed_name(REVEAL_INPUT_TX, slot);
        let gate = indexed_name(REVEAL_CLAIM_GATE, slot);
        let start_name = ClaimGate::tx_start(&gate);
        let success_name = ClaimGate::tx_success(&gate);
        let no_settled =
            |wt_index: usize| double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot, wt_index);

        // The reveal schedules one CHALLENGE_NO_SETTLED_TX per watchtower at the timelock height
        // and nothing else: the claim does not start while a stopper is unspent.
        operator
            .handle_reveal_input_tx(
                context,
                &reveal_name,
                &confirmed_at(&fixture, &reveal_name, 100),
            )
            .unwrap();
        let not_settled_height = 100 + settings.challenge_not_settled_timelock as u32;
        for wt_index in 1..members {
            assert_eq!(
                dispatches_of(&fixture, &no_settled(wt_index)),
                vec![Some(not_settled_height)]
            );
        }
        assert_eq!(context.bitcoin_coordinator.dispatched().len(), members - 1);

        // The claim starts only when the last stopper is consumed
        for wt_index in 1..members {
            assert!(dispatches_of(&fixture, &start_name).is_empty());
            operator
                .handle_challenge_no_settled_tx(context, &no_settled(wt_index))
                .unwrap();
        }
        // START is targeted at the height where its own timelock is met
        assert_eq!(
            dispatches_of(&fixture, &start_name),
            vec![Some(not_settled_height)]
        );

        // A stopper consumed in another slot does not count for this one
        let other_slot_gate = ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, 1));
        operator
            .handle_challenge_no_settled_tx(
                context,
                &double_indexed_name(CHALLENGE_NO_SETTLED_TX, 1, 1),
            )
            .unwrap();
        assert!(members > 2);
        assert!(dispatches_of(&fixture, &other_slot_gate).is_empty());

        // SUCCESS is scheduled claim_gate_timelock blocks after START
        operator
            .handle_reveal_claim_gate_txs(
                context,
                &start_name,
                &confirmed_at(&fixture, &start_name, 140),
            )
            .unwrap();
        assert_eq!(
            dispatches_of(&fixture, &success_name),
            vec![Some(140 + settings.claim_gate_timelock as u32)]
        );

        // A watchtower whose OP STOPPER was consumed does not react to the START
        let watchtower = fixture.handler(1);
        let before = context.bitcoin_coordinator.dispatched().len();
        watchtower
            .handle_reveal_claim_gate_txs(
                context,
                &start_name,
                &confirmed_at(&fixture, &start_name, 140),
            )
            .unwrap();
        assert_eq!(context.bitcoin_coordinator.dispatched().len(), before);
    }

    #[test]
    fn a_watchtower_stops_a_reveal_claim_started_with_its_stopper_unspent() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let slot = 1;
        let gate = indexed_name(REVEAL_CLAIM_GATE, slot);
        let start_name = ClaimGate::tx_start(&gate);
        let started = confirmed_at(&fixture, &start_name, 140);

        // Each watchtower dispatches its own STOP, right away, and nothing else
        for wt_index in 1..fixture.committee.members.len() {
            let watchtower = fixture.handler(wt_index);
            let stop_name = ClaimGate::tx_stop(&gate, wt_index as u8);
            let before = context.bitcoin_coordinator.dispatched().len();
            watchtower
                .handle_reveal_claim_gate_txs(context, &start_name, &started)
                .unwrap();
            assert_eq!(dispatches_of(&fixture, &stop_name), vec![None]);
            assert_eq!(context.bitcoin_coordinator.dispatched().len(), before + 1);

            // The dispatched STOP spends the watchtower's OP STOPPER and the START output
            let stop = context
                .bitcoin_coordinator
                .dispatched()
                .into_iter()
                .last()
                .unwrap()
                .tx;
            assert!(execute_graph_input(&fixture.protocol, &stop, 0));
            assert!(execute_graph_input(&fixture.protocol, &stop, 1));
        }

        // The operator reacts to the START by scheduling SUCCESS, never by stopping itself
        let operator = fixture.handler(0);
        operator
            .handle_reveal_claim_gate_txs(context, &start_name, &started)
            .unwrap();
        assert_eq!(
            dispatches_of(&fixture, &ClaimGate::tx_success(&gate)),
            vec![Some(
                140 + fixture.committee.settings.claim_gate_timelock as u32
            )]
        );

        // Once CHALLENGE_NO_SETTLED_TX consumed a stopper, any member that saw it stays quiet
        let other_gate = indexed_name(REVEAL_CLAIM_GATE, 0);
        let other_start = ClaimGate::tx_start(&other_gate);
        fixture
            .handler(1)
            .handle_challenge_no_settled_tx(
                context,
                &double_indexed_name(CHALLENGE_NO_SETTLED_TX, 0, 1),
            )
            .unwrap();
        fixture
            .handler(1)
            .handle_reveal_claim_gate_txs(
                context,
                &other_start,
                &confirmed_at(&fixture, &other_start, 140),
            )
            .unwrap();
        assert!(dispatches_of(&fixture, &ClaimGate::tx_stop(&other_gate, 1)).is_empty());
    }

    #[test]
    fn reveal_claim_gate_names_carry_their_slot() {
        for (name, slot) in [
            ("REVEAL_CLAIM_GATE_0_START", 0),
            ("REVEAL_CLAIM_GATE_12_STOP_3", 12),
            ("REVEAL_CLAIM_GATE_5_SUCCESS", 5),
        ] {
            assert_eq!(
                DisputeCoreProtocol::reveal_claim_gate_slot(name).unwrap(),
                slot
            );
        }
        assert!(DisputeCoreProtocol::reveal_claim_gate_slot("REVEAL_INPUT_TX_0").is_err());
        assert_eq!(
            DisputeCoreProtocol::reveal_claim_gate_stop_indices("REVEAL_CLAIM_GATE_12_STOP_3")
                .unwrap(),
            (12, 3)
        );
        assert!(
            DisputeCoreProtocol::reveal_claim_gate_stop_indices("REVEAL_CLAIM_GATE_5_SUCCESS")
                .is_err()
        );
        assert_eq!(
            extract_double_index(&double_indexed_name(CHALLENGE_NO_SETTLED_TX, 4, 2)).unwrap(),
            (4, 2)
        );
    }

    #[test]
    fn initial_deposit_outputs_are_bound_to_their_spenders() {
        let fixture = deposit_fixture();
        let committee = &fixture.committee;
        let secp = Secp256k1::new();
        let operator_key = committee.members[0].dispute_key;
        let deposit = fixture
            .protocol
            .transaction_by_name(OP_INITIAL_DEPOSIT_TX)
            .unwrap();

        for slot in 0..DEPOSIT_SLOTS {
            // Expected output, built here from independent definitions
            let pegout_name = indexed_name(PEGOUT_ID_KEY, slot);
            let start_reimbursement = scripts::verify_winternitz(
                &committee.dispute_aggregated_key,
                SignMode::Aggregate,
                &pegout_name,
                &fixture.pegout_key(slot),
            )
            .unwrap();
            let validate = protocol_builder::scripts::verify_signature(
                &committee.dispute_aggregated_key,
                SignMode::Aggregate,
            )
            .unwrap();
            let recover = scripts::aggregated_and_member_script(
                &committee.dispute_aggregated_key,
                &operator_key,
            )
            .unwrap();
            let output_for = |internal_key: &PublicKey, leaves: &[ProtocolScript]| {
                let spend_info = protocol_builder::scripts::build_taproot_spend_info(
                    &secp,
                    &XOnlyPublicKey::from(*internal_key),
                    leaves,
                )
                .unwrap();
                ScriptBuf::new_p2tr_tweaked(spend_info.output_key())
            };
            let leaves = [start_reimbursement, validate, recover];
            let script_pubkey = deposit.output[slot].script_pubkey.clone();
            assert_eq!(
                script_pubkey,
                output_for(&committee.dispute_aggregated_key, &leaves)
            );
            // Not the operator's key as internal key, not the take aggregated key
            assert_ne!(script_pubkey, output_for(&operator_key, &leaves));
            assert_ne!(
                script_pubkey,
                output_for(&committee.take_aggregated_key, &leaves)
            );
            // Not the old two-leaf tree
            assert_ne!(
                script_pubkey,
                output_for(&committee.dispute_aggregated_key, &leaves[..2])
            );

            // The shared constructor FullPenalizationProtocol uses, with the stored scripts
            let stored: Vec<ProtocolScript> = serde_json::from_str(
                &fixture
                    .env
                    .context
                    .globals
                    .get_var(
                        &fixture.id,
                        &indexed_name(OP_INITIAL_DEPOSIT_OUT_SCRIPT, slot),
                    )
                    .unwrap()
                    .unwrap()
                    .string()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(stored.len(), 3);
            let rebuilt = get_initial_deposit_output_type(
                AmountType::Auto,
                &committee.dispute_aggregated_key,
                stored.as_slice(),
            )
            .unwrap();
            assert_eq!(*rebuilt.get_script_pubkey(), script_pubkey);

            // Spend modes and previous outputs
            let kickoff = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
            let recover_name = indexed_name(RECOVER_DISPUTE_FUNDS_TX, slot);
            for (name, leaf) in [
                (kickoff.as_str(), OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF),
                (recover_name.as_str(), OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF),
            ] {
                let input = &fixture.protocol.inputs(name).unwrap()[0];
                assert!(
                    matches!(input.spend_mode(), SpendMode::Script { leaf: l } if *l == leaf),
                    "{name}: {}",
                    input.spend_mode()
                );
                let tx = fixture.protocol.transaction_by_name(name).unwrap();
                assert_eq!(tx.input[0].previous_output.txid, deposit.compute_txid());
                assert_eq!(tx.input[0].previous_output.vout as usize, slot);
            }

            // One output paying the operator's dispute key, no speedup output
            let recover_tx = fixture.protocol.transaction_by_name(&recover_name).unwrap();
            assert_eq!(recover_tx.output.len(), 1);
            assert_eq!(
                recover_tx.output[0].script_pubkey,
                ScriptBuf::new_p2wpkh(&operator_key.wpubkey_hash().unwrap())
            );
        }
    }

    #[test]
    fn kickoff_is_presigned_only_on_its_reimbursement_leaf() {
        let fixture = deposit_fixture();
        let protocol = &fixture.protocol;
        let signature = |name: &str, leaf: usize| {
            protocol
                .input_taproot_script_spend_signature(name, 0, leaf)
                .ok()
                .flatten()
        };

        for slot in 0..DEPOSIT_SLOTS {
            let kickoff = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
            assert!(signature(&kickoff, OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF).is_some());
            assert!(signature(&kickoff, OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF).is_none());
            assert!(signature(&kickoff, OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF).is_none());
            assert!(protocol
                .input_taproot_key_spend_signature(&kickoff, 0)
                .ok()
                .flatten()
                .is_none());

            let recover = indexed_name(RECOVER_DISPUTE_FUNDS_TX, slot);
            assert!(signature(&recover, OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF).is_some());
            assert!(signature(&recover, OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF).is_none());
            assert!(signature(&recover, OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF).is_none());
            assert!(protocol
                .input_taproot_key_spend_signature(&recover, 0)
                .ok()
                .flatten()
                .is_none());
        }
        // The disabler keeps its own signature on leaf 1
        assert!(signature(TEST_DISABLER_TX, OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF).is_some());
        assert!(signature(TEST_DISABLER_TX, OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF).is_none());
    }

    #[test]
    fn only_the_owner_can_recover_a_deposit_output() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let owner = fixture.handler(0);

        for slot in 0..DEPOSIT_SLOTS {
            let name = indexed_name(RECOVER_DISPUTE_FUNDS_TX, slot);
            let (tx, speedup) = owner.get_transaction_by_name(&name, context).unwrap();
            assert!(speedup.is_none());
            assert!(execute_script_input(&fixture.protocol, &tx, 0), "{name}");

            // Another member's dispute key signature instead of the owner's is rejected
            let sighash = fixture
                .protocol
                .clone()
                .get_hashed_message(&name, 0, OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF as u32)
                .unwrap()
                .unwrap();
            for member in [1, 2] {
                let signature = context
                    .key_manager
                    .sign_schnorr_message(&sighash, &fixture.committee.members[member].dispute_key)
                    .unwrap();
                let mut forged = tx.clone();
                let mut items: Vec<Vec<u8>> =
                    forged.input[0].witness.iter().map(|i| i.to_vec()).collect();
                items[0] = bitcoin::taproot::Signature {
                    signature,
                    sighash_type: bitcoin::TapSighashType::All,
                }
                .to_vec();
                forged.input[0].witness = Witness::from_slice(&items);
                assert!(
                    !execute_script_input(&fixture.protocol, &forged, 0),
                    "{name}: signature of member {member}"
                );
            }

            // Non-owner nodes get no transaction
            for node in [1, 2] {
                let err = fixture
                    .handler(node)
                    .get_transaction_by_name(&name, context)
                    .unwrap_err();
                assert!(
                    matches!(&err, BitVMXError::InvalidParameter(message)
                        if message.contains("must be dispatched by member 0")),
                    "{name}: {err:?}"
                );
            }
        }
    }

    #[test]
    fn deposit_output_spend_paths_execute_against_the_three_leaf_output() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let owner = fixture.handler(0);
        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, 0);

        // Kickoff, leaf 0: the production dispatch with the operator's pegout ID signature
        let (kickoff, _) = owner.reimbursement_kickoff_tx(&name, context).unwrap();
        assert!(execute_script_input(&fixture.protocol, &kickoff, 0));

        // Round trip through the decoder used by the watchtowers
        let leaf_script = fixture
            .protocol
            .get_script_to_spend(&name, 0, OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF as u32)
            .unwrap();
        let sizes: Vec<usize> = leaf_script
            .get_keys()
            .iter()
            .rev()
            .map(|key| message_bytes_length(key.key_type().winternitz_message_size().unwrap()))
            .collect();
        let signatures = decode_leaf_winternitz_witness(
            &kickoff.input[0].witness,
            leaf_script.get_script(),
            sizes.clone(),
        )
        .expect("a leaf 0 witness decodes");
        assert_eq!(signatures.len(), 1);
        assert_eq!(signatures[0].message_bytes(), TEST_PEGOUT_ID.to_vec());

        // Slot 1's kickoff witness does not decode against slot 0's leaf, nor verify with another slot key
        let other = owner
            .reimbursement_kickoff_tx(&indexed_name(REIMBURSEMENT_KICKOFF_TX, 1), context)
            .unwrap()
            .0;
        assert!(decode_leaf_winternitz_witness(
            &other.input[0].witness,
            leaf_script.get_script(),
            sizes.clone()
        )
        .is_none());
        let mut swapped = kickoff.clone();
        let mut items: Vec<Vec<u8>> = swapped.input[0]
            .witness
            .iter()
            .map(|i| i.to_vec())
            .collect();
        let other_items: Vec<Vec<u8>> = other.input[0].witness.iter().map(|i| i.to_vec()).collect();
        let signature_items = items.len() - 3;
        items[..signature_items].clone_from_slice(&other_items[..signature_items]);
        swapped.input[0].witness = Witness::from_slice(&items);
        assert!(!execute_script_input(&fixture.protocol, &swapped, 0));

        // Disabler, leaf 1: the committee signature stored for the disabler's own sighash
        let mut disabler = fixture
            .protocol
            .transaction_by_name(TEST_DISABLER_TX)
            .unwrap()
            .clone();
        let signature = fixture
            .protocol
            .input_taproot_script_spend_signature(
                TEST_DISABLER_TX,
                0,
                OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF,
            )
            .unwrap()
            .unwrap();
        let disabler_leaf = fixture
            .protocol
            .get_script_to_spend(
                TEST_DISABLER_TX,
                0,
                OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF as u32,
            )
            .unwrap();
        let control_block = fixture.protocol.inputs(TEST_DISABLER_TX).unwrap()[0]
            .output_type()
            .unwrap()
            .get_taproot_spend_info()
            .unwrap()
            .unwrap()
            .control_block(&(disabler_leaf.get_script().clone(), LeafVersion::TapScript))
            .unwrap();
        disabler.input[0].witness = Witness::from_slice(&[
            signature.to_vec(),
            disabler_leaf.get_script().to_bytes(),
            control_block.serialize(),
        ]);
        assert!(execute_script_input(&fixture.protocol, &disabler, 0));
    }

    fn confirmed_kickoff(
        fixture: &DepositFixture,
        slot: usize,
        witness: Witness,
    ) -> (TransactionStatus, Txid, String) {
        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
        let mut tx = fixture.protocol.transaction_by_name(&name).unwrap().clone();
        let txid = tx.compute_txid();
        tx.input[0].witness = witness;
        (
            TransactionStatus::new(tx, 100, "00".repeat(32).parse().unwrap(), 1),
            txid,
            name,
        )
    }

    fn advance_funds(fixture: &DepositFixture, slot: usize, pegout_id: &[u8]) {
        let registered = AdvanceFundsRegistered {
            committee_id: fixture.committee_id,
            slot_index: slot,
            txid: "11".repeat(32).parse().unwrap(),
            pegout_id: pegout_id.to_vec(),
            operator_pubkey: fixture.committee.members[0].take_key,
        };
        fixture
            .env
            .context
            .globals
            .set_var(
                &fixture.committee_id,
                &AdvanceFundsRegistered::name(slot),
                VariableTypes::String(serde_json::to_string(&registered).unwrap()),
            )
            .unwrap();
    }

    fn challenge_dispatches(
        fixture: &DepositFixture,
        slot: usize,
    ) -> Vec<(Transaction, Option<u32>)> {
        let challenge = fixture
            .protocol
            .transaction_by_name(&indexed_name(CHALLENGE_TX, slot))
            .unwrap()
            .compute_txid();
        fixture
            .env
            .context
            .bitcoin_coordinator
            .dispatched()
            .into_iter()
            .filter(|dispatch| dispatch.tx.compute_txid() == challenge)
            .map(|dispatch| (dispatch.tx, dispatch.target_block_height))
            .collect()
    }

    #[test]
    fn kickoff_without_a_pegout_id_is_challenged() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let watchtower = fixture.handler(2);
        let slot = 0;
        let kickoff_name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
        let leaf_witness = |leaf: usize, signatures: usize| {
            let script = fixture
                .protocol
                .get_script_to_spend(&kickoff_name, 0, leaf as u32)
                .unwrap();
            let control_block = fixture.protocol.inputs(&kickoff_name).unwrap()[0]
                .output_type()
                .unwrap()
                .get_taproot_spend_info()
                .unwrap()
                .unwrap()
                .control_block(&(script.get_script().clone(), LeafVersion::TapScript))
                .unwrap();
            let mut items = vec![vec![1u8; 65]; signatures];
            items.push(script.get_script().to_bytes());
            items.push(control_block.serialize());
            Witness::from_slice(&items)
        };

        // Spend paths that do not reveal the pegout ID, and malformed witnesses
        let key_path = Witness::from_slice(&[vec![1u8; 65]]);
        let cases = [
            ("key path", key_path),
            (
                "disabler leaf",
                leaf_witness(OP_INITIAL_DEPOSIT_TX_DISABLER_LEAF, 1),
            ),
            (
                "recover leaf",
                leaf_witness(OP_INITIAL_DEPOSIT_TX_RECOVER_LEAF, 2),
            ),
            ("empty", Witness::new()),
            (
                "garbage",
                Witness::from_slice(&[vec![1u8], vec![2u8], vec![3u8]]),
            ),
            (
                "reimbursement leaf with a truncated signature",
                Witness::from_slice(&[
                    vec![1u8; 20],
                    leaf_witness(OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF, 0)
                        .iter()
                        .next()
                        .unwrap()
                        .to_vec(),
                    vec![9u8; 33],
                ]),
            ),
        ];
        advance_funds(&fixture, slot, &TEST_PEGOUT_ID);
        for (label, witness) in cases {
            let (status, txid, name) = confirmed_kickoff(&fixture, slot, witness);
            let before = challenge_dispatches(&fixture, slot).len();
            assert!(
                !watchtower
                    .validate_reimbursement(context, slot, &status, &name)
                    .unwrap(),
                "{label}"
            );
            watchtower
                .handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
                .unwrap();
            let dispatches = challenge_dispatches(&fixture, slot);
            assert_eq!(
                dispatches.len(),
                before + 1,
                "{label}: challenge dispatched"
            );
            assert_eq!(
                dispatches.last().unwrap().1,
                Some(100 + fixture.committee.settings.short_timelock as u32),
                "{label}"
            );
            // Nothing stored for the pegout ID
            assert!(context
                .witness
                .get_witness(&fixture.id, &indexed_name(PEGOUT_ID_KEY, slot))
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn kickoff_with_the_advanced_pegout_id_is_not_challenged() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let watchtower = fixture.handler(2);
        let slot = 1;
        let (kickoff, _) = fixture
            .handler(0)
            .reimbursement_kickoff_tx(&indexed_name(REIMBURSEMENT_KICKOFF_TX, slot), context)
            .unwrap();

        // Matching pegout ID: validated, stored and not challenged
        advance_funds(&fixture, slot, &TEST_PEGOUT_ID);
        let (status, txid, name) =
            confirmed_kickoff(&fixture, slot, kickoff.input[0].witness.clone());
        assert!(watchtower
            .validate_reimbursement(context, slot, &status, &name)
            .unwrap());
        watchtower
            .handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap();
        assert!(challenge_dispatches(&fixture, slot).is_empty());
        assert!(context
            .witness
            .get_witness(&fixture.id, &indexed_name(PEGOUT_ID_KEY, slot))
            .unwrap()
            .is_some());

        // A different advanced pegout ID is challenged as before
        advance_funds(&fixture, slot, &[9u8; 32]);
        assert!(!watchtower
            .validate_reimbursement(context, slot, &status, &name)
            .unwrap());
        watchtower
            .handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap();
        assert_eq!(challenge_dispatches(&fixture, slot).len(), 1);
    }

    #[test]
    fn operational_failures_never_challenge_a_kickoff() {
        let fixture = deposit_fixture();
        let context = &fixture.env.context;
        let slot = 0;
        let (kickoff, _) = fixture
            .handler(0)
            .reimbursement_kickoff_tx(&indexed_name(REIMBURSEMENT_KICKOFF_TX, slot), context)
            .unwrap();
        let (status, txid, name) =
            confirmed_kickoff(&fixture, slot, kickoff.input[0].witness.clone());
        advance_funds(&fixture, slot, &TEST_PEGOUT_ID);

        let assert_clean = |label: &str| {
            assert!(challenge_dispatches(&fixture, slot).is_empty(), "{label}");
            for key in [
                indexed_name(PEGOUT_ID_KEY, slot),
                double_indexed_name(PEGOUT_ID_KEY, 0, slot),
            ] {
                assert!(
                    context
                        .witness
                        .get_witness(&fixture.id, &key)
                        .unwrap()
                        .is_none(),
                    "{label}"
                );
            }
        };

        // (i) No protocol is stored under this program's name
        let missing_protocol_id = Uuid::new_v4();
        let data_name = DisputeCoreData::name();
        let data_value = context
            .globals
            .get_var(&fixture.id, &data_name)
            .unwrap()
            .unwrap();
        context
            .globals
            .set_var(&missing_protocol_id, &data_name, data_value)
            .unwrap();
        let unknown = DisputeCoreProtocol::new(ProtocolContext::new(
            missing_protocol_id,
            "MISSING_PROTOCOL",
            2,
            fixture.storage.clone(),
        ));
        // The validation itself reports the failure, it does not answer "not validated"
        unknown
            .validate_reimbursement(context, slot, &status, &name)
            .unwrap_err();
        fixture
            .handler(2)
            .validate_reimbursement(context, slot, &status, "REIMBURSEMENT_KICKOFF_TX_9")
            .unwrap_err();
        let err = unknown
            .handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap_err();
        assert!(
            !matches!(err, BitVMXError::InvalidWitness(_)),
            "protocol lookup failure: {err:?}"
        );
        assert_clean("protocol lookup failure");

        // (iii) The advanced funds record cannot be read
        context
            .globals
            .set_var(
                &fixture.committee_id,
                &AdvanceFundsRegistered::name(slot),
                VariableTypes::String("not json".to_string()),
            )
            .unwrap();
        fixture
            .handler(2)
            .handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap_err();
        assert_clean("funds advanced lookup failure");
    }

    #[test]
    fn kickoff_pegout_witness_decoding_only_accepts_the_reimbursement_leaf() {
        let fixture = deposit_fixture();
        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, 0);
        let leaf = fixture
            .protocol
            .get_script_to_spend(&name, 0, OP_INITIAL_DEPOSIT_TX_REIMBURSMENT_LEAF as u32)
            .unwrap();
        let sizes: Vec<usize> = leaf
            .get_keys()
            .iter()
            .rev()
            .map(|key| message_bytes_length(key.key_type().winternitz_message_size().unwrap()))
            .collect();
        let (valid, _) = fixture
            .handler(0)
            .reimbursement_kickoff_tx(&name, &fixture.env.context)
            .unwrap();
        let witness = valid.input[0].witness.clone();
        let decode = |witness: &Witness| {
            decode_leaf_winternitz_witness(witness, leaf.get_script(), sizes.clone())
        };
        assert!(decode(&witness).is_some());

        let items: Vec<Vec<u8>> = witness.iter().map(|i| i.to_vec()).collect();
        assert!(decode(&Witness::new()).is_none());
        assert!(decode(&Witness::from_slice(&[vec![1u8; 65]])).is_none());
        // Truncated: the leaf script and control block with too few signature elements
        assert!(decode(&Witness::from_slice(&items[items.len() - 3..])).is_none());
        // Another leaf's script in the second to last position
        let mut other_leaf = items.clone();
        let n = other_leaf.len();
        other_leaf[n - 2] = vec![0x51];
        assert!(decode(&Witness::from_slice(&other_leaf)).is_none());
        // An annex-like last element
        let mut annex = items.clone();
        annex.push(vec![0x50, 1]);
        assert!(decode(&Witness::from_slice(&annex)).is_none());
    }

    /// STOP_OP_WON_TX: named routing and the reaction of a watchtower to a reveal of a penalized
    /// operator, on a signed full penalization graph.
    mod stop_op_won {
        use super::*;
        use crate::program::protocols::protocol_handler::{new_protocol_type, ProtocolType};
        use crate::program::protocols::union::common::{
            clear_reveal_in_progress_for_slot, save_penalized_member,
        };
        use crate::program::protocols::union::full_penalization::FullPenalizationProtocol;
        use crate::test_utils::MockTxState;
        use bitcoin::secp256k1::XOnlyPublicKey;
        use bitcoin_coordinator::errors::BitcoinCoordinatorError;
        use bitcoin_coordinator::MonitorNews;
        use std::cell::{Cell, RefCell};
        use storage_backend::error::StorageError;

        const SLOTS: usize = 2;
        const WATCHTOWER: usize = 2;
        const OPERATOR: usize = 0;
        const SLOT: usize = 1;

        // The committee's setup signing over every aggregated message of `protocol`
        fn committee_sign(
            protocol: &mut Protocol,
            id: &str,
            aggregated: &PublicKey,
            signer: &PublicKey,
            key_manager: &std::rc::Rc<key_manager::key_manager::KeyManager>,
            other_signer: &PublicKey,
            other_key_manager: &std::rc::Rc<key_manager::key_manager::KeyManager>,
        ) {
            let secp = Secp256k1::new();
            let message_ids: Vec<String> = key_manager
                .get_my_pub_nonces(aggregated, id)
                .unwrap()
                .into_iter()
                .map(|(message_id, _)| message_id)
                .collect();
            assert!(!message_ids.is_empty());
            for message_id in &message_ids {
                let (rest, leaf) = message_id
                    .strip_prefix("tx:")
                    .unwrap()
                    .rsplit_once("_sx:")
                    .unwrap();
                let (name, input) = rest.rsplit_once("_ix:").unwrap();
                let (input, leaf): (usize, usize) = (input.parse().unwrap(), leaf.parse().unwrap());
                let message = protocol
                    .get_hashed_message(name, input as u32, leaf as u32)
                    .unwrap()
                    .unwrap();
                // The key path message follows the last leaf and is tweaked by the leaves' root
                let output_type = protocol.inputs(name).unwrap()[input]
                    .output_type()
                    .unwrap()
                    .clone();
                let tweak = match &output_type {
                    OutputType::Taproot {
                        internal_key,
                        leaves,
                        ..
                    } if leaf == leaves.len() => {
                        let spend_info = protocol_builder::scripts::build_taproot_spend_info(
                            &secp,
                            &XOnlyPublicKey::from(*internal_key),
                            leaves,
                        )
                        .unwrap();
                        let tweak = bitcoin::TapTweakHash::from_key_and_tweak(
                            XOnlyPublicKey::from(*internal_key),
                            spend_info.merkle_root(),
                        )
                        .to_scalar();
                        Some(
                            key_manager::musig2::secp256k1::Scalar::from_be_bytes(
                                tweak.to_be_bytes(),
                            )
                            .unwrap(),
                        )
                    }
                    _ => None,
                };
                other_key_manager
                    .generate_nonce(message_id, message.as_ref().to_vec(), aggregated, id, tweak)
                    .unwrap();
            }
            let my_nonces = key_manager.get_my_pub_nonces(aggregated, id).unwrap();
            let other_nonces = other_key_manager.get_my_pub_nonces(aggregated, id).unwrap();
            key_manager
                .aggregate_nonces(
                    aggregated,
                    id,
                    HashMap::from([(*other_signer, other_nonces)]),
                )
                .unwrap();
            other_key_manager
                .aggregate_nonces(aggregated, id, HashMap::from([(*signer, my_nonces)]))
                .unwrap();
            let other_partials = other_key_manager
                .get_my_partial_signatures(aggregated, id)
                .unwrap();
            key_manager
                .save_partial_signatures_multi(
                    aggregated,
                    id,
                    HashMap::from([(*other_signer, other_partials)]),
                )
                .unwrap();
            protocol.sign(key_manager, id).unwrap();
        }

        struct StopFixture {
            env: TestProgramContextEnv,
            _other_signer_env: TestProgramContextEnv,
            storage: std::rc::Rc<storage_backend::storage::Storage>,
            _dir: TestStorageDir,
            committee_id: Uuid,
            dispute_core_id: Uuid,
            full_penalization_id: Uuid,
            full_protocol: Protocol,
            committee: Committee,
            signer: PublicKey,
            other_signer: PublicKey,
        }

        impl StopFixture {
            fn dispute_core(&self) -> DisputeCoreProtocol {
                match new_protocol_type(
                    self.dispute_core_id,
                    PROGRAM_TYPE_DISPUTE_CORE,
                    WATCHTOWER,
                    self.storage.clone(),
                )
                .unwrap()
                {
                    ProtocolType::DisputeCoreProtocol(protocol) => protocol,
                    _ => unreachable!(),
                }
            }

            fn full_penalization(&self) -> FullPenalizationProtocol {
                match new_protocol_type(
                    self.full_penalization_id,
                    PROGRAM_TYPE_FULL_PENALIZATION,
                    WATCHTOWER,
                    self.storage.clone(),
                )
                .unwrap()
                {
                    ProtocolType::FullPenalizationProtocol(protocol) => protocol,
                    _ => unreachable!(),
                }
            }

            fn stop_name(slot: usize) -> String {
                triple_indexed_name(STOP_OP_WON_TX, WATCHTOWER, OPERATOR, slot)
            }

            fn stop_txid(&self, slot: usize) -> Txid {
                self.full_protocol
                    .transaction_by_name(&Self::stop_name(slot))
                    .unwrap()
                    .compute_txid()
            }

            fn stop_context(&self) -> String {
                Context::ProgramId(self.full_penalization_id)
                    .to_string()
                    .unwrap()
            }

            fn mock(&self) -> &crate::test_utils::BitcoinCoordinatorMock {
                &self.env.context.bitcoin_coordinator
            }

            fn data(&self) -> DisputeCoreData {
                self.dispute_core()
                    .dispute_core_data(&self.env.context)
                    .unwrap()
            }

            fn penalize(&self) {
                save_penalized_member(
                    &self.env.context,
                    self.committee_id,
                    &PenalizedMember {
                        member_index: OPERATOR,
                        role: ParticipantRole::Prover,
                        challenger_index: WATCHTOWER,
                    },
                )
                .unwrap();
            }

            /// The program-scoped `NonFatal` reports sent to L2.
            fn reports(&self) -> Vec<ErrorReport> {
                self.env
                    .l2_messages()
                    .unwrap()
                    .into_iter()
                    .filter_map(|message| match message {
                        OutgoingBitVMXApiMessages::Error(report) => Some(report),
                        _ => None,
                    })
                    .collect()
            }

            /// Runs the reveal reaction with a challenge that registers a sentinel transaction.
            fn react(
                &self,
                challenge_error: Option<BitVMXError>,
                challenged: &Cell<u32>,
            ) -> Result<RevealReaction, BitVMXError> {
                let node = self.dispute_core();
                let data = self.data();
                node.react_to_penalized_reveal(&self.env.context, &data, SLOT, |_| {
                    challenged.set(challenged.get() + 1);
                    self.mock().dispatch(
                        challenge_tx(),
                        None,
                        "challenge".to_string(),
                        None,
                        None,
                    )?;
                    match challenge_error {
                        Some(error) => Err(error),
                        None => Ok(ChallengeOutcome::Registered { slot: SLOT }),
                    }
                })
            }

            /// Runs the reveal reaction with a challenge that registers nothing and returns
            /// `outcome`. `ignored` records the argument each call received.
            fn react_with_outcome(
                &self,
                outcome: ChallengeOutcome,
                ignored: &RefCell<Vec<bool>>,
            ) -> Result<RevealReaction, BitVMXError> {
                let node = self.dispute_core();
                let data = self.data();
                node.react_to_penalized_reveal(&self.env.context, &data, SLOT, |ignore| {
                    ignored.borrow_mut().push(ignore);
                    Ok(outcome)
                })
            }

            /// The watchtower's own dispute core, where the sub-dispute of a pair is recorded.
            fn watchtower_core_id(&self) -> Uuid {
                get_dispute_core_pid(
                    self.committee_id,
                    &self.committee.members[WATCHTOWER].take_key,
                )
            }

            fn challenge_reveal(
                &self,
                slot: usize,
                ignore_kickoff_decision: bool,
            ) -> Result<ChallengeOutcome, BitVMXError> {
                let mut node = self.dispute_core();
                node.ctx.my_idx = WATCHTOWER;
                node.challenge_reveal(
                    &self.env.context,
                    &double_indexed_name(REVEAL_INPUT_TX, OPERATOR, slot),
                    &TransactionStatus::NotFound,
                    slot,
                    &self.data(),
                    ignore_kickoff_decision,
                )
            }

            fn decide(&self, slot: usize, decision: KickoffDecision) {
                self.dispute_core()
                    .set_kickoff_decision(&self.env.context, slot, decision)
                    .unwrap();
            }

            fn mark_pair_used(&self, slot: usize) {
                self.env
                    .context
                    .globals
                    .set_var(
                        &self.watchtower_core_id(),
                        &indexed_name(INIT_CHALLENGE_SLOT, OPERATOR),
                        VariableTypes::Number(slot as u32),
                    )
                    .unwrap();
            }
        }

        fn challenge_tx() -> Transaction {
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::from_consensus(99),
                input: vec![],
                output: vec![],
            }
        }

        fn challenge_txid() -> Txid {
            challenge_tx().compute_txid()
        }

        fn non_fatal() -> BitcoinCoordinatorError {
            BitcoinCoordinatorError::Internal("injected".to_string())
        }

        fn stop_fixture(signed: bool) -> StopFixture {
            let env = TestProgramContextEnv::new("stop-op-won").unwrap();
            env.context.bitcoin_coordinator.use_store(env.storage());
            let other_signer_env = TestProgramContextEnv::new("stop-op-won-signer").unwrap();
            let dir = TestStorageDir::new("stop-op-won-protocol");
            let storage = dir.storage();
            let key_manager = &env.context.key_manager;
            let key = || key_manager.next_keypair(BitcoinKeyType::P2tr).unwrap();

            let signer = key();
            let other_signer = other_signer_env
                .context
                .key_manager
                .next_keypair(BitcoinKeyType::P2tr)
                .unwrap();
            let dispute_aggregated_key = key_manager
                .new_musig2_session(vec![signer, other_signer], signer)
                .unwrap();
            other_signer_env
                .context
                .key_manager
                .new_musig2_session(vec![signer, other_signer], other_signer)
                .unwrap();

            let committee = Committee {
                members: (0..3)
                    .map(|i| MemberData {
                        role: if i == 2 {
                            ParticipantRole::Verifier
                        } else {
                            ParticipantRole::Prover
                        },
                        take_key: key(),
                        dispute_key: key(),
                    })
                    .collect(),
                take_aggregated_key: key(),
                dispute_aggregated_key,
                packet_size: SLOTS as u32,
                stream_denomination: 100_000,
                settings: PacketSettings::default(),
            };

            let committee_id = Uuid::new_v4();
            let dispute_core_id =
                get_dispute_core_pid(committee_id, &committee.members[OPERATOR].take_key);
            let full_penalization_id = get_full_penalization_pid(committee_id);
            let data = DisputeCoreData {
                committee_id,
                member_index: OPERATOR,
                funding_utxo: ("00".repeat(32).parse().unwrap(), 0, None, None),
            };
            let globals = &env.context.globals;
            let set_json = |id: &Uuid, name: &str, value: String| {
                globals
                    .set_var(id, name, VariableTypes::String(value))
                    .unwrap()
            };
            set_json(
                &dispute_core_id,
                &DisputeCoreData::name(),
                serde_json::to_string(&data).unwrap(),
            );
            set_json(
                &committee_id,
                &Committee::name(),
                serde_json::to_string(&committee).unwrap(),
            );
            set_json(
                &full_penalization_id,
                &FullPenalizationData::name(),
                serde_json::to_string(&FullPenalizationData { committee_id }).unwrap(),
            );

            let mut fixture = StopFixture {
                env,
                _other_signer_env: other_signer_env,
                storage,
                _dir: dir,
                committee_id,
                dispute_core_id,
                full_penalization_id,
                full_protocol: Protocol::new("unused"),
                committee,
                signer,
                other_signer,
            };

            // Full penalization graph: the stop transactions of this watchtower for the operator,
            // connected to the disabler directory and to each slot's reveal like production.
            let full = fixture.full_penalization();
            let full_name = full.context().protocol_name.clone();
            let mut protocol = Protocol::new(&full_name);
            let aggregated_output = |value| {
                OutputType::taproot(value, &fixture.committee.dispute_aggregated_key, &[]).unwrap()
            };
            let directory_name =
                double_indexed_name(OP_DISABLER_DIRECTORY_TX, WATCHTOWER, OPERATOR);
            create_transaction_reference(
                &mut protocol,
                &directory_name,
                &mut vec![(
                    "22".repeat(32).parse().unwrap(),
                    0,
                    Some(20_000),
                    Some(aggregated_output(20_000)),
                )],
            )
            .unwrap();
            for slot in 0..SLOTS {
                let reveal_name = double_indexed_name(REVEAL_INPUT_TX, OPERATOR, slot);
                create_transaction_reference(
                    &mut protocol,
                    &reveal_name,
                    &mut vec![(
                        format!("{:064x}", 0x33 + slot).parse().unwrap(),
                        0,
                        Some(30_000),
                        Some(aggregated_output(30_000)),
                    )],
                )
                .unwrap();
                let stop_name = StopFixture::stop_name(slot);
                protocol
                    .add_connection(
                        "from_dis_directory",
                        &directory_name,
                        OutputSpec::Last,
                        &stop_name,
                        InputSpec::Auto(
                            SighashType::taproot_all(),
                            SpendMode::KeyOnly {
                                key_path_sign: SignMode::Aggregate,
                            },
                        ),
                        None,
                        None,
                    )
                    .unwrap();
                protocol
                    .add_connection(
                        "from_reveal_input",
                        &reveal_name,
                        OutputSpec::Index(0),
                        &stop_name,
                        InputSpec::Auto(
                            SighashType::taproot_all(),
                            SpendMode::KeyOnly {
                                key_path_sign: SignMode::Aggregate,
                            },
                        ),
                        None,
                        None,
                    )
                    .unwrap();
                add_speedups(&mut protocol, &stop_name, &fixture.committee).unwrap();
            }
            protocol.compute_minimum_output_values().unwrap();
            protocol
                .build(&fixture.env.context.key_manager, &full_name)
                .unwrap();
            if signed {
                let committee_key = fixture.committee.dispute_aggregated_key;
                committee_sign(
                    &mut protocol,
                    &full_name,
                    &committee_key,
                    &signer,
                    &fixture.env.context.key_manager,
                    &other_signer,
                    &fixture._other_signer_env.context.key_manager,
                );
            }
            full.save_protocol(protocol.clone()).unwrap();
            fixture.full_protocol = protocol;
            fixture
        }

        #[test]
        fn the_named_stop_transaction_is_the_signed_graph_transaction() {
            let fixture = stop_fixture(true);
            let full = fixture.full_penalization();
            let context = &fixture.env.context;
            let name = StopFixture::stop_name(SLOT);

            let (named, speedup) = full.get_transaction_by_name(&name, context).unwrap();
            let (direct, _) = full.stop_operator_won_tx(&name).unwrap();

            assert_eq!(named, direct);
            assert!(speedup.is_none());
            assert_eq!(named.compute_txid(), fixture.stop_txid(SLOT));
            // Both inputs are the committee's key path spends.
            assert!(named.input.iter().all(|input| input.witness.len() == 1));
            // Inputs: the disabler directory output, then the reveal's operator-won enabler.
            let inputs = fixture.full_protocol.inputs(&name).unwrap();
            let value = |index: usize| {
                inputs[index]
                    .output_type()
                    .unwrap()
                    .get_value_or_err()
                    .unwrap()
                    .to_sat()
            };
            assert_eq!(inputs.len(), 2);
            assert_eq!((value(0), value(1)), (20_000, 30_000));
            // Names that are not stop transactions are still refused.
            assert!(matches!(
                full.get_transaction_by_name("NO_SUCH_TX_0_0_0", context),
                Err(BitVMXError::InvalidTransactionName(_))
            ));
        }

        #[test]
        fn a_penalized_operators_reveal_registers_the_stop_transaction_and_no_challenge() {
            let fixture = stop_fixture(true);
            fixture.penalize();
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert_eq!(reaction, RevealReaction::StopDispatched);
            assert_eq!(challenged.get(), 0);
            let stop = fixture.stop_txid(SLOT);
            assert_eq!(fixture.mock().registered(), vec![stop]);
            assert_eq!(
                fixture.mock().registration(stop),
                Some((fixture.stop_context(), MockTxState::ToDispatch))
            );
            assert!(fixture.reports().is_empty());
        }

        #[test]
        fn a_reveal_of_an_operator_that_is_not_penalized_is_challenged() {
            let fixture = stop_fixture(true);
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert_eq!(reaction, RevealReaction::Challenged);
            assert_eq!(challenged.get(), 1);
            assert_eq!(fixture.mock().registered(), vec![challenge_txid()]);
            assert!(fixture.reports().is_empty());
        }

        #[test]
        fn a_stop_transaction_that_cannot_be_built_is_replaced_by_the_challenge() {
            // The graph has no signatures, so building the transaction fails.
            let fixture = stop_fixture(false);
            fixture.penalize();
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert!(matches!(
                reaction,
                RevealReaction::ChallengeDispatched { .. }
            ));
            assert_eq!(challenged.get(), 1);
            assert_eq!(fixture.mock().registered(), vec![challenge_txid()]);
            assert!(fixture.mock().cancelled().is_empty());
            let reports = fixture.reports();
            assert_eq!(reports.len(), 1);
            assert_eq!(
                reports[0].scope,
                ErrorScope::Program(fixture.dispute_core_id)
            );
            assert_eq!(reports[0].kind, ErrorReportKind::NonFatal);
        }

        #[test]
        fn a_partial_registration_is_removed_before_the_challenge() {
            // The subscription was written, then the registration failed.
            let fixture = stop_fixture(true);
            fixture.penalize();
            let stop = fixture.stop_txid(SLOT);
            fixture.mock().fail_next_dispatch_after_monitor(non_fatal());
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert!(matches!(
                reaction,
                RevealReaction::ChallengeDispatched { .. }
            ));
            assert!(!fixture.mock().is_subscribed(stop, &fixture.stop_context()));
            assert_eq!(fixture.mock().registration(stop), None);
            assert_eq!(fixture.mock().registered(), vec![challenge_txid()]);
            // The cancel used the context the stop transaction is registered with.
            let cancelled = fixture.mock().cancelled();
            assert_eq!(cancelled.len(), 1);
            assert_eq!(cancelled[0].context, fixture.stop_context());
            assert_eq!(cancelled[0].targets, vec![MonitorTarget::Transaction(stop)]);
            assert_eq!(challenged.get(), 1);
            assert_eq!(fixture.reports().len(), 1);
        }

        #[test]
        fn a_recorded_registration_that_was_never_broadcast_is_removed_before_the_challenge() {
            // The transaction was recorded, then the registration failed.
            let fixture = stop_fixture(true);
            fixture.penalize();
            let stop = fixture.stop_txid(SLOT);
            fixture.mock().fail_next_dispatch_after_insert(non_fatal());
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert!(matches!(
                reaction,
                RevealReaction::ChallengeDispatched { .. }
            ));
            assert_eq!(fixture.mock().registration(stop), None);
            assert!(!fixture.mock().is_subscribed(stop, &fixture.stop_context()));
            assert_eq!(fixture.mock().registered(), vec![challenge_txid()]);
            assert!(fixture.mock().refused_cancels().is_empty());
        }

        #[test]
        fn an_earlier_failed_registration_is_left_as_it_was_and_the_challenge_goes_on() {
            // The directory fan-out registered the transaction earlier and it failed. The cancel of
            // this attempt is refused (InvalidCancel) and does not change that record.
            let fixture = stop_fixture(true);
            fixture.penalize();
            let stop = fixture.stop_txid(SLOT);
            fixture
                .mock()
                .set_registration(stop, &fixture.stop_context(), MockTxState::Failed);
            fixture.mock().fail_next_dispatch_after_monitor(non_fatal());
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert!(matches!(
                reaction,
                RevealReaction::ChallengeDispatched { .. }
            ));
            assert_eq!(
                fixture.mock().registration(stop),
                Some((fixture.stop_context(), MockTxState::Failed))
            );
            assert_eq!(fixture.mock().refused_cancels(), vec![stop]);
            assert!(fixture.mock().is_subscribed(stop, &fixture.stop_context()));
            assert_eq!(challenged.get(), 1);
        }

        #[test]
        fn a_failed_stop_registration_is_registered_again_by_the_reveal() {
            // A registration of the fan-out that failed (the reveal was not mined yet) is sent again.
            let fixture = stop_fixture(true);
            fixture.penalize();
            let stop = fixture.stop_txid(SLOT);
            fixture
                .mock()
                .set_registration(stop, &fixture.stop_context(), MockTxState::Failed);
            let challenged = Cell::new(0);

            let reaction = fixture.react(None, &challenged).unwrap();

            assert_eq!(reaction, RevealReaction::StopDispatched);
            assert_eq!(
                fixture.mock().registration(stop),
                Some((fixture.stop_context(), MockTxState::ToDispatch))
            );
            assert_eq!(challenged.get(), 0);
        }

        #[test]
        fn a_fatal_registration_error_propagates_without_a_challenge() {
            let fixture = stop_fixture(true);
            fixture.penalize();
            fixture
                .mock()
                .fail_next_dispatch(BitcoinCoordinatorError::StorageBackendError(
                    StorageError::WriteError,
                ));
            let challenged = Cell::new(0);

            let result = fixture.react(None, &challenged);

            assert!(matches!(result, Err(ref e) if is_fatal(e)));
            assert_eq!(challenged.get(), 0);
            assert!(fixture.mock().cancelled().is_empty());
            assert!(fixture.reports().is_empty());
        }

        #[test]
        fn a_failing_cancel_propagates_without_a_challenge() {
            let fixture = stop_fixture(true);
            fixture.penalize();
            fixture.mock().fail_next_dispatch_after_monitor(non_fatal());
            fixture.mock().fail_next_cancel(non_fatal());
            let challenged = Cell::new(0);

            let result = fixture.react(None, &challenged);

            assert!(result.is_err());
            assert_eq!(challenged.get(), 0);
        }

        #[test]
        fn a_failing_challenge_rolls_the_whole_reaction_back_and_the_retry_registers_the_stop() {
            let fixture = stop_fixture(true);
            fixture.penalize();
            let stop = fixture.stop_txid(SLOT);
            let store = fixture.env.storage();
            fixture.mock().fail_next_dispatch_after_monitor(non_fatal());
            let challenged = Cell::new(0);

            // The reaction runs in the step's transaction. The stop attempt fails and is cancelled,
            // then the challenge fails, so the step is rolled back.
            store.begin_global_transaction().unwrap();
            let result = fixture.react(
                Some(BitVMXError::InvalidState("injected".into())),
                &challenged,
            );
            store.rollback_global_transaction().unwrap();

            assert!(result.is_err());
            assert_eq!(challenged.get(), 1);
            assert!(fixture.mock().registered().is_empty());
            assert!(!fixture.mock().is_subscribed(stop, &fixture.stop_context()));
            assert_eq!(fixture.mock().cancelled().len(), 1);

            // The retry stops the operator without a challenge.
            store.begin_global_transaction().unwrap();
            let reaction = fixture.react(None, &challenged).unwrap();
            store.commit_global_transaction().unwrap();
            assert_eq!(reaction, RevealReaction::StopDispatched);
            assert_eq!(fixture.mock().registered(), vec![stop]);
            assert_eq!(challenged.get(), 1);
        }

        #[test]
        fn a_failed_stop_with_a_used_pair_is_an_error_and_never_a_challenge() {
            let fixture = stop_fixture(false);
            fixture.penalize();
            let ignored = RefCell::new(vec![]);

            let result = fixture.react_with_outcome(
                ChallengeOutcome::Skipped(SkipReason::PairUsed {
                    used_slot: SLOT as u32 + 1,
                }),
                &ignored,
            );

            match result {
                Err(BitVMXError::RevealUnprotected { op_index, slot, .. }) => {
                    assert_eq!((op_index, slot), (OPERATOR, SLOT));
                }
                other => panic!("an unprotected reveal must be retried: {other:?}"),
            }
            // The fallback does not depend on this node's kickoff decision.
            assert_eq!(*ignored.borrow(), vec![true]);
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn a_failed_stop_with_a_valid_kickoff_decision_still_registers_the_challenge() {
            let fixture = stop_fixture(false);
            fixture.penalize();
            fixture.decide(SLOT, KickoffDecision::Valid);

            let challenged = fixture.challenge_reveal(SLOT, true);

            // The decision is bypassed: only the used pair can stop the fallback.
            fixture.mark_pair_used(SLOT + 1);
            let used = fixture.challenge_reveal(SLOT, true);
            assert_eq!(
                used.unwrap(),
                ChallengeOutcome::Skipped(SkipReason::PairUsed {
                    used_slot: SLOT as u32 + 1
                })
            );
            // Without the pair record the challenge is attempted, whatever the decision.
            assert!(!matches!(
                challenged,
                Ok(ChallengeOutcome::Skipped(SkipReason::KickoffValid))
            ));
        }

        #[test]
        fn a_reveal_of_an_operator_that_is_not_penalized_may_deliberately_register_nothing() {
            let fixture = stop_fixture(true);
            let ignored = RefCell::new(vec![]);

            let reaction = fixture
                .react_with_outcome(
                    ChallengeOutcome::Skipped(SkipReason::KickoffValid),
                    &ignored,
                )
                .unwrap();

            assert_eq!(reaction, RevealReaction::Skipped(SkipReason::KickoffValid));
            assert_eq!(*ignored.borrow(), vec![false]);
            assert!(fixture.mock().registered().is_empty());
            assert!(fixture.reports().is_empty());
        }

        #[test]
        fn a_validated_or_lazily_disabled_kickoff_is_not_challenged_at_the_reveal() {
            let fixture = stop_fixture(true);
            fixture.decide(SLOT, KickoffDecision::Valid);
            assert_eq!(
                fixture.challenge_reveal(SLOT, false).unwrap(),
                ChallengeOutcome::Skipped(SkipReason::KickoffValid)
            );
            assert_eq!(fixture.reports().len(), 1);

            fixture.decide(SLOT, KickoffDecision::LazyDisabled);
            assert_eq!(
                fixture.challenge_reveal(SLOT, false).unwrap(),
                ChallengeOutcome::Skipped(SkipReason::KickoffLazyDisabled)
            );
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn a_pair_whose_sub_dispute_was_used_is_not_challenged_again_and_a_replay_is_idempotent() {
            let fixture = stop_fixture(true);
            fixture.decide(SLOT, KickoffDecision::Rejected);
            fixture.mark_pair_used(SLOT + 1);

            assert_eq!(
                fixture.challenge_reveal(SLOT, false).unwrap(),
                ChallengeOutcome::Skipped(SkipReason::PairUsed {
                    used_slot: SLOT as u32 + 1
                })
            );
            assert_eq!(fixture.reports().len(), 1);

            // The same slot delivered again is already registered.
            fixture.mark_pair_used(SLOT);
            assert_eq!(
                fixture.challenge_reveal(SLOT, false).unwrap(),
                ChallengeOutcome::Registered { slot: SLOT }
            );
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn a_reveal_without_a_kickoff_decision_is_not_counted_as_validated_when_it_cannot_be_checked(
        ) {
            // The kickoff of this slot is unknown to the protocol, so the fallback validation fails.
            let fixture = stop_fixture(true);

            let result = fixture.challenge_reveal(SLOT, false);

            assert!(
                result.is_err(),
                "a validation error is retried, never a skip: {result:?}"
            );
            assert!(fixture
                .dispute_core()
                .kickoff_decision(&fixture.env.context, SLOT)
                .unwrap()
                .is_none());
        }

        #[test]
        fn a_stop_confirmation_clears_only_the_marker_of_its_own_slot() {
            let fixture = stop_fixture(true);
            let ctx = &fixture.env.context;
            let marker = |slot: Option<u32>| {
                let globals = &ctx.globals;
                match slot {
                    Some(slot) => globals
                        .set_var(
                            &fixture.dispute_core_id,
                            REVEAL_IN_PROGRESS,
                            VariableTypes::Number(slot),
                        )
                        .unwrap(),
                    None => globals
                        .unset_var(&fixture.dispute_core_id, REVEAL_IN_PROGRESS)
                        .unwrap(),
                }
            };
            let current = || {
                ctx.globals
                    .get_var(&fixture.dispute_core_id, REVEAL_IN_PROGRESS)
                    .unwrap()
                    .map(|var| var.number().unwrap())
            };

            // A late stop of an earlier reveal keeps the marker of the later one.
            marker(Some(1));
            assert!(!clear_reveal_in_progress_for_slot(ctx, &fixture.dispute_core_id, 0).unwrap());
            assert_eq!(current(), Some(1));

            assert!(clear_reveal_in_progress_for_slot(ctx, &fixture.dispute_core_id, 1).unwrap());
            assert_eq!(current(), None);

            // Nothing to clear.
            assert!(!clear_reveal_in_progress_for_slot(ctx, &fixture.dispute_core_id, 1).unwrap());
        }

        #[test]
        fn a_double_reveal_is_not_penalized_when_the_first_reveal_output_is_spent() {
            let fixture = stop_fixture(true);
            let node = fixture.dispute_core();
            let ctx = &fixture.env.context;

            // The dispute core knows the START of the first reveal's claim gate.
            let start_name = ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, 0));
            let mut protocol = Protocol::new(&node.context().protocol_name);
            create_transaction_reference(
                &mut protocol,
                &start_name,
                &mut vec![(
                    "44".repeat(32).parse().unwrap(),
                    0,
                    Some(30_000),
                    Some(
                        OutputType::taproot(30_000, &fixture.committee.dispute_aggregated_key, &[])
                            .unwrap(),
                    ),
                )],
            )
            .unwrap();
            protocol.compute_minimum_output_values().unwrap();
            protocol
                .build(&ctx.key_manager, &node.context().protocol_name)
                .unwrap();
            node.save_protocol(protocol).unwrap();
            let start_txid = node.get_transaction_id_by_name(&start_name).unwrap();

            // First reveal: it becomes the reveal in progress.
            assert!(!node.handle_double_reveal(ctx, 0).unwrap());
            assert_eq!(node.get_reveal_in_progress(ctx).unwrap(), Some(0));

            // Its claim START is in a block: the penalty could not confirm, so the second reveal is
            // handled on its own and becomes the reveal in progress.
            let tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![],
                output: vec![],
            };
            fixture.mock().set_transaction_status(
                start_txid,
                TransactionStatus::new(tx, 100, "00".repeat(32).parse().unwrap(), 1),
            );
            assert!(!node.handle_double_reveal(ctx, 1).unwrap());
            assert_eq!(node.get_reveal_in_progress(ctx).unwrap(), Some(1));
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn a_double_reveal_is_penalized_unless_the_first_output_is_known_to_be_spent() {
            let fixture = stop_fixture(true);
            let node = fixture.dispute_core();
            let ctx = &fixture.env.context;
            assert!(!node.handle_double_reveal(ctx, 0).unwrap());

            // Nothing is known about the first reveal's claim START (unsure counts as unspent), so
            // the penalty is attempted. This graph has no penalty transaction, so it fails and the
            // reveal is not reported as handled.
            assert!(node.handle_double_reveal(ctx, 1).is_err());
            assert_eq!(node.get_reveal_in_progress(ctx).unwrap(), Some(0));
        }

        #[test]
        fn the_reveal_of_a_penalized_operator_is_recognized_before_the_double_reveal_check() {
            let fixture = stop_fixture(true);
            let node = fixture.dispute_core();
            assert!(!node
                .penalized_operator_reveal(&fixture.env.context)
                .unwrap());
            fixture.penalize();
            assert!(node
                .penalized_operator_reveal(&fixture.env.context)
                .unwrap());
        }

        const PAIR_SLOTS: usize = 4;

        fn reference_txid(seed: usize) -> Txid {
            format!("{:064x}", seed).parse().unwrap()
        }

        fn empty_tx() -> Transaction {
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![],
                output: vec![],
            }
        }

        fn confirmed(tx: Transaction) -> TransactionStatus {
            TransactionStatus::new(tx, 100, "00".repeat(32).parse().unwrap(), 1)
        }

        /// The fixture with the operator's dispute core graph the reveal handlers read: the
        /// reveals, their claim START, the kickoffs, a CHALLENGE_NO_SETTLED_TX of this watchtower
        /// and a signed TWO_DISPUTE_PENALIZATION_TX for every pair. Every kickoff was validated,
        /// so the normal reaction to a reveal registers nothing, and every reveal is confirmed.
        fn pair_fixture(signed: bool) -> StopFixture {
            let fixture = stop_fixture(signed);
            let node = fixture.dispute_core();
            let id = node.context().protocol_name.clone();
            let mut protocol = Protocol::new(&id);
            let output = |value| {
                OutputType::taproot(value, &fixture.committee.dispute_aggregated_key, &[]).unwrap()
            };
            let reference = |protocol: &mut Protocol, name: &str, seed: usize| {
                create_transaction_reference(
                    protocol,
                    name,
                    &mut vec![(
                        reference_txid(seed),
                        0,
                        Some(30_000 + seed as u64),
                        Some(output(30_000 + seed as u64)),
                    )],
                )
                .unwrap();
            };
            for slot in 0..PAIR_SLOTS {
                reference(
                    &mut protocol,
                    &indexed_name(REVEAL_INPUT_TX, slot),
                    0x100 + slot,
                );
                reference(
                    &mut protocol,
                    &ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, slot)),
                    0x200 + slot,
                );
                reference(
                    &mut protocol,
                    &indexed_name(REIMBURSEMENT_KICKOFF_TX, slot),
                    0x300 + slot,
                );
                reference(
                    &mut protocol,
                    &double_indexed_name(CHALLENGE_NO_SETTLED_TX, slot, WATCHTOWER),
                    0x400 + slot,
                );
            }
            for first in 0..PAIR_SLOTS {
                for second in first + 1..PAIR_SLOTS {
                    let name = double_indexed_name(TWO_DISPUTE_PENALIZATION_TX, first, second);
                    for (label, slot) in [("prev_reveal", first), ("last_reveal", second)] {
                        protocol
                            .add_connection(
                                label,
                                &indexed_name(REVEAL_INPUT_TX, slot),
                                OutputSpec::Index(0),
                                &name,
                                InputSpec::Auto(
                                    SighashType::taproot_all(),
                                    SpendMode::KeyOnly {
                                        key_path_sign: SignMode::Aggregate,
                                    },
                                ),
                                None,
                                None,
                            )
                            .unwrap();
                    }
                    add_speedups(&mut protocol, &name, &fixture.committee).unwrap();
                }
            }
            protocol.compute_minimum_output_values().unwrap();
            protocol
                .build(&fixture.env.context.key_manager, &id)
                .unwrap();
            committee_sign(
                &mut protocol,
                &id,
                &fixture.committee.dispute_aggregated_key,
                &fixture.signer,
                &fixture.env.context.key_manager,
                &fixture.other_signer,
                &fixture._other_signer_env.context.key_manager,
            );
            node.save_protocol(protocol).unwrap();

            for slot in 0..PAIR_SLOTS {
                fixture.decide(slot, KickoffDecision::Valid);
                fixture.confirm(&indexed_name(REVEAL_INPUT_TX, slot));
            }
            fixture
        }

        impl StopFixture {
            /// The id the graph and the monitor know a transaction by. The references to
            /// transactions of the operator carry the id they were created with.
            fn txid_of(&self, name: &str) -> Txid {
                for (prefix, base) in [(REVEAL_INPUT_TX, 0x100), (REIMBURSEMENT_KICKOFF_TX, 0x300)]
                {
                    if let Some(slot) = name.strip_prefix(&format!("{prefix}_")) {
                        if let Ok(slot) = slot.parse::<usize>() {
                            return reference_txid(base + slot);
                        }
                    }
                }
                if let Some(rest) = name.strip_prefix(&format!("{CHALLENGE_NO_SETTLED_TX}_")) {
                    if let Some(slot) = rest.split('_').next().and_then(|s| s.parse::<usize>().ok())
                    {
                        return reference_txid(0x400 + slot);
                    }
                }
                if let Some(slot) = name
                    .strip_prefix(REVEAL_CLAIM_GATE)
                    .and_then(|rest| rest.strip_prefix('_'))
                    .and_then(|rest| rest.split('_').next())
                    .and_then(|slot| slot.parse::<usize>().ok())
                {
                    if name.ends_with("START") {
                        return reference_txid(0x200 + slot);
                    }
                }
                self.dispute_core()
                    .get_transaction_id_by_name(name)
                    .unwrap()
            }

            fn tx_named(&self, name: &str) -> Transaction {
                self.dispute_core()
                    .load_protocol()
                    .unwrap()
                    .transaction_by_name(name)
                    .unwrap()
                    .clone()
            }

            /// The id the handlers compute from the graph transaction.
            fn computed_txid(&self, name: &str) -> Txid {
                self.dispute_core()
                    .get_transaction_id_by_name(name)
                    .unwrap()
            }

            /// Sets the status by both ids of a reference, as handlers may read either.
            fn set_status(&self, name: &str, status: TransactionStatus) {
                self.mock()
                    .set_transaction_status(self.txid_of(name), status.clone());
                self.mock()
                    .set_transaction_status(self.computed_txid(name), status);
            }

            fn confirm(&self, name: &str) {
                self.set_status(name, confirmed(self.tx_named(name)));
            }

            fn reveal(slot: usize) -> String {
                indexed_name(REVEAL_INPUT_TX, slot)
            }

            fn start(slot: usize) -> String {
                ClaimGate::tx_start(&indexed_name(REVEAL_CLAIM_GATE, slot))
            }

            fn two_dispute(first: usize, second: usize) -> String {
                double_indexed_name(TWO_DISPUTE_PENALIZATION_TX, first, second)
            }

            fn reveal_news(&self, slot: usize) -> Result<ResultDisposition, BitVMXError> {
                self.dispute_core().notify_news(
                    self.txid_of(&Self::reveal(slot)),
                    None,
                    confirmed(empty_tx()),
                    String::new(),
                    &self.env.context,
                )
            }

            /// News about a transaction of the graph, as the monitor sends it.
            fn tx_news(&self, name: &str) -> Result<ResultDisposition, BitVMXError> {
                self.dispute_core().notify_news(
                    self.txid_of(name),
                    None,
                    confirmed(self.tx_named(name)),
                    String::new(),
                    &self.env.context,
                )
            }

            /// News of the spend of output 0 of a reveal by `spender`.
            fn spend_news(
                &self,
                slot: usize,
                spender: &str,
            ) -> Result<ResultDisposition, BitVMXError> {
                self.dispute_core().notify_news(
                    self.txid_of(&Self::reveal(slot)),
                    Some(0),
                    confirmed(self.tx_named(spender)),
                    String::new(),
                    &self.env.context,
                )
            }

            fn unreachable_news(&self, slot: usize) -> Result<(), BitVMXError> {
                self.dispute_core().notify_error_news(
                    ErrorNews::Monitor(MonitorNews::new(
                        MonitorTarget::SpendingUtxo(OutPoint {
                            txid: self.txid_of(&Self::reveal(slot)),
                            vout: 0,
                        }),
                        String::new(),
                        NewsKind::ProbablyUnreachableUTXO,
                    )),
                    &self.env.context,
                )
            }

            fn dispatch_error_news(&self, name: &str) -> Result<(), BitVMXError> {
                self.dispute_core().notify_error_news(
                    ErrorNews::Coordinator(CoordinatorNews::DispatchError {
                        txid: self.txid_of(name),
                        context: String::new(),
                    }),
                    &self.env.context,
                )
            }

            fn slot_var(&self, name: &str, slot: usize) -> Option<u32> {
                self.env
                    .context
                    .globals
                    .get_var(&self.dispute_core_id, &indexed_name(name, slot))
                    .unwrap()
                    .map(|var| var.number().unwrap())
            }

            fn pair_record(&self, name: &str, first: usize, second: usize) -> bool {
                self.dispute_core()
                    .has_pair_record(&self.env.context, name, first, second)
                    .unwrap()
            }

            fn marker(&self) -> Option<u32> {
                self.dispute_core()
                    .get_reveal_in_progress(&self.env.context)
                    .unwrap()
            }

            /// Whether the penalty of the pair is registered with the coordinator.
            fn registered_two_dispute(&self, first: usize, second: usize) -> bool {
                self.mock()
                    .registered()
                    .contains(&self.txid_of(&Self::two_dispute(first, second)))
            }

            fn spend_subscriptions(&self) -> Vec<Txid> {
                self.mock()
                    .monitored()
                    .into_iter()
                    .flat_map(|monitor| monitor.targets)
                    .filter_map(|target| match target {
                        MonitorTarget::SpendingUtxo(outpoint) if outpoint.vout == 0 => {
                            Some(outpoint.txid)
                        }
                        _ => None,
                    })
                    .collect()
            }
        }

        #[test]
        fn a_double_reveal_registers_the_penalty_and_tracks_both_slots_as_a_pair() {
            let fixture = pair_fixture(true);

            // The first reveal is the reveal in progress and gets its normal reaction.
            fixture.reveal_news(0).unwrap();
            assert_eq!(fixture.marker(), Some(0));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 0), Some(1));
            assert!(fixture.mock().registered().is_empty());

            // The second one is penalized: registered, both slots paired, marker gone, spends
            // of both outputs watched, and no reaction of its own.
            fixture.reveal_news(1).unwrap();
            assert!(fixture.registered_two_dispute(0, 1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), Some(0));
            assert_eq!(fixture.marker(), None);
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), None);
            let subscriptions = fixture.spend_subscriptions();
            assert!(subscriptions.contains(&fixture.computed_txid(&StopFixture::reveal(0))));
            assert!(subscriptions.contains(&fixture.computed_txid(&StopFixture::reveal(1))));
        }

        #[test]
        fn a_confirmed_double_reveal_penalty_is_recorded_without_penalizing_the_operator() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();

            let two_dispute = StopFixture::two_dispute(0, 1);
            fixture.confirm(&two_dispute);
            fixture.tx_news(&two_dispute).unwrap();

            assert!(fixture.pair_record(TWO_DISPUTE_CONFIRMED, 0, 1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), None);
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), None);
            assert_eq!(fixture.slot_var(TWO_DISPUTE_DONE, 0), Some(1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_DONE, 1), Some(0));
            assert!(!fixture
                .dispute_core()
                .penalized_operator_reveal(&fixture.env.context)
                .unwrap());
            assert_eq!(fixture.reports().len(), 2, "the penalty is reported once");

            // The same news again changes nothing.
            fixture.tx_news(&two_dispute).unwrap();
            assert_eq!(fixture.reports().len(), 2);
        }

        #[test]
        fn reveals_after_a_penalized_pair_are_handled_normally_and_can_pair_among_themselves() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            let two_dispute = StopFixture::two_dispute(0, 1);
            fixture.confirm(&two_dispute);
            fixture.tx_news(&two_dispute).unwrap();
            let registered = fixture.mock().registered().len();

            // A new reveal is a first reveal: normal reaction, no stop and no new penalty.
            fixture.reveal_news(2).unwrap();
            assert_eq!(fixture.marker(), Some(2));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 2), Some(1));
            assert_eq!(fixture.mock().registered().len(), registered);

            // The next one pairs with it.
            fixture.reveal_news(3).unwrap();
            assert!(fixture.registered_two_dispute(2, 3));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 3), Some(2));
        }

        #[test]
        fn replayed_reveal_news_is_idempotent_while_the_pair_is_pending_and_after_it_confirmed() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            let registered = fixture.mock().registered();

            fixture.reveal_news(1).unwrap();
            fixture.reveal_news(0).unwrap();
            assert_eq!(fixture.mock().registered(), registered);
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), Some(0));

            let two_dispute = StopFixture::two_dispute(0, 1);
            fixture.confirm(&two_dispute);
            fixture.tx_news(&two_dispute).unwrap();
            fixture.reveal_news(1).unwrap();
            assert_eq!(fixture.mock().registered(), registered);
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), None);
        }

        #[test]
        fn a_penalty_that_cannot_be_registered_is_an_error_and_leaves_no_pair() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.mock().fail_next_dispatch_after_monitor(non_fatal());

            assert!(fixture.reveal_news(1).is_err());

            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), None);
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), None);
            assert_eq!(fixture.marker(), Some(0), "the next delivery pairs again");
            assert!(!fixture.registered_two_dispute(0, 1));
            // The retry registers it.
            fixture.reveal_news(1).unwrap();
            assert!(fixture.registered_two_dispute(0, 1));
        }

        #[test]
        fn a_claim_start_that_won_the_race_releases_the_pair_and_the_surviving_reveal_reacts_once()
        {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            // The status of START(0) cannot be read, so unsure counts as unspent.
            fixture.reveal_news(1).unwrap();
            assert!(fixture.registered_two_dispute(0, 1));

            // START(0) is in a block and its spend is reported.
            fixture.confirm(&StopFixture::start(0));
            fixture.spend_news(0, &StopFixture::start(0)).unwrap();

            assert!(fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), None);
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), None);
            assert_eq!(fixture.marker(), Some(1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), Some(1));
            assert!(
                !fixture.registered_two_dispute(0, 1),
                "the penalty is cancelled"
            );
            assert!(
                fixture.mock().registered().is_empty(),
                "and no new one is registered"
            );

            // The same spend again changes nothing.
            fixture.spend_news(0, &StopFixture::start(0)).unwrap();
            assert_eq!(fixture.marker(), Some(1));
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn an_output_spent_before_the_indexed_window_releases_an_unconfirmed_pair() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            fixture.confirm(&StopFixture::start(0));

            fixture.unreachable_news(0).unwrap();

            assert!(fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.marker(), Some(1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), Some(1));
        }

        #[test]
        fn a_penalty_that_failed_to_dispatch_releases_the_pair_once() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();

            fixture
                .dispatch_error_news(&StopFixture::two_dispute(0, 1))
                .unwrap();

            assert!(fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), None);
            // Neither output is known to be spent: both reveals get their normal reaction, each
            // once, and the released pair is not paired again.
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 0), Some(1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), Some(1));
            assert_eq!(fixture.marker(), Some(1));
            assert!(fixture.mock().registered().is_empty());

            fixture
                .dispatch_error_news(&StopFixture::two_dispute(0, 1))
                .unwrap();
            assert_eq!(fixture.marker(), Some(1));
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn an_unreachable_output_keeps_a_penalty_that_is_confirmed_or_in_the_mempool() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            let two_dispute = StopFixture::two_dispute(0, 1);

            fixture.mock().set_transaction_status(
                fixture.txid_of(&two_dispute),
                TransactionStatus::InMempool,
            );
            fixture.unreachable_news(0).unwrap();
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert!(!fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));

            fixture.confirm(&two_dispute);
            fixture.unreachable_news(0).unwrap();
            assert!(fixture.pair_record(TWO_DISPUTE_CONFIRMED, 0, 1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), None);
            assert_eq!(
                fixture.slot_var(REVEAL_REACTED, 1),
                None,
                "no reaction runs"
            );
        }

        #[test]
        fn a_replayed_reveal_of_a_pending_pair_still_does_the_release_work() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            fixture.confirm(&StopFixture::start(0));

            // No spend news ever arrived: the replay itself repairs the pair.
            fixture.reveal_news(1).unwrap();

            assert!(fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.marker(), Some(1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), Some(1));
        }

        #[test]
        fn a_release_that_cannot_read_the_surviving_reveal_keeps_the_state_and_completes_later() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            fixture.confirm(&StopFixture::start(0));
            fixture.set_status(&StopFixture::reveal(1), TransactionStatus::NotFound);
            let store = fixture.env.storage();

            // The step runs in a transaction that is rolled back on error.
            store.begin_global_transaction().unwrap();
            let result = fixture.spend_news(0, &StopFixture::start(0));
            store.rollback_global_transaction().unwrap();

            assert!(result.is_err());
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), Some(0));
            assert!(!fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), None);

            fixture.confirm(&StopFixture::reveal(1));
            store.begin_global_transaction().unwrap();
            fixture.spend_news(0, &StopFixture::start(0)).unwrap();
            store.commit_global_transaction().unwrap();
            assert!(fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), Some(1));
        }

        #[test]
        fn a_released_reveal_pairs_with_the_reveal_that_arrived_in_the_meantime() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            // Reveal 2 arrives while (0,1) is pending: it is the reveal in progress.
            fixture.reveal_news(2).unwrap();
            assert_eq!(fixture.marker(), Some(2));

            fixture.confirm(&StopFixture::start(0));
            fixture.spend_news(0, &StopFixture::start(0)).unwrap();

            // Reveal 1 is paired with reveal 2: protected by the new penalty, no reaction of its own.
            assert!(fixture.registered_two_dispute(1, 2));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), Some(2));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), None);
            assert!(fixture
                .spend_subscriptions()
                .contains(&fixture.computed_txid(&StopFixture::reveal(2))));
        }

        #[test]
        fn a_delayed_dispatch_error_does_not_release_a_penalty_that_is_confirmed_now() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            let penalty = StopFixture::two_dispute(0, 1);
            fixture.confirm(&penalty);

            fixture.dispatch_error_news(&penalty).unwrap();

            assert!(fixture.pair_record(TWO_DISPUTE_CONFIRMED, 0, 1));
            assert!(!fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), None);
        }

        #[test]
        fn a_dispatch_error_keeps_a_penalty_that_is_in_the_mempool_and_a_failed_read_is_retried() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            let penalty = StopFixture::two_dispute(0, 1);
            fixture.set_status(&penalty, TransactionStatus::InMempool);

            fixture.dispatch_error_news(&penalty).unwrap();
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert!(!fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));

            fixture.mock().fail_next_get_transaction(non_fatal());
            assert!(fixture.dispatch_error_news(&penalty).is_err());
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert!(!fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
        }

        #[test]
        fn a_failed_status_read_during_recovery_keeps_the_pair_for_a_retry() {
            let fixture = pair_fixture(true);
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            fixture.confirm(&StopFixture::start(0));
            fixture.mock().fail_next_get_transaction(non_fatal());
            let store = fixture.env.storage();

            store.begin_global_transaction().unwrap();
            let result = fixture.spend_news(0, &StopFixture::start(0));
            match &result {
                Ok(_) => store.commit_global_transaction().unwrap(),
                Err(_) => store.rollback_global_transaction().unwrap(),
            }

            assert!(result.is_err(), "a failed read is retried, got {result:?}");
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), Some(0));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), None);
            assert!(!fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));

            // The retry completes the release.
            fixture.spend_news(0, &StopFixture::start(0)).unwrap();
            assert!(fixture.pair_record(TWO_DISPUTE_RELEASED, 0, 1));
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 1), Some(1));
        }

        #[test]
        fn spend_news_without_a_pair_does_not_run_the_reveal_path() {
            let fixture = pair_fixture(true);

            fixture.spend_news(0, &StopFixture::start(0)).unwrap();
            assert_eq!(fixture.marker(), None);
            assert_eq!(fixture.slot_var(REVEAL_REACTED, 0), None);
            assert!(fixture.mock().registered().is_empty());

            // Neither does an unrelated output of a pair's reveal.
            fixture.reveal_news(0).unwrap();
            fixture.reveal_news(1).unwrap();
            let registered = fixture.mock().registered();
            fixture
                .dispute_core()
                .notify_news(
                    fixture.txid_of(&StopFixture::reveal(0)),
                    Some(1),
                    confirmed(fixture.tx_named(&StopFixture::start(0))),
                    String::new(),
                    &fixture.env.context,
                )
                .unwrap();
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 0), Some(1));
            assert_eq!(fixture.mock().registered(), registered);
        }

        #[test]
        fn a_stop_for_an_earlier_reveal_then_a_later_reveal_of_a_penalized_operator() {
            let fixture = pair_fixture(true);
            fixture.penalize();
            let full = fixture.full_penalization();
            let confirm_stop = |slot: usize| {
                full.notify_news(
                    fixture.stop_txid(slot),
                    None,
                    confirmed(empty_tx()),
                    String::new(),
                    &fixture.env.context,
                )
                .unwrap();
            };
            let set_marker = |slot: u32| {
                fixture
                    .env
                    .context
                    .globals
                    .set_var(
                        &fixture.dispute_core_id,
                        REVEAL_IN_PROGRESS,
                        VariableTypes::Number(slot),
                    )
                    .unwrap();
            };

            // The marker of the reveal that was stopped is cleared by its own confirmation.
            set_marker(0);
            confirm_stop(0);
            assert_eq!(fixture.marker(), None);

            // A stop that confirms late does not clear the marker of a later reveal.
            set_marker(1);
            confirm_stop(0);
            assert_eq!(fixture.marker(), Some(1));

            // The reveal of the penalized operator is stopped, whatever the marker says, and no
            // double reveal penalty is registered.
            fixture.reveal_news(1).unwrap();
            // The stub transactions of this fixture are alike, so a double reveal penalty is
            // told apart by what it records: the pair and the marker.
            assert_eq!(fixture.mock().registered().len(), 1);
            assert_eq!(fixture.marker(), Some(1));
            assert_eq!(fixture.slot_var(TWO_DISPUTE_PAIR, 1), None);
        }

        #[test]
        fn a_penalized_operators_reveal_is_retried_until_the_stop_is_registered() {
            let fixture = pair_fixture(true);
            fixture.penalize();
            // This pair already used its sub-dispute for another slot: the stop is the only
            // protection, so a failed stop must not be reported as handled.
            fixture.mark_pair_used(0);
            fixture.mock().fail_next_dispatch_after_monitor(non_fatal());
            let store = fixture.env.storage();

            store.begin_global_transaction().unwrap();
            let result = fixture.reveal_news(1);
            store.rollback_global_transaction().unwrap();
            assert!(
                matches!(result, Err(BitVMXError::RevealUnprotected { .. })),
                "{result:?}"
            );
            assert!(fixture.mock().registered().is_empty());

            // The next delivery registers the stop.
            store.begin_global_transaction().unwrap();
            fixture.reveal_news(1).unwrap();
            store.commit_global_transaction().unwrap();
            assert_eq!(fixture.mock().registered(), vec![fixture.stop_txid(1)]);
        }

        #[test]
        fn the_challenge_of_a_penalized_operators_reveal_ignores_the_kickoff_decision() {
            let fixture = pair_fixture(true);
            let node = fixture.dispute_core();
            let ctx = &fixture.env.context;
            let registered = Cell::new(0);
            let register = || {
                registered.set(registered.get() + 1);
                Ok(ChallengeOutcome::Registered { slot: SLOT })
            };

            // A validated kickoff is skipped, and registration is not even attempted.
            let skipped = node.challenge_reveal_with(ctx, SLOT, false, register);
            assert_eq!(
                skipped.unwrap(),
                ChallengeOutcome::Skipped(SkipReason::KickoffValid)
            );
            assert_eq!(registered.get(), 0);

            // The fallback of a penalized operator registers it anyway.
            let outcome = node
                .challenge_reveal_with(ctx, SLOT, true, register)
                .unwrap();
            assert_eq!(outcome, ChallengeOutcome::Registered { slot: SLOT });
            assert_eq!(registered.get(), 1);

            // A rejected kickoff registers it too.
            fixture.decide(SLOT, KickoffDecision::Rejected);
            node.challenge_reveal_with(ctx, SLOT, false, register)
                .unwrap();
            assert_eq!(registered.get(), 2);
        }

        #[test]
        fn a_pair_used_before_the_guard_existed_is_recognized_from_its_slot() {
            // Only INIT_CHALLENGE_SLOT, as an earlier version left it.
            let fixture = stop_fixture(true);
            fixture.decide(SLOT, KickoffDecision::Rejected);
            fixture.mark_pair_used(SLOT + 1);

            assert_eq!(
                fixture.challenge_reveal(SLOT, false).unwrap(),
                ChallengeOutcome::Skipped(SkipReason::PairUsed {
                    used_slot: SLOT as u32 + 1
                })
            );
            assert!(fixture.mock().registered().is_empty());
            // The evidence is untouched, and an actual replay of the same slot is idempotent.
            assert_eq!(
                fixture
                    .env
                    .context
                    .globals
                    .get_var(
                        &fixture.watchtower_core_id(),
                        &indexed_name(INIT_CHALLENGE_SLOT, OPERATOR)
                    )
                    .unwrap()
                    .unwrap()
                    .number()
                    .unwrap(),
                SLOT as u32 + 1
            );
            fixture.mark_pair_used(SLOT);
            assert_eq!(
                fixture.challenge_reveal(SLOT, false).unwrap(),
                ChallengeOutcome::Registered { slot: SLOT }
            );
        }

        #[test]
        fn a_watchtower_that_did_not_challenge_leaves_its_stopper_to_the_operator() {
            let fixture = pair_fixture(true);

            // Its kickoff was validated: the reveal registers nothing.
            fixture.reveal_news(1).unwrap();
            assert!(fixture.mock().registered().is_empty());

            // The operator consumes its stopper after the timelock, and the claim then starts:
            // this watchtower has nothing to stop.
            fixture
                .tx_news(&double_indexed_name(CHALLENGE_NO_SETTLED_TX, 1, WATCHTOWER))
                .unwrap();
            fixture.tx_news(&StopFixture::start(1)).unwrap();
            assert!(fixture.mock().registered().is_empty());
        }

        #[test]
        fn the_stop_transaction_has_the_txid_of_the_directory_fan_out() {
            // The fan-out builds `stop_operator_won_tx` for every slot and the reveal reaction builds
            // the same transaction through the named route.
            let fixture = stop_fixture(true);
            let full = fixture.full_penalization();
            for slot in 0..SLOTS {
                let name = StopFixture::stop_name(slot);
                let fan_out = full.stop_operator_won_tx(&name).unwrap().0;
                let (tx, _, program_id) = fixture
                    .dispute_core()
                    .transaction_for(
                        &fixture.env.context,
                        &DisputeCoreTxType::PenalizationStopOperatorWon {
                            wt_index: WATCHTOWER,
                            op_index: OPERATOR,
                            slot_index: slot,
                        },
                    )
                    .unwrap();
                assert_eq!(tx.compute_txid(), fan_out.compute_txid());
                assert_eq!(tx, fan_out);
                assert_eq!(program_id, fixture.full_penalization_id);
            }
        }
    }

    // ---- scheduling of the lazy disablers of penalized operators ----

    const PROTECTION_SLOTS: usize = 4;
    // The full penalization graph of the fixture has no lazy disabler for this slot
    const SLOT_WITHOUT_LAZY_DISABLER: usize = 3;
    const WATCHTOWER: usize = 2;
    const OPERATOR: usize = 0;

    struct ProtectionFixture {
        env: TestProgramContextEnv,
        _other_signer_env: TestProgramContextEnv,
        storage: std::rc::Rc<storage_backend::storage::Storage>,
        _dir: TestStorageDir,
        committee_id: Uuid,
        dispute_core_id: Uuid,
        full_penalization_id: Uuid,
        dispute_protocol: Protocol,
        full_protocol: Protocol,
        committee: Committee,
    }

    impl ProtectionFixture {
        fn dispute_core(&self, my_idx: usize) -> DisputeCoreProtocol {
            match new_protocol_type(
                self.dispute_core_id,
                PROGRAM_TYPE_DISPUTE_CORE,
                my_idx,
                self.storage.clone(),
            )
            .unwrap()
            {
                ProtocolType::DisputeCoreProtocol(protocol) => protocol,
                _ => unreachable!(),
            }
        }

        fn full_penalization(
            &self,
            my_idx: usize,
        ) -> crate::program::protocols::union::full_penalization::FullPenalizationProtocol {
            match new_protocol_type(
                self.full_penalization_id,
                PROGRAM_TYPE_FULL_PENALIZATION,
                my_idx,
                self.storage.clone(),
            )
            .unwrap()
            {
                ProtocolType::FullPenalizationProtocol(protocol) => protocol,
                _ => unreachable!(),
            }
        }

        fn kickoff_status(&self, slot: usize, height: u32) -> (TransactionStatus, Txid, String) {
            let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
            let tx = self
                .dispute_protocol
                .transaction_by_name(&name)
                .unwrap()
                .clone();
            let txid = tx.compute_txid();
            (
                TransactionStatus::new(tx, height, "00".repeat(32).parse().unwrap(), 1),
                txid,
                name,
            )
        }

        fn short_timelock(&self) -> u32 {
            self.committee.settings.short_timelock as u32
        }

        fn lazy_name(&self, slot: usize) -> String {
            triple_indexed_name(OP_LAZY_DISABLER_TX, WATCHTOWER, OPERATOR, slot)
        }

        fn lazy_txid(&self, slot: usize) -> Txid {
            self.full_protocol
                .transaction_by_name(&self.lazy_name(slot))
                .unwrap()
                .compute_txid()
        }

        fn challenge_txid(&self, slot: usize) -> Txid {
            self.dispute_protocol
                .transaction_by_name(&indexed_name(CHALLENGE_TX, slot))
                .unwrap()
                .compute_txid()
        }

        // Dispatches of this transaction: (target block height)
        fn dispatches(&self, txid: Txid) -> Vec<Option<u32>> {
            self.env
                .context
                .bitcoin_coordinator
                .dispatched()
                .into_iter()
                .filter(|dispatch| dispatch.tx.compute_txid() == txid)
                .map(|dispatch| dispatch.target_block_height)
                .collect()
        }

        fn total_dispatches(&self) -> usize {
            self.env.context.bitcoin_coordinator.dispatched().len()
        }

        fn penalize(&self) -> PenalizedMember {
            let penalized = PenalizedMember {
                member_index: OPERATOR,
                role: ParticipantRole::Prover,
                challenger_index: WATCHTOWER,
            };
            save_penalized_member(&self.env.context, self.committee_id, &penalized).unwrap();
            penalized
        }
    }

    // The committee's setup signing over every aggregated message of `protocol`
    fn committee_sign(
        protocol: &mut Protocol,
        id: &str,
        aggregated: &PublicKey,
        signer: &PublicKey,
        key_manager: &std::rc::Rc<key_manager::key_manager::KeyManager>,
        other_signer: &PublicKey,
        other_key_manager: &std::rc::Rc<key_manager::key_manager::KeyManager>,
    ) {
        let secp = Secp256k1::new();
        let message_ids: Vec<String> = key_manager
            .get_my_pub_nonces(aggregated, id)
            .unwrap()
            .into_iter()
            .map(|(message_id, _)| message_id)
            .collect();
        assert!(!message_ids.is_empty());
        for message_id in &message_ids {
            let (rest, leaf) = message_id
                .strip_prefix("tx:")
                .unwrap()
                .rsplit_once("_sx:")
                .unwrap();
            let (name, input) = rest.rsplit_once("_ix:").unwrap();
            let (input, leaf): (usize, usize) = (input.parse().unwrap(), leaf.parse().unwrap());
            let message = protocol
                .get_hashed_message(name, input as u32, leaf as u32)
                .unwrap()
                .unwrap();
            // The key path message follows the last leaf and is tweaked by the leaves' root
            let output_type = protocol.inputs(name).unwrap()[input]
                .output_type()
                .unwrap()
                .clone();
            let tweak = match &output_type {
                OutputType::Taproot {
                    internal_key,
                    leaves,
                    ..
                } if leaf == leaves.len() => {
                    let spend_info = protocol_builder::scripts::build_taproot_spend_info(
                        &secp,
                        &XOnlyPublicKey::from(*internal_key),
                        leaves,
                    )
                    .unwrap();
                    let tweak = bitcoin::TapTweakHash::from_key_and_tweak(
                        XOnlyPublicKey::from(*internal_key),
                        spend_info.merkle_root(),
                    )
                    .to_scalar();
                    Some(
                        key_manager::musig2::secp256k1::Scalar::from_be_bytes(tweak.to_be_bytes())
                            .unwrap(),
                    )
                }
                _ => None,
            };
            other_key_manager
                .generate_nonce(message_id, message.as_ref().to_vec(), aggregated, id, tweak)
                .unwrap();
        }
        let my_nonces = key_manager.get_my_pub_nonces(aggregated, id).unwrap();
        let other_nonces = other_key_manager.get_my_pub_nonces(aggregated, id).unwrap();
        key_manager
            .aggregate_nonces(
                aggregated,
                id,
                HashMap::from([(*other_signer, other_nonces)]),
            )
            .unwrap();
        other_key_manager
            .aggregate_nonces(aggregated, id, HashMap::from([(*signer, my_nonces)]))
            .unwrap();
        let other_partials = other_key_manager
            .get_my_partial_signatures(aggregated, id)
            .unwrap();
        key_manager
            .save_partial_signatures_multi(
                aggregated,
                id,
                HashMap::from([(*other_signer, other_partials)]),
            )
            .unwrap();
        protocol.sign(key_manager, id).unwrap();
    }

    fn protection_fixture() -> ProtectionFixture {
        let env = TestProgramContextEnv::new("dispute-protection").unwrap();
        let other_signer_env = TestProgramContextEnv::new("dispute-protection-signer").unwrap();
        let dir = TestStorageDir::new("dispute-protection-protocol");
        let storage = dir.storage();
        let key_manager = &env.context.key_manager;
        let key = || key_manager.next_keypair(BitcoinKeyType::P2tr).unwrap();
        let wots = |size| {
            PublicKeyType::Winternitz(
                key_manager
                    .next_winternitz(size, WinternitzType::HASH160)
                    .unwrap(),
            )
        };

        let signer = key();
        let other_signer = other_signer_env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let dispute_aggregated_key = key_manager
            .new_musig2_session(vec![signer, other_signer], signer)
            .unwrap();
        other_signer_env
            .context
            .key_manager
            .new_musig2_session(vec![signer, other_signer], other_signer)
            .unwrap();

        let committee = Committee {
            members: (0..3)
                .map(|i| MemberData {
                    role: if i == 2 {
                        ParticipantRole::Verifier
                    } else {
                        ParticipantRole::Prover
                    },
                    take_key: key(),
                    dispute_key: key(),
                })
                .collect(),
            take_aggregated_key: key(),
            dispute_aggregated_key,
            packet_size: PROTECTION_SLOTS as u32,
            stream_denomination: 100_000,
            settings: PacketSettings::default(),
        };
        let keys: Vec<ParticipantKeys> = (0..3)
            .map(|member| {
                let mut mapping = vec![(SPEEDUP_KEY.to_string(), PublicKeyType::Public(key()))];
                for slot in 0..PROTECTION_SLOTS {
                    mapping.push((indexed_name(CHALLENGE_KEY, slot), wots(1)));
                    if member == OPERATOR {
                        mapping.push((indexed_name(SLOT_ID_KEY, slot), wots(4)));
                        mapping.push((indexed_name(PEGOUT_ID_KEY, slot), wots(32)));
                    }
                }
                ParticipantKeys::new(mapping, vec![]).unwrap()
            })
            .collect();

        let committee_id = Uuid::new_v4();
        let dispute_core_id =
            get_dispute_core_pid(committee_id, &committee.members[OPERATOR].take_key);
        let full_penalization_id = get_full_penalization_pid(committee_id);
        let funding_amount = 100_000_000;
        let data = DisputeCoreData {
            committee_id,
            member_index: OPERATOR,
            funding_utxo: (
                "00".repeat(32).parse().unwrap(),
                0,
                Some(funding_amount),
                Some(OutputType::segwit_key(funding_amount, &key()).unwrap()),
            ),
        };
        let globals = &env.context.globals;
        let set_json = |id: &Uuid, name: &str, value: String| {
            globals
                .set_var(id, name, VariableTypes::String(value))
                .unwrap()
        };
        set_json(
            &dispute_core_id,
            &DisputeCoreData::name(),
            serde_json::to_string(&data).unwrap(),
        );
        set_json(
            &committee_id,
            &Committee::name(),
            serde_json::to_string(&committee).unwrap(),
        );
        set_json(
            &full_penalization_id,
            &FullPenalizationData::name(),
            serde_json::to_string(&FullPenalizationData { committee_id }).unwrap(),
        );
        // This node is the watchtower: its own keys of the operator's dispute core
        set_json(
            &dispute_core_id,
            crate::program::setup::MY_KEYS,
            serde_json::to_string(&keys[WATCHTOWER]).unwrap(),
        );
        globals
            .set_var(
                &dispute_core_id,
                SPEEDUP_KEY,
                VariableTypes::PubKey(*keys[WATCHTOWER].get_public(SPEEDUP_KEY).unwrap()),
            )
            .unwrap();

        let mut fixture = ProtectionFixture {
            env,
            _other_signer_env: other_signer_env,
            storage,
            _dir: dir,
            committee_id,
            dispute_core_id,
            full_penalization_id,
            dispute_protocol: Protocol::new("unused"),
            full_protocol: Protocol::new("unused"),
            committee,
        };

        // Dispute core graph of the operator
        let owner = fixture.dispute_core(OPERATOR);
        let committee = fixture.committee.clone();
        let settings = committee.settings.clone();
        let dispute_name = owner.ctx.protocol_name.clone();
        let mut protocol = Protocol::new(&dispute_name);
        create_transaction_reference(
            &mut protocol,
            &FUNDING_TX,
            &mut vec![data.funding_utxo.clone()],
        )
        .unwrap();
        protocol
            .add_connection(
                "funds",
                &FUNDING_TX,
                (data.funding_utxo.1 as usize).into(),
                &OP_INITIAL_DEPOSIT_TX,
                InputSpec::Auto(SighashType::ecdsa_all(), SpendMode::None),
                None,
                Some(data.funding_utxo.0),
            )
            .unwrap();
        let reimbursement_outputs = owner
            .create_reimbursement_output(&data, &keys, &committee, &settings)
            .unwrap();
        let reveal_outputs = owner
            .reveal_outputs(&committee, &keys, data.member_index)
            .unwrap();
        for (slot, reimbursement_output) in reimbursement_outputs.iter().enumerate() {
            owner
                .create_dispute_core(
                    &mut protocol,
                    &committee,
                    &data,
                    slot,
                    &keys,
                    reimbursement_output.clone(),
                    &fixture.env.context,
                    &reveal_outputs,
                    &settings,
                )
                .unwrap();
        }
        protocol.compute_minimum_output_values().unwrap();
        protocol
            .build(&fixture.env.context.key_manager, &dispute_name)
            .unwrap();
        committee_sign(
            &mut protocol,
            &dispute_name,
            &committee.dispute_aggregated_key,
            &signer,
            &fixture.env.context.key_manager,
            &other_signer,
            &fixture._other_signer_env.context.key_manager,
        );
        owner.save_protocol(protocol.clone()).unwrap();

        // Full penalization graph: the lazy disablers of the watchtower of this node, built from the
        // same kickoff outputs as production (an external reference to each kickoff)
        let full = fixture.full_penalization(WATCHTOWER);
        let full_name = full.context().protocol_name.clone();
        let mut full_protocol = Protocol::new(&full_name);
        let directory_name = double_indexed_name(OP_DISABLER_DIRECTORY_TX, WATCHTOWER, OPERATOR);
        create_transaction_reference(
            &mut full_protocol,
            &directory_name,
            &mut vec![(
                "22".repeat(32).parse().unwrap(),
                0,
                Some(20_000),
                Some(OutputType::taproot(20_000, &committee.dispute_aggregated_key, &[]).unwrap()),
            )],
        )
        .unwrap();
        for slot in 0..PROTECTION_SLOTS {
            if slot == SLOT_WITHOUT_LAZY_DISABLER {
                continue;
            }
            let kickoff_name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
            let kickoff = protocol.transaction_by_name(&kickoff_name).unwrap().clone();
            let kickoff_output = protocol.inputs(&indexed_name(CHALLENGE_TX, slot)).unwrap()[0]
                .output_type()
                .unwrap()
                .clone();
            let external_name = double_indexed_name(REIMBURSEMENT_KICKOFF_TX, OPERATOR, slot);
            create_transaction_reference(
                &mut full_protocol,
                &external_name,
                &mut vec![(
                    kickoff.compute_txid(),
                    0,
                    Some(kickoff.output[0].value.to_sat()),
                    Some(kickoff_output),
                )],
            )
            .unwrap();
            let lazy_name = fixture.lazy_name(slot);
            full_protocol
                .add_connection(
                    "reimbursement_kickoff_conn",
                    &external_name,
                    OutputSpec::Index(0),
                    &lazy_name,
                    InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
                    Some(settings.short_timelock),
                    Some(kickoff.compute_txid()),
                )
                .unwrap();
            full_protocol
                .add_connection(
                    "from_disabler_directory",
                    &directory_name,
                    OutputSpec::Last,
                    &lazy_name,
                    InputSpec::Auto(
                        SighashType::taproot_all(),
                        SpendMode::KeyOnly {
                            key_path_sign: SignMode::Aggregate,
                        },
                    ),
                    None,
                    None,
                )
                .unwrap();
            add_speedups(&mut full_protocol, &lazy_name, &committee).unwrap();
        }
        // The batch dispatched with them by the directory handler: the operator disabler and the stop
        // operator won transaction of every slot, spending references to their production inputs
        let dispute_key = committee.dispute_aggregated_key;
        let fake_txid = |tag: u8, slot: usize| -> Txid {
            format!("{:02x}{:02x}{}", tag, slot, "00".repeat(30))
                .parse()
                .unwrap()
        };
        for slot in 0..PROTECTION_SLOTS {
            let disabler_name = triple_indexed_name(OP_DISABLER_TX, WATCHTOWER, OPERATOR, slot);
            let deposit_name = double_indexed_name("FIXTURE_INITIAL_DEPOSIT", OPERATOR, slot);
            let deposit_output = OutputType::taproot(
                30_000,
                &dispute_key,
                &[
                    timelock(1, &dispute_key, SignMode::Aggregate),
                    timelock(2, &dispute_key, SignMode::Aggregate),
                ],
            )
            .unwrap();
            create_transaction_reference(
                &mut full_protocol,
                &deposit_name,
                &mut vec![(fake_txid(0xa1, slot), 0, Some(30_000), Some(deposit_output))],
            )
            .unwrap();
            full_protocol
                .add_connection(
                    "from_initial_deposit",
                    &deposit_name,
                    OutputSpec::Index(0),
                    &disabler_name,
                    InputSpec::Auto(SighashType::taproot_all(), SpendMode::Script { leaf: 1 }),
                    None,
                    Some(fake_txid(0xa1, slot)),
                )
                .unwrap();
            full_protocol
                .add_connection(
                    "from_disabler_directory",
                    &directory_name,
                    OutputSpec::Last,
                    &disabler_name,
                    InputSpec::Auto(
                        SighashType::taproot_all(),
                        SpendMode::KeyOnly {
                            key_path_sign: SignMode::Aggregate,
                        },
                    ),
                    None,
                    None,
                )
                .unwrap();
            add_speedups(&mut full_protocol, &disabler_name, &committee).unwrap();

            let stop_name = triple_indexed_name(STOP_OP_WON_TX, WATCHTOWER, OPERATOR, slot);
            let reveal_name = double_indexed_name(REVEAL_INPUT_TX, OPERATOR, slot);
            create_transaction_reference(
                &mut full_protocol,
                &reveal_name,
                &mut vec![(
                    fake_txid(0xb2, slot),
                    0,
                    Some(30_000),
                    Some(OutputType::taproot(30_000, &dispute_key, &[]).unwrap()),
                )],
            )
            .unwrap();
            full_protocol
                .add_connection(
                    "from_reveal_input",
                    &reveal_name,
                    OutputSpec::Index(0),
                    &stop_name,
                    InputSpec::Auto(
                        SighashType::taproot_all(),
                        SpendMode::KeyOnly {
                            key_path_sign: SignMode::Aggregate,
                        },
                    ),
                    None,
                    Some(fake_txid(0xb2, slot)),
                )
                .unwrap();
            full_protocol
                .add_connection(
                    "from_dis_directory",
                    &directory_name,
                    OutputSpec::Last,
                    &stop_name,
                    InputSpec::Auto(
                        SighashType::taproot_all(),
                        SpendMode::KeyOnly {
                            key_path_sign: SignMode::Aggregate,
                        },
                    ),
                    None,
                    None,
                )
                .unwrap();
            add_speedups(&mut full_protocol, &stop_name, &committee).unwrap();
        }
        full_protocol.compute_minimum_output_values().unwrap();
        full_protocol
            .build(&fixture.env.context.key_manager, &full_name)
            .unwrap();
        committee_sign(
            &mut full_protocol,
            &full_name,
            &committee.dispute_aggregated_key,
            &signer,
            &fixture.env.context.key_manager,
            &other_signer,
            &fixture._other_signer_env.context.key_manager,
        );
        full.save_protocol(full_protocol.clone()).unwrap();

        fixture.dispute_protocol = protocol;
        fixture.full_protocol = full_protocol;
        fixture
    }

    // Executes input 0 of `tx` through its script path, with the previous outputs of all its inputs
    fn execute_leaf(tx: &Transaction, prevouts: Vec<bitcoin::TxOut>) -> bool {
        use bitcoin::taproot::{ControlBlock, TapLeafHash};
        use bitcoin_scriptexec::{Exec, ExecCtx, Options, TxTemplate};

        let items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|i| i.to_vec()).collect();
        let script = ScriptBuf::from_bytes(items[items.len() - 2].clone());
        let control_block = ControlBlock::decode(&items[items.len() - 1]).unwrap();
        let output_key =
            XOnlyPublicKey::from_slice(&prevouts[0].script_pubkey.as_bytes()[2..]).unwrap();
        assert!(control_block.verify_taproot_commitment(&Secp256k1::new(), output_key, &script));

        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let mut exec = Exec::new(
            ExecCtx::Tapscript,
            Options::default(),
            TxTemplate {
                tx: tx.clone(),
                prevouts,
                input_idx: 0,
                taproot_annex_scriptleaf: Some((leaf_hash, None)),
            },
            script,
            items[..items.len() - 2].to_vec(),
        )
        .unwrap();
        while exec.exec_next().is_ok() {}
        exec.result().unwrap().success
    }

    #[test]
    fn challenge_and_lazy_disabler_present_the_same_one_time_signature() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        let node = fixture.dispute_core(WATCHTOWER);
        let full = fixture.full_penalization(WATCHTOWER);

        // Both orders, on different slots
        for (slot, challenge_first) in [(0, true), (1, false)] {
            let challenge_name = indexed_name(CHALLENGE_TX, slot);
            let lazy_name = fixture.lazy_name(slot);
            let (challenge, lazy) = if challenge_first {
                let challenge = node.challenge_tx(&challenge_name, context).unwrap().0;
                let lazy = full.get_transaction_by_name(&lazy_name, context).unwrap().0;
                (challenge, lazy)
            } else {
                let lazy = full.get_transaction_by_name(&lazy_name, context).unwrap().0;
                let challenge = node.challenge_tx(&challenge_name, context).unwrap().0;
                (challenge, lazy)
            };

            // Same Winternitz signature elements (everything before the aggregated signature, the
            // leaf script and the control block)
            let elements = |tx: &Transaction| -> Vec<Vec<u8>> {
                let items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|i| i.to_vec()).collect();
                items[..items.len() - 3].to_vec()
            };
            assert!(!elements(&challenge).is_empty());
            assert_eq!(elements(&challenge), elements(&lazy), "slot {slot}");

            // Both are valid spends of the real kickoff output
            let kickoff = fixture
                .dispute_protocol
                .transaction_by_name(&indexed_name(REIMBURSEMENT_KICKOFF_TX, slot))
                .unwrap();
            let directory_output = bitcoin::TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: fixture.full_protocol.inputs(&lazy_name).unwrap()[1]
                    .output_type()
                    .unwrap()
                    .get_script_pubkey()
                    .clone(),
            };
            assert!(
                execute_leaf(&challenge, vec![kickoff.output[0].clone()]),
                "challenge {slot}"
            );
            assert!(
                execute_leaf(&lazy, vec![kickoff.output[0].clone(), directory_output]),
                "lazy {slot}"
            );
        }
    }

    fn set_kickoff_height(fixture: &ProtectionFixture, slot: usize, height: u32) {
        save_kickoff_height(&fixture.env.context, &fixture.dispute_core_id, slot, height).unwrap();
    }

    fn spv_notification_slots(fixture: &ProtectionFixture) -> Vec<usize> {
        fixture
            .env
            .l2_messages()
            .unwrap()
            .into_iter()
            .filter_map(|message| match message {
                OutgoingBitVMXApiMessages::Variable(_, name, VariableTypes::String(value))
                    if name == UnionSPVNotification::name() =>
                {
                    let notification: UnionSPVNotification = serde_json::from_str(&value).unwrap();
                    assert!(matches!(
                        notification.tx_type,
                        UnionTxType::ReimbursementKickoff
                    ));
                    Some(notification.slot_index)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn kickoff_after_the_penalization_schedules_the_lazy_disabler_at_the_timelock_height() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        let node = fixture.dispute_core(WATCHTOWER);
        fixture.penalize();

        let (status, txid, name) = fixture.kickoff_status(0, 100);
        node.handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap();

        // Exactly one lazy disabler, final when sent; no challenge for a penalized operator
        assert_eq!(
            fixture.dispatches(fixture.lazy_txid(0)),
            vec![Some(100 + fixture.short_timelock())]
        );
        assert!(fixture.dispatches(fixture.challenge_txid(0)).is_empty());
        assert_eq!(fixture.total_dispatches(), 1);
        assert_eq!(
            load_kickoff_height(context, &fixture.dispute_core_id, 0).unwrap(),
            Some(100)
        );
        // The kickoff is still reported to the L2 on this path
        assert_eq!(spv_notification_slots(&fixture), vec![0]);

        // Another kickoff is scheduled from its own height
        let (status, txid, name) = fixture.kickoff_status(1, 150);
        node.handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap();
        assert_eq!(
            fixture.dispatches(fixture.lazy_txid(1)),
            vec![Some(150 + fixture.short_timelock())]
        );
        assert_eq!(spv_notification_slots(&fixture), vec![0, 1]);
    }

    #[test]
    fn a_reorged_kickoff_overwrites_the_recorded_height() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        let node = fixture.dispute_core(WATCHTOWER);
        fixture.penalize();

        for height in [100, 120] {
            let (status, txid, name) = fixture.kickoff_status(0, height);
            node.handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
                .unwrap();
            assert_eq!(
                load_kickoff_height(context, &fixture.dispute_core_id, 0).unwrap(),
                Some(height)
            );
        }
    }

    fn directory_name() -> String {
        double_indexed_name(OP_DISABLER_DIRECTORY_TX, WATCHTOWER, OPERATOR)
    }

    fn disabler_txid(fixture: &ProtectionFixture, slot: usize) -> Txid {
        fixture
            .full_protocol
            .transaction_by_name(&triple_indexed_name(
                OP_DISABLER_TX,
                WATCHTOWER,
                OPERATOR,
                slot,
            ))
            .unwrap()
            .compute_txid()
    }

    fn stop_op_won_txid(fixture: &ProtectionFixture, slot: usize) -> Txid {
        fixture
            .full_protocol
            .transaction_by_name(&triple_indexed_name(
                STOP_OP_WON_TX,
                WATCHTOWER,
                OPERATOR,
                slot,
            ))
            .unwrap()
            .compute_txid()
    }

    // The operator disabler and the stop operator won transaction of every slot are dispatched
    // once, with no target height, as before
    fn assert_batch_dispatched_once(fixture: &ProtectionFixture) {
        for slot in 0..PROTECTION_SLOTS {
            assert_eq!(
                fixture.dispatches(disabler_txid(fixture, slot)),
                vec![None],
                "operator disabler {slot}"
            );
            assert_eq!(
                fixture.dispatches(stop_op_won_txid(fixture, slot)),
                vec![None],
                "stop operator won {slot}"
            );
        }
    }

    #[test]
    fn directory_news_after_the_kickoffs_schedules_the_seen_lazy_disablers_and_the_untouched_batch()
    {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        let full = fixture.full_penalization(WATCHTOWER);

        // Slots 0 and 2 have a confirmed kickoff on this node, slots 1 and 3 have none
        set_kickoff_height(&fixture, 0, 200);
        set_kickoff_height(&fixture, 2, 230);

        full.handle_op_disabler_directory_tx(context, &directory_name())
            .unwrap();

        // The member is penalized by this step
        assert!(load_penalized_member(
            context,
            fixture.committee_id,
            OPERATOR,
            ParticipantRole::Prover
        )
        .unwrap()
        .is_some());
        assert_batch_dispatched_once(&fixture);
        assert_eq!(
            fixture.dispatches(fixture.lazy_txid(0)),
            vec![Some(200 + fixture.short_timelock())]
        );
        assert_eq!(
            fixture.dispatches(fixture.lazy_txid(2)),
            vec![Some(230 + fixture.short_timelock())]
        );
        // Unknown slots are skipped: their kickoff news dispatch theirs
        assert!(fixture.dispatches(fixture.lazy_txid(1)).is_empty());
        assert_eq!(fixture.total_dispatches(), 2 * PROTECTION_SLOTS + 2);
        assert!(fixture.dispatches(fixture.challenge_txid(0)).is_empty());

        // The kickoff of slot 1 confirms afterwards and is protected by its own news
        let node = fixture.dispute_core(WATCHTOWER);
        let (status, txid, name) = fixture.kickoff_status(1, 300);
        node.handle_reimbursement_kickoff_transaction(context, &status, txid, &name)
            .unwrap();
        assert_eq!(
            fixture.dispatches(fixture.lazy_txid(1)),
            vec![Some(300 + fixture.short_timelock())]
        );
    }

    #[test]
    fn directory_news_without_seen_kickoffs_dispatches_only_the_batch() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;

        fixture
            .full_penalization(WATCHTOWER)
            .handle_op_disabler_directory_tx(context, &directory_name())
            .unwrap();
        assert_batch_dispatched_once(&fixture);
        assert_eq!(fixture.total_dispatches(), 2 * PROTECTION_SLOTS);
        for slot in 0..SLOT_WITHOUT_LAZY_DISABLER {
            assert!(fixture.dispatches(fixture.lazy_txid(slot)).is_empty());
        }
    }

    #[test]
    fn a_lazy_disabler_dispatch_failure_fails_the_directory_step_and_the_retry_dispatches_it() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        let full = fixture.full_penalization(WATCHTOWER);
        set_kickoff_height(&fixture, 0, 200);

        // The batch succeeds, then the lazy disabler's dispatch fails
        context.bitcoin_coordinator.fail_dispatch_after(
            2 * PROTECTION_SLOTS,
            bitcoin_coordinator::errors::BitcoinCoordinatorError::InvalidConfiguration(
                "transient".to_string(),
            ),
        );
        full.handle_op_disabler_directory_tx(context, &directory_name())
            .unwrap_err();
        assert!(fixture.dispatches(fixture.lazy_txid(0)).is_empty());

        // The step is retried and dispatches the lazy disabler (the batch again, as before)
        full.handle_op_disabler_directory_tx(context, &directory_name())
            .unwrap();
        assert_eq!(
            fixture.dispatches(fixture.lazy_txid(0)),
            vec![Some(200 + fixture.short_timelock())]
        );
    }

    #[test]
    fn a_lazy_disabler_signing_failure_fails_the_directory_step() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        let full = fixture.full_penalization(WATCHTOWER);

        // The fixture graph has no lazy disabler for the last slot, so it cannot be signed. The error
        // is not swallowed: the step fails (the coordinator rolls it back and retries it)
        set_kickoff_height(&fixture, 0, 200);
        set_kickoff_height(&fixture, SLOT_WITHOUT_LAZY_DISABLER, 200);
        full.handle_op_disabler_directory_tx(context, &directory_name())
            .unwrap_err();
        assert_eq!(fixture.total_dispatches(), 2 * PROTECTION_SLOTS + 1);
    }

    #[test]
    fn the_directory_handler_of_the_operator_itself_dispatches_nothing() {
        let fixture = protection_fixture();
        let context = &fixture.env.context;
        set_kickoff_height(&fixture, 0, 200);

        let full = fixture.full_penalization(OPERATOR);
        let name = double_indexed_name(OP_DISABLER_DIRECTORY_TX, WATCHTOWER, OPERATOR);
        full.handle_op_disabler_directory_tx(context, &name)
            .unwrap();
        assert_eq!(fixture.total_dispatches(), 0);
        assert!(load_penalized_member(
            context,
            fixture.committee_id,
            OPERATOR,
            ParticipantRole::Prover
        )
        .unwrap()
        .is_some());
    }
}
