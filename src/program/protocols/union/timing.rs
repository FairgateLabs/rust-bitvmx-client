//! Timing budget of the operator-won window.
//!
//! `STOP_OP_WON_TX` must be able to confirm before `OPERATOR_WON_TX` becomes spendable, that is within
//! `op_won_timelock` blocks of the operator's `REVEAL_INPUT_TX`, even when every party in the dispute uses
//! all the time its timeouts allow. This module holds the constants of the Union dispute resolution
//! protocol (DRP) that the budget depends on and checks the committee settings against it.
//!
//! The bound `B` (see [`op_won_timelock_bound`]) is the sum of the hops below, for the slowest schedule the
//! protocol graph allows, with honest reactions at their confirmation thresholds. `T` is [`DRP_TIMELOCK`],
//! `S` is [`ROUND_COUNT`], `c` is `pegin_confirmations` (what the dispute core and the full penalization
//! request), `f` is the node finality (DRP programs request no confirmations of their own), `K`, `N` and `G`
//! are `op_no_cosign_timelock`, `wt_no_challenge_timelock` and `claim_gate_timelock`, and `δ` is
//! [`INCLUSION_DELAY`].
//!
//! | # | Hop | Blocks |
//! | --- | --- | --- |
//! | 1 | reveal to `WT_INIT_CHALLENGE_TX` | `c + δ` |
//! | 2 | to `OP_COSIGN_TX` (the operator may wait for its timeout) | `K` |
//! | 3 | to the start of the challenge (may wait for the watchtower timeout) | `N` |
//! | 4 | DRP steps | `2·T·S` |
//! | 5 | final DRP timeout transaction | `max(2T, f) + δ` |
//! | 6 | `VERIFIER_WINS_START` | `f + δ` |
//! | 7 | `VERIFIER_WINS_SUCCESS` | `max(T, f) + δ` |
//! | 8 | verifier action | `f + δ` |
//! | 9 | `WT_CLAIM_GATE_START` | `f + δ` |
//! | 10 | `WT_CLAIM_GATE_SUCCESS` | `max(G, c) + δ` |
//! | 11 | `OP_DISABLER_DIRECTORY_TX` | `c + δ` |
//! | 12 | `STOP_OP_WON_TX` | `c + δ` |
//!
//! Every DRP step costs up to `2T`, not `T`: the connector output of each step has a leaf with a `2T`
//! relative timelock (`ProtocolHandler::add_connection_with_scripts`), so the next transaction can be
//! confirmed as late as `2T - 1` blocks after the previous one. The bound assumes that every response
//! lands no later than the opponent's timeout becomes eligible, which needs `f + δ <= T`.
//!
//! The bound is a budget under these assumptions, not an unconditional maximum. Graphs that were already
//! signed keep the timelocks they were built with.

use crate::{errors::BitVMXError, program::protocols::union::types::PacketSettings};

/// Relative timelock `T` of every transaction of the Union DRP, in blocks.
pub const DRP_TIMELOCK: u16 = 15;

/// Number of DRP transactions `S` of the Union verifier: input transactions plus `4·R + 5` for `R`
/// rounds of the n-ary search (1 input and 10 rounds for the Union verifier). It may change later.
pub const ROUND_COUNT: u32 = 46;

/// Default budget, in blocks, of the hops other than the DRP steps (1 to 3 and 5 to 12) with the default
/// settings and a node finality of at most `DRP_TIMELOCK - INCLUSION_DELAY`.
pub const UNION_PROTOCOL_DELAYS: u32 = 200;

/// Blocks between a transaction being ready and its confirmation, per hop.
pub const INCLUSION_DELAY: u32 = 1;

/// Default `op_won_timelock`: `2 · DRP_TIMELOCK · ROUND_COUNT + UNION_PROTOCOL_DELAYS`.
pub const DEFAULT_OP_WON_TIMELOCK: u16 =
    (2 * DRP_TIMELOCK as u32 * ROUND_COUNT + UNION_PROTOCOL_DELAYS) as u16;

/// Longest time, in blocks, between the operator's `REVEAL_INPUT_TX` and `STOP_OP_WON_TX` (see the hop
/// table of the module). `op_won_timelock` must exceed it. `finality` is the node finality.
pub fn op_won_timelock_bound(settings: &PacketSettings, finality: u32) -> u64 {
    let delta = INCLUSION_DELAY as u64;
    let t = DRP_TIMELOCK as u64;
    let c = settings.pegin_confirmations as u64;
    let f = finality as u64;
    let k = settings.op_no_cosign_timelock as u64;
    let n = settings.wt_no_challenge_timelock as u64;
    let g = settings.claim_gate_timelock as u64;

    (c + delta) // 1
        + k // 2
        + n // 3
        + 2 * t * ROUND_COUNT as u64 // 4
        + (2 * t).max(f) + delta // 5
        + (f + delta) // 6
        + t.max(f) + delta // 7
        + (f + delta) // 8
        + (f + delta) // 9
        + g.max(c) + delta // 10
        + (c + delta) // 11
        + (c + delta) // 12
}

/// Fails when `settings.op_won_timelock` does not exceed [`op_won_timelock_bound`], or when the node
/// finality does not fit the DRP reaction window.
pub fn validate_op_won_timelock(
    settings: &PacketSettings,
    finality: u32,
) -> Result<(), BitVMXError> {
    if finality as u64 + INCLUSION_DELAY as u64 > DRP_TIMELOCK as u64 {
        return Err(BitVMXError::InvalidParameter(format!(
            "node finality {finality} does not fit the DRP window: finality + {INCLUSION_DELAY} must not exceed \
             the DRP timelock {DRP_TIMELOCK}"
        )));
    }

    let bound = op_won_timelock_bound(settings, finality);
    if settings.op_won_timelock as u64 <= bound {
        return Err(BitVMXError::InvalidParameter(format!(
            "op_won_timelock {} does not exceed the time the operator-won window can take with these \
             settings ({bound} blocks); it must be at least {}",
            settings.op_won_timelock,
            bound + 1
        )));
    }

    Ok(())
}

/// Checks the DRP setup of a Union dispute against the constants the operator-won timelock was
/// computed from.
pub fn validate_union_drp(timelock_blocks: u16, step_count: u32) -> Result<(), BitVMXError> {
    if timelock_blocks != DRP_TIMELOCK {
        return Err(BitVMXError::InvalidParameter(format!(
            "the Union DRP timelock is {timelock_blocks}, it must be {DRP_TIMELOCK}"
        )));
    }
    if step_count > ROUND_COUNT {
        return Err(BitVMXError::InvalidParameter(format!(
            "the Union DRP has {step_count} transactions, at most {ROUND_COUNT} are supported"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(c: u32, k: u16, n: u16, g: u16, op_won: u16) -> PacketSettings {
        PacketSettings {
            pegin_confirmations: c,
            op_no_cosign_timelock: k,
            wt_no_challenge_timelock: n,
            claim_gate_timelock: g,
            op_won_timelock: op_won,
            ..PacketSettings::default()
        }
    }

    #[test]
    fn the_default_is_the_formula_and_passes_the_validation() {
        assert_eq!(DEFAULT_OP_WON_TIMELOCK, 1_580);
        assert_eq!(PacketSettings::default().op_won_timelock, 1_580);
        for finality in [1, 6, 12, 14] {
            validate_op_won_timelock(&PacketSettings::default(), finality).unwrap();
        }
    }

    #[test]
    fn the_bound_follows_the_hop_table() {
        // K = N = 12, G = 6
        assert_eq!(op_won_timelock_bound(&settings(1, 12, 12, 6, 0), 1), 1_470);
        assert_eq!(op_won_timelock_bound(&settings(1, 12, 12, 6, 0), 6), 1_485);
        assert_eq!(op_won_timelock_bound(&settings(6, 12, 12, 6, 0), 6), 1_500);
        assert_eq!(
            op_won_timelock_bound(&settings(12, 12, 12, 6, 0), 12),
            1_542
        );
        // Slow protocol timeouts raise it
        assert_eq!(
            op_won_timelock_bound(&settings(12, 100, 100, 6, 0), 12),
            1_718
        );
    }

    #[test]
    fn the_value_must_exceed_the_bound() {
        let bound = op_won_timelock_bound(&settings(6, 12, 12, 6, 0), 6);
        assert!(validate_op_won_timelock(&settings(6, 12, 12, 6, bound as u16), 6).is_err());
        validate_op_won_timelock(&settings(6, 12, 12, 6, bound as u16 + 1), 6).unwrap();

        for value in [900, 250, 150] {
            let result = validate_op_won_timelock(&settings(6, 12, 12, 6, value), 6);
            assert!(
                matches!(&result, Err(BitVMXError::InvalidParameter(m)) if m.contains("op_won_timelock") && m.contains("must be at least")),
                "{value}: {result:?}"
            );
        }

        // The default does not cover slower protocol timeouts
        let result = validate_op_won_timelock(&settings(12, 100, 100, 6, 1_580), 12);
        assert!(
            matches!(&result, Err(BitVMXError::InvalidParameter(m)) if m.contains("1719")),
            "{result:?}"
        );
        validate_op_won_timelock(&settings(12, 100, 100, 6, 1_719), 12).unwrap();
    }

    #[test]
    fn the_finality_must_fit_the_drp_window() {
        let settings = PacketSettings::default();
        validate_op_won_timelock(&settings, 14).unwrap();
        let result = validate_op_won_timelock(&settings, 15);
        assert!(
            matches!(&result, Err(BitVMXError::InvalidParameter(m)) if m.contains("finality")),
            "{result:?}"
        );
        assert!(validate_op_won_timelock(&settings, u32::MAX).is_err());
    }

    #[test]
    fn large_settings_do_not_overflow() {
        let settings = settings(u32::MAX, u16::MAX, u16::MAX, u16::MAX, u16::MAX);
        assert!(op_won_timelock_bound(&settings, 14) > u16::MAX as u64);
        assert!(validate_op_won_timelock(&settings, 14).is_err());
    }

    #[test]
    fn the_union_drp_is_bound_to_the_constants() {
        validate_union_drp(DRP_TIMELOCK, ROUND_COUNT).unwrap();
        validate_union_drp(DRP_TIMELOCK, 1).unwrap();
        assert!(validate_union_drp(60, ROUND_COUNT).is_err());
        assert!(validate_union_drp(DRP_TIMELOCK, ROUND_COUNT + 1).is_err());
    }
}
