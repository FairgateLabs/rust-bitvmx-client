# Changelog

All notable changes to this Union protocols project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)

## [Unreleased]

### Changed

- `REVEAL_INPUT_TX_<slot>` no longer has an output timelocked by `op_won_timelock`. `OPERATOR_WON_TX` now spends output 0 of `REVEAL_CLAIM_GATE_<slot>_SUCCESS`, the SUCCESS transaction of a claim gate that starts at the reveal. The reveal outputs are: CLAIM_START (vout 0), one OP STOPPER per member, one CHALLENGE SETTLED output per member and the operator speedup. The entries of the revealing operator in both groups are unspendable dust taproot outputs (BIP-341 NUMS key). See "Reveal outputs and the operator-won claim gate" in `docs/union-protocols.md`.
- The CLAIM_START leaf requires the operator's signature after `challenge_not_settled_timelock`, so the claim cannot start before that. Its key path stays with the committee and is spent, without waiting, by `TWO_DISPUTE_PENALIZATION_TX` and `STOP_OP_WON_TX`.
- New transactions: `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>` and `REVEAL_CLAIM_GATE_<slot>_{START,STOP_<wt>,SUCCESS}` in the operator's dispute core; `CHALLENGE_SETTLED_TX_<wt>_<op>_<slot>` and `OP_WON_CHALLENGE_TX_<wt>_<op>_<slot>` in full penalization.
- New `OP_CLAIM_STOPPED_PENALIZATION_TX_<wt>_<op>_<slot>` in full penalization. It spends vout 0 of `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>` (an output for the watchtower's dispute key, added before the STOP speedup) and the WT stopper of `CLAIM_INIT_TX_<wt>_<op>`, so a stopped reveal claim can end in the operator's full penalization.
- `WT_INIT_CHALLENGE_TX_<wt>_<op>` and `OP_CLAIM_GATE_<wt>_<op>_SUCCESS` have a new dust output at vout 1 for the committee key path, spent by `CHALLENGE_SETTLED_TX` and `OP_WON_CHALLENGE_TX`. Their marker and speedup outputs move one position; the speedup stays last.
- `PacketSettings`: `op_won_timelock` is removed and `challenge_not_settled_timelock` is added (default 30). The default `claim_gate_timelock` goes from 6 to 18 and also applies to the reveal claim gate. Callers that serialize `PacketSettings` must be updated.
- Dispatch of the reveal claim gate. Operator: after a reveal it schedules one `CHALLENGE_NO_SETTLED_TX` per watchtower; when `CHALLENGE_SETTLED_TX` is mined it cancels the one of that watchtower; when its operator claim gate succeeds it dispatches `OP_WON_CHALLENGE_TX`; once every OP STOPPER is consumed it dispatches the reveal claim START (at the reveal height plus `challenge_not_settled_timelock`), then schedules SUCCESS and dispatches `OPERATOR_WON_TX`. Watchtower: when its `WT_INIT_CHALLENGE_TX` is mined it dispatches `CHALLENGE_SETTLED_TX`; when a reveal claim starts and it has not seen its OP STOPPER consumed it dispatches its STOP; when its STOP is mined it dispatches `CLAIM_INIT_TX` if needed and `OP_CLAIM_STOPPED_PENALIZATION_TX`, and starts its claim gate when that is mined.
- Transaction ids of the dispute cores, full penalization and `OPERATOR_WON_TX` change, so committees must be set up again. The Union Bridge contracts and `union-bridge-client` are not updated yet.

- `WT_NO_CHALLENGE_TX_<wt>_<op>` now pays a fixed fee of 4x the `estimate_fee()` estimate for its inputs and outputs (1,072 sat). It returns the rest to the watchtower's dispute key and ends with a `SPEEDUP_VALUE` output to the operator's dispute key, which is used to bump it. This replaces the zero-value `OP_RETURN` output and changes the transaction id, so dispute cores must be set up again.

### Fixed

- A watchtower records its decision at each reimbursement kickoff (`KICKOFF_DECISION_<slot>`: valid, rejected or lazily disabled) and uses it at the reveal: it opens its sub-dispute only for a kickoff it rejected. With no recorded decision it validates the kickoff at the reveal. The reveal of an operator that is already penalized is still challenged as a fallback, whatever the decision.
- A watchtower and operator pair has one sub-dispute. A reveal for another slot is skipped without error and reported (`INIT_CHALLENGE_SLOT_<op>`), instead of failing and retrying every 10 seconds.
- A watchtower tracks the double reveal penalty per slot pair. If a reveal's claim start wins the race, or the penalty cannot be dispatched or confirmed, the pair is released and its reveals get the normal reaction again, once. A confirmed penalty is recorded and reported; it does not mark the operator as penalized.
- A reveal of a penalized operator reports success only if `STOP_OP_WON_TX` or the fallback challenge of that reveal is registered; otherwise the news is retried.
- `STOP_OP_WON_TX` confirmation clears `REVEAL_IN_PROGRESS` only if it is set for the same slot. A penalized operator's reveal is handled (stop) before the double reveal check, and `TWO_DISPUTE_PENALIZATION_TX` is dispatched only if output 0 of the earlier reveal is not known to be spent.

### Documentation

- Timing assumption between `OP_COSIGN_TX`, `START_CH` and `WT_NO_CHALLENGE_TX` (`docs/union-protocols.md`).
- `op_no_cosign_timelock` is documented as a deployment setting: the `OP_COSIGN_TX` confirmation window is `op_no_cosign_timelock - pegin_confirmations` blocks (`docs/union-protocols.md`, `PacketSettings`).

### Fixed

- `estimate_fee()` now prices each output at 43 vB (P2TR) instead of 34 vB (P2WPKH). The presigned `OP_DISABLER_DIRECTORY_TX` and `WT_DISABLER_DIRECTORY_TX` are dominated by taproot outputs, so the old estimate left their fee below 1 sat/vB for larger committees and packet sizes; with 43 vB they meet it at any size. For those two directories (taproot key-path inputs, taproot and P2WPKH outputs) the estimate stays at least 66 vB above the real size; this is not a guarantee for other scripts. Every caller pays at least what it paid before: the amounts and txids of the reveal outputs, the `OP_DISABLER_DIRECTORY_TX` outputs, both disabler directories, `WT_NO_CHALLENGE_TX` (fee now 1,072 sat instead of 1,000 sat) and the `PROTOCOL_FUNDING_TX` change output change, so dispute cores must be set up again.
- The `PROTOCOL_FUNDING_TX` speedup UTXO now points at the real speedup output. Before, it always used the second-to-last output, which is wrong when the change output is left out (change at or below dust): it then pointed at the start enabler output (watchtower) or the initial deposit output (operator). Its position now comes from the owner's role: vout 2 for an operator (start enabler, initial deposit, speedup) and vout 1 for a watchtower, which has no initial deposit output. Setup fails if the speedup output is not at that position, and dispatch fails if that output does not hold `SPEEDUP_VALUE`.
- Speedup (CPFP) data of two transactions now names a key that controls the output. The `STOP` of the watchtower claim gate is bumped by the operator, who owns its speedup output (before, no member passed speedup data for it). `WT_DISABLER_TX_<wt>_<op>_<m>` passes speedup data only for the challenged operator, who owns its single output; other members dispatch it without speedup data instead of building a CPFP that cannot be valid. No graph, amount or signature change. This is a partial mitigation of missing speedup coverage for presigned transactions, not a complete fix.
- Lazy disablers (`OP_LAZY_DISABLER_TX`) are dispatched with the confirmed kickoff height plus
  `short_timelock` as their target height, in both event orders: when the kickoff is confirmed after
  the operator was penalized, and when the operator is penalized after the kickoff (only for kickoffs
  this node has already seen). Before, they were dispatched with no target height and failed while the
  kickoff output was still locked. A signing or dispatch error of a lazy disabler now fails the news
  step, which is retried, instead of skipping the slot. The kickoff news of a penalized operator also
  sends its SPV notification. If a node also challenged the kickoff before the penalization, it may
  dispatch both transactions for that slot; either one spends the kickoff output. Re-signing the
  one-time challenge key is handled by the key manager, which returns the same signature for the same
  message.
- Persist pending reimbursements until registration matches and the initial deposit is confirmed.
- Dispute cores reject a prover whose pegout-ID keys differ from the ones it declared in
  the committee's other dispute cores, as they already did for slot-ID keys.
- Dispute cores reject Winternitz keys whose message size or hash type differs from what
  their name requires, or whose chain ends do not match their message size.
- `STOP_OP_WON_TX_<wt>_<op>_<slot>` can be requested by name from dispute core, so the reveal of a penalized operator is stopped instead of failing the reveal reaction. A directory fan-out registration that failed because the reveal was not mined yet is sent again when the reveal is observed.
- A reveal is still challenged when the stop transaction cannot be built or registered: the failed registration is removed and the regular challenge is dispatched.
- `OP_COSIGN_TX_<wt>_<op>` ends with a `SPEEDUP_VALUE` output to the operator's dispute key and is dispatched with speedup data, so it can be fee-bumped while pending. Its own fee stays at the builder's minimum relay fee; the speedup output is the only bump path, and the transaction must still be accepted by the mempool at that fee. The watchtower's dispute-core funding pays the extra output (`SPEEDUP_VALUE` plus its relay fee, 574 sat per challengeable operator). The transaction id of `OP_COSIGN_TX` and its descendants changes, so dispute cores must be set up again.
- Use keys-only setup for reject-pegin, retaining single-member script signing and automatic dispatch without requiring MuSig2 nonces.

- Publish `FundsAdvanceSPV` only for `ADVANCE_FUNDS_TX`; funding-input notifications must not be submitted as the user payment proof.
- `PegOutAccepted` now carries the nonce and partial signature for the `USER_TAKE_TX` key spend, looked up by message id instead of taking the first stored entry.
- A reimbursement kickoff whose witness does not reveal a decodable pegout ID (a spend path other than the
  reimbursement leaf, or a malformed witness) is treated as not validated and `CHALLENGE_TX` is dispatched. Lookup,
  storage and protocol errors still propagate and never trigger a challenge. Committees set up before the change
  keep their old deposit outputs and get only this decoder behavior.
- An operator that sees a `WT_INIT_CHALLENGE_TX` whose witness is not a decodable spend of one of
  the slot leaves logs an error, sends L2 a program-scoped `UndecodableWitness { txid }` error report
  and does not dispatch `OP_COSIGN_TX`, since the witness carries no watchtower cosign values to
  repeat. Before, decoding failed with `InvalidWitness` and the news was retried every 10 seconds,
  without limit. An annex is ignored, as Bitcoin does before running the leaf script, so a
  watchtower cannot make a valid challenge unanswerable by adding one. Lookup, storage and protocol
  errors still propagate.

### Added

- Script-execution tests for the existing pegout-ID cosigning chain, including
  rejection of an operator signature from another slot key and mismatches in any
  of the eight pegout words at either WT or OP cosigning stage.
- Owner-only L2 `UnionSPVNotification` events for dispute-tree transactions:
  `WtInitChallenge` and `WtClaimSuccess` are sent by the pair's WT;
  `OpCosign` and `OpClaimSuccess` are sent by its operator. Other members keep
  processing protocol news without sending these events. These pair-wide events
  use `slot_index: 0`, matching existing notifications without a slot.
- Four-byte protocol OP_RETURN markers: `WS` for `WT_INIT_CHALLENGE_TX`, `OS` for
  `OP_COSIGN_TX`, `WW` for WT claim success, and `OW` for OP claim success, followed
  by the WT and OP's original committee indices as uint8 (WT index always first).
  Outputs hold zero satoshis; committees larger than 256 members are rejected.
- `FullPenalizationProtocol` persists `DISPUTE_TX_MERKLE_TREE`, containing the ordered
  txids already saved by every DisputeCore and their OpenZeppelin-compatible Merkle root.
  Iterate WTs in committee order, then other operators in committee order, inserting
  WS, OS, WW, then OW for each pair. This matches `StandardMerkleTree.of(values,
  ["bytes32"], { sortLeaves: false })`: leaves double-Keccak-hash each txid's display-order
  bytes, parents Keccak-hash sorted sibling pairs, and the complete binary tree uses no
  duplicated padding nodes. Roots use EVM `0x`-prefixed hex with no byte reversal.
  `proof(index)` returns sibling hashes accepted by `MerkleProof.verify` with the standard
  leaf hash; no direction bits are needed. Rebuild any stored
  SHA256d trees; the legacy root encoding is rejected.
- Retain Merkle tree nodes for individual and bulk proof generation. Reloading a stored
  tree reconstructs the nodes once and validates that its txids match the stored root.
- `MerkleTree` L2 message (`merkle_tree`) with `committee_id`, `merkle_root`, and a
  txid-to-proof map. FullPenalization generates all proofs from its initial tree build,
  persists the payload for `GetVar`, and sends it through `Variable` on setup completion.
  Root and sibling hashes use `0x`-prefixed EVM hex; txid keys use Bitcoin display hex.

- `WT_STOPPER_CONSUMER_TX_<wt>_<op>_<slot>` in `FullPenalizationProtocol`, replacing the
  `STOPPER_TX` name. It consumes the WT's input-not-revealed enabler and the matching
  `CLAIM_INIT_TX` WT stopper, leaving one `SPEEDUP_VALUE` output owned by that WT.
  Observing the consumer starts the owner's WT claim gate.
- `PenalizedMember` struct to store penalized operators and watchtowers and dispatch disabler transactions if needed.
- `RejectPegin` protocol to allow the committee to reject a pegin request.
- `CANCEL_TAKE0_TX` transactions to consume `ACCEPT_PEGIN_TX` output enabler.
- `request_pegin_timelock` to `PacketSettings`. It defines the time the user block funds while the committee accepts the pegin request.
- `UnionSPVNotification` message to notify Union Client about SPV proofs related to advance funds.
- Send a `CancelUserTake` SPV notification after a `CANCEL_TAKE0_TX` transaction is mined.
- `DisputeTxNotification` message carrying the challenge, accept-pegin correlation, and SPV proof
  for every transaction in the dispute flow.
- `enabler_value()`, the enabler output amount (`2 * dust_value()`, 1080 sats), matching the contracts'
  `Constants.ENABLER_AMOUNT`. It replaces the `2 * dust_value()` expressions in the protocols, tests and
  examples, and a unit test pins it.

### Changed
- `WT_INIT_CHALLENGE_TX` output 0 is bound to its presigned spenders. Its internal key is now the
  dispute aggregated key and its key path is never signed. The cosign leaf is
  `<aggregated_key> OP_CHECKSIGVERIFY <operator_dispute_key> OP_CHECKSIGVERIFY <Winternitz checks>`,
  presigned with MuSig2 only for `OP_COSIGN_TX`. The timelock leaf is
  `<csv> OP_CSV OP_DROP <aggregated_key> OP_CHECKSIGVERIFY <watchtower_dispute_key> OP_CHECKSIG`,
  presigned only for `OP_NO_COSIGN_TX`. The operator or the watchtower adds its own signature when
  dispatching. The output changes, so the txids of `WT_INIT_CHALLENGE_TX`, `OP_COSIGN_TX`,
  `OP_NO_COSIGN_TX`, `WT_COSIGN_DISABLER_TX` and their descendants change, and committees set up
  before this change are incompatible.
- The `WT_START_ENABLER_TX` output spent by `WT_INIT_CHALLENGE_TX_<wt>_<op>` now uses the dispute
  aggregated key as internal key, and its key path is never signed. `WT_INIT_CHALLENGE_TX` can only
  spend it through a slot leaf, which needs the slot and pegout ID signatures that the operator
  reveals, so a watchtower cannot confirm a challenge without the operator's kickoff and reveal. The
  output changes, so the txids of `WT_START_ENABLER_TX` and its descendants change, and committees
  set up before this change are incompatible.
- `ACCEPT_PEGIN_TX` user-take enabler (output 1) leaves, in committee order: an operator's leaf is
  `<take_aggregated_key> OP_CHECKSIGVERIFY <operator_dispute_key> OP_CHECKSIG`, and a watchtower's
  leaf is a single `OP_RETURN`, so leaf index still equals member index. Setup presigns, with MuSig2,
  only the operator's own leaf of each `CANCEL_TAKE0_TX_<operator>`; the operator adds its signature
  when dispatching. Watchtowers can no longer spend the enabler, and an operator can spend it only
  through its own `CANCEL_TAKE0_TX`. The enabler script changes, so the contracts must build the
  same leaves (CON-06, union-bridge-contracts#196).
- `OP_INITIAL_DEPOSIT_TX` outputs (one per slot) now use the committee dispute aggregated key as internal key,
  and the key path is never signed. Their leaves, in order, are the reimbursement leaf (pegout ID Winternitz
  signature and committee signature), the operator disabler leaf (committee signature) and a new recovery leaf
  `<dispute_aggregated_key> OP_CHECKSIGVERIFY <operator_dispute_key> OP_CHECKSIG`. `REIMBURSEMENT_KICKOFF_TX_<slot>`
  is presigned only on the reimbursement leaf. The new `RECOVER_DISPUTE_FUNDS_TX_<slot>` spends one deposit output
  through the recovery leaf and pays the operator's dispute key; only the operator that owns the dispute core can
  dispatch it, with its own signature added at dispatch. Before, the operator recovered an unused deposit output
  through the key path, which no longer exists. The outputs change, so the txids of the kickoff, challenge, reveal
  and disabler transactions change, and committees set up before this change are incompatible. The shared leaf is
  `scripts::aggregated_and_member_script`.
- `verifiers/generic-verifier.elf`, the verifier that Union DRPs run, uses the RISC Zero 3.1.0 groth16 constants
  (GHSA-g6qg-9j8p-7j87) and accepts only proofs made with RISC Zero 3.1.0. `verifiers/union-verifier.yaml` follows
  the 72-byte check fork journal: a 32-byte operator take key, and the key parity, accepted flag, journal version and
  padding in the last input. The union example's `GROTH16_PROOF` and image ID (`96a1d998…`) are a 3.1.0 proof of
  that journal.
- ClaimGate accepts zero-satoshi OP_RETURNs through its existing `Vec<OutputType>`
  parameter and funds spendable additional outputs by their actual values, retaining
  dust checks. Its reported cost includes generated action outputs and custom amounts.
  Success transaction enablers remain at vout 0 and speedup outputs remain last.
- Protocol tags change from WT/OP to WS/OS, and Merkle commitments now include both
  claim-success txids. Rebuild the affected transaction graphs, signatures, roots and proofs.
- Replace the `DUST_VALUE` constant with `dust_value()`, which returns `OutputType::generic_dust_limit(None).to_sat()`
  from the protocol builder. The value stays at 540 sats, as the Union Bridge contracts require; a unit test
  pins it. Code that imported `DUST_VALUE` (also re-exported through `rust-bitvmx-client-types`) must call
  `dust_value()` instead.
- Document `SPEEDUP_VALUE` as matching the contracts' `Constants.SPEED_UP_AMOUNT` and check at build time
  that it stays at 540 sats.
- `WT_START_ENABLER_TX` challenge outputs are sized with `dispute::DEFAULT_PROTOCOL_COST`, a fixed worst case
  for a 10 round, 3 input transaction program. `dispute::protocol_cost` now derives the exact funding of a
  dispute from its `ProgramDefinition`, but `create_wt_start_enabler` commits those output values at packet
  setup, before the disputed program is known, so it cannot call it. This is a placeholder: replace it with
  the derived value once the program definition is reachable there.
- Pass the new optional setup timeout through Union setup requests. Existing flows use `None`
  (the one-hour compatibility default); production deployments must select timeouts appropriate
  to each protocol operation.
- Pass the new optional setup timeout through Union setup requests. Existing flows use `None`
  (the one-hour compatibility default); production deployments must select timeouts appropriate
  to each protocol operation.
- Resolve challenge transaction IDs directly from the protocol graph without collecting signatures.
- Store `PacketSettings` directly in each `Committee`, including peg-in, peg-out, and reject peg-in confirmation counts.
- Read Union protocol confirmation and timelock settings from the committee instead of global `UnionSettings`.
- Update `ACCEPT_PEGIN_TX`:
  - Add enabler input connected to request pegin tx.
  - Add enabler output with operator dispute keys.
- Update `USER_TAKE_TX`: Add enabler input connected to `ACCEPT_PEGIN_TX` enabler output.
- **BREAKING**: Request peg-in `OP_RETURN` payload grows from 69 to 70 bytes: the
  reimbursement key is now the full 33-byte compressed public key (parity byte + X
  coordinate) instead of the 32-byte x-only X coordinate, so P2WPKH destinations built from
  an odd-parity key are spendable. Legacy 69-byte payloads are rejected outright; there is no
  migration, since the discarded parity bit cannot be recovered from stored x-only data.
- `notify_news` returns a `ResultDisposition`, following the client `ProtocolHandler` change. Every Union protocol
  returns `Success` for now, which keeps the previous behaviour. Pending: decide per protocol when a reaction
  should be `NoOp` or `Retry(RetryReason::NewsNotReady { retry_after })` instead, and whether
  `DisputeCoreProtocol::notify_external_news` should also return a disposition. A retried news comes back later
  and out of order with other news.
- The client `ProtocolHandler` gained `notify_error_news`, which hands a protocol `UnreachableTx` and
  `ProbablyUnreachableUTXO` from the monitor, and `DispatchError`, `TransactionStuckInMempool`, and `SpeedupFailed`
  from the coordinator, for its transactions and outputs. No Union protocol implements it yet, so the default ignores
  them. Pending: decide per protocol what to do in those cases.
- `PROTOCOL_FUNDING_TX` outputs 0 and 1 (the start-enabler funding and, for operators, the initial deposit)
  are now spendable only through one leaf, `<take_aggregated_key> OP_CHECKSIGVERIFY <owner_dispute_key>
  OP_CHECKSIG`, where the owner is the member whose dispute core it is. The take aggregated key is also the
  internal key, and the key path is never signed. Setup presigns the leaf with MuSig2 for the transactions that
  spend each output (`WT_START_ENABLER_TX` and `WT_SELF_DISABLER_TX` for output 0, `OP_INITIAL_DEPOSIT_TX` and
  `OP_SELF_DISABLER_TX` for output 1), and the owner adds its dispute-key signature when dispatching them. Other
  members can no longer build these four transactions: dispatching one from a node that does not own the dispute
  core fails, and an owner that stays offline leaves the outputs unspent. The witness is now two signatures, the
  leaf and a control block instead of one key-path signature, so the transactions are larger and their `Auto`
  and `Recover` amounts are recomputed. The outputs change, so the txids of `PROTOCOL_FUNDING_TX` descendants
  change, and committees set up before this change are incompatible. `scripts::aggregated_and_member_script`
  is the shared leaf, and `cancel_take0_script` returns it.

### Removed

- Global `UnionSettings` storage and transport messages.

## [v0.3.0] - 2025-12-15

### Added

- Dispute Resolution Protocol (DRP) support.
- DisputeCommitment blocks inside DisputeCore protocol.
- Send `FundsAdvanceSPV` after advance funds TX is mined.
- `claim_gate_timelock`, `input_not_revealed_timelock`, `op_no_cosign_timelock` and `wt_no_challenge_timelock` to `PacketSettings`
- Automatic dispatch of `OPERATOR_WON_TX`.
- This `CHANGELOG.md` file.

### Changed

- KeyManager update on BitVMXClient core functionality. (Should not affect Union functionality).
- In `PegInAccepted`, `operator_take_sighash` and `operator_won_sighash` are now optional.
- `FullPenalizationProtocol` to support current DRP implementation.


## [v0.2.0] - 2025-11-28

### Added

- TLS communication support


## [v0.1.4-alpha] - 2025-11-25

### Added

- ReimbursementResult message after funds advance is completed.


## [v0.1.3-alpha] - 2025-10-17

### Fixed

- Add speedup output to USER_TAKE_TX to be consistent with contracts.


## [v0.1.2-alpha] - 2025-09-25

### Supports

- Committee setup.
- UserTake Protocol setup.
- AdvanceFunds Protocol setup.
