# Changelog

All notable changes to this Union protocols project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)

## [Unreleased]

### Fixed

- Use keys-only setup for reject-pegin, retaining single-member script signing and automatic dispatch without requiring MuSig2 nonces.

- Publish `FundsAdvanceSPV` only for `ADVANCE_FUNDS_TX`; funding-input notifications must not be submitted as the user payment proof.
- `PegOutAccepted` now carries the nonce and partial signature for the `USER_TAKE_TX` key spend, looked up by message id instead of taking the first stored entry.

### Added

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
- `verifiers/generic-verifier.elf`, the verifier that Union DRPs run, uses the RISC Zero 3.1.0 groth16 constants
  (GHSA-g6qg-9j8p-7j87) and accepts only proofs made with RISC Zero 3.1.0. `verifiers/union-verifier.yaml` follows
  the 72-byte check fork journal: a 32-byte operator take key, and the key parity, accepted flag, journal version and
  padding in the last input. The union example's `GROTH16_PROOF` and image ID (`96a1d998…`) are a 3.1.0 proof of
  that journal.
- Replace the `DUST_VALUE` constant with `dust_value()`, which returns `OutputType::generic_dust_limit(None).to_sat()`
  from the protocol builder. The value stays at 540 sats, as the Union Bridge contracts require; a unit test
  pins it. Code that imported `DUST_VALUE` (also re-exported through `rust-bitvmx-client-types`) must call
  `dust_value()` instead.
- Document `SPEEDUP_VALUE` as matching the contracts' `Constants.SPEED_UP_AMOUNT` and check at build time
  that it stays at 540 sats.
- `notify_news` returns a `ResultDisposition`, following the client `ProtocolHandler` change. Every Union protocol
  returns `Success` for now, which keeps the previous behaviour. Pending: decide per protocol when a reaction
  should be `NoOp` or `Retry(RetryReason::NewsNotReady { retry_after })` instead, and whether
  `DisputeCoreProtocol::notify_external_news` should also return a disposition. A retried news comes back later
  and out of order with other news.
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
