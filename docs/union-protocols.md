# Union protocols

This document describes the role, setup requirements, automatic dispatch hooks, shared-variable interfaces, and L2 messages of the Union protocols. It intentionally does not document each transaction's inputs, outputs, or scripts.

The examples under `examples/union` are the reference for orchestration. Protocol IDs are deterministic, so every participant must use the same committee ID, member ordering, and slot numbering.

## Table of contents

| Protocol | Contents |
| --- | --- |
| [DisputeCoreProtocol](#disputecoreprotocol) | [Purpose](#purpose) · [Setup](#setup) · [Required variables](#variables-required-before-setup) · [Runtime variables](#variables-received-while-running) · [Produced variables](#variables-produced-for-other-protocols) · [Pegout cosigning](#pegout-id-cosigning) · [Markers and L2 notifications](#transaction-markers-and-owner-notifications) · [Dispatch hooks](#automatic-dispatch-hooks) |
| [AcceptPegin](#acceptpegin) | [Purpose](#purpose-1) · [Setup](#setup-1) · [Required variables](#variables-required-before-setup-1) · [Runtime variables](#variables-received-while-running-1) · [Produced variables and notifications](#variables-and-notifications-produced-for-other-components) · [Dispatch hooks](#automatic-dispatch-hooks-1) |
| [UserTake](#usertake) | [Purpose](#purpose-2) · [Setup](#setup-2) · [Required variables](#variables-required-before-setup-2) · [Validation and failure reporting](#validation-and-failure-reporting) · [Produced variables and notifications](#variables-and-notifications-produced-for-other-components-1) · [Dispatch hooks](#automatic-dispatch-hooks-2) |
| [AdvanceFunds](#advancefunds) | [Purpose](#purpose-3) · [Setup](#setup-3) · [Required variables](#variables-required-before-setup-3) · [Optional variables](#optional-variables-received-while-running) · [Produced variables](#variables-produced-for-other-protocols-and-future-advances) · [Contract registration](#contract-registration-versus-protocol-local-data) · [L2 notifications](#notifications-produced-for-l2) · [Dispatch hooks](#automatic-dispatch-hooks-3) |
| [FullPenalization](#fullpenalization) | [Purpose](#purpose-4) · [Setup](#setup-4) · [Required variables](#variables-required-before-setup-4) · [Runtime variables](#variables-received-while-running-2) · [Produced variables](#variables-produced-for-other-protocols-1) · [Merkle commitment and L2 message](#transaction-commitment-and-l2-message) · [Dispatch hooks](#automatic-dispatch-hooks-4) · [Implementation note](#current-implementation-note) |
| [RejectPegin](#rejectpegin) | [Purpose](#purpose-5) · [Setup](#setup-5) · [Required variables](#variables-required-before-setup-5) · [Produced variables and notifications](#variables-and-notifications-produced-for-other-components-2) · [Dispatch hooks](#automatic-dispatch-hooks-5) |
| [DRP / dispute channel](#drp) | [Purpose](#purpose-6) · [Roles](#roles-and-participants) · [Setup](#setup-6) · [Required variables](#variables-required-before-setup-6) · [Verifier inputs](#union-verifier-inputs) · [Runtime variables](#variables-received-while-running-3) · [Produced notifications](#variables-and-notifications-produced-for-other-protocols) · [Dispatch hooks](#automatic-dispatch-hooks-6) · [Example limitations](#current-example-limitations) |

## Confirmation finality and reorganizations

All production Union protocols must register protocol-owned transaction and
UTXO notifications with a confirmation trigger between **6 and 10 blocks**.
The committee settings select the exact threshold. A protocol must not rely on
the generic one-confirmation fallback.

The monitor reports a trigger once and never restates it, not even after a
reorganization, and it refuses a trigger below its configured `finality`
(default 6). A `due_to_reorg` notification only exists for a subscription
without a trigger, so a protocol-owned trigger subscription never receives one.
A reorganization deeper than the trigger is beyond the protocol's assumed
Bitcoin finality and is not reported by the trigger subscription. When it is
detected, the policy is to log it as an error for operational attention and not
run protocol side effects a second time. Automatic replay of one event is not
considered safe recovery for a deep reorg.
See
[`BITVMX_COORDINATOR_MESSAGE_ERROR_HANDLING.md`](BITVMX_COORDINATOR_MESSAGE_ERROR_HANDLING.md#reorganization-and-confirmation-finality-policy)
for the complete event policy.

Current development defaults are not yet uniformly compliant: the generic
protocol fallback and reject-pegin default/example use one confirmation. They
must be changed to the production range before deployment.

## DisputeCoreProtocol

### Purpose

`DisputeCoreProtocol` is the long-lived dispute covenant for a single committee member. A committee with `N` members creates `N` dispute-core instances, and every participant builds the same set of instances. The instance identifies the member being monitored; whether that member acts as an operator or a watchtower determines which parts of the covenant are active.

The protocol coordinates the reimbursement dispute lifecycle. It checks whether a reimbursement corresponds to funds registered as advanced, opens challenges when it does not, connects the challenge to the corresponding DRP instance, and routes successful claims or already-known penalizations through `FullPenalizationProtocol`. It also exposes the covenant outputs that per-slot `AcceptPegin` instances need for operator-take and operator-won paths.

The protocol ID is derived as:

```text
get_dispute_core_pid(committee_id, monitored_member.take_key)
```

### Setup

The setup order used by `examples/union` is:

1. Establish every member's take and dispute keys.
2. Aggregate the committee take keys and dispute keys.
3. Establish a pairwise dispute key for every operator/watchtower pair.
4. Fund one protocol UTXO per member.
5. Store the global `UnionSettings`.
6. Set up all dispute-core instances.
7. Set up the DRP dispute channels and `FullPenalizationProtocol`, which consume data prepared by dispute core.

For each participant, setup stores the shared `Committee` under `committee_id`, then loops over the members and stores one `DisputeCoreData` value under each derived dispute-core ID before calling `BitVMXClient::setup` with `PROGRAM_TYPE_DISPUTE_CORE`.

The participant list and communication-address list must use the same stable ordering. `member_index` and the protocol's local `my_idx` refer to positions in those lists.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `GLOBAL_SETTINGS_UUID` | `union_settings` | JSON-encoded `UnionSettings` | Union application/configuration | Per-denomination timelocks. There must be a `StreamSettings` entry for the committee's `stream_denomination`. |
| `committee_id` | `committee` | JSON-encoded `Committee` | Union setup | Ordered members and roles, aggregated take/dispute keys, packet size, stream denomination, and pegin/pegout confirmation settings. |
| `committee_id` | `PAIRWISE_DISPUTE_KEY_<min>_<max>` | `PubKey` | Pairwise key setup | Aggregated dispute key for each operator/watchtower pair. `<min>` is the lower member index and `<max>` the higher one, so both pair directions use the same name. Watchtower/watchtower pairs are not required. |
| dispute-core ID | `dispute_core_data` | JSON-encoded `DisputeCoreData` | Union setup | The committee ID, monitored member index, and that member's protocol-funding UTXO. |

`DisputeCoreData.funding_utxo` must include the transaction ID, output index, amount, and output description needed to spend it. The example obtains these UTXOs from `Committee::init_funds` and keys the map by each member's take public key.

The following values are passed directly to `BitVMXClient::setup`, rather than stored as globals:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_DISPUTE_CORE` |
| Participants | All committee communication addresses, in committee order |
| Setup leader index | `0`, selecting the first address in the participant list as setup leader |

The aggregated take and dispute keys are declared as pregenerated aggregated keys. Protocol setup does not aggregate them again.

### Variables received while running

These values are not prerequisites for building the protocol. They are written later by other Union components and are read when the corresponding runtime path is reached.

| Scope | Name | Producer | Use in dispute core |
| --- | --- | --- | --- |
| Selected operator's dispute-core ID | `PEGOUT_ID_<slot>` | `AdvanceFundsProtocol` during build | Supplies the pegout ID committed by the operator when constructing the reimbursement kickoff. The peg-out ID alone does not release a pending reimbursement. |
| `committee_id` | `ADVANCED_FUNDS_<slot>` | Contract/event integration, represented by `AdvanceFundsRegistered` in the example | Records the registered advance-funds transaction, pegout ID, and selected operator. Dispute core compares it with the reimbursement witness. Missing data, a different operator, or a different pegout ID makes the reimbursement challengeable. |
| `committee_id` | `OPERATOR_PENALIZED_<member>` | `FullPenalizationProtocol` | Avoids starting a new challenge against an operator already penalized and dispatches the applicable disabler instead. |
| `committee_id` | `WATCHTOWER_PENALIZED_<member>` | `FullPenalizationProtocol` | Avoids the normal cosign path for an already-penalized watchtower and dispatches the applicable disablers instead. |

The distinction between the first two values is intentional: `PEGOUT_ID_<slot>` is protocol-local data supplied by `AdvanceFundsProtocol`, whereas `ADVANCED_FUNDS_<slot>` represents the independently registered contract event used to validate that claim.

### Variables produced for other protocols

During setup, dispute core stores references to its generated covenant outputs. Consumers use these references to compose their own protocol graphs without rebuilding dispute-core transactions.

| Scope | Name | Consumer |
| --- | --- | --- |
| Operator dispute-core ID | `OPERATOR_TAKE_ENABLER_<slot>` | `AcceptPeginProtocol` and `FullPenalizationProtocol` |
| Operator dispute-core ID | `OPERATOR_WON_ENABLER_<slot>` | `AcceptPeginProtocol` |
| Operator dispute-core ID | `REVEAL_CLAIM_START_UTXO_<slot>` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `REVEAL_OP_STOPPER_UTXO_<slot>_<wt>` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `REVEAL_CHALLENGE_SETTLED_UTXO_<slot>_<wt>` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `REVEAL_CLAIM_STOP_UTXO_<slot>_<wt>` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `OP_INITIAL_DEPOSIT_TXID` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `OP_INITIAL_DEPOSIT_AMOUNT` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `OP_INITIAL_DEPOSIT_OUT_SCRIPT_<slot>` | `FullPenalizationProtocol` |
| Operator dispute-core ID | `OP_DISABLER_DIRECTORY_UTXO` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `WT_DISABLER_DIRECTORY_UTXO` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `WT_INIT_CHALLENGE_UTXOS` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `WT_INIT_CHALLENGE_UTXOS` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO_<wt>_<op>` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO_<wt>_<op>` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `CHALLENGE_SETTLED_ENABLER_UTXO_<wt>_<op>` | `FullPenalizationProtocol` |
| Watchtower dispute-core ID | `OP_WON_CHALLENGE_ENABLER_UTXO_<wt>_<op>` | `FullPenalizationProtocol` |
| DRP ID | `program_input_prev_protocol(4)` | DRP input 4: points back to the dispute-core instance carrying the cosigned pegout ID |
| DRP ID | `program_input_prev_prefix(4)` | DRP input 4: prefix for the operator cosign pegout-ID witness words |
| DRP ID | `program_input_prev_protocol(5)` | DRP input 5: points back to the dispute-core instance carrying the cosigned slot ID |
| DRP ID | `program_input_prev_prefix(5)` | DRP input 5: prefix for the operator cosign slot-ID witness |

Dispute core also stores the corresponding Winternitz public keys and later-captured witnesses in its own scope so DRP can resolve inputs 4 and 5 through the `program_input_prev_*` references.

Some values such as generated slot/pegout keys, `MY_IDX`, speedup keys, and `REVEAL_IN_PROGRESS` are internal setup or state-machine data. They are not external configuration. `OP_COSIGN_UTXOS` is currently stored as an internal setup artifact and has no cross-protocol reader.

### Funding outputs and owner-only spends

`PROTOCOL_FUNDING_TX` output 0 funds `WT_START_ENABLER_TX` and, for operators, output 1 funds
`OP_INITIAL_DEPOSIT_TX`. Each output has the take aggregated key as its internal key, and its key path is never
signed. Its only leaf is `<take_aggregated_key> OP_CHECKSIGVERIFY <owner_dispute_key> OP_CHECKSIG`, where the owner
is the member whose dispute core it is. During setup the committee presigns, with MuSig2, this leaf for the two
transactions that spend the output: `WT_START_ENABLER_TX` and `WT_SELF_DISABLER_TX` for output 0, and
`OP_INITIAL_DEPOSIT_TX` and `OP_SELF_DISABLER_TX` for output 1. At dispatch the owner adds its dispute-key
signature over the same sighash, so the witness is `[owner signature, aggregated signature, leaf, control block]`,
with the aggregated signature last because the leaf checks it first. Only the owning member's node can dispatch
these four transactions; the others reject the request. Because the owner's signature is required, a dispute core
whose owner never dispatches leaves its funding outputs unspent. Dispute cores created before this rule have
different outputs and transaction ids, so committees must be set up again.

### Pegout ID cosigning

Pegout IDs are cosigned through Winternitz witnesses. Each slot leaf in
`WT_START_ENABLER_TX` verifies the operator's pegout signature with the same
`PEGOUT_ID_KEY_<slot>` used by `REIMBURSEMENT_KICKOFF_TX_<slot>`, then requires
the WT to sign that same 32-byte value. `OP_COSIGN_TX` verifies the WT's released
witness and requires the operator to cosign the same value. Setup already generates
separate WT and OP cosigning keys for its eight 4-byte words; these word signatures
also supply the pegout ID input to the dispute resolution protocol.

The `WT_START_ENABLER_TX` output spent by `WT_INIT_CHALLENGE_TX_<wt>_<op>` holds one leaf per slot, and leaf
`i` is the init challenge script of slot `i`. Its internal key is the dispute aggregated key and its key path is
never signed, so the watchtower can only spend it through a slot leaf, which needs the slot and pegout ID
signatures that the operator reveals. The challenged operator reads the slot and the watchtower's cosign values
from that leaf's witness, ignoring an annex as Bitcoin does before running the leaf script; the watchtower's
signature is the only one on that input, so it can add one. A witness that is not a decodable spend of a slot leaf
carries no cosign values: the operator logs an error, sends L2 a program-scoped `UndecodableWitness { txid }`
error report and does not dispatch `OP_COSIGN_TX`.

`WT_INIT_CHALLENGE_TX` output 0 uses the dispute aggregated key as its internal key, and its key path is
never signed. Its cosign leaf is `<aggregated_key> OP_CHECKSIGVERIFY <operator_dispute_key>
OP_CHECKSIGVERIFY <Winternitz checks>`, and its timelock leaf is `<csv> OP_CSV OP_DROP <aggregated_key>
OP_CHECKSIGVERIFY <watchtower_dispute_key> OP_CHECKSIG`. During setup the committee presigns, with MuSig2,
the cosign leaf only for `OP_COSIGN_TX` and the timelock leaf only for `OP_NO_COSIGN_TX`. At dispatch the
operator or the watchtower adds its dispute-key signature over the same sighash; the aggregated signature
goes last in the witness because the leaf checks it first.

### Transaction markers and owner notifications

The transactions included in the [Merkle commitment](#transaction-commitment-and-l2-message)
carry a four-byte OP_RETURN payload: two ASCII tag bytes followed by the WT index
and OP index as uint8, always in that order.

| Transaction | Tag | Owner | `UnionTxType` |
| --- | --- | --- | --- |
| `WT_INIT_CHALLENGE_TX` | `WS` | WT | `WtInitChallenge` |
| `OP_COSIGN_TX` | `OS` | Operator | `OpCosign` |
| WT claim success | `WW` | WT | `WtClaimSuccess` |
| OP claim success | `OW` | Operator | `OpClaimSuccess` |

When these transactions are observed, only their owner sends L2 a
`Variable(dispute_core_id, "union_spv_notification", String(json))` containing a
`UnionSPVNotification`. Ownership uses the pair's original committee indices,
including when an operator acts as a WT. The payload includes the txid, committee ID,
transaction type, and Bitcoin SPV proof when available.
These pair-wide events use `slot_index: 0`, following the existing convention for
notifications without a slot. Claim-gate start and stop transactions do not emit
these notifications.

### Initial deposit outputs

`OP_INITIAL_DEPOSIT_TX` has one deposit output per slot. Each one uses the committee dispute aggregated key as
internal key, and its key path is never signed. Its leaves, in order, are:

1. the reimbursement leaf, spent only by `REIMBURSEMENT_KICKOFF_TX_<slot>`. It requires the operator's Winternitz
   signature over the pegout ID and the committee signature;
2. the operator disabler leaf, a committee signature spent by the operator disabler transactions;
3. the recovery leaf `<dispute_aggregated_key> OP_CHECKSIGVERIFY <operator_dispute_key> OP_CHECKSIG`, spent only by
   `RECOVER_DISPUTE_FUNDS_TX_<slot>`.

During setup the committee presigns, with MuSig2, each leaf only for the transaction that spends it, so the kickoff
has a committee signature only for the reimbursement leaf. `RECOVER_DISPUTE_FUNDS_TX_<slot>` returns one unused
deposit output to the operator's dispute key. Its witness is `[owner signature, aggregated signature, leaf, control
block]`, and only the operator that owns the dispute core can dispatch it; other nodes reject the request.

When a kickoff is confirmed, the watchtowers decode the pegout ID from the reimbursement leaf witness. A witness that
is not a spend of that leaf, or that has no decodable signatures, counts as not validated and the watchtower
dispatches `CHALLENGE_TX_<slot>`. Errors reading the protocol, the stored data or the witness storage are not a
validation result: they propagate and the news step is retried. Dispute cores created before this change have
different outputs and transaction ids, so committees must be set up again.

### Reveal outputs and the operator-won claim gate

`REVEAL_INPUT_TX_<slot>` has no timelocked operator-won output. `OPERATOR_WON_TX` spends an output of the SUCCESS
transaction of a claim gate that starts at the reveal, so the operator can only win after every watchtower either
did not challenge or lost its challenge. For a committee of `N` members the reveal outputs are:

| Vout | Output | Spend paths |
| --- | --- | --- |
| 0 | CLAIM_START | Key path (committee): `TWO_DISPUTE_PENALIZATION_TX` and `STOP_OP_WON_TX`, valid immediately. Leaf: the operator's signature after `challenge_not_settled_timelock`, spent by `REVEAL_CLAIM_GATE_<slot>_START`. |
| 1 to N | OP STOPPER of member `vout - 1` | Committee leaf, presigned for `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>`, `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>` and `OP_WON_CHALLENGE_TX_<wt>_<op>_<slot>`. |
| N+1 to 2N | CHALLENGE SETTLED of member `vout - N - 1` | Key path (committee): `CHALLENGE_SETTLED_TX_<wt>_<op>_<slot>`. Leaf: committee signature after `challenge_not_settled_timelock`, spent by `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>`. |
| 2N+1 | Operator speedup | |

The entries of the revealing operator in both groups are dust taproot outputs on the BIP-341 NUMS key with no leaves.
Nobody can spend them; they keep one output per member in each group.

The claim gate transactions belong to the operator's dispute core:

- `REVEAL_CLAIM_GATE_<slot>_START` spends CLAIM_START. Its output 0 has a committee leaf (STOP) and a
  `claim_gate_timelock` leaf (SUCCESS).
- `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>` spends the OP STOPPER of `<wt>` and the START output. It exists for every
  member except the operator. Vout 0 pays `SPEEDUP_VALUE` to that member's dispute key and is reserved as the enabler
  of `OP_CLAIM_STOPPED_PENALIZATION_TX_<wt>_<op>_<slot>`; vout 1 is that member's speedup. While a stopper is
  unspent, a started claim can be stopped.
- `REVEAL_CLAIM_GATE_<slot>_SUCCESS` spends the START output after `claim_gate_timelock`. Its output 0 is
  `OPERATOR_WON_ENABLER_<slot>`, a leaf of the take aggregated key that `OPERATOR_WON_TX` spends without a timelock.
  Its value is the amount the former reveal output had, so the operator-won amounts do not change.
- `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>` spends the OP STOPPER of `<wt>` (input 0) and the CHALLENGE SETTLED output
  of `<wt>` (input 1), the latter after `challenge_not_settled_timelock`. Its only output is an operator speedup.

The operator consumes the OP STOPPER of a watchtower in one of two ways:

1. The watchtower does not challenge: `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>` after `challenge_not_settled_timelock`.
2. The watchtower challenges: `WT_INIT_CHALLENGE_TX_<wt>_<op>` has, at vout 1, a dust output for the committee key
   path. `CHALLENGE_SETTLED_TX_<wt>_<op>_<slot>` (FullPenalization) spends it together with the CHALLENGE SETTLED
   output, which removes the `CHALLENGE_NO_SETTLED_TX` path. The operator then has to win the challenge:
   `OP_CLAIM_GATE_<wt>_<op>_SUCCESS` has, at vout 1, a dust output for the committee key path, and
   `OP_WON_CHALLENGE_TX_<wt>_<op>_<slot>` (FullPenalization) spends it together with the OP STOPPER.

`WT_INIT_CHALLENGE_TX` and the claim gates of `CLAIM_INIT_TX` exist once per watchtower/operator pair, so the
settlement transactions of every slot spend the same enabler output and only the ones of the revealed slot can be
valid. The watchtower must confirm `WT_INIT_CHALLENGE_TX` and `CHALLENGE_SETTLED_TX` within
`challenge_not_settled_timelock` blocks of the reveal; after that the operator can use `CHALLENGE_NO_SETTLED_TX`.

`PacketSettings::default()` carries the mainnet values: `challenge_not_settled_timelock` 30 and `claim_gate_timelock`
18. `claim_gate_timelock` is shared with the claim gates of `CLAIM_INIT_TX`. `op_won_timelock` no longer exists.

Every member records, per slot and watchtower, when it sees an OP STOPPER consumed (by `CHALLENGE_NO_SETTLED_TX` or
`OP_WON_CHALLENGE_TX`). The operator starts the claim only when all of them are consumed, and a watchtower stops a
started claim only if it has not seen its own stopper consumed. The dispatch of every transaction is listed in the
hooks of this protocol and of `FullPenalization`.

Timing: news are delivered after `pegin_confirmations`. A watchtower dispatches `WT_INIT_CHALLENGE_TX` when it sees
the reveal and `CHALLENGE_SETTLED_TX` when it sees `WT_INIT_CHALLENGE_TX`, so `CHALLENGE_SETTLED_TX` is dispatched
about `2 * pegin_confirmations + 1` blocks after the reveal and has to confirm before
`challenge_not_settled_timelock` (13 and 30 blocks with the defaults). If it does not, the operator's
`CHALLENGE_NO_SETTLED_TX` can consume the stopper while the challenge is still open.

### Automatic dispatch hooks

The protocol is event driven. The following describes dispatch behavior without detailing transaction structure:

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Only for the dispute-core instance owned by the local participant, dispatches protocol funding and the watchtower start enabler. The latter should eventually be dispatched only when a challenge needs it. |
| Reimbursement kickoff observed | The monitored operator schedules its operator-take path after the long timelock. Other members validate the registered advance-funds data and either schedule a challenge after the short timelock or, if the operator is already penalized, schedule the lazy disabler for that slot at the kickoff height plus the short timelock (no challenge is dispatched for a penalized operator). An SPV notification is also sent to the configured L2 component. |
| Challenge observed | The challenged operator cancels its pending operator-take dispatch and reveals the committed input. Other members schedule the input-not-revealed fallback. |
| Input not revealed observed | Every remaining member dispatches its `CLAIM_INIT_TX` if needed and its `WT_STOPPER_CONSUMER_TX_<wt>_<op>_<slot>` through full penalization. The challenged operator takes no action. |
| Reveal observed | The operator schedules one `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>` per watchtower at the reveal height plus `challenge_not_settled_timelock`. Watchtowers cancel input-not-revealed and start the watchtower/operator challenge handshake, unless penalization state requires a disabler. A second concurrent reveal triggers the double-reveal penalization path. |
| Watchtower challenge handshake observed | The owning watchtower also dispatches `CHALLENGE_SETTLED_TX_<wt>_<op>_<slot>` through full penalization when its `WT_INIT_CHALLENGE_TX` is observed. Schedules the operator no-cosign timeout; the challenged operator can cosign and, once the cosign is observed, the owning watchtower starts the matching DRP challenge. The operator also schedules the watchtower no-challenge timeout. Competing events cancel the corresponding pending timeout. |
| `CHALLENGE_NO_SETTLED_TX` observed | Every member records the consumed OP STOPPER. The operator, once the stoppers of all watchtowers are consumed for that slot, dispatches `REVEAL_CLAIM_GATE_<slot>_START` targeted at the reveal height plus `challenge_not_settled_timelock`. |
| Reveal claim gate START observed | The operator schedules `REVEAL_CLAIM_GATE_<slot>_SUCCESS` at the START height plus `claim_gate_timelock`. Every other member that has not seen its own OP STOPPER consumed dispatches `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>`. |
| Reveal claim gate STOP observed | The operator cancels the scheduled SUCCESS. The watchtower that owns the STOP dispatches its `CLAIM_INIT_TX` if needed and `OP_CLAIM_STOPPED_PENALIZATION_TX_<wt>_<op>_<slot>` through full penalization. |
| Reveal claim gate SUCCESS observed | The operator dispatches `OPERATOR_WON_TX`. |
| DRP `START_CH` observed as external news | Cancels the watchtower no-challenge timeout for that operator/watchtower pair. |
| DRP prover/verifier win observed as external news | Starts the appropriate operator or watchtower claim gate. |
| Claim-gate progress observed | Schedules success after its timelock for the claimant, lets other parties stop the claim, and dispatches the relevant penalization directory when success is observed. When the operator claim gate succeeds, the operator also dispatches `OP_WON_CHALLENGE_TX_<wt>_<op>_<slot>` for the slot it cosigned. |
| No-cosign or no-challenge timeout observed | Starts the claim gate for the party entitled to claim. |

Two automatic routes load transactions owned by other protocol handlers:

- Operator-take and operator-won actions are obtained from the per-slot `AcceptPeginProtocol`.
- Penalization and disabler actions are obtained from `FullPenalizationProtocol`.

For this reason, those protocols must be set up before the corresponding runtime event can occur.

### Timing assumptions

After `OP_COSIGN_TX` reaches the configured confirmation threshold (`pegin_confirmations`), the owning watchtower dispatches the DRP `START_CH`. The operator's `WT_NO_CHALLENGE_TX` becomes valid `wt_no_challenge_timelock` blocks after `OP_COSIGN_TX` is mined. `START_CH` must therefore confirm within `wt_no_challenge_timelock - pegin_confirmations` blocks. The contracts require this margin to be at least 6 blocks. The client does not react to `OP_COSIGN_TX` before the confirmation threshold, and it does not adjust the `START_CH` fee based on a competing `WT_NO_CHALLENGE_TX`. Deployments that need a larger margin should raise `wt_no_challenge_timelock`.

The operator dispatches `OP_COSIGN_TX` once `WT_INIT_CHALLENGE_TX` reaches `pegin_confirmations`. `OP_NO_COSIGN_TX` becomes valid `op_no_cosign_timelock` blocks after `WT_INIT_CHALLENGE_TX` is mined, so `OP_COSIGN_TX` has `op_no_cosign_timelock - pegin_confirmations` blocks to confirm. The contracts require this margin to be at least 6 blocks, and the examples and `PacketSettings::default()` use exactly that. A stream configured before that contracts check keeps its timelocks until it is updated. `op_no_cosign_timelock` is a deployment setting: deployments that expect fee pressure should raise it.

`OP_COSIGN_TX` pays the builder's minimum relay fee (about 1 sat/vB) and ends with a speedup output for the operator's dispute key, which the operator uses to bump it; the client dispatches it with that speedup data. The speedup output is the only fee-bump path. The coordinator does not submit a transaction and its speedup transaction as a package, so `OP_COSIGN_TX` must be accepted by the mempool at its own fee: when the mempool minimum fee is above that floor, the speedup output does not help. The watchtower's dispute-core funding pays the extra `SPEEDUP_VALUE` output and the relay fee of its 31 bytes, per challengeable operator.

`WT_NO_CHALLENGE_TX` pays a fixed fee of four times the fee `estimate_fee()` gives for its inputs and outputs at 1 sat/vB. It returns the rest of the challenge funds to the watchtower's dispute key and ends with a speedup output for the operator's dispute key, which the operator uses to bump it.

### Kickoffs of penalized operators

`OP_LAZY_DISABLER_TX_<wt>_<op>_<slot>` spends the kickoff output leaf of the member after `short_timelock` blocks, so
it is only final once the kickoff is that deep. When a reimbursement kickoff is confirmed, the dispute core of the
operator on every node stores its height (`REIMBURSEMENT_KICKOFF_HEIGHT_<slot>`). A node schedules the lazy disabler
with the target height `kickoff height + short_timelock`, whichever event comes second: the kickoff news of an
already penalized operator, or the operator-disabler directory news for a slot whose kickoff was already seen.
`CHALLENGE_TX_<slot>` and the lazy disabler share the one-time Winternitz key `CHALLENGE_KEY_<slot>`; the key manager
returns the same signature for the same message, so either can be built after the other. If the node dispatched the
challenge before the operator was penalized, both transactions may be dispatched for the slot; either one spends the
kickoff output and the other fails as spent.

## AcceptPegin

The Rust implementation is named `AcceptPegInProtocol`.

### Purpose

`AcceptPegInProtocol` represents the committee's acceptance of one peg-in request and reserves that peg-in for one Union slot. There is one protocol instance per `(committee, slot)`, shared by all committee members.

Besides accepting the external peg-in request, the protocol connects the accepted funds to the alternative ways in which an operator can later receive them after advancing funds: the normal operator-take path and the operator-won-after-dispute path. The conditions that enable those paths come from each operator's `DisputeCoreProtocol`; dispute core later decides when to dispatch them.

The protocol ID is derived as:

```text
get_accept_pegin_pid(committee_id, slot_index)
```

### Setup

`examples/union` sets up this protocol when a peg-in request is accepted. On every committee member it:

1. Derives the same protocol ID from the committee ID and slot index.
2. Builds `operator_indexes` from committee members whose role is `Prover`.
3. Stores a `PegInRequest` under the protocol ID.
4. Calls `BitVMXClient::setup` for all committee addresses.
5. Waits for setup to complete before the accept transaction is dispatched.

The committee's dispute-core instances must already be set up. For every operator, this protocol imports the take and won enablers for the selected slot. The slot must therefore be within the dispute core's configured `packet_size`.

The participant list must use the same ordering as `Committee.members`. That ordering determines `my_idx`, operator indices, signing leaves, and ownership of per-member speedup keys.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `GLOBAL_SETTINGS_UUID` | `union_settings` | JSON-encoded `UnionSettings` | Union application/configuration | Provides the stream settings selected by the committee's denomination, including the request-peg-in and operator-take timelocks. |
| `committee_id` | `committee` | JSON-encoded `Committee` | Dispute-core/committee setup | Supplies the ordered members, roles, dispute keys, stream denomination, and required peg-in confirmations. |
| accept-pegin ID | `pegin_request` | JSON-encoded `PegInRequest` | Peg-in acceptance orchestration | Describes the external peg-in and the Union slot accepting it. |
| Each operator's dispute-core ID | `OPERATOR_TAKE_ENABLER_<slot>` | `Utxo` | `DisputeCoreProtocol` | Connects the slot's normal reimbursement path to that operator's take action. |
| Each operator's dispute-core ID | `OPERATOR_WON_ENABLER_<slot>` | `Utxo` | `DisputeCoreProtocol` | Output 0 of `REVEAL_CLAIM_GATE_<slot>_SUCCESS`. Connects the slot's successful reveal claim to that operator's won action, with no timelock on the input. |

`PegInRequest` contains:

| Field | Requirement |
| --- | --- |
| `committee_id` | ID of the committee accepting the peg-in. |
| `slot_index` | Slot reserved for this peg-in. It must match the protocol ID and an available dispute-core slot. |
| `txid` | Transaction ID of the external request-peg-in transaction. |
| `amount` | Value committed by that request and used to size the accepted funds. |
| `take_aggregated_key` | Committee take key, already aggregated before this setup. It is registered as a pregenerated aggregate key. |
| `operator_indexes` | Indices of the committee members allowed to act as operators. The example derives these from members with role `Prover`. |
| `rootstock_address` | Rootstock destination encoded as exactly 20 bytes of hexadecimal data. |
| `reimbursement_pubkey` | User key used by the request timeout/refund path and the accept speedup output. |
| `accept_pegin_sighash` | Sighash supplied by the external orchestration. This field is stored in the current implementation but is not read while building or running the protocol; setup computes and reports its own accept-peg-in sighash. |

The values passed directly to `BitVMXClient::setup` are:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_ACCEPT_PEGIN` |
| Participants | All committee communication addresses, in committee order |
| Setup leader index | `0`, selecting the first participant as setup leader |

### Variables received while running

| Scope | Name | Producer | Use in accept pegin |
| --- | --- | --- | --- |
| Winning operator's dispute-core ID | `REVEAL_IN_PROGRESS` | `DisputeCoreProtocol` | When an operator-won action is observed, accept pegin clears this marker if it belongs to this slot. This completes dispute core's reveal lifecycle without clearing a marker for another slot. |

The operator-take and operator-won dispatch requests themselves are runtime calls from `DisputeCoreProtocol`, not globals. Dispute core loads these transactions from this protocol instance and asks the Bitcoin coordinator to dispatch them under the accept-pegin protocol ID.

### Variables and notifications produced for other components

| Scope/destination | Name | Consumer | Meaning |
| --- | --- | --- | --- |
| `committee_id` | `ACCEPT_PEGIN_TX_<slot>` | `UserTakeProtocol` and `AdvanceFundsProtocol` | Slot-scoped accepted-peg-in UTXO used as their upstream protocol reference. |
| `committee_id` | `CANCEL_TAKE0_TX_<slot>` | `UserTakeProtocol` | Slot-scoped cancellation enabler associated with the accepted peg-in. |
| `committee_id` | `LAST_OPERATOR_TAKE_UTXO` | `AdvanceFundsProtocol` | Reimbursement output saved when the local operator's take or won action is observed. This value is committee-scoped and unindexed, so a later operator reimbursement replaces the previous value. |
| L2 broker destination | `pegin_accepted` | Union L2/contract integration | Sent by each participant after setup. It contains the accept transaction ID and sighash, that participant's nonce and partial signature, and—for operators—their take and won sighashes. |
| L2 broker destination | `union_spv_notification` | Union L2/contract integration | Sent when an operator-take or operator-won action is observed; identifies the committee, slot, action type, transaction ID, and SPV proof when available. |

The protocol also generates and stores `SPEEDUP_KEY` under its own ID. This is internal setup data, not an externally supplied variable.

### Automatic dispatch hooks

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Sends `pegin_accepted` to the configured L2 component. It does **not** automatically dispatch the accept transaction. |
| Operator-take observed | If this participant is the operator named by the action, saves the resulting reimbursement UTXO as `LAST_OPERATOR_TAKE_UTXO`. Every participant sends an operator-take SPV notification to L2. |
| Operator-won observed | Clears the matching `REVEAL_IN_PROGRESS` marker in that operator's dispute core. If this participant is the winning operator, saves the resulting reimbursement UTXO as `LAST_OPERATOR_TAKE_UTXO`. Every participant sends an operator-won SPV notification to L2. |

The initial `ACCEPT_PEGIN_TX` dispatch is an external orchestration action. In `examples/union`, a committee member requests the transaction by name and dispatches it after all participants report setup completion. `CANCEL_TAKE0_TX_<operator>` is likewise exposed for explicit dispatch and has no automatic hook in this protocol.

`ACCEPT_PEGIN_TX` output 1 is the user-take enabler, which `USER_TAKE_TX` spends through the take aggregated key. Its script tree has one leaf per committee member, in committee order. An operator's leaf is `<take_aggregated_key> OP_CHECKSIGVERIFY <operator_dispute_key> OP_CHECKSIG`; a watchtower's leaf is a single `OP_RETURN`. During setup the committee presigns, with MuSig2, only the operator's own leaf of each `CANCEL_TAKE0_TX_<operator>`. At dispatch the operator adds its dispute-key signature over the same sighash. Only that operator can therefore spend the enabler through a script, and only with that transaction.

`OPERATOR_TAKE_TX_<operator>` and `OPERATOR_WON_TX_<operator>` are dispatched automatically by `DisputeCoreProtocol` when reimbursement or dispute events make the corresponding path eligible.

## UserTake

The Rust implementation is named `UserTakeProtocol`.

### Purpose

`UserTakeProtocol` prepares the committee-authorized peg-out transaction that transfers the value reserved in an accepted peg-in slot to the user. There is one protocol instance per `(committee, slot)`, shared by all committee members.

Its main integrity check is agreement on the transaction sighash. The peg-out orchestration supplies the sighash it expects, every member independently builds the same protocol, and setup fails if the locally computed user-take sighash differs. After successful setup, each member sends its nonce and partial signature to the configured L2 component.

The protocol ID is derived as:

```text
get_user_take_pid(committee_id, slot_index)
```

### Setup

`examples/union` sets up this protocol when a peg-out is requested. On every committee member it:

1. Derives the same protocol ID from the committee ID and slot index.
2. Stores a `PegOutRequest` under that protocol ID.
3. Calls `BitVMXClient::setup` for all committee addresses.
4. Waits for setup to complete before explicitly dispatching the user-take transaction.

The corresponding `AcceptPegInProtocol` must already be set up for the slot. User take imports both the accepted-funds UTXO and its cancellation enabler from committee-scoped storage.

The participant list must use the same ordering as `Committee.members`. Although this protocol generates no protocol-specific participant keys, that ordering remains part of the shared multiparty setup and signing context.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `committee_id` | `committee` | JSON-encoded `Committee` | Dispute-core/committee setup | Supplies the required peg-out confirmation count and the participant context. |
| user-take ID | `pegout_request` | JSON-encoded `PegOutRequest` | Peg-out orchestration | Identifies the committee and slot, user, expected sighash, peg-out ID, amount, and aggregate take key. |
| `committee_id` | `ACCEPT_PEGIN_TX_<slot>` | `Utxo` | `AcceptPegInProtocol` | The accepted funds reserved for this slot. It also determines the value transferred by user take. |
| `committee_id` | `CANCEL_TAKE0_TX_<slot>` | `Utxo` | `AcceptPegInProtocol` | The slot's cancellation enabler, which is also consumed by the user-take path. |

`PegOutRequest` contains:

| Field | Requirement |
| --- | --- |
| `committee_id` | ID of the committee processing the peg-out. |
| `slot_index` | Accepted peg-in slot assigned to the peg-out. It must match the protocol ID and the two slot-scoped UTXOs above. |
| `user_pubkey` | Compressed Bitcoin public key that receives the peg-out and controls its speedup output. |
| `pegout_sighash` | Expected sighash of the user-take transaction. Setup recomputes it and rejects the protocol if it does not match. |
| `take_aggregated_key` | Committee take key, already aggregated before setup. It is registered as a pregenerated aggregate key and authorizes the user-take path. |
| `amount` | Peg-out amount supplied by orchestration. The current implementation stores this field but does not use it when building or validating the transaction; the output value is derived from `ACCEPT_PEGIN_TX_<slot>`. |
| `pegout_id` | Peg-out identifier supplied by orchestration. The current `UserTakeProtocol` stores it but does not otherwise read or validate it. |

The example computes `pegout_sighash` from the expected user-take transaction before setup, representing the value that should come from the contract integration.

The values passed directly to `BitVMXClient::setup` are:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_USER_TAKE` |
| Participants | All committee communication addresses, in committee order |
| Setup leader index | `0`, selecting the first participant as setup leader |

### Validation and failure reporting

After building the protocol, each participant recomputes the sighash for the user-take action and compares it with `PegOutRequest.pegout_sighash`.

If they differ, setup:

- sends a `ProtocolError` with `InvalidSighash` to the configured L2 component;
- includes both the expected and locally computed hashes; and
- fails without reporting the peg-out as accepted.

This check is the protocol's principal link between the peg-out authorized externally and the transaction graph independently constructed by each committee member.

### Variables and notifications produced for other components

`UserTakeProtocol` does not write a global variable consumed by another Union protocol.

After successful setup, each participant sends the following notification:

| Destination | Name | Consumer | Meaning |
| --- | --- | --- | --- |
| L2 broker destination | `pegout_accepted` | Union L2/contract integration | Contains the committee ID, user-take transaction ID and sighash, and that participant's public nonce and partial signature. |

### Automatic dispatch hooks

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Sends `pegout_accepted` to the configured L2 component. It does **not** dispatch the user-take transaction. |
| User-take observed | Logs the transaction and confirmation count. It does not update shared variables, emit an SPV notification, or dispatch a follow-up transaction. |

The `USER_TAKE_TX` dispatch is an external orchestration action. In `examples/union`, a committee member requests the transaction by name and dispatches it after every participant reports setup completion. The user may then separately accelerate it using the transaction's speedup output.

## AdvanceFunds

The Rust implementation is named `AdvanceFundsProtocol`.

### Purpose

`AdvanceFundsProtocol` lets the operator selected for a peg-out pay the user before that operator can claim the funds reserved in the corresponding accepted peg-in slot. It is a single-participant protocol: only the selected operator sets it up, signs it, and runs its hooks.

The protocol uses the operator's advance-funds liquidity and, when available, the reimbursement output from a previous slot. After advancing the funds, it automatically starts the selected operator's reimbursement path in `DisputeCoreProtocol`. It also passes the peg-out ID to dispute core so watchtowers can compare the later reimbursement commitment with the independently registered contract event.

There is one deterministic protocol ID per `(committee, slot)`:

```text
get_advance_funds_pid(committee_id, slot_index)
```

### Setup

`examples/union` calls the setup helper for every committee member, but the helper compares `operator_pubkey` with each member's `my_take_pubkey`. Non-selected members return without creating a protocol. The selected operator:

1. Derives the protocol ID from the committee ID and slot index.
2. Stores an `AdvanceFundsRequest` under that protocol ID.
3. Calls `BitVMXClient::setup` with only its own communication address.
4. Runs only the setup key step; there is no multiparty nonce or signature exchange.
5. Automatically dispatches the advance-funds transaction when setup completes.

The corresponding `AcceptPegInProtocol` and the selected operator's `DisputeCoreProtocol` must already be set up. Advance funds reads the accepted slot value while building and loads dispute-core transactions after the advance is confirmed.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `committee_id` | `committee` | JSON-encoded `Committee` | Dispute-core/committee setup | Supplies member take/dispute keys and the confirmation threshold used by this protocol. |
| advance-funds ID | `advance_funds_request` | JSON-encoded `AdvanceFundsRequest` | Advance-funds orchestration | Identifies the selected operator, user, committee, slot, peg-out ID, and fee. |
| `committee_id` | `ACCEPT_PEGIN_TX_<slot>` | `Utxo` | `AcceptPegInProtocol` | Supplies the accepted slot value used to determine how much the operator advances to the user. |
| `committee_id` | `ADVANCE_FUNDS_INPUT` | `Utxo` | Operator wallet/funding orchestration | Operator-owned liquidity used to fund the advance. The example initializes it from the dedicated advance-funds output created by `Member::init_funds`. |

`AdvanceFundsRequest` contains:

| Field | Requirement |
| --- | --- |
| `committee_id` | ID of the committee processing the peg-out. |
| `slot_index` | Accepted peg-in slot being advanced. It must match the protocol ID and `ACCEPT_PEGIN_TX_<slot>`. |
| `user_pubkey` | Compressed Bitcoin public key that receives the advanced funds. |
| `my_take_pubkey` | Take key of the selected operator. It identifies both the committee member and that member's dispute-core instance. |
| `pegout_id` | Peg-out identifier committed by the advance and copied into the selected operator's dispute core. |
| `fee` | Fee charged for advancing the funds and included in the operator's change calculation. |

The values passed directly to `BitVMXClient::setup` are:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_ADVANCE_FUNDS` |
| Participants | A one-element list containing only the selected operator's communication address |
| Setup leader index | `0`, the selected operator itself |

### Optional variables received while running

| Scope | Name | Producer | Use in advance funds |
| --- | --- | --- | --- |
| `committee_id` | `LAST_OPERATOR_TAKE_UTXO` | `AcceptPegInProtocol` | If present in the selected operator's storage, it is added as a second input. This rolls a previous reimbursement back into the operator's advance-funds liquidity. |
| `committee_id` | `OP_INITIAL_DEPOSIT_FLAG` | An earlier `AdvanceFundsProtocol` runtime hook | Indicates whether advance funds has already dispatched an operator initial deposit for this committee. Missing is treated as `false`. |

`LAST_OPERATOR_TAKE_UTXO` and `OP_INITIAL_DEPOSIT_FLAG` are committee-scoped rather than slot-scoped. In the current implementation, the former holds only the latest locally observed operator reimbursement, while the latter is one boolean for the entire committee.

### Variables produced for other protocols and future advances

| Scope | Name | Consumer | Meaning |
| --- | --- | --- | --- |
| Selected operator's dispute-core ID | `PEGOUT_ID_<slot>` | `DisputeCoreProtocol` | Peg-out ID that the operator commits in the reimbursement kickoff. Dispute core later compares its revealed value with `ADVANCED_FUNDS_<slot>`. |
| `committee_id` | `OP_INITIAL_DEPOSIT_FLAG` | Later `AdvanceFundsProtocol` instances | Set to `true` after this protocol dispatches the operator initial-deposit transaction. |
| `committee_id` | `ADVANCE_FUNDS_INPUT` | Later `AdvanceFundsProtocol` instances | Replaced with the advance transaction's operator-change output when that output exists, allowing liquidity to roll into a later advance. |

The rollover update assumes the operator change is output index `2`. If the transaction has fewer than three outputs because no change output was created, the existing `ADVANCE_FUNDS_INPUT` value is left unchanged.

### Contract registration versus protocol-local data

The protocol does **not** write `ADVANCED_FUNDS_<slot>`. That variable represents `AdvanceFundsRegistered`, an independent event from the contract integration containing the registered operator, peg-out ID, and transaction ID. `examples/union` simulates the event by writing it to every member's committee scope.

Both handoffs are required for reimbursement validation:

- `AdvanceFundsProtocol` writes `PEGOUT_ID_<slot>` into the selected operator's dispute core.
- Contract/event orchestration writes `ADVANCED_FUNDS_<slot>` under the committee ID.

When reimbursement starts, each watchtower decodes the committed peg-out ID and checks it against the registered event and selected operator. A missing or inconsistent registration makes the reimbursement challengeable.

### Notifications produced for L2

| When | Name | Meaning |
| --- | --- | --- |
| Immediately after setup dispatches the transaction | `funds_advanced` | Contains the advance transaction ID, committee ID, slot, and peg-out ID. This confirms dispatch, not Bitcoin confirmation. |
| When the transaction is reported by the Bitcoin coordinator | `funds_advance_spv` | Contains the same identifiers and an SPV proof when it can be retrieved. |

Both notifications are sent only by the selected operator because it is the sole participant in this protocol.

### Automatic dispatch hooks

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Signs and immediately dispatches `ADVANCE_FUNDS_TX`, then sends `funds_advanced` to L2 with its txid. No external dispatch call is required. |
| Advance-funds transaction observed | Sends `funds_advance_spv` to L2. If `OP_INITIAL_DEPOSIT_FLAG` is false, loads the selected operator's `DisputeCoreProtocol`, dispatches its initial deposit, and sets the flag. It stores a pending reimbursement and rolls the operator change into `ADVANCE_FUNDS_INPUT` when present. |

The node checks pending reimbursements on synced Bitcoin coordinator ticks, including after restart. It releases the kickoff once the local registration matches the committee, slot, operator take key, peg-out ID and payment txid, the payment retains its required confirmations and the initial deposit has confirmed. Ensure historical Bitcoin transaction lookup is available. Pending reimbursements survive restarts and have no timeout. The node refreshes the proof if the payment moves to another block while pending. Polling ends at release. Reconcile later reorganizations and outstanding work before downgrading.

## FullPenalization

The Rust implementation is named `FullPenalizationProtocol`.

### Purpose

`FullPenalizationProtocol` is the committee-wide enforcement layer for members that lose a claim. It links a successful claim against an operator or watchtower to a directory of disablers covering that member's remaining covenant paths.

It also builds `WT_STOPPER_CONSUMER_TX_<wt>_<op>_<slot>` for an operator's failure to reveal its input. This transaction joins an enabler from the operator's dispute core to the WT stopper in the remaining member's dispute core, allowing that member to start its claim without the operator stopping it.

The protocol does not decide whether a member should be penalized. `DisputeCoreProtocol` interprets reimbursement, challenge, DRP, and claim-gate events and selects the appropriate full-penalization action. Once a disabler directory is confirmed, `FullPenalizationProtocol` records the penalized member at committee scope and automatically fans out the remaining disablers.

There is one full-penalization instance per committee:

```text
get_full_penalization_pid(committee_id)
```

### Setup

`examples/union` sets up the same full-penalization instance on every committee member after all dispute-core and DRP instances have completed setup. On each member it:

1. Derives the protocol ID from the committee ID.
2. Stores `FullPenalizationData` under that protocol ID.
3. Calls `BitVMXClient::setup` with all committee addresses.
4. Waits for setup completion before proceeding.

This ordering is required because full penalization does not recreate the upstream covenants. It imports transaction references, UTXOs, scripts, and claim-success outputs saved by every `DisputeCoreProtocol` instance.

The participant list must use the same ordering as `Committee.members`. Operator, watchtower, and challenger indices embedded in penalization names all refer to this ordering.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `GLOBAL_SETTINGS_UUID` | `union_settings` | JSON-encoded `UnionSettings` | Union application/configuration | Supplies the stream settings used for penalization paths, including the short timelock. |
| `committee_id` | `committee` | JSON-encoded `Committee` | Dispute-core/committee setup | Supplies the ordered members and roles, packet size, aggregated keys, stream denomination, and confirmation threshold. |
| full-penalization ID | `full_penalization_data` | JSON-encoded `FullPenalizationData` | Full-penalization setup | Identifies the committee whose members and dispute cores are covered. |

The committee's aggregated take and dispute keys are registered as pregenerated aggregate keys. This protocol does not aggregate them again.

For every operator, setup reads these values from that operator's dispute-core ID:

| Name | Type | Use |
| --- | --- | --- |
| `OP_INITIAL_DEPOSIT_TXID` | `String` containing a txid | Identifies the operator's initial-deposit transaction. |
| `OP_INITIAL_DEPOSIT_AMOUNT` | `Amount` | Reconstructs the per-slot initial-deposit references. |
| `OP_INITIAL_DEPOSIT_OUT_SCRIPT_<slot>` | JSON-encoded script collection | Reconstructs each slot's initial-deposit output. |
| `OPERATOR_TAKE_ENABLER_<slot>` | `Utxo` | Connects penalization to the slot's reimbursement path. |
| `REVEAL_CLAIM_START_UTXO_<slot>` | `Utxo` | CLAIM_START output of the slot's reveal. `STOP_OP_WON_TX` spends its key path. |
| `REVEAL_OP_STOPPER_UTXO_<slot>_<wt>` | `Utxo` | OP STOPPER of a watchtower in the slot's reveal, spent by `OP_WON_CHALLENGE_TX`. |
| `REVEAL_CHALLENGE_SETTLED_UTXO_<slot>_<wt>` | `Utxo` | CHALLENGE SETTLED output of a watchtower in the slot's reveal, spent by `CHALLENGE_SETTLED_TX`. |
| `REVEAL_CLAIM_STOP_UTXO_<slot>_<wt>` | `Utxo` | Vout 0 of `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>`, spent by `OP_CLAIM_STOPPED_PENALIZATION_TX`. |
| `OP_DISABLER_DIRECTORY_UTXO` | `Utxo` | Funds the operator-disabler directory. |
| `INPUT_NOT_REVEALED_ENABLER_<slot>_<member>` | `Utxo` | Supplies each member's dispute-key output from `INPUT_NOT_REVEALED_TX`. These outputs enable stopper consumers and are reserved for that purpose rather than offered directly for CPFP. |

For every member acting as a watchtower against an operator, setup reads these values from that member's dispute-core ID:

| Name | Type | Use |
| --- | --- | --- |
| `WT_DISABLER_DIRECTORY_UTXO` | `Utxo` | Funds the watchtower-disabler directory. |
| `WT_INIT_CHALLENGE_UTXOS` | JSON-encoded `Vec<Option<PartialUtxo>>` | Supplies the per-operator cosign outputs that must be disabled after a watchtower penalty. Entries that do not represent a valid watchtower/operator pair are `None`. |
| `CLAIM_INIT_UTXOS` | JSON-encoded `Vec<Option<ClaimInitUtxos>>` | Supplies the WT and OP stoppers from each `CLAIM_INIT_TX`. Full penalization imports these references once for both watchtower disablers and WT stopper consumers. |
| `WT_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO_<wt>_<op>` | `Utxo` | Authorizes the operator-disabler directory after the watchtower wins its claim. |
| `OP_CLAIM_SUCCESS_DISABLER_DIRECTORY_UTXO_<wt>_<op>` | `Utxo` | Authorizes the watchtower-disabler directory after the operator wins its claim. |
| `CHALLENGE_SETTLED_ENABLER_UTXO_<wt>_<op>` | `Utxo` | Vout 1 of `WT_INIT_CHALLENGE_TX_<wt>_<op>`, spent by `CHALLENGE_SETTLED_TX`. |
| `OP_WON_CHALLENGE_ENABLER_UTXO_<wt>_<op>` | `Utxo` | Vout 1 of `OP_CLAIM_GATE_<wt>_<op>_SUCCESS`, spent by `OP_WON_CHALLENGE_TX`. |

All per-slot collections must match `Committee.packet_size`, and all per-member collections and indices must match the stable committee ordering.

The values passed directly to `BitVMXClient::setup` are:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_FULL_PENALIZATION` |
| Participants | All committee communication addresses, in committee order |
| Setup leader index | `0`, selecting the first participant as setup leader |

### Variables received while running

Full penalization has no additional external variable that must be supplied after setup. Runtime actions arrive as transaction requests from `DisputeCoreProtocol` and as Bitcoin notifications for transactions belonging to this protocol.

Dispute core requests full-penalization actions when:

- an operator fails to reveal its input and each remaining member consumes its WT stopper;
- a claim gate succeeds and the losing member's disabler directory becomes eligible; or
- a later event encounters a member already recorded as penalized and must disable another still-live covenant path.

### Variables produced for other protocols

When a disabler directory is observed, full penalization stores one `PenalizedMember` under the committee ID:

| Name | Written after | Value |
| --- | --- | --- |
| `OPERATOR_PENALIZED_<op>` | `OP_DISABLER_DIRECTORY_TX_<wt>_<op>` | Operator index, `Prover` role, and the watchtower index that successfully challenged it. |
| `WATCHTOWER_PENALIZED_<wt>` | `WT_DISABLER_DIRECTORY_TX_<wt>_<op>` | Watchtower index, `Verifier` role, and the operator index that successfully challenged it. |

`DisputeCoreProtocol` reads these committee-scoped markers before starting later challenge/cosign paths. If the relevant member is already penalized, dispute core skips the normal path and requests the applicable disabler from this protocol instead.

These markers are not slot-scoped. Penalization applies to the member across the committee's packet of slots, and a later write for the same member replaces the previous stored record.

### Transaction commitment and L2 message

`FullPenalization` setup completion sends L2
`Variable(program_id, "merkle_tree", String(json))`. The JSON payload is a `MerkleTree`:

| Field | Content |
| --- | --- |
| `committee_id` | Committee UUID |
| `merkle_root` | 32-byte Keccak root as `0x`-prefixed hex |
| `proofs` | Map from txid (Bitcoin display hex without `0x`) to its array of sibling hashes (`0x`-prefixed hex), from leaf to root |

The payload is persisted during build and can also be read with
`GetVar(program_id, "merkle_tree")`. Proofs use OpenZeppelin's standard leaf hash
`keccak256(bytes.concat(keccak256(abi.encode(txid))))` and sorted sibling hashing;
no direction bits are required. All proofs reuse the tree nodes computed during build.
For each WT/operator pair, the commitment includes `WT_INIT_CHALLENGE_TX` (`WS`),
`OP_COSIGN_TX` (`OS`), WT claim success (`WW`), and OP claim success (`OW`), in that order.
The transaction tags and owner-specific SPV notifications are described in
[Transaction markers and owner notifications](#transaction-markers-and-owner-notifications).

### Automatic dispatch hooks

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Sends L2 the persisted Merkle root and txid-to-proof map. It does not dispatch a penalization transaction. |
| `CHALLENGE_SETTLED_TX` observed | The challenged operator cancels its scheduled `CHALLENGE_NO_SETTLED_TX_<slot>_<wt>`, which can no longer be valid. |
| `OP_WON_CHALLENGE_TX` observed | Every member records the consumed OP STOPPER. The operator, once the stoppers of all watchtowers are consumed for that slot, dispatches `REVEAL_CLAIM_GATE_<slot>_START` from its dispute core, targeted at the reveal height plus `challenge_not_settled_timelock`. |
| `OP_CLAIM_STOPPED_PENALIZATION_TX` observed | Same as the WT stopper consumer below: the owning watchtower starts its claim gate. |
| WT stopper consumer observed | Only the owning WT dispatches its matching claim-start transaction in its own dispute core. The consumer spends the WT's input-not-revealed enabler and the corresponding `CLAIM_INIT_TX` WT stopper, preventing the operator from using that stopper to cancel the claim. Its single output holds `SPEEDUP_VALUE` and is locked to the WT's dispute key for CPFP. |
| Operator-disabler directory observed | Stores `OPERATOR_PENALIZED_<op>`. Every participant other than the penalized operator attempts to dispatch, for every slot, the operator disabler, the path that prevents a later operator-won action, and the lazy-operator disabler. The lazy disablers are not part of the batch: they are dispatched afterwards, only for slots whose kickoff this node has already seen confirmed, with the kickoff height plus `short_timelock` as target height; the kickoff news of the other slots dispatch theirs. A signing or dispatch error fails the step, which is retried. |
| Watchtower-disabler directory observed | Stores `WATCHTOWER_PENALIZED_<wt>`. Every participant other than the penalized watchtower attempts to dispatch the watchtower disabler for each operator path covered by that watchtower. |
| Other full-penalization transaction observed | Logs the notification only; no additional shared state or fan-out is triggered. |

The first directory transaction is dispatched by `DisputeCoreProtocol` after the corresponding claim gate succeeds. Individual disablers may also be requested by dispute core when it detects an already-penalized member during reimbursement, reveal, or cosign processing.

### Challenge settlement transactions

For every watchtower, challengeable operator and slot, full penalization builds and presigns
`CHALLENGE_SETTLED_TX_<wt>_<op>_<slot>` and `OP_WON_CHALLENGE_TX_<wt>_<op>_<slot>`, described in "Reveal outputs and
the operator-won claim gate". Each has a single `SPEEDUP_VALUE` output: to the watchtower's dispute key for
`CHALLENGE_SETTLED_TX` and to the operator's dispute key for `OP_WON_CHALLENGE_TX`. Both can be requested by name;
speedup data is returned only to the member that owns the output. `DisputeCoreProtocol` dispatches them.

### Penalization after a stopped reveal claim

For every operator, slot and member that can stop the operator's reveal claim, full penalization builds
`OP_CLAIM_STOPPED_PENALIZATION_TX_<wt>_<op>_<slot>`. It follows `REVEAL_CLAIM_GATE_<slot>_STOP_<wt>` and is analogous
to `WT_STOPPER_CONSUMER_TX`: input 0 is vout 0 of that STOP, signed only by the watchtower's dispute key, and
input 1 is the WT stopper of `CLAIM_INIT_TX_<wt>_<op>` through its committee leaf. Once it is mined the operator can
no longer stop the watchtower's claim gate, so every stopped reveal claim can end in the operator's full
penalization. Its single output holds `SPEEDUP_VALUE` for the watchtower's dispute key. `DisputeCoreProtocol`
dispatches it when the watchtower sees its own STOP mined.

### Stop-operator-won requests

`STOP_OP_WON_TX` spends the key path of the reveal's CLAIM_START output, which is valid as soon as the reveal is
mined, while the operator has to wait `challenge_not_settled_timelock` to start the claim.

`DisputeCoreProtocol` can request `STOP_OP_WON_TX_<wt>_<op>_<slot>` by name when it observes the reveal of an operator that is already penalized. The directory fan-out registers the same transaction for every slot; if the reveal was not mined yet at that time, the registration fails and is sent again when the reveal is observed.

If the stop transaction cannot be built or registered, the watchtower removes the failed registration and dispatches the regular challenge for the reveal instead. A registration that is accepted and later fails is reported to L2 like any other dispatch failure.

## RejectPegin

The Rust implementation is named `RejectPegInProtocol`.

### Purpose

`RejectPegInProtocol` lets one committee member reject an external peg-in request before it is accepted into a Union slot. It uses that member's individual authorization path from the request transaction, so it is a single-participant protocol rather than a committee-wide signing protocol.

The protocol is short lived: the selected member sets it up for one request-peg-in transaction, and setup completion immediately dispatches the rejection.

There is currently no deterministic reject-peg-in ID helper. The example creates a fresh random UUID for each rejection:

```text
Uuid::new_v4()
```

The chosen ID only needs to be used consistently for the stored `RejectPeginData` and the subsequent setup call on the selected member.

### Setup

Unlike accept pegin, reject pegin is set up only on the member performing the rejection. `examples/union`:

1. Selects a committee member and its `member_index`.
2. Generates a fresh protocol ID.
3. Stores `RejectPeginData` under that protocol ID.
4. Calls `BitVMXClient::setup` with only the selected member's communication address.
5. Waits for setup completion; the protocol itself dispatches the rejection during that hook.

The committee and request-peg-in transaction must already exist, but no `AcceptPegInProtocol`, dispute core, or other per-slot protocol is required for the rejection graph.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `committee_id` | `committee` | JSON-encoded `Committee` | Dispute-core/committee setup | Supplies the ordered members, their dispute keys, the aggregate take key, and the rejection confirmation threshold. |
| reject-pegin ID | `reject_pegin_data` | JSON-encoded `RejectPeginData` | Rejection orchestration | Identifies the request transaction, committee, and member authorization path used to reject it. |

`RejectPeginData` contains:

| Field | Requirement |
| --- | --- |
| `txid` | Transaction ID of the external request-peg-in transaction being rejected. |
| `committee_id` | ID of the committee that can accept or reject the request. |
| `member_index` | Index of the rejecting member in `Committee.members`. It selects that member's authorization path in the request transaction and must correspond to the sole setup participant. |

The values passed directly to `BitVMXClient::setup` are:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_REJECT_PEGIN` |
| Participants | A one-element list containing only the rejecting member's communication address |
| Setup leader index | `0`, the rejecting member itself |

The protocol generates a `SPEEDUP_KEY` during setup and stores it under its own ID. This is internal setup state, not an externally supplied variable.

`Committee.reject_pegin_confirmations` becomes the confirmation threshold passed to the Bitcoin coordinator for the rejection. Production configuration must set it between 6 and 10 confirmations under the finality policy above. The current default and `examples/union` setup still use `1`; that is a development-only gap and must not be used for production deployment.

### Variables and notifications produced for other components

`RejectPegInProtocol` does not write variables for another Union protocol. It also sends no L2 acceptance/rejection message and no SPV notification.

Its only stored output is the internally generated `SPEEDUP_KEY`, used to describe the speedup output returned with the rejection transaction.

### Automatic dispatch hooks

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Signs and immediately dispatches `REJECT_PEGIN_TX` through the Bitcoin coordinator, including its speedup data. No external dispatch call is required. |
| Rejection transaction observed | Logs the transaction ID and confirmation count. It does not update shared variables, send an L2 notification, or dispatch a follow-up transaction. |

The rejection competes with acceptance for an output of the external request-peg-in transaction. Orchestration must therefore start reject pegin before that request has already been consumed by the accept path.

## DRP

In the Union example this is called a **dispute channel**. It is implemented by the generic `DisputeResolutionProtocol` using the Union verifier definition.

### Purpose

A dispute channel resolves one computation dispute between one operator and one watchtower. The operator is the DRP prover and argues that its proof and the peg-out data revealed through dispute core are valid. The watchtower is the DRP verifier and can challenge that computation. The DRP narrows the disagreement, resolves the execution dispute, and exposes a prover-wins or verifier-wins result.

The DRP does not itself apply the Union-wide penalty. Its outcome is reported back to the watchtower's `DisputeCoreProtocol`. Dispute core then runs the Union claim gate and, if that claim succeeds, routes enforcement through `FullPenalizationProtocol`.

An instance is directional and pairwise. Its deterministic ID identifies the operator first and watchtower second:

```text
get_dispute_channel_pid(committee_id, operator_index, watchtower_index)
```

There is one instance for every valid operator/watchtower pair. Operator/operator pairs are also valid in the current role model: each operator can act as a watchtower for the other direction. Watchtower/watchtower pairs are skipped.

### Roles and participants

Every Union dispute channel has exactly two setup participants in this order:

| Participant position | Union role | DRP role |
| --- | --- | --- |
| `0` | Operator identified by `operator_index` | `Prover` |
| `1` | Member identified by `watchtower_index` | `Verifier` |

This order is semantic, not cosmetic. The generic DRP assigns the prover role to `my_idx == 0` and the verifier role to the other participant. Both endpoints must therefore use the same `[operator, watchtower]` address ordering.

### Setup

`examples/union` sets up dispute channels after every `DisputeCoreProtocol` instance has completed. Each committee member iterates over its valid partners and sets up the direction or directions in which it participates.

For each pair, setup:

1. Derives the directional DRP ID.
2. Loads the operator-cosign and claim-stopper references created in the watchtower's dispute-core instance.
3. Loads the pairwise aggregated dispute key established during committee key setup.
4. Stores the Union verifier's constant inputs and its `DisputeConfiguration`.
5. Calls `BitVMXClient::setup` with `[operator_address, watchtower_address]`.

The watchtower dispute-core ID used by the channel is:

```text
get_dispute_core_pid(committee_id, watchtower.take_key)
```

That dispute-core instance owns the operator-cosign path that starts the DRP and receives the DRP outcome notifications.

### Variables required before setup

| Scope | Name | Type | Supplied by | Meaning |
| --- | --- | --- | --- | --- |
| `committee_id` | `committee` | JSON-encoded `Committee` | Dispute-core/committee setup | Supplies the stable member ordering, roles, and take keys used to derive channel and dispute-core IDs. |
| `committee_id` | `PAIRWISE_DISPUTE_KEY_<min>_<max>` | Aggregated public key | Pairwise key setup | Two-party aggregate key used as the DRP's pregenerated operator key. `<min>` is the lower member index and `<max>` the higher one, so both directional DRPs for a pair reuse this key. The example also keeps it in memory and passes it into `DisputeConfiguration`. |
| Watchtower dispute-core ID | `WT_INIT_CHALLENGE_UTXOS` | JSON-encoded `Vec<Option<WtInitChallengeUtxos>>` | `DisputeCoreProtocol` | Supplies the watchtower and operator claim stoppers for this pair. |
| Watchtower dispute-core ID | `OP_COSIGN_UTXOS` | JSON-encoded `Vec<Option<PartialUtxo>>` | `DisputeCoreProtocol` | Supplies the operator-cosign UTXO from which this DRP starts. |
| DRP ID | `dispute_configuration` | JSON-encoded `DisputeConfiguration` | Dispute-channel setup | Defines the pairwise key, upstream connection, outcome actions, timelock, verifier definition, notification target, test controls, and optional automatic input dispatch. |

The relevant `DisputeConfiguration` values used by the Union example are:

| Field | Union configuration |
| --- | --- |
| `protocol_connection` | This pair's operator-cosign UTXO from the watchtower dispute core. |
| Prover/verifier actions | The corresponding claim-stopper UTXOs, allowing a DRP win to activate the correct Union-side result path. |
| `operators_aggregated_pub` | Pairwise aggregated dispute key for the two participants. |
| `program_definition` | `verifiers/union-verifier.yaml`. The file must be accessible to both the clients and job-dispatcher/emulator environment. |
| `timelock_blocks` | `DRP_TIMELOCK_BLOCKS * 4` in the example. The source notes that this requires tuning for the target network's block frequency. |
| `notify_protocol` | The watchtower's `DisputeCoreProtocol` ID and protocol type. |
| `auto_dispatch_input` | Input `2`, so the prover automatically publishes its proof input after the DRP start is observed. |
| `fail_force_config` | A force/failure configuration used by the example. The source marks this as test-only and says production should use `None`. |

The values passed directly to `BitVMXClient::setup` are:

| Value | Requirement |
| --- | --- |
| Protocol type | `PROGRAM_TYPE_DRP` |
| Participants | Exactly `[operator_address, watchtower_address]` |
| Setup leader index | `0`, selecting the operator/prover as setup leader |

The generic DRP does not override its Bitcoin confirmation threshold, so it uses the protocol-handler default of one confirmation. Its runtime execution also requires the configured emulator/job-dispatcher components; the Union example README instructs users to run the emulator dispatchers separately for DRP flows.

### Union verifier inputs

The Union verifier is defined by `verifiers/union-verifier.yaml`. The example configures its inputs as follows:

| Input | Owner/source | Setup requirement |
| --- | --- | --- |
| `0` — journal size | Constant | Four-byte little-endian value. The example sets `76 / 4`, or 19 words. |
| `1` — verifier ELF ID | Constant | 32-byte verifier image ID. |
| `2` — Groth16 proof | Prover/operator | Supplied after setup and before the dispute reaches this input. |
| `3` — operator ID | Constant | 36 bytes in the verifier journal format. |
| `4` — peg-out ID | Previous protocol | Read from cosigned witnesses stored in the watchtower's dispute-core instance. |
| `5` — slot ID | Previous protocol | Read from a cosigned witness stored in the same dispute-core instance. |
| `6` — validity/version fields | Constant | Four bytes representing the boolean result, version, and padding. The example uses `[1, 0, 1, 0]`. |

Inputs `4` and `5` are connected during `DisputeCoreProtocol` setup rather than by `dispute_channel_setup.rs`. For each pair, dispute core writes:

| DRP-scoped variable | Meaning |
| --- | --- |
| `program_input_prev_protocol(4)` | ID of the dispute-core instance holding the cosigned peg-out-ID witnesses. |
| `program_input_prev_prefix(4)` | Prefix used to retrieve the peg-out-ID witness words. |
| `program_input_prev_protocol(5)` | ID of the dispute-core instance holding the cosigned slot-ID witness. |
| `program_input_prev_prefix(5)` | Prefix used to retrieve the slot-ID witness. |

Dispute core also stores the corresponding Winternitz public keys under its own ID. During DRP execution, the generic input handler copies the referenced witnesses into the DRP and includes their messages in the verifier input. These handoffs are why dispute core must be set up before the channel.

### Variables received while running

| Scope | Name | Producer | Use in DRP |
| --- | --- | --- | --- |
| DRP ID | `program_input_2` | Operator/proof orchestration | Full Groth16 proof input. Only the operator sets it in `examples/union`. |
| Previous dispute-core ID | Cosigned peg-out and slot witnesses matching the configured prefixes | `DisputeCoreProtocol` runtime challenge handshake | Provides inputs `4` and `5` when the DRP consumes previous-protocol inputs. |

The operator must set program_input_2 before dispute core starts the DRP, because observing START_CH automatically dispatches the proof input. Inputs 4 and 5 require no direct DRP setter: their witnesses are produced by the preceding dispute-core cosign handshake and later imported through the configured program_input_prev_* references.

### Variables and notifications produced for other protocols

The DRP stores extensive internal execution state under its own ID, including split inputs, trace/search state, timeout state, and generated keys. These are implementation details of the generic dispute engine rather than Union integration variables.

Its Union-facing output is an external transaction notification to the configured watchtower dispute core. Notifications are sent when:

- the DRP start is observed;
- a prover-wins action is observed; or
- a verifier-wins action is observed.

`DisputeCoreProtocol` uses these notifications as follows:

| DRP notification | Dispute-core reaction |
| --- | --- |
| Start observed | Cancels the pending watchtower-no-challenge timeout for this pair. |
| Prover/operator wins | The operator starts the operator claim gate in the watchtower dispute core. |
| Verifier/watchtower wins | The watchtower starts the watchtower claim gate. |

The DRP does not write `OPERATOR_PENALIZED_*` or `WATCHTOWER_PENALIZED_*`; those markers are written later by `FullPenalizationProtocol` after the relevant Union claim succeeds.

The generic DRP sends no direct Union L2 notification or SPV message.

### Automatic dispatch hooks

The DRP is an event-driven state machine. At this level, its important automatic behavior is:

| Hook | Automatic behavior |
| --- | --- |
| Setup completed | Logs completion only. It does not start a dispute. |
| Operator cosign observed by dispute core | `DisputeCoreProtocol` loads this DRP and dispatches its start action. This is the external trigger that begins the channel. |
| DRP start observed | Notifies dispute core and, on the prover, automatically dispatches configured input `2`. |
| Protocol step observed | Cancels obsolete timeouts, schedules the counterparty timeout, and dispatches the next role-owned computation/challenge step when its required local or emulator result is ready. |
| Counterparty timeout observed | Starts the eligible party's DRP claim gate automatically. |
| Claim-gate start observed | Schedules the local claim success after the DRP timelock or attempts to stop the counterparty's claim. |
| Claim success observed | Dispatches the configured prover-wins or verifier-wins action. |
| Win action observed | Notifies the watchtower dispute core, which continues with the Union claim and penalization flow. |

Detailed DRP transaction inputs, outputs, n-ary search rounds, execution checks, and timeout graph are intentionally outside the scope of this Union protocol overview.

### Current example limitations

The Union example is suitable as an orchestration guide but its verifier configuration is not production-ready:

- the verifier ELF ID and operator ID are placeholders;
- the proof used by the example is hardcoded rather than obtained from the real operator job flow;
- force/failure configuration is enabled even though the source says production should use `None`;
- the DRP timelock multiplier still requires network-specific tuning; and
- the verifier definition is referenced through a relative filesystem path that must also work in the dispatcher environment.
