# Changelog

This file records user-visible changes to the BitVMX client API. The project is pre-release and may
introduce breaking changes between versions.

## Unreleased

### Changed

- Named queries for pending reimbursement kickoffs return `NotFound` and named dispatch returns `ApiError` until release.

### Added

- `comms.public_address`: optional `IP:port` returned by `GetCommInfo` instead of the listen
  `comms.address`, for nodes peers cannot reach on it (Docker, NAT).

### Changed

- A dispute channel whose auto-dispatched input is not set now returns `NewsNotReady` for the `START_CH` news instead of failing the reaction. The news is queued and handled again, and a program-scoped non-fatal error report tells L2 the input is missing. Reports may repeat on every retry.
- **BREAKING**: Removed the `ProofReady` request and response, along with `BitVMXClient::proof_ready`.
  When a `GenerateZKP` job succeeds, the requester now receives `ZKPResult(uuid, proof, journal)`
  directly, so no follow-up request is needed. Use `GetZKPExecutionResult(uuid)` to query a job's
  status or result, which answers `ZKPResult`, `ProofNotReady`, `ProofGenerationError`, or `ApiError`.
- **BREAKING**: Renamed `Program::new` to `Program::setup`, since it persists a program rather than returning one.
- **BREAKING**: Added operation-specific timeout arguments. `Setup` and `SetupKey` now accept an optional overall
  setup timeout in seconds, `GenerateZKP` accepts an optional prover execution timeout in seconds,
  `Program::setup` accepts an optional setup `Duration`, and protocol `execute_job` accepts an optional
  per-attempt job `Duration`. `None` currently falls back to one hour for setup and 900 seconds for dispatcher jobs. Protocol implementations are required to
  select explicit, operation-appropriate timeouts for production use rather than relying on these
  compatibility defaults.
- Added `DiscardDispatcherJob(request_id, job_id, reason)`, available to the configured L2 operator,
  to stop automatic retries for unresolved runtime Garbler and Emulator jobs. Successful and
  repeated idempotent requests return `JobDiscarded(request_id, job_id)`; unsupported job types or
  states return `ApiError(request_id, error)`.
- Following rust-bitvmx-storage-backend PR #43, `StorageConfig` has a `sync_writes` option, on by
  default, that fsyncs every write, including transaction commits. The `storage` and `key_storage`
  sections of the client config accept `sync_writes: false` to turn it off. `StorageConfig` has a
  new field, so direct storage-backend consumers must build it with `StorageConfig::new`.
- Following the same PR, `StorageError::ReadError` carries the RocksDB message,
  `StorageError::MissingCurrent` is returned when a database directory has no CURRENT file, and
  `Storage::repair` returns a `RepairReport`. The storage-backend CLI exits with 2 when a repair
  lost files and with 1 on errors.
- `SetVar`, `GetVar`, `SetWitness` and `GetWitness` with an invalid key, and `GenerateZKP` reusing a
  job id with a different timeout, now return `ApiError(uuid, error)`. They used to block every
  later API request and dispatcher result.
- **BREAKING (stored data)**: Expected dispatcher job records moved from `bitvmx/expected_job/<digest>`,
  indexed by the `bitvmx/expected_job/ids` list, to `bitvmx/expected_job/active/<digest>` while a
  result is expected and `bitvmx/expected_job/finished/<digest>` once terminal. The ID list is no
  longer written.
- `CommsAddress` has a new `pubkey_pem` field with the participant's full comms RSA public key
  (PEM). It is empty when not provided (`CommsAddress::new`, `try_new`, `FromStr`, or JSON
  without the field). Code building `CommsAddress` with a struct literal must set it.
- `CommInfo` now returns the node's `pubkey_pem` inside its `CommsAddress`, so L2 can share it
  with the other participants to encrypt messages for this node.
- `Config::comms_address()` is removed: it returned the listen address, not the one peers dial. Use
  `BitVMX::public_address()`.
- Following the rust-bitvmx-bitcoin indexer, monitor and coordinator refactor:
  - **BREAKING (wire format)**: `TransactionStatus` is an enum, internally tagged on `"status"`:
    `Confirmed { tx, block_height, block_hash, confirmations }`, `InMempool` or `NotFound`. The old
    `tx`, `block_info` and `confirmations` fields only exist inside `Confirmed`, and the `Orphan` and
    `Finalized` states are gone. This changes every API message that carries a status:
    `Transaction`, `SpendingUTXOTransactionFound`, `PeginTransactionFound` and
    `OutputPatternTransactionFound`. A not found status serializes as `{ "status": "NotFound" }`.
  - **Notification order.** Monitor news comes in the order the monitor decided it: every block and every
    reorg is a step, and a step's news always comes after the news of the steps before it, also across
    restarts. Inside one step the block comes first, a transaction after the transactions it spends, so a
    transaction's own notification comes before the notification that one of its outputs was spent. Other
    news in the same step comes in txid order, so consumers must not depend on the order between unrelated subscriptions in one block.
  - **A subscription with a confirmation trigger notifies once**, at the first block where the
    confirmations reach it, and is never restated, not even after a reorg. Before it fires it
    notifies nothing, including a reorg that takes the transaction out of its block.
  - The confirmation trigger of `SubscribeToTransaction`, `SubscribeToSpendingUTXO`,
    `SubscribeToOutputPattern` and `SubscribeToRskPegin` must satisfy
    `finality <= trigger <= max_monitoring_confirmations` (defaults 6 and 100), or be `None`. A
    trigger outside that range is answered with `ApiError`.
  - `GetTransaction` returns `NotFound` for an unknown txid instead of an error. 
  - `GetSPVProof` answers without a proof while the transaction is not confirmed in the chain the
    monitor knows.
  - **BREAKING (config)**: `coordinator_settings.monitor` accepts `finality`,
    `max_monitoring_confirmations` and `indexer_settings.retention_depth`, and rejects unknown keys.
    `checkpoint_height` is gone, so a config that sets it fails to load. A fresh indexer starts at
    the node's tip minus `retention_depth`. A `coordinator_settings` section given needs all its
    fields, so a fee cap is set with a full `fee:` section.
- **BREAKING (protocol API)**: `ProtocolHandler::notify_news` returns `Result<ResultDisposition, BitVMXError>`
  instead of `Result<(), BitVMXError>`, so each protocol decides what happens to its reaction and to the news:
  - `Success`: the reaction is committed and the news is acked, together.
  - `NoOp`: the reaction is rolled back and the news is acked.
  - `Retry(RetryReason::NewsNotReady { retry_after })`: the reaction is rolled back, and the news is acked and
    stored in a persistent retry queue, so it never blocks other news or the coordinator tick. It is handed to the
    protocol again after `retry_after`, or after 10 seconds when it is `None`, and the protocol decides again.
    Retries are unlimited, so use it only for a condition that eventually recovers, such as a race with other
    news. A retried news is no longer in order with other news.
  - `Fail`, or `Retry` with any other reason: not expected for news. It is handled like `NoOp` and logged as an
    error.

  News comes in the order the monitor decided it, across blocks and reorgs, and the coordinator keeps ticking while older news is pending, so the monitor can be several blocks ahead when a news is handled. A reaction must act on the status the news carries, not on live queries about unconfirmed state.
  - An error rolls back the reaction. A fatal error stops the node and leaves the news unacked. Any other error is reported to L2 and logged, and the news is queued like a retry after 10 seconds.


  Every protocol returns `Success` for now, which keeps the previous behaviour. Choosing the right disposition
  in each protocol's `notify_news` is pending. `notify_external_news` is unchanged; whether it should also return
  a disposition is part of that pending work. The `Transaction` message to L2 is only sent on `Success`.
- `ProtocolHandler::notify_error_news(error_news: ErrorNews, program_context)` hands a protocol the errors about its
  transactions and outputs. It returns `Result<(), BitVMXError>`: the news is acked whatever the protocol does, and
  only an error rolls the step back so the news comes again. The default ignores them. `ErrorNews` is one of:
  - `Monitor(MonitorNews)`, with the txid or outpoint in `target`:
    - `UnreachableTx`: the transaction was mined before the first block the indexer read. Its subscription was
      dropped, so nothing more about it will come.
    - `ProbablyUnreachableUTXO`: the node says the output is spent, but its spender is in no block the indexer holds
      and the output is older than all of them. Either it was spent before the indexed window and the spender will
      never be reported, or it was spent in a block the indexer has not read yet and the spender comes later through
      `notify_news`. The subscription stays, and the protocol decides whether to keep waiting or cancel it.
  - `Coordinator(CoordinatorNews)`: `DispatchError`, `TransactionStuckInMempool`, or `SpeedupFailed`. These also
    generate error reports. `SpeedupFailed` carries the parent transaction's txid and context; `SpeedupDispatchError`
    and `MaxFeeRateReached` are not sent to programs because they carry the speedup's txid and the coordinator's
    `RBF`/`CPFP` context instead. The program is notified before the error report is sent, so a failure there rolls
    the step back without sending the report twice.
- `ErrorReportKind` gains `TransactionUnreachable { txid }`, `UtxoProbablyUnreachable { txid, vout }`, and
  `SpeedupFailed { txid }`.
- Following the rust-bitvmx-bitcoin funding channels:
  - `ErrorReportKind::InsufficientFunds` gains a `channel` field, and
    `FundingNotAvailable` becomes `FundingNotAvailable { channel }`. `channel` is the coordinator funding channel.
  - `ErrorReportKind` gains `DuplicateFundingUtxo { txid, vout, channel }`, a node-scoped report sent when a funding UTXO is already registered (in funding channel `channel`) and was ignored.

## 0.8.7

- Following [rust-bitvmx-storage-backend change `87f690e`](https://github.com/FairgateLabs/rust-bitvmx-storage-backend/commit/87f690e866bdea521dafdb7ed8b37044fc12df6a),
  the `KeyValueStore` `get`, `set`, `remove`, and `update` methods, as well as `Storage::has_key`,
  now require a structured `StorageKey` instead of raw string keys. This is a breaking API change for
  direct storage-backend consumers. `StorageKey` validates key segments, uses `/` as the shared
  separator, and provides an unambiguous prefix for child-key scans.
- Migrated client storage keys to `StorageKey` and standardized them under the `bitvmx/` component
  namespace.

## 0.8.6

- Following [rust-bitvmx-broker change `cb664c5`](https://github.com/FairgateLabs/rust-bitvmx-broker/commit/cb664c55b5190cc6ab03b28e95ff2239f339a036),
  service messages queued with `BrokerNode::send_service` are sent only when the broker is ticked.
  A message queued while processing a tick is delivered on a subsequent tick. This also applies to
  projects using the broker independently of the BitVMX client.
- Added a request UUID to the incoming `SetFundingUtxo`, `SubscribeToOutputPattern`,
  `SubscribeToRskPegin`, `GetSPVProof`, and `Shutdown` messages. This is a breaking wire-format
  change; producers must serialize the UUID as the first variant field.
- Updated the corresponding `BitVMXClient` subscription and SPV-proof methods to accept a request
  UUID. `BitVMXClient::shutdown` creates a UUID internally because shutdown has no response.
- Enabled these requests to be correlated with `ApiError(uuid, message)` as their error handling is
  refined.

## 0.8.5

- Baseline version when API change tracking began.
