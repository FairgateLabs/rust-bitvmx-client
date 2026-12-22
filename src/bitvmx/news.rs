//! Bitcoin coordinator and monitor news.

use super::{BitVMX, Context, CLIENT_GLOBAL_SETTINGS_UUID, NEW_BLOCK_CONTEXT, SEND_NEW_BLOCK_NEWS};
use crate::{
    errors::BitVMXError,
    news_retry_queue::NewsRetryQueue,
    ports::bitcoin_coordinator::BitcoinCoordinatorApi,
    program::protocols::protocol_handler::ErrorNews,
    types::{
        ErrorReportKind, NoOpReason, OutgoingBitVMXApiMessages, ResultDisposition, RetryReason,
        RSK_PEGIN_TAG,
    },
};
use bitcoin::Txid;
use bitcoin_coordinator::{
    types::{AckNews, CoordinatorNews},
    BlockRef, MonitorNews, MonitorTarget, NewsKind, TransactionStatus,
};
use std::time::Duration;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// How many transactions and block heights one `get_news` call reads.
/// 50 is the value the monitor recommends (see `Monitor::get_news`).
const MAX_NEWS_KEYS_PER_FETCH: usize = 50;

/// How long a monitor news waits in the retry queue when its reaction
/// asks to retry without a delay, or fails with a non-fatal error.
const DEFAULT_NEWS_RETRY_DELAY: Duration = Duration::from_secs(10);

impl<BC: BitcoinCoordinatorApi> BitVMX<BC> {
    /// Owns the coordinator and news transactions; requires no active global transaction.
    pub fn process_bitcoin_updates_with_throttle(&mut self) -> Result<(), BitVMXError> {
        if self.coordinator_throttle.should_call() {
            let had_work = self.process_bitcoin_updates()?;
            self.coordinator_throttle.record(had_work);
        }
        Ok(())
    }

    /// Sends a transaction or spent output news from the monitor to whoever subscribed to it, read from the context:
    /// the program for a `ProgramId`, or the API requester for a `RequestId`. Returns what to do with the reaction
    /// and the news, see `react_to_monitor_news`.
    ///
    /// `spent_vout` is set when the news comes from a SpendingUtxo subscription, and then `tx_id` is the
    /// spent output's txid. It is `None` for a plain transaction subscription.
    fn route_tx_news_to_owner(
        &mut self,
        tx_id: Txid,
        tx_status: TransactionStatus,
        context_data: String,
        spent_vout: Option<u32>,
    ) -> Result<ResultDisposition, BitVMXError> {
        // An unreadable context can never be routed, so retrying it would loop forever.
        let context = match Context::from_string(&context_data) {
            Ok(context) => context,
            Err(error) => {
                warn!(
                    "route_tx_news_to_owner: unreadable context {:?} for {}: {}",
                    context_data, tx_id, error
                );
                return Ok(ResultDisposition::NoOp(NoOpReason::Uncorrelatable));
            }
        };
        debug!(
            "Transaction news: {:?} {:?} for context: {:?}",
            tx_id, tx_status, context
        );

        match &context {
            Context::ProgramId(program_id) => match self.load_program(program_id)? {
                Some(program) => {
                    return program.notify_news(
                        tx_id,
                        spent_vout,
                        tx_status,
                        context_data,
                        &self.program_context,
                    );
                }
                None => {
                    warn!("route_tx_news_to_owner: Program {} not found", program_id);
                    return Ok(ResultDisposition::NoOp(NoOpReason::Orphaned));
                }
            },
            Context::RequestId(request_id, from) => {
                info!("Sending News: {:?} for context: {:?}", tx_id, context);
                // The response type follows the subscription the requester made.
                let response = match spent_vout {
                    Some(vout) => OutgoingBitVMXApiMessages::SpendingUTXOTransactionFound(
                        *request_id,
                        tx_id,
                        vout,
                        tx_status,
                    ),
                    None => OutgoingBitVMXApiMessages::Transaction(*request_id, tx_status, None),
                };
                self.program_context
                    .broker_channel
                    .send_service(from, response.to_string()?)?;
            }
            _ => {}
        }
        Ok(ResultDisposition::Success)
    }

    /// Sends an error news to whoever subscribed, read from the context: the program for a `ProgramId`, or an error
    /// report for a `RequestId`, delivered to the requester. A coordinator error news was already reported to the
    /// requester by the caller, so it gets nothing more here.
    fn route_error_news_to_owner(
        &mut self,
        error_news: ErrorNews,
        context_data: &str,
    ) -> Result<(), BitVMXError> {
        match Context::from_string(context_data) {
            Ok(Context::ProgramId(program_id)) => match self.load_program(&program_id)? {
                Some(program) => program.notify_error_news(error_news, &self.program_context),
                None => {
                    warn!(
                        "route_error_news_to_owner: Program {} not found",
                        program_id
                    );
                    Ok(())
                }
            },
            Ok(Context::RequestId(_, _)) => {
                let ErrorNews::Monitor(news) = &error_news else {
                    return Ok(());
                };
                let kind = match (&news.target, &news.kind) {
                    (MonitorTarget::Transaction(txid), NewsKind::UnreachableTx) => {
                        ErrorReportKind::TransactionUnreachable { txid: *txid }
                    }
                    (MonitorTarget::SpendingUtxo(outpoint), NewsKind::ProbablyUnreachableUTXO) => {
                        ErrorReportKind::UtxoProbablyUnreachable {
                            txid: outpoint.txid,
                            vout: outpoint.vout,
                        }
                    }
                    // process_monitor_news only sends the two pairs above here.
                    _ => return Ok(()),
                };
                self.reporter.coordinator_news(
                    Some(context_data),
                    kind,
                    &self.program_context.broker_channel,
                )
            }
            // News is only subscribed with a program or a request context.
            _ => {
                warn!(
                    "Error news with an unroutable context {:?}: {:?}",
                    context_data, error_news
                );
                Ok(())
            }
        }
    }

    /// Ticks the coordinator and wallet, then processes and acknowledges one batch of pending monitor and coordinator
    /// news, each item in its own transaction. Monitor news comes in the order the monitor decided it, across blocks and
    /// reorgs, so the chain can move on while older news is still pending. Before the batch, queued news retries that are
    /// due are handed to their owners again. Returns whether there was any work.
    fn process_bitcoin_updates(&mut self) -> Result<bool, BitVMXError> {
        let store = self.store.clone();
        let key_store = self.key_store.clone();
        let (ready, monitor_news, coordinator_news) =
            Self::run_state_transaction(&store, &key_store, || {
                self.program_context.bitcoin_coordinator.tick()?;
                if let Some(wallet) = self.wallet.as_mut() {
                    wallet.tick()?;
                }
                if !self.program_context.bitcoin_coordinator.is_ready()? {
                    return Ok((false, Vec::new(), Vec::new()));
                }
                if !self.chain_synced {
                    return Ok((true, Vec::new(), Vec::new()));
                }

                let news = self
                    .program_context
                    .bitcoin_coordinator
                    .get_news(Some(MAX_NEWS_KEYS_PER_FETCH))?;
                Ok((true, news.monitor_news, news.coordinator_news))
            })?;

        self.reporter
            .rpc_recovered(&self.program_context.broker_channel);
        if !ready {
            return Ok(true);
        }
        if !self.chain_synced {
            // The coordinator has ticked and caught up, so the indexer is initialized. Runs once per start.
            Self::run_state_transaction(&store, &key_store, || self.subscribe_to_new_blocks())?;
            #[cfg(feature = "union")]
            crate::program::protocols::union::kickoff::Hold::log_pending(&store)?;
            info!("Sync complete, starting normal operation");
            self.chain_synced = true;
            return Ok(true);
        }

        // Queued retries go first. A news queued below is not due before the next call.
        let settled_retries = self.process_due_news_retries()?;

        #[cfg(feature = "union")]
        let new_block = monitor_news
            .iter()
            .any(|item| matches!(item.kind, NewsKind::Block(_)));
        let had_monitor_news = !monitor_news.is_empty();
        for news in monitor_news {
            self.react_to_monitor_news(news, None)?;
        }
        // Each item is acknowledged in the same transaction that processes it, so a failed step rolls the
        // ack back and the item stays in coordinator storage for the next fetch.
        let had_coordinator_news = !coordinator_news.is_empty();
        for news in coordinator_news {
            self.run_tx_step("coordinator news", |this| {
                this.process_coordinator_news(&news)?;
                this.program_context
                    .bitcoin_coordinator
                    .ack_news(AckNews::Coordinator(news))?;
                Ok(())
            })?;
        }
        let work = had_monitor_news || had_coordinator_news || settled_retries;
        #[cfg(feature = "union")]
        let work = self.process_kickoffs(new_block)? || work;
        Ok(work)
    }

    #[cfg(feature = "union")]
    fn process_kickoffs(&mut self, new_block: bool) -> Result<bool, BitVMXError> {
        use crate::program::protocols::union::kickoff::{pending, Hold};
        const LIMIT: usize = 20;
        let mut slots = pending(&self.store)?;
        if slots.is_empty() {
            return Ok(false);
        }
        let now = NewsRetryQueue::now_ms()?;
        let offset = self.kickoff_cursor % slots.len();
        slots.rotate_left(offset);
        self.kickoff_cursor = offset + LIMIT;
        let mut released = false;
        for slot in slots.into_iter().take(LIMIT) {
            let Some(hold) = Hold::load(&self.store, slot)? else {
                return Err(BitVMXError::InvalidState(
                    "Missing pending reimbursement".into(),
                ));
            };
            match self.run_tx_step("reimbursement", |this| {
                hold.clone()
                    .poll(&this.store, &this.program_context, now, new_block)
            })? {
                Some(done) => released |= done,
                None => self
                    .run_tx_step("reimbursement retry", |this| {
                        hold.clone().backoff(&this.store, now)
                    })
                    .map(|_| ())?,
            }
        }
        Ok(released)
    }

    /// Subscribes the client to every new block. Called only after the coordinator has ticked and caught up, because
    /// before the first tick the indexer is not initialized. On a restart the subscription is already stored, and
    /// registering it again only refreshes it.
    fn subscribe_to_new_blocks(&self) -> Result<(), BitVMXError> {
        self.program_context.bitcoin_coordinator.monitor(
            &[MonitorTarget::NewBlock],
            NEW_BLOCK_CONTEXT.to_string(),
            None,
        )?;
        Ok(())
    }

    /// Hands every queued news whose delay has passed to its owner again, oldest first. Returns whether any of them was
    /// settled, so a news that only asks to be retried again does not keep the coordinator throttle busy.
    fn process_due_news_retries(&mut self) -> Result<bool, BitVMXError> {
        let due = self.news_retry_queue.due(NewsRetryQueue::now_ms()?)?;
        let mut settled_any = false;
        for (id, entry) in due {
            settled_any |= self.react_to_monitor_news(entry.news, Some((id, entry.attempts)))?;
        }
        Ok(settled_any)
    }

    /// Runs the reaction to one monitor news in its own transaction and acts on its disposition:
    /// - `Success`: the reaction is committed together with consuming the news.
    /// - `NoOp`: the reaction is rolled back, and the news is consumed in a new transaction.
    /// - `Retry(NewsNotReady)`: the reaction is rolled back, and in a new transaction the news is consumed and queued
    ///   to be handed to its owner again after `retry_after`, or after `DEFAULT_NEWS_RETRY_DELAY` when it is `None`.
    /// - `Fail`, or `Retry` with any other reason: not expected for news. Handled like `NoOp` and logged as an error.
    ///
    /// A fatal error stops the node and leaves the news untouched. Any other error is reported and logged, and the news
    /// is queued like a retry after `DEFAULT_NEWS_RETRY_DELAY`.
    ///
    /// A reaction that is rolled back leaves no coordinator registration behind. The coordinator is built on the same
    /// client store (`BitVMX::new` passes `store.clone()` to its factory, and the coordinator creates its monitor and its
    /// storage on that store), so a registration, a monitor subscription or a pending speedup written by the reaction
    /// joins the step's global transaction. Nothing is broadcast inside a step: registering only records the
    /// transaction, and broadcasting happens in a later tick. Error reports to L2, broker messages and logs are not
    /// rolled back, so they can repeat on every retry.
    fn react_to_monitor_news(
        &mut self,
        news: MonitorNews,
        queued: Option<(Uuid, u32)>,
    ) -> Result<bool, BitVMXError> {
        let store = self.store.clone();
        let key_store = self.key_store.clone();
        let result = Self::run_state_transaction_committing_if(&store, &key_store, || {
            let disposition = self.process_monitor_news(&news)?;
            let keep = disposition == ResultDisposition::Success;
            if keep {
                self.consume_monitor_news(&news, queued)?;
            }
            Ok((disposition, keep))
        });

        let retry_after = match result {
            Ok(ResultDisposition::Success) => return Ok(true),
            Ok(ResultDisposition::Retry(RetryReason::NewsNotReady { retry_after })) => {
                retry_after.unwrap_or(DEFAULT_NEWS_RETRY_DELAY)
            }
            Ok(ResultDisposition::NoOp(reason)) => {
                debug!(
                    "Monitor news consumed without a reaction ({:?}): {:?}",
                    reason, news
                );
                self.run_tx_step("monitor news consume", |this| {
                    this.consume_monitor_news(&news, queued)
                })?;
                return Ok(true);
            }
            // Fail, or Retry with any other reason: not expected for news.
            Ok(unexpected) => {
                error!(
                    "Unexpected disposition {:?} for monitor news {:?}",
                    unexpected, news
                );
                self.run_tx_step("monitor news consume", |this| {
                    this.consume_monitor_news(&news, queued)
                })?;
                return Ok(true);
            }
            Err(error) => {
                // A fatal error stops here. Any other one is reported to L2 and logged.
                Self::finish_step::<()>(
                    "monitor news",
                    Err(error),
                    &mut self.reporter,
                    &self.program_context.broker_channel,
                )?;
                DEFAULT_NEWS_RETRY_DELAY
            }
        };

        let attempts = queued.map_or(1, |(_, attempts)| attempts + 1);
        info!(
            "Monitor news will be retried in {:?} (attempt {}): {:?}",
            retry_after, attempts, news
        );
        self.run_tx_step("monitor news retry", |this| match queued {
            Some((id, _)) => this.news_retry_queue.reschedule(&id, retry_after),
            None => {
                this.program_context
                    .bitcoin_coordinator
                    .ack_news(AckNews::Monitor(news.clone()))?;
                this.news_retry_queue.push(news.clone(), retry_after)
            }
        })?;
        Ok(false)
    }

    /// Consumes a monitor news so it is not handed to its owner again: acks a fetched news in the coordinator, or removes
    /// the retry queue entry of a queued one.
    fn consume_monitor_news(
        &self,
        news: &MonitorNews,
        queued: Option<(Uuid, u32)>,
    ) -> Result<(), BitVMXError> {
        match queued {
            Some((id, _)) => self.news_retry_queue.remove(&id),
            None => {
                self.program_context
                    .bitcoin_coordinator
                    .ack_news(AckNews::Monitor(news.clone()))?;
                Ok(())
            }
        }
    }

    /// Handles a monitor news, an observation on chain: transaction and spent news go to their owner,
    /// output pattern matches and new blocks go to L2. Returns the owner's disposition for the news
    /// routed to it, and `Success` for the rest.
    fn process_monitor_news(
        &mut self,
        news: &MonitorNews,
    ) -> Result<ResultDisposition, BitVMXError> {
        #[cfg(test)]
        if let Some(owner) = self.news_owner.as_mut() {
            return owner(news, &self.program_context);
        }
        match (&news.target, &news.kind) {
            // TODO: handle due_to_reorg
            (MonitorTarget::Transaction(txid), NewsKind::Transaction { status, .. }) => {
                return self.route_tx_news_to_owner(
                    *txid,
                    status.clone(),
                    news.context.clone(),
                    None,
                );
            }
            // Consumers expect the spent output's txid and vout. The status is the spender's.
            // TODO: handle due_to_reorg
            (MonitorTarget::SpendingUtxo(outpoint), NewsKind::Transaction { status, .. }) => {
                return self.route_tx_news_to_owner(
                    outpoint.txid,
                    status.clone(),
                    news.context.clone(),
                    Some(outpoint.vout),
                );
            }
            (MonitorTarget::Transaction(_), NewsKind::UnreachableTx)
            | (MonitorTarget::SpendingUtxo(_), NewsKind::ProbablyUnreachableUTXO) => {
                self.route_error_news_to_owner(ErrorNews::Monitor(news.clone()), &news.context)?;
            }
            (MonitorTarget::OutputPattern(filter), NewsKind::Transaction { txid, status, .. }) => {
                if filter.tag == RSK_PEGIN_TAG {
                    self.notify_l2(&OutgoingBitVMXApiMessages::PeginTransactionFound(
                        *txid,
                        status.clone(),
                    ))?;
                }
                self.notify_l2(&OutgoingBitVMXApiMessages::OutputPatternTransactionFound(
                    *txid,
                    status.clone(),
                    filter.tag.clone(),
                ))?;
            }
            (MonitorTarget::NewBlock, NewsKind::Block(BlockRef { height, hash })) => {
                debug!("New block: {} {}", height, hash);
                if self.should_send_new_block_news() {
                    self.notify_l2(&OutgoingBitVMXApiMessages::NewBlock(*hash, *height))?;
                }
            }
            // The monitor never produces any other pair, so reaching this is a bug. Acked so it never loops.
            (target, kind) => {
                error!(
                    "Unexpected monitor news {:?} for target {:?} and context {}",
                    kind, target, news.context
                );
            }
        }
        Ok(ResultDisposition::Success)
    }

    /// Sends an API message to L2.
    fn notify_l2(&self, message: &OutgoingBitVMXApiMessages) -> Result<(), BitVMXError> {
        let data = serde_json::to_string(message)?;
        self.program_context
            .broker_channel
            .send_service(&self.config.components.l2, data)?;
        Ok(())
    }

    /// Handles a coordinator news, a problem dispatching or funding a transaction. Problems L2 can act on
    /// are sent as error reports to the program's L2 or the requester, read from the context; the rest
    /// are only logged.
    fn process_coordinator_news(
        &mut self,
        coordinator_news: &CoordinatorNews,
    ) -> Result<(), BitVMXError> {
        let broker_channel = &self.program_context.broker_channel;
        match coordinator_news {
            CoordinatorNews::InsufficientFunds {
                channel,
                available,
                required,
            } => {
                info!(
                    "Insufficient funds for transaction in funding channel {}. Available: {}, Required: {}",
                    channel, available, required
                );
                // No txid or context, so the program cannot be identified.
                self.reporter.coordinator_news(
                    None,
                    ErrorReportKind::InsufficientFunds {
                        channel: channel.clone(),
                        available: *available,
                        required: *required,
                    },
                    broker_channel,
                )?;
            }
            CoordinatorNews::DispatchError { txid, context } => {
                error!("Dispatch Transaction Error: {:?} {:?}", txid, context);
                if let Some(wallet) = self.wallet.as_mut() {
                    if let Some(wallet_tx) = wallet.get_wallet_tx(*txid)? {
                        wallet.cancel_tx(&wallet_tx.tx_node.tx)?;
                    }
                }
                // The owner goes first: if it fails the step rolls back and the news comes again, and no report was sent yet.
                self.route_error_news_to_owner(
                    ErrorNews::Coordinator(coordinator_news.clone()),
                    context,
                )?;
                self.reporter.coordinator_news(
                    Some(context.as_str()),
                    ErrorReportKind::TransactionDispatchFailed { txid: *txid },
                    &self.program_context.broker_channel,
                )?;
            }
            // Not sent to a program here or in MaxFeeRateReached: the txid is the speedup's own and the context is the
            // coordinator's "RBF" or "CPFP", so no program can be correlated.
            CoordinatorNews::SpeedupDispatchError { txid, context } => {
                error!("Speedup dispatch error: {:?} {:?}", txid, context);
                self.reporter.coordinator_news(
                    Some(context.as_str()),
                    ErrorReportKind::SpeedupDispatchFailed { txid: *txid },
                    broker_channel,
                )?;
            }
            CoordinatorNews::TransactionStuckInMempool { txid, context } => {
                warn!("Transaction stuck in mempool: {:?} {:?}", txid, context);
                // The owner goes first: if it fails the step rolls back and the news comes again, and no report was sent yet.
                self.route_error_news_to_owner(
                    ErrorNews::Coordinator(coordinator_news.clone()),
                    context,
                )?;
                self.reporter.coordinator_news(
                    Some(context.as_str()),
                    ErrorReportKind::TransactionStuckInMempool { txid: *txid },
                    &self.program_context.broker_channel,
                )?;
            }
            // Unlike SpeedupDispatchError, the txid and context are the program's own transaction, so it goes to the owner.
            CoordinatorNews::SpeedupFailed {
                parent_txid,
                parent_context,
            } => {
                warn!(
                    "Speedup failed for {:?} {:?}; it stays dispatched without acceleration",
                    parent_txid, parent_context
                );
                // The owner goes first: if it fails the step rolls back and the news comes again, and no report was sent yet.
                self.route_error_news_to_owner(
                    ErrorNews::Coordinator(coordinator_news.clone()),
                    parent_context,
                )?;
                self.reporter.coordinator_news(
                    Some(parent_context.as_str()),
                    ErrorReportKind::SpeedupFailed { txid: *parent_txid },
                    &self.program_context.broker_channel,
                )?;
            }
            CoordinatorNews::MaxFeeRateReached {
                txid,
                effective_fee_rate,
                context,
            } => {
                warn!(
                    "Speedup for {:?} reached the fee rate cap at {} sat/vB. No further boosts",
                    txid, effective_fee_rate
                );
                self.reporter.coordinator_news(
                    Some(context.as_str()),
                    ErrorReportKind::MaxFeeRateReached {
                        txid: *txid,
                        effective_fee_rate: *effective_fee_rate,
                    },
                    broker_channel,
                )?;
            }
            CoordinatorNews::EstimateFeerateTooHigh {
                estimated_fee_rate,
                max_fee_rate,
            } => {
                warn!(
                    "Estimated fee rate {} exceeds the configured maximum {}",
                    estimated_fee_rate, max_fee_rate
                );
                self.reporter.coordinator_news(
                    None,
                    ErrorReportKind::FeeRateTooHigh {
                        estimated: *estimated_fee_rate,
                        max: *max_fee_rate,
                    },
                    broker_channel,
                )?;
            }
            CoordinatorNews::FundingNotAvailable { channel } => {
                error!(
                    "No funding UTXO is available in funding channel {}",
                    channel
                );
                self.reporter.coordinator_news(
                    None,
                    ErrorReportKind::FundingNotAvailable {
                        channel: channel.clone(),
                    },
                    broker_channel,
                )?;
            }
            CoordinatorNews::InvalidFundingUtxo {
                amount,
                min_required,
            } => {
                error!(
                    "Funding UTXO of {} is below the {} minimum",
                    amount, min_required
                );
                self.reporter.coordinator_news(
                    None,
                    ErrorReportKind::InvalidFundingUtxo {
                        amount: *amount,
                        min_required: *min_required,
                    },
                    broker_channel,
                )?;
            }
            CoordinatorNews::DuplicateFundingUtxo {
                txid,
                vout,
                channel,
            } => {
                error!(
                    "Funding UTXO {}:{} is already registered in funding channel {}; ignored",
                    txid, vout, channel
                );
                self.reporter.coordinator_news(
                    None,
                    ErrorReportKind::DuplicateFundingUtxo {
                        txid: *txid,
                        vout: *vout,
                        channel: channel.clone(),
                    },
                    broker_channel,
                )?;
            }
            // Not reported: our own invariant broke, which is not L2's problem.
            CoordinatorNews::InvalidStateTransition { txid, from, to } => {
                error!(
                    "Invalid state transition for {:?}: {:?} -> {:?}",
                    txid, from, to
                );
            }
            // Not reported: bookkeeping after the tx already finalized or failed.
            CoordinatorNews::TransactionEvicted { txid, context } => {
                debug!(
                    "Transaction evicted from tracking: {:?} {:?}",
                    txid, context
                );
            }
            // Not reported: the caller asked for something invalid.
            CoordinatorNews::InvalidCancel { txid, reason } => {
                warn!("Cancel rejected for {:?}: {}", txid, reason);
            }
            // Not reported: the coordinator's own store has no row for this txid, which
            // is internal bookkeeping and not a statement about the chain.
            CoordinatorNews::TxNotFound { txid } => {
                error!("Coordinator has no record of transaction {:?}", txid);
            }
        }
        Ok(())
    }

    /// Whether L2 asked to receive a `NewBlock` message for every new block, read from the global settings.
    fn should_send_new_block_news(&self) -> bool {
        self.program_context
            .globals
            .get_var(&CLIENT_GLOBAL_SETTINGS_UUID, SEND_NEW_BLOCK_NEWS)
            .ok()
            .flatten()
            .and_then(|value| value.bool().ok())
            .unwrap_or(false)
    }
}

#[cfg(all(test, feature = "union"))]
#[test]
fn kickoff_rotation_and_backoff_survive_empty_batches() {
    use crate::program::protocols::union::kickoff::{tests::fixture, Hold};
    use crate::test_utils::TestBitVMXEnv;
    use bitcoin_coordinator::errors::BitcoinCoordinatorError;
    use bitvmx_transaction_monitor::errors::MonitorError;
    let mut env = TestBitVMXEnv::new("kickoff-rotation").unwrap();
    let node = &mut env.bitvmx;
    let slots: Vec<_> = (0..21)
        .map(|_| {
            let hold = fixture();
            hold.enqueue(&node.store).unwrap();
            hold.slot()
        })
        .collect();
    let retry = |i| Hold::load(&node.store, slots[i]).unwrap().unwrap().retry_at;
    assert_eq!(retry(0), 0);
    node.process_bitcoin_updates().unwrap();
    let fail =
        || BitcoinCoordinatorError::MonitorError(MonitorError::InvalidConfirmationTrigger(1, 2, 3));
    node.program_context
        .bitcoin_coordinator
        .fail_next_get_transaction(fail());
    node.process_bitcoin_updates().unwrap();
    let first = Hold::load(&node.store, slots[0]).unwrap().unwrap().retry_at;
    assert!(first > NewsRetryQueue::now_ms().unwrap());
    assert_eq!(
        Hold::load(&node.store, slots[20])
            .unwrap()
            .unwrap()
            .retry_at,
        0
    );
    node.program_context
        .bitcoin_coordinator
        .fail_next_get_transaction(fail());
    node.process_bitcoin_updates().unwrap();
    assert!(
        Hold::load(&node.store, slots[20])
            .unwrap()
            .unwrap()
            .retry_at
            > 0
    );
    assert_eq!(
        Hold::load(&node.store, slots[0]).unwrap().unwrap().retry_at,
        first
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        news_retry_queue::NewsRetryQueue,
        test_utils::{BitcoinCoordinatorMock, TestStorageDir},
    };
    use bitcoin::{absolute::LockTime, hashes::Hash, transaction::Version, Transaction, Txid};
    use bitcoin_coordinator::{errors::BitcoinCoordinatorError, types::News};
    use std::{
        cell::Cell,
        fs,
        rc::Rc,
        sync::atomic::{AtomicU16, Ordering},
    };
    use storage_backend::error::StorageError;

    const BLOCKED: &str = "blocked";
    const UNRELATED: &str = "unrelated";

    type TestBitVMX = BitVMX<BitcoinCoordinatorMock>;

    /// A node on a store-backed coordinator mock, which can be restarted on the same storage.
    struct LoopEnv {
        bitvmx: Option<TestBitVMX>,
        config: Config,
        ready: Rc<Cell<bool>>,
        _dir: TestStorageDir,
    }

    fn news(context: &str, n: u8) -> MonitorNews {
        MonitorNews::new(
            MonitorTarget::Transaction(Txid::from_byte_array([n; 32])),
            context.to_string(),
            NewsKind::UnreachableTx,
        )
    }

    /// The transaction a reaction registers, so its effect shows in the coordinator store.
    fn reaction_tx(context: &str) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(context.len() as u32),
            input: vec![],
            output: vec![],
        }
    }

    impl LoopEnv {
        fn new(prefix: &str) -> Self {
            let dir = TestStorageDir::new(prefix);
            fs::create_dir_all(dir.path()).unwrap();
            let mut config = Config::new(Some("config/development.yaml".to_string())).unwrap();
            config.storage.path = format!("{}/storage.db", dir.path());
            config.key_storage.path = format!("{}/keys.db", dir.path());
            config.comms.storage_path = format!("{}/comms.db", dir.path());
            config.broker.storage.path = format!("{}/broker.db", dir.path());
            static NEXT_PORT: AtomicU16 = AtomicU16::new(26100);
            config
                .comms
                .address
                .set_port(NEXT_PORT.fetch_add(1, Ordering::Relaxed));
            config.broker.port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
            let mut env = Self {
                bitvmx: None,
                config,
                ready: Rc::new(Cell::new(false)),
                _dir: dir,
            };
            env.start();
            env
        }

        /// Starts the node on the storage as it is, with the blocked news not ready until `ready` is set.
        fn start(&mut self) {
            let mut bitvmx = TestBitVMX::new_mock_with_store(self.config.clone()).unwrap();
            let ready = self.ready.clone();
            bitvmx.news_owner = Some(Box::new(move |news, context| {
                // Every reaction registers a transaction, as a protocol dispatching one would.
                context.bitcoin_coordinator.dispatch(
                    reaction_tx(&news.context),
                    None,
                    news.context.clone(),
                    None,
                    None,
                )?;
                if news.context == BLOCKED && !ready.get() {
                    return Ok(ResultDisposition::Retry(RetryReason::NewsNotReady {
                        retry_after: Some(Duration::ZERO),
                    }));
                }
                Ok(ResultDisposition::Success)
            }));
            self.bitvmx = Some(bitvmx);
            // The first pass only syncs and subscribes.
            self.pass();
        }

        /// Stops the node and starts it again on the same storage.
        fn restart(&mut self) {
            self.bitvmx = None;
            self.start();
        }

        fn node(&mut self) -> &mut TestBitVMX {
            self.bitvmx.as_mut().unwrap()
        }

        fn pass(&mut self) {
            self.node().process_bitcoin_updates().unwrap();
        }

        fn stage(&mut self, items: Vec<MonitorNews>) {
            self.node().coordinator_mock().set_news(News {
                monitor_news: items,
                coordinator_news: vec![],
            });
        }

        fn queued(&mut self) -> Vec<(Uuid, crate::news_retry_queue::NewsRetryEntry)> {
            self.node()
                .news_retry_queue
                .due(NewsRetryQueue::now_ms().unwrap() + 60_000)
                .unwrap()
        }

        fn registered(&mut self) -> Vec<Txid> {
            self.node().coordinator_mock().registered()
        }

        fn registrations_of(&mut self, context: &str) -> usize {
            let txid = reaction_tx(context).compute_txid();
            self.registered().iter().filter(|id| **id == txid).count()
        }

        fn is_acked(&mut self, item: &MonitorNews) -> bool {
            !self
                .node()
                .coordinator_mock()
                .get_news(None)
                .unwrap()
                .monitor_news
                .contains(item)
        }
    }

    #[test]
    fn a_news_that_is_not_ready_does_not_block_the_rest() {
        let mut env = LoopEnv::new("news-not-ready-no-starvation");
        let (blocked, unrelated) = (news(BLOCKED, 1), news(UNRELATED, 2));
        env.stage(vec![blocked.clone(), unrelated.clone()]);

        env.pass();

        // The unrelated news was handled and acked. The blocked one was acked and queued once, and
        // its reaction left no registration.
        assert!(env.is_acked(&unrelated));
        assert_eq!(env.registrations_of(UNRELATED), 1);
        assert!(env.is_acked(&blocked));
        assert_eq!(env.registrations_of(BLOCKED), 0);
        let queued = env.queued();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1.news, blocked);
        assert_eq!(queued[0].1.attempts, 1);

        // Repeated passes while it is not ready retry it, keep one entry and register nothing.
        env.pass();
        env.pass();
        let queued = env.queued();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1.attempts, 3);
        assert_eq!(env.registrations_of(BLOCKED), 0);
        assert_eq!(env.registrations_of(UNRELATED), 1);
    }

    #[test]
    fn a_late_input_settles_the_queued_news_exactly_once() {
        let mut env = LoopEnv::new("news-late-input");
        env.stage(vec![news(BLOCKED, 1)]);
        env.pass();
        assert_eq!(env.queued().len(), 1);

        env.ready.set(true);
        env.pass();
        assert_eq!(env.registrations_of(BLOCKED), 1);
        assert!(env.queued().is_empty());

        // Nothing is handled again afterwards.
        env.pass();
        env.pass();
        assert_eq!(env.registrations_of(BLOCKED), 1);
        assert_eq!(env.registered().len(), 1);
    }

    #[test]
    fn a_queued_news_survives_a_restart_and_settles_once() {
        let mut env = LoopEnv::new("news-restart");
        env.stage(vec![news(BLOCKED, 1)]);
        env.pass();
        assert_eq!(env.queued().len(), 1);

        env.restart();
        // The acked news is not fetched again; the queue entry is handed back.
        assert_eq!(env.queued().len(), 1);
        env.pass();
        assert_eq!(env.registrations_of(BLOCKED), 0);

        env.ready.set(true);
        env.pass();
        env.pass();
        assert_eq!(env.registrations_of(BLOCKED), 1);
        assert!(env.queued().is_empty());
    }

    #[test]
    fn a_failure_after_the_ack_is_staged_rolls_the_ack_back() {
        let mut env = LoopEnv::new("news-push-failure");
        let blocked = news(BLOCKED, 1);
        env.stage(vec![blocked.clone()]);
        env.node()
            .news_retry_queue
            .fail_next_push(BitVMXError::InvalidState("injected".to_string()));

        env.pass();

        // The ack was staged before the queue write failed: neither is kept.
        assert!(!env.is_acked(&blocked));
        assert!(env.queued().is_empty());
        assert_eq!(env.registrations_of(BLOCKED), 0);

        env.pass();
        assert!(env.is_acked(&blocked));
        assert_eq!(env.queued().len(), 1);
    }

    #[test]
    fn an_ack_failure_leaves_the_news_to_be_fetched_again() {
        let mut env = LoopEnv::new("news-ack-failure");
        let blocked = news(BLOCKED, 1);
        env.stage(vec![blocked.clone()]);
        env.node()
            .coordinator_mock()
            .fail_next_ack(BitcoinCoordinatorError::Internal("injected".to_string()));

        env.pass();
        assert!(!env.is_acked(&blocked));
        assert!(env.queued().is_empty());

        env.pass();
        assert!(env.is_acked(&blocked));
        assert_eq!(env.queued().len(), 1);
    }

    #[test]
    fn a_failure_settling_the_queue_entry_rolls_the_registration_back() {
        let mut env = LoopEnv::new("news-remove-failure");
        env.stage(vec![news(BLOCKED, 1)]);
        env.pass();
        assert_eq!(env.queued().len(), 1);

        env.ready.set(true);
        env.node()
            .news_retry_queue
            .fail_next_remove(BitVMXError::InvalidState("injected".to_string()));
        env.pass();

        // The reaction registered a transaction, then removing the entry failed: both rolled back.
        assert_eq!(env.registrations_of(BLOCKED), 0);
        let queued = env.queued();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1.attempts, 2);

        // The retry delay passes.
        let id = queued[0].0;
        env.node()
            .news_retry_queue
            .reschedule(&id, Duration::ZERO)
            .unwrap();
        env.pass();
        assert_eq!(env.registrations_of(BLOCKED), 1);
        assert!(env.queued().is_empty());
    }

    #[test]
    fn a_fatal_storage_failure_stops_the_node_and_recovers_after_a_restart() {
        let mut env = LoopEnv::new("news-fatal-failure");
        let blocked = news(BLOCKED, 1);
        env.stage(vec![blocked.clone()]);
        env.node()
            .news_retry_queue
            .fail_next_push(BitVMXError::StorageError(StorageError::WriteError));

        // The node stops with the error and nothing of the step is kept.
        let error = env.node().process_bitcoin_updates().unwrap_err();
        assert!(matches!(
            error,
            BitVMXError::StorageError(StorageError::WriteError)
        ));
        assert!(!env.is_acked(&blocked));
        assert!(env.queued().is_empty());

        // After a restart the news is fetched again and queued.
        env.restart();
        env.stage(vec![blocked.clone()]);
        env.pass();
        assert!(env.is_acked(&blocked));
        assert_eq!(env.queued().len(), 1);
        env.ready.set(true);
        env.pass();
        assert_eq!(env.registrations_of(BLOCKED), 1);
        assert!(env.queued().is_empty());
    }
}
