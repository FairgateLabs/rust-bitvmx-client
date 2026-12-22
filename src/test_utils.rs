use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::{env, fs};

use bitcoin::{BlockHash, Transaction, Txid};
use bitcoin_coordinator::{
    errors::BitcoinCoordinatorError,
    types::{AckNews, News},
    FullBlock, MonitorTarget, TransactionStatus,
};
use bitvmx_broker::identification::allow_list::AllowList;
use bitvmx_broker::identification::identifier::Identifier;
use bitvmx_broker::identification::routing::RoutingTable;
use bitvmx_broker::{BrokerNode, ReceivedMessage};
use bitvmx_settings::settings;
use key_manager::{create_key_manager_from_config, key_manager::KeyManager};
use protocol_builder::types::{output::SpeedupData, Utxo};
use storage_backend::storage::Storage;
use storage_backend::storage_config::StorageConfig;
use uuid::Uuid;

use crate::bitvmx::BitVMX;
use crate::config::Config;
use crate::errors::BitVMXError;
use crate::leader_broadcast::LeaderBroadcastHelper;
use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::program::participant::CommsAddress;
use crate::program::variables::{Globals, WitnessVars};
use crate::types::{OutgoingBitVMXApiMessages, ProgramContext};
use crate::{expected_job::ExpectedJobs, operation_timeout::OperationTimeouts};

/// Temporary storage directory for unit tests. Creates a unique path under the
/// system temp dir and removes it on drop.
pub struct TestStorageDir {
    path: String,
}

impl TestStorageDir {
    pub fn new(prefix: &str) -> Self {
        Self {
            path: env::temp_dir()
                .join(format!("{}-{}", prefix, Uuid::new_v4()))
                .to_string_lossy()
                .into_owned(),
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn config(&self) -> StorageConfig {
        StorageConfig::new(self.path.clone(), None)
    }

    pub fn storage(&self) -> Rc<Storage> {
        Rc::new(Storage::new(&self.config()).unwrap())
    }
}

impl Drop for TestStorageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Comms test environment built from `config/development.yaml` with all storage
/// redirected to a unique temp dir (removed on drop). Provides a `KeyManager`
/// with the development comms RSA key imported, and can build a `BrokerNode`
/// for tests that exercise the comms send path.
///
/// Internal building block of [`TestProgramContextEnv`] — write tests against
/// that instead; the context env costs barely more and provides everything
/// this does plus globals, broker channel and the coordinator mock.
struct TestCommsEnv {
    config: Config,
    storage: Rc<Storage>,
    key_manager: Rc<KeyManager>,
    rsa_public_key: String,
    _dir: TestStorageDir,
}

impl TestCommsEnv {
    fn new(prefix: &str) -> Result<Self, BitVMXError> {
        let dir = TestStorageDir::new(prefix);
        fs::create_dir_all(dir.path()).map_err(|_| BitVMXError::SerializationError)?;

        let mut config = Config::new(Some("config/development.yaml".to_string()))?;
        config.storage.path = format!("{}/storage.db", dir.path());
        config.key_storage.path = format!("{}/keys.db", dir.path());
        config.comms.storage_path = format!("{}/comms.db", dir.path());
        config.broker.storage.path = format!("{}/broker.db", dir.path());
        // BrokerNode binds a local server on the comms address; give each
        // env its own port so parallel tests don't collide, and keep the port
        // real (not OS-assigned) so messages can be delivered back to it.
        static NEXT_TEST_PORT: AtomicU16 = AtomicU16::new(23100);
        config
            .comms
            .address
            .set_port(NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed));
        // The broker server binds its own port too, so take it from the same counter.
        config.broker.port = NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed);

        let storage = Rc::new(Storage::new(&config.storage)?);
        let key_manager = Rc::new(create_key_manager_from_config(
            &config.key_manager,
            &config.key_storage,
        )?);
        let rsa_public_key = key_manager
            .import_rsa_private_key(&settings::decrypt_or_read_file(config.comms_key())?)?;

        Ok(Self {
            config,
            storage,
            key_manager,
            rsa_public_key,
            _dir: dir,
        })
    }

    /// Tick the channel until a message is delivered and received, or panic
    /// after a few seconds. Delivery goes through the channel's local server,
    /// so this works for self-addressed messages without an external broker.
    fn receive_one(channel: &mut BrokerNode) -> Result<(Identifier, String), BitVMXError> {
        for _ in 0..100 {
            channel.tick()?;
            let mut received = channel.check_receive(None)?;
            if let Some(ReceivedMessage::Msg(identifier, data)) = received.pop() {
                return Ok((identifier, data));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("no message received after 5 seconds");
    }

    /// Tick both channels until the receiver gets a message, or panic after a
    /// few seconds. Use for cross-channel delivery: the sender's tick pushes
    /// the queued message to the receiver's local server.
    fn receive_via(
        sender: &mut BrokerNode,
        receiver: &mut BrokerNode,
    ) -> Result<(Identifier, String), BitVMXError> {
        for _ in 0..100 {
            sender.tick()?;
            receiver.tick()?;
            let mut received = receiver.check_receive(None)?;
            if let Some(ReceivedMessage::Msg(identifier, data)) = received.pop() {
                return Ok((identifier, data));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("no message received after 5 seconds");
    }

    /// Tick both channels long enough for any queued message to be delivered
    /// and assert none arrives on either side. Use to verify a code path
    /// deliberately sent nothing.
    fn assert_no_delivery(a: &mut BrokerNode, b: &mut BrokerNode) {
        for _ in 0..10 {
            a.tick().unwrap();
            b.tick().unwrap();
            assert!(
                a.check_receive(None).unwrap().is_empty(),
                "unexpected message delivered to first channel"
            );
            assert!(
                b.check_receive(None).unwrap().is_empty(),
                "unexpected message delivered to second channel"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Build an extra comms identity listening on its own port, for tests that
    /// need a real remote peer distinct from [`Self::broker_node`] (which
    /// uses the op_1 key). Peer `index` uses the development `op_{index + 2}`
    /// key, so each index is a distinct identity (0..=8 available). Its comms
    /// storage lives in the same temp dir.
    fn peer_channel(&self, index: usize) -> Result<BrokerNode, BitVMXError> {
        static NEXT_PEER_PORT: AtomicU16 = AtomicU16::new(24100);
        let mut address = self.config.comms.address;
        address.set_port(NEXT_PEER_PORT.fetch_add(1, Ordering::Relaxed));
        let name = format!("peer-{}", index);
        Ok(BrokerNode::new_peers_with_paths(
            &name,
            address,
            &format!("config/keys/op_{}.key", index + 2),
            self.storage.clone(),
            &format!("{}/comms-{}.db", self._dir.path(), name),
            &self.config.comms.allow_list,
            self.config.broker.settings.clone(),
        )?)
    }

    /// Build a BrokerNode using the development broker settings. The channel
    /// runs its own local server, so messages sent to its own address are
    /// delivered back to it on tick without an external broker.
    fn broker_node(&self) -> Result<BrokerNode, BitVMXError> {
        Ok(BrokerNode::new_peers_with_paths(
            "comms",
            self.config.comms.address,
            &self.config.comms.priv_key,
            self.storage.clone(),
            &self.config.comms.storage_path,
            &self.config.comms.allow_list,
            self.config.broker.settings.clone(),
        )?)
    }
}

/// A transaction registered for dispatch on the [`BitcoinCoordinatorMock`],
/// with every argument the caller passed.
#[derive(Debug, Clone)]
pub struct MockDispatch {
    pub tx: Transaction,
    pub speedup_data: Option<SpeedupData>,
    pub context: String,
    pub target_block_height: Option<u32>,
    pub confirmation_trigger: Option<u32>,
    pub stuck_in_mempool_blocks: Option<u32>,
}

/// A `monitor` call on the [`BitcoinCoordinatorMock`], with every argument the caller passed.
#[derive(Debug, Clone, PartialEq)]
pub struct MockMonitor {
    pub targets: Vec<MonitorTarget>,
    pub context: String,
    pub confirmation_trigger: Option<u32>,
}

/// A `cancel` call on the [`BitcoinCoordinatorMock`], with every argument the caller passed.
#[derive(Debug, Clone, PartialEq)]
pub struct MockCancel {
    pub targets: Vec<MonitorTarget>,
    pub context: String,
}

/// State of a transaction registered on a store-backed [`BitcoinCoordinatorMock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MockTxState {
    /// Registered and never broadcast.
    ToDispatch,
    /// Settled as failed. It can be registered again, and a cancel of it is refused.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct MockRegistration {
    context: String,
    state: MockTxState,
}

fn mock_key(parts: &[&str]) -> storage_backend::key::StorageKey {
    let mut key = vec!["mock"];
    key.extend_from_slice(parts);
    storage_backend::key::StorageKey::new(key).expect("valid mock storage key")
}

/// In-memory mock of the bitcoin coordinator port. Records every call so unit
/// tests can assert on the interactions, and lets tests stage the values
/// returned by the query methods (`is_ready`, `get_transaction`, `get_news`).
/// No bitcoind or coordinator storage involved.
pub struct BitcoinCoordinatorMock {
    ready: Cell<bool>,
    tick_count: Cell<u32>,
    dispatched: RefCell<Vec<MockDispatch>>,
    cancelled: RefCell<Vec<MockCancel>>,
    monitored: RefCell<Vec<MockMonitor>>,
    funding: RefCell<Vec<Utxo>>,
    acked: RefCell<Vec<AckNews>>,
    transactions: RefCell<HashMap<Txid, TransactionStatus>>,
    pub block: RefCell<Option<FullBlock>>,
    news: RefCell<News>,
    next_monitor_error: RefCell<Option<BitcoinCoordinatorError>>,
    next_dispatch_error: RefCell<Option<BitcoinCoordinatorError>>,
    dispatch_error_at: RefCell<Option<(usize, BitcoinCoordinatorError)>>,
    next_transaction_error: RefCell<Option<BitcoinCoordinatorError>>,
    /// Set by `with_store`. Registrations, subscriptions and acks are then also written to this store,
    /// joining the caller's global transaction like the real coordinator, so a rolled back step leaves
    /// no trace.
    store: RefCell<Option<Rc<Storage>>>,
    next_ack_error: RefCell<Option<BitcoinCoordinatorError>>,
    next_dispatch_after_monitor_error: RefCell<Option<BitcoinCoordinatorError>>,
    next_dispatch_after_insert_error: RefCell<Option<BitcoinCoordinatorError>>,
    next_cancel_error: RefCell<Option<BitcoinCoordinatorError>>,
}

impl BitcoinCoordinatorMock {
    pub fn new() -> Self {
        Self {
            ready: Cell::new(true),
            tick_count: Cell::new(0),
            dispatched: RefCell::new(Vec::new()),
            cancelled: RefCell::new(Vec::new()),
            monitored: RefCell::new(Vec::new()),
            funding: RefCell::new(Vec::new()),
            acked: RefCell::new(Vec::new()),
            transactions: RefCell::new(HashMap::new()),
            block: RefCell::new(None),
            news: RefCell::new(News {
                monitor_news: Vec::new(),
                coordinator_news: Vec::new(),
            }),
            next_monitor_error: RefCell::new(None),
            next_dispatch_error: RefCell::new(None),
            dispatch_error_at: RefCell::new(None),
            next_transaction_error: RefCell::new(None),
            store: RefCell::new(None),
            next_ack_error: RefCell::new(None),
            next_dispatch_after_monitor_error: RefCell::new(None),
            next_dispatch_after_insert_error: RefCell::new(None),
            next_cancel_error: RefCell::new(None),
        }
    }

    /// Store-backed mode. Follows the rules of the pinned coordinator: a dispatch of a transaction that
    /// is already registered and not failed is discarded, a failed one is registered again, a cancel
    /// removes a registration of the same context that was never broadcast (and its subscription),
    /// refuses a failed one, and only drops the subscription of an unknown transaction. Fetched news
    /// is only what has no ack record.
    pub fn with_store(self, store: Rc<Storage>) -> Self {
        self.use_store(store);
        self
    }

    /// Switches to the store-backed mode on a mock that is already in a context.
    pub fn use_store(&self, store: Rc<Storage>) {
        *self.store.borrow_mut() = Some(store);
    }

    fn store(&self) -> Option<Rc<Storage>> {
        self.store.borrow().clone()
    }

    fn registered_ids(store: &Storage) -> Vec<Txid> {
        store
            .get(mock_key(&["txids"]), None)
            .unwrap()
            .unwrap_or_default()
    }

    /// The context and state `txid` is registered with in the store.
    pub fn registration(&self, txid: Txid) -> Option<(String, MockTxState)> {
        let store = self.store()?;
        let record: Option<MockRegistration> = store
            .get(mock_key(&["tx", &txid.to_string()]), None)
            .unwrap();
        record.map(|record| (record.context, record.state))
    }

    /// Every transaction registered in the store, oldest first.
    pub fn registered(&self) -> Vec<Txid> {
        self.store()
            .map(|store| Self::registered_ids(&store))
            .unwrap_or_default()
    }

    /// Whether the monitor holds a subscription for `txid` under `context`.
    pub fn is_subscribed(&self, txid: Txid, context: &str) -> bool {
        let Some(store) = self.store() else {
            return false;
        };
        let sub: Option<bool> = store
            .get(mock_key(&["sub", &txid.to_string(), context]), None)
            .unwrap();
        sub.unwrap_or(false)
    }

    /// Registers `txid` directly, as if an earlier dispatch had left it in `state`.
    pub fn set_registration(&self, txid: Txid, context: &str, state: MockTxState) {
        let store = self.store().expect("store-backed mock");
        Self::write_registration(&store, txid, context, state);
        store
            .set(mock_key(&["sub", &txid.to_string(), context]), true, None)
            .unwrap();
    }

    /// Transactions whose cancel was refused, as the coordinator reports with `InvalidCancel`.
    pub fn refused_cancels(&self) -> Vec<Txid> {
        let Some(store) = self.store() else {
            return Vec::new();
        };
        store
            .get(mock_key(&["refused_cancels"]), None)
            .unwrap()
            .unwrap_or_default()
    }

    fn write_registration(store: &Storage, txid: Txid, context: &str, state: MockTxState) {
        store
            .set(
                mock_key(&["tx", &txid.to_string()]),
                MockRegistration {
                    context: context.to_string(),
                    state,
                },
                None,
            )
            .unwrap();
        let mut ids = Self::registered_ids(store);
        if !ids.contains(&txid) {
            ids.push(txid);
        }
        store.set(mock_key(&["txids"]), ids, None).unwrap();
    }

    fn ack_key(news: &AckNews) -> storage_backend::key::StorageKey {
        use bitcoin::hashes::{sha256, Hash};
        let text = match news {
            AckNews::Monitor(news) => format!("m{}", serde_json::to_string(news).unwrap()),
            AckNews::Coordinator(news) => format!("c{}", serde_json::to_string(news).unwrap()),
        };
        let digest = sha256::Hash::hash(text.as_bytes()).to_string();
        mock_key(&["ack", &digest])
    }

    /// Make the next `ack_news` fail.
    pub fn fail_next_ack(&self, error: BitcoinCoordinatorError) {
        *self.next_ack_error.borrow_mut() = Some(error);
    }

    /// Make the next store-backed dispatch fail after the subscription was written, like a partial
    /// registration.
    pub fn fail_next_dispatch_after_monitor(&self, error: BitcoinCoordinatorError) {
        *self.next_dispatch_after_monitor_error.borrow_mut() = Some(error);
    }

    /// Make the next store-backed dispatch fail after the transaction was recorded.
    pub fn fail_next_dispatch_after_insert(&self, error: BitcoinCoordinatorError) {
        *self.next_dispatch_after_insert_error.borrow_mut() = Some(error);
    }

    /// Make the next `cancel` fail.
    pub fn fail_next_cancel(&self, error: BitcoinCoordinatorError) {
        *self.next_cancel_error.borrow_mut() = Some(error);
    }

    fn register_in_store(
        &self,
        store: &Storage,
        tx: &Transaction,
        context: &str,
    ) -> Result<(), BitcoinCoordinatorError> {
        let txid = tx.compute_txid();
        if let Some((_, state)) = self.registration(txid) {
            if state != MockTxState::Failed {
                // A duplicate of a registered transaction is discarded and keeps its first registration.
                return Ok(());
            }
        }
        store
            .set(mock_key(&["sub", &txid.to_string(), context]), true, None)
            .unwrap();
        if let Some(error) = self.next_dispatch_after_monitor_error.borrow_mut().take() {
            return Err(error);
        }
        Self::write_registration(store, txid, context, MockTxState::ToDispatch);
        if let Some(error) = self.next_dispatch_after_insert_error.borrow_mut().take() {
            return Err(error);
        }
        Ok(())
    }

    /// Stage the value returned by `is_ready` (defaults to `true`).
    pub fn set_ready(&self, ready: bool) {
        self.ready.set(ready);
    }

    /// Stage the status returned by `get_transaction` for `txid`. Unstaged
    /// txids return `NotFound`.
    pub fn set_transaction_status(&self, txid: Txid, status: TransactionStatus) {
        self.transactions.borrow_mut().insert(txid, status);
    }

    /// Stage the news returned by `get_news` (defaults to empty news).
    pub fn set_news(&self, news: News) {
        *self.news.borrow_mut() = news;
    }

    /// Make the next monitor registration fail.
    pub fn fail_next_monitor(&self, error: BitcoinCoordinatorError) {
        *self.next_monitor_error.borrow_mut() = Some(error);
    }

    /// Make the next transaction dispatch fail.
    pub fn fail_next_dispatch(&self, error: BitcoinCoordinatorError) {
        *self.next_dispatch_error.borrow_mut() = Some(error);
    }

    /// Make the dispatch that comes after `dispatched` successful ones fail (once).
    pub fn fail_dispatch_after(&self, dispatched: usize, error: BitcoinCoordinatorError) {
        *self.dispatch_error_at.borrow_mut() = Some((dispatched, error));
    }

    fn take_dispatch_error(&self) -> Option<BitcoinCoordinatorError> {
        if let Some(error) = self.next_dispatch_error.borrow_mut().take() {
            return Some(error);
        }
        let mut staged = self.dispatch_error_at.borrow_mut();
        match staged.take() {
            Some((count, error)) if count == self.dispatched.borrow().len() => Some(error),
            other => {
                *staged = other;
                None
            }
        }
    }

    /// Make the next transaction query fail.
    pub fn fail_next_get_transaction(&self, error: BitcoinCoordinatorError) {
        *self.next_transaction_error.borrow_mut() = Some(error);
    }

    pub fn tick_count(&self) -> u32 {
        self.tick_count.get()
    }

    pub fn dispatched(&self) -> Vec<MockDispatch> {
        self.dispatched.borrow().clone()
    }

    pub fn cancelled(&self) -> Vec<MockCancel> {
        self.cancelled.borrow().clone()
    }

    pub fn monitored(&self) -> Vec<MockMonitor> {
        self.monitored.borrow().clone()
    }

    pub fn funding(&self) -> Vec<Utxo> {
        self.funding.borrow().clone()
    }

    pub fn acked_count(&self) -> usize {
        self.acked.borrow().len()
    }
}

impl Default for BitcoinCoordinatorMock {
    fn default() -> Self {
        Self::new()
    }
}

impl BitcoinCoordinatorApi for BitcoinCoordinatorMock {
    fn is_ready(&self) -> Result<bool, BitcoinCoordinatorError> {
        Ok(self.ready.get())
    }

    fn tick(&self) -> Result<(), BitcoinCoordinatorError> {
        self.tick_count.set(self.tick_count.get() + 1);
        Ok(())
    }

    fn dispatch_without_speedup(
        &self,
        tx: Transaction,
        context: String,
        target_block_height: Option<u32>,
        confirmation_trigger: Option<u32>,
        stuck_in_mempool_blocks: Option<u32>,
    ) -> Result<(), BitcoinCoordinatorError> {
        if let Some(error) = self.take_dispatch_error() {
            return Err(error);
        }
        if let Some(store) = self.store() {
            self.register_in_store(&store, &tx, &context)?;
        }
        self.dispatched.borrow_mut().push(MockDispatch {
            tx,
            speedup_data: None,
            context,
            target_block_height,
            confirmation_trigger,
            stuck_in_mempool_blocks,
        });
        Ok(())
    }

    fn dispatch_with_speedup(
        &self,
        tx: Transaction,
        speedup_data: SpeedupData,
        context: String,
        target_block_height: Option<u32>,
        confirmation_trigger: Option<u32>,
    ) -> Result<(), BitcoinCoordinatorError> {
        if let Some(error) = self.take_dispatch_error() {
            return Err(error);
        }
        if let Some(store) = self.store() {
            self.register_in_store(&store, &tx, &context)?;
        }
        self.dispatched.borrow_mut().push(MockDispatch {
            tx,
            speedup_data: Some(speedup_data),
            context,
            target_block_height,
            confirmation_trigger,
            stuck_in_mempool_blocks: None,
        });
        Ok(())
    }

    fn dispatch(
        &self,
        tx: Transaction,
        speedup_data: Option<SpeedupData>,
        context: String,
        target_block_height: Option<u32>,
        confirmation_trigger: Option<u32>,
    ) -> Result<(), BitcoinCoordinatorError> {
        match speedup_data {
            Some(speedup_data) => self.dispatch_with_speedup(
                tx,
                speedup_data,
                context,
                target_block_height,
                confirmation_trigger,
            ),
            None => self.dispatch_without_speedup(
                tx,
                context,
                target_block_height,
                confirmation_trigger,
                None,
            ),
        }
    }

    fn cancel(
        &self,
        targets: &[MonitorTarget],
        context: &str,
    ) -> Result<(), BitcoinCoordinatorError> {
        self.cancelled.borrow_mut().push(MockCancel {
            targets: targets.to_vec(),
            context: context.to_string(),
        });
        if let Some(error) = self.next_cancel_error.borrow_mut().take() {
            return Err(error);
        }
        if let Some(store) = self.store() {
            for target in targets {
                let MonitorTarget::Transaction(txid) = target else {
                    continue;
                };
                let sub_key = mock_key(&["sub", &txid.to_string(), context]);
                match self.registration(*txid) {
                    Some((registered_context, state)) if registered_context == context => {
                        if state == MockTxState::Failed {
                            let mut refused: Vec<Txid> = self.refused_cancels();
                            refused.push(*txid);
                            store
                                .set(mock_key(&["refused_cancels"]), refused, None)
                                .unwrap();
                        } else {
                            store
                                .remove(mock_key(&["tx", &txid.to_string()]), None)
                                .unwrap();
                            let mut ids = Self::registered_ids(&store);
                            ids.retain(|id| id != txid);
                            store.set(mock_key(&["txids"]), ids, None).unwrap();
                            store.remove(sub_key, None).unwrap();
                        }
                    }
                    // Tracked under another context: left untouched.
                    Some(_) => {}
                    None => {
                        let _ = store.remove(sub_key, None);
                    }
                }
            }
        }
        Ok(())
    }

    fn add_funding(&self, utxo: Utxo) -> Result<(), BitcoinCoordinatorError> {
        self.funding.borrow_mut().push(utxo);
        Ok(())
    }

    fn get_transaction(&self, txid: Txid) -> Result<TransactionStatus, BitcoinCoordinatorError> {
        if let Some(error) = self.next_transaction_error.borrow_mut().take() {
            return Err(error);
        }
        Ok(self
            .transactions
            .borrow()
            .get(&txid)
            .cloned()
            .unwrap_or(TransactionStatus::NotFound))
    }

    fn get_block(
        &self,
        _height: u32,
        _hash: &BlockHash,
    ) -> Result<Option<FullBlock>, BitcoinCoordinatorError> {
        Ok(self
            .block
            .borrow()
            .clone()
            .filter(|block| block.height == _height && block.hash == *_hash))
    }

    fn get_news(&self, _max_keys: Option<usize>) -> Result<News, BitcoinCoordinatorError> {
        let mut news = self.news.borrow().clone();
        if let Some(store) = self.store() {
            news.monitor_news.retain(|item| {
                let acked: Option<bool> = store
                    .get(Self::ack_key(&AckNews::Monitor(item.clone())), None)
                    .unwrap();
                acked != Some(true)
            });
        }
        Ok(news)
    }

    fn ack_news(&self, news: AckNews) -> Result<(), BitcoinCoordinatorError> {
        if let Some(error) = self.next_ack_error.borrow_mut().take() {
            return Err(error);
        }
        if let Some(store) = self.store() {
            store.set(Self::ack_key(&news), true, None).unwrap();
        }
        self.acked.borrow_mut().push(news);
        Ok(())
    }

    fn monitor(
        &self,
        targets: &[MonitorTarget],
        context: String,
        confirmation_trigger: Option<u32>,
    ) -> Result<(), BitcoinCoordinatorError> {
        if let Some(error) = self.next_monitor_error.borrow_mut().take() {
            return Err(error);
        }
        self.monitored.borrow_mut().push(MockMonitor {
            targets: targets.to_vec(),
            context,
            confirmation_trigger,
        });
        Ok(())
    }
}

/// Unit-test environment for the complete [`BitVMX`] runtime, backed by a
/// [`BitcoinCoordinatorMock`] and with all persistent state isolated.
pub struct TestBitVMXEnv {
    pub bitvmx: BitVMX<BitcoinCoordinatorMock>,
    _dir: TestStorageDir,
}

impl TestBitVMXEnv {
    pub fn new(prefix: &str) -> Result<Self, BitVMXError> {
        let dir = TestStorageDir::new(prefix);
        fs::create_dir_all(dir.path()).map_err(|_| BitVMXError::SerializationError)?;

        let mut config = Config::new(Some("config/development.yaml".to_string()))?;
        config.storage.path = format!("{}/storage.db", dir.path());
        config.key_storage.path = format!("{}/keys.db", dir.path());
        config.comms.storage_path = format!("{}/comms.db", dir.path());
        config.broker.storage.path = format!("{}/broker.db", dir.path());

        static NEXT_TEST_PORT: AtomicU16 = AtomicU16::new(25100);
        config
            .comms
            .address
            .set_port(NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed));
        config.broker.port = NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed);

        Ok(Self {
            bitvmx: BitVMX::new_mock(config)?,
            _dir: dir,
        })
    }

    pub fn coordinator_mock(&self) -> &BitcoinCoordinatorMock {
        self.bitvmx.coordinator_mock()
    }
}

/// Unit-test environment providing a full `ProgramContext` backed by the
/// [`BitcoinCoordinatorMock`]: real comms channel, key manager, globals,
/// witness vars and broker channel (all on the [`TestCommsEnv`] temp storage),
/// with the bitcoin coordinator mocked so no bitcoind is needed.
pub struct TestProgramContextEnv {
    env: TestCommsEnv,
    pub context: ProgramContext<BitcoinCoordinatorMock>,
    /// Remote peer identities; peer `i` uses the development `op_{i + 2}` key
    /// on its own port, so each index is a distinct identity (0..=8 available).
    pub peers: Vec<BrokerNode>,
}

impl TestProgramContextEnv {
    /// The store behind the globals, witnesses and key manager state of this context.
    pub fn storage(&self) -> Rc<Storage> {
        self.env.storage.clone()
    }

    pub fn new(prefix: &str) -> Result<Self, BitVMXError> {
        Self::new_with_peers(prefix, 0)
    }

    /// Like [`Self::new`], but also instantiates `peer_count` remote peer
    /// channels, addressable through [`Self::peer_address`] and read back
    /// with [`Self::receive_via_peer`].
    pub fn new_with_peers(prefix: &str, peer_count: usize) -> Result<Self, BitVMXError> {
        let env = TestCommsEnv::new(prefix)?;

        let comms = env.broker_node()?;

        // Stands in for the services broker bitvmx hosts.
        let allow_list = AllowList::new();
        allow_list.lock().unwrap().set_allow_all(true);
        let routing_table = RoutingTable::new();
        routing_table.lock().unwrap().allow_all();

        let broker_channel = BrokerNode::new_services(
            "services",
            SocketAddr::new(env.config.broker.ip, env.config.broker.port),
            &settings::decrypt_or_read_file(&env.config.broker.priv_key)?,
            env.storage.clone(),
            &env.config.broker.storage.path,
            allow_list,
            routing_table,
            env.config.components.bitvmx.clone(),
            env.config.broker.settings.clone(),
        )?;

        let operation_timeouts = OperationTimeouts::new(env.storage.clone());
        let expected_jobs = ExpectedJobs::new(env.storage.clone());

        let context = ProgramContext::new(
            comms,
            env.key_manager.clone(),
            env.rsa_public_key.clone(),
            BitcoinCoordinatorMock::new(),
            broker_channel,
            Globals::new(env.storage.clone()),
            WitnessVars::new(env.storage.clone()),
            env.config.components.clone(),
            LeaderBroadcastHelper::new(env.storage.clone()),
            operation_timeouts,
            expected_jobs,
            env.config.finality(),
        );

        let peers = (0..peer_count)
            .map(|index| env.peer_channel(index))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            env,
            context,
            peers,
        })
    }

    /// Messages the client has sent to the configured L2 component, oldest first.
    /// Flushes queued service messages first, then reads without acking, so repeated calls
    /// return the full history.
    pub fn l2_messages(&self) -> Result<Vec<OutgoingBitVMXApiMessages>, BitVMXError> {
        self.context.broker_channel.tick()?;
        let l2 = self
            .context
            .broker_channel
            .create_local_channel(self.env.config.components.l2.clone())?;
        l2.get_all()?
            .into_iter()
            .map(|message| OutgoingBitVMXApiMessages::from_string(&message.msg))
            .collect()
    }

    /// Comms address of peer `index` (its real address and pubkey hash).
    pub fn peer_address(&self, index: usize) -> Result<CommsAddress, BitVMXError> {
        let peer = &self.peers[index];
        Ok(CommsAddress::new(peer.get_address(), peer.get_pubk_hash()))
    }

    /// Comms address of the context's own channel. Messages sent here are
    /// delivered back to the channel itself on tick (see [`Self::receive_one`]).
    pub fn self_address(&self) -> Result<CommsAddress, BitVMXError> {
        Ok(CommsAddress::new(
            self.context.comms.get_address(),
            self.context.comms.get_pubk_hash(),
        ))
    }

    /// Tick the context channel until a message is delivered and received, or
    /// panic after a few seconds. Works for self-addressed messages (sent to
    /// [`Self::self_address`]) without an external broker.
    pub fn receive_one(&mut self) -> Result<(Identifier, String), BitVMXError> {
        TestCommsEnv::receive_one(&mut self.context.comms)
    }

    /// Tick the context channel and peer `index` until the peer receives a
    /// message, or panic after a few seconds.
    pub fn receive_via_peer(&mut self, index: usize) -> Result<(Identifier, String), BitVMXError> {
        TestCommsEnv::receive_via(&mut self.context.comms, &mut self.peers[index])
    }

    /// Assert that neither the context channel nor peer `index` receives
    /// anything (see [`TestCommsEnv::assert_no_delivery`]).
    pub fn assert_no_delivery_via_peer(&mut self, index: usize) {
        TestCommsEnv::assert_no_delivery(&mut self.context.comms, &mut self.peers[index]);
    }

    pub fn coordinator_mock(&self) -> &BitcoinCoordinatorMock {
        &self.context.bitcoin_coordinator
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin_coordinator::types::CoordinatorNews;

    use crate::bitvmx::NEW_BLOCK_CONTEXT;
    use crate::helper::compute_pubkey_hash;
    use crate::program::protocols::protocol_handler::{new_protocol_type, ProtocolHandler};
    use crate::program::setup::steps::{KeysStep, SetupStepEnum};
    use crate::program::setup::SetupStep;
    use crate::types::PROGRAM_TYPE_AGGREGATED_KEY;

    fn dummy_tx() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        }
    }

    #[test]
    fn test_bitvmx_env_uses_mock_and_registers_new_blocks() {
        let mut env = TestBitVMXEnv::new("bitvmx-env").unwrap();
        // Nothing is registered before the coordinator has ticked and caught up.
        assert!(env.coordinator_mock().monitored().is_empty());
        // The coordinator throttle waits a few milliseconds before its first call.
        let caught_up = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            env.bitvmx.tick().unwrap() == crate::bitvmx::TickOutcome::CaughtUp
        });
        assert!(caught_up);
        assert_eq!(
            env.coordinator_mock().monitored(),
            vec![MockMonitor {
                targets: vec![MonitorTarget::NewBlock],
                context: NEW_BLOCK_CONTEXT.to_string(),
                confirmation_trigger: None,
            }]
        );
    }

    #[test]
    fn broker_and_client_fingerprints_match_for_the_same_rsa_key() {
        let env = TestProgramContextEnv::new("broker-client-fingerprint").unwrap();

        assert_eq!(
            env.context.comms.get_pubk_hash(),
            compute_pubkey_hash(&env.context.rsa_public_key).unwrap(),
            "the TLS certificate SPKI and announced application key must use the same fingerprint",
        );
    }

    #[test]
    fn broker_delivery_reports_the_tls_authenticated_sender() {
        let mut env =
            TestProgramContextEnv::new_with_peers("broker-authenticated-sender", 1).unwrap();
        let expected_sender = env.peers[0].get_pubk_hash();
        let receiver_hash = env.context.comms.get_pubk_hash();
        let receiver_address = env.context.comms.get_address();

        env.peers[0]
            .send_peer(
                "identity-test",
                &receiver_hash,
                receiver_address,
                "payload-with-no-sender-field".to_string(),
            )
            .unwrap();

        let (sender, payload) =
            TestCommsEnv::receive_via(&mut env.peers[0], &mut env.context.comms).unwrap();
        assert_eq!(sender.pubkey_hash, expected_sender);
        assert_eq!(payload, "payload-with-no-sender-field");
    }

    #[test]
    fn broker_rejects_a_certificate_missing_from_the_allow_list() {
        let mut env =
            TestProgramContextEnv::new_with_peers("broker-reject-unlisted-peer", 1).unwrap();
        let receiver_hash = env.context.comms.get_pubk_hash();
        let receiver_address = env.context.comms.get_address();
        {
            let allow_list = env.context.comms.get_allow_list();
            let mut allow_list = allow_list.lock().unwrap();
            allow_list.set_allow_all(false);
            allow_list.remove(&env.peers[0].get_pubk_hash());
        }

        env.peers[0]
            .send_peer(
                "allow-list-test",
                &receiver_hash,
                receiver_address,
                "must-not-arrive".to_string(),
            )
            .unwrap();

        TestCommsEnv::assert_no_delivery(&mut env.peers[0], &mut env.context.comms);
    }

    #[test]
    fn test_program_context_env_wires_mock_coordinator() {
        let env = TestProgramContextEnv::new("program-context-env").unwrap();
        let mock = env.coordinator_mock();

        // ready is staged, defaults to true
        assert!(mock.is_ready().unwrap());
        mock.set_ready(false);
        assert!(!mock.is_ready().unwrap());

        mock.tick().unwrap();
        assert_eq!(mock.tick_count(), 1);

        // dispatch is recorded with all its arguments
        let tx = dummy_tx();
        let txid = tx.compute_txid();
        mock.dispatch(tx, None, "ctx".to_string(), Some(100), Some(3))
            .unwrap();
        mock.dispatch_without_speedup(dummy_tx(), "stuck".to_string(), None, None, Some(7))
            .unwrap();
        let dispatched = mock.dispatched();
        assert_eq!(dispatched.len(), 2);
        assert_eq!(dispatched[0].tx.compute_txid(), txid);
        assert!(dispatched[0].speedup_data.is_none());
        assert_eq!(dispatched[0].context, "ctx");
        assert_eq!(dispatched[0].target_block_height, Some(100));
        assert_eq!(dispatched[0].confirmation_trigger, Some(3));
        assert_eq!(dispatched[0].stuck_in_mempool_blocks, None);
        assert_eq!(dispatched[1].stuck_in_mempool_blocks, Some(7));

        // unstaged txid is NotFound
        assert_eq!(
            mock.get_transaction(txid).unwrap(),
            TransactionStatus::NotFound
        );

        // staged status is returned
        let status = TransactionStatus::InMempool;
        mock.set_transaction_status(txid, status.clone());
        assert_eq!(mock.get_transaction(txid).unwrap(), status);

        // funding utxos are recorded
        let utxo = Utxo {
            txid,
            vout: 1,
            amount: 5000,
            pub_key: "0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352"
                .parse()
                .unwrap(),
        };
        mock.add_funding(utxo.clone()).unwrap();
        assert_eq!(mock.funding(), vec![utxo]);

        // staged news round-trips; acks are recorded
        let news = News {
            monitor_news: vec![],
            coordinator_news: vec![CoordinatorNews::TxNotFound { txid }],
        };
        mock.set_news(news.clone());
        assert_eq!(mock.get_news(None).unwrap(), news);
        mock.ack_news(AckNews::Coordinator(CoordinatorNews::TxNotFound { txid }))
            .unwrap();
        assert_eq!(mock.acked_count(), 1);

        // monitor / cancel are recorded
        mock.monitor(&[MonitorTarget::NewBlock], "blocks".to_string(), None)
            .unwrap();
        assert_eq!(
            mock.monitored(),
            vec![MockMonitor {
                targets: vec![MonitorTarget::NewBlock],
                context: "blocks".to_string(),
                confirmation_trigger: None,
            }]
        );
        mock.cancel(&[MonitorTarget::NewBlock], "blocks").unwrap();
        assert_eq!(
            mock.cancelled(),
            vec![MockCancel {
                targets: vec![MonitorTarget::NewBlock],
                context: "blocks".to_string(),
            }]
        );

        // the context is wired to the same config the comms env loaded
        assert_eq!(
            env.context.components_config.bitvmx,
            env.env.config.components.bitvmx
        );

        // ProtocolHandler and SetupStep dispatch accept the mocked context.
        let protocol = new_protocol_type(
            Uuid::new_v4(),
            PROGRAM_TYPE_AGGREGATED_KEY,
            0,
            env.env.storage.clone(),
        )
        .unwrap();
        assert_eq!(
            protocol.requested_confirmations(&env.context),
            Some(env.env.config.finality())
        );

        let setup_step = SetupStepEnum::Keys(KeysStep::new());
        assert!(setup_step
            .can_advance(&protocol, &[], &env.context)
            .unwrap());
    }
}
