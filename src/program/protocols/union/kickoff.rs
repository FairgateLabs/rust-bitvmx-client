//! Reimbursement scheduling is independent of the advance proof notification.
use super::{
    common::{get_dispute_core_pid, indexed_name},
    dispute_core::PEGOUT_ID,
    types::{AdvanceFundsRegistered, AdvanceFundsRequest, REIMBURSEMENT_KICKOFF_TX},
};
use crate::{
    bitvmx::Context,
    errors::BitVMXError,
    news_retry_queue::NewsRetryQueue,
    ports::bitcoin_coordinator::BitcoinCoordinatorApi,
    program::protocols::protocol_handler::{new_protocol_type, ProtocolContext, ProtocolType},
    types::{ProgramContext, PROGRAM_TYPE_DISPUTE_CORE},
};
use bitcoin::{BlockHash, Transaction, Txid};
use bitcoin_coordinator::TransactionStatus;
use protocol_builder::types::output::SpeedupData;
use serde::{Deserialize, Serialize};
use std::rc::Rc;
use storage_backend::{key::StorageKey, storage::Storage};
use tracing::{info, warn};
use uuid::Uuid;

pub(crate) type Slot = (Uuid, usize);
type Signed = (Transaction, Option<SpeedupData>);

fn key(slot: Slot) -> Result<StorageKey, BitVMXError> {
    Ok(StorageKey::new([
        "bitvmx",
        "kickoff",
        &slot.0.to_string(),
        &slot.1.to_string(),
    ])?)
}

fn index() -> Result<StorageKey, BitVMXError> {
    Ok(StorageKey::new(["bitvmx", "kickoff", "pending"])?)
}

pub(crate) fn pending(store: &Storage) -> Result<Vec<Slot>, BitVMXError> {
    Ok(store.get(index()?, None)?.unwrap_or_default())
}

pub(super) fn storage(ctx: &ProtocolContext) -> Result<&Rc<Storage>, BitVMXError> {
    ctx.storage
        .as_ref()
        .ok_or_else(|| BitVMXError::StorageUnavailable(ctx.protocol_name.clone()))
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Hold {
    pub(super) program: Uuid,
    pub(super) expected: AdvanceFundsRegistered,
    pub(super) proof_block: BlockHash,
    deposit: Txid,
    confirmations: u32,
    my_idx: usize,
    released: bool,
    created_at: u64,
    alert_at: u64,
    pub(crate) retry_at: u64,
    chain_check_at: u64,
    waiting_registration: bool,
}

const ALERT_INTERVAL_MS: u64 = 2 * 60 * 60 * 1000;

impl Hold {
    pub(super) fn new(
        ctx: &ProtocolContext,
        request: AdvanceFundsRequest,
        txid: Txid,
        proof_block: BlockHash,
        deposit: Txid,
        confirmations: u32,
    ) -> Result<Self, BitVMXError> {
        let created_at = NewsRetryQueue::now_ms()?;
        Ok(Self {
            program: ctx.id,
            my_idx: ctx.my_idx,
            proof_block,
            deposit,
            confirmations,
            expected: AdvanceFundsRegistered {
                committee_id: request.committee_id,
                slot_index: request.slot_index,
                txid,
                pegout_id: request.pegout_id,
                operator_pubkey: request.my_take_pubkey,
            },
            released: false,
            created_at,
            alert_at: created_at.saturating_add(ALERT_INTERVAL_MS),
            retry_at: 0,
            chain_check_at: 0,
            waiting_registration: true,
        })
    }

    pub(crate) fn slot(&self) -> Slot {
        (
            get_dispute_core_pid(self.expected.committee_id, &self.expected.operator_pubkey),
            self.expected.slot_index,
        )
    }

    pub(crate) fn load(store: &Storage, slot: Slot) -> Result<Option<Self>, BitVMXError> {
        Ok(store.get(key(slot)?, None)?)
    }

    pub(super) fn save(&self, store: &Storage) -> Result<(), BitVMXError> {
        Ok(store.set(key(self.slot())?, self, None)?)
    }

    pub(crate) fn enqueue(&self, store: &Storage) -> Result<(), BitVMXError> {
        let mut slots = pending(store)?;
        slots.push(self.slot());
        store.set(index()?, slots, None)?;
        self.save(store)
    }

    fn matches(&self, data: &AdvanceFundsRegistered) -> bool {
        let expected = &self.expected;
        expected.committee_id == data.committee_id
            && expected.slot_index == data.slot_index
            && expected.pegout_id == data.pegout_id
            && expected.operator_pubkey == data.operator_pubkey
            && expected.txid == data.txid
    }

    pub(crate) fn log_pending(store: &Storage) -> Result<(), BitVMXError> {
        let now = NewsRetryQueue::now_ms()?;
        for slot in pending(store)? {
            if let Some(hold) = Self::load(store, slot)? {
                info!(program = %hold.program, slot = slot.1, txid = %hold.expected.txid,
                    proof_block = %hold.proof_block, age_ms = now.saturating_sub(hold.created_at),
                    "Resuming pending reimbursement");
            }
        }
        Ok(())
    }

    pub(crate) fn backoff(&mut self, store: &Storage, now: u64) -> Result<(), BitVMXError> {
        self.retry_at = now.saturating_add(10_000);
        self.save(store)
    }

    fn wait(&mut self, store: &Storage, now: u64, reason: &str) -> Result<bool, BitVMXError> {
        if now >= self.alert_at {
            warn!(program = %self.program, slot = self.expected.slot_index, txid = %self.expected.txid, age_ms = now.saturating_sub(self.created_at), reason, "Reimbursement pending");
            self.alert_at = now.saturating_add(ALERT_INTERVAL_MS);
        }
        self.chain_check_at = now.saturating_add(10_000);
        self.save(store)?;
        Ok(false)
    }

    pub(crate) fn poll<BC: BitcoinCoordinatorApi>(
        &mut self,
        store: &Rc<Storage>,
        context: &ProgramContext<BC>,
        now: u64,
        new_block: bool,
    ) -> Result<bool, BitVMXError> {
        if self.released || now < self.retry_at {
            return Ok(false);
        }
        let (id, slot) = self.slot();
        let registration = context.globals.get_var(
            &self.expected.committee_id,
            &AdvanceFundsRegistered::name(slot),
        )?;
        let present = registration.is_some();
        let registration = registration
            .and_then(|v| v.string().ok())
            .and_then(|s| serde_json::from_str(&s).ok());
        let registered = registration.as_ref().is_some_and(|v| self.matches(v));
        if !new_block && !(registered && self.waiting_registration) && now < self.chain_check_at {
            return Ok(false);
        }
        self.waiting_registration = !registered;
        let coordinator = &context.bitcoin_coordinator;
        // A confirmation subscription can be consumed before a reorg. Refresh the
        // proof independently of registration so a replacement block can be proved.
        let payment = coordinator.get_transaction(self.expected.txid)?;
        let confirmed = payment.is_finalized(self.confirmations);
        if let TransactionStatus::Confirmed {
            block_hash,
            block_height,
            ..
        } = payment
        {
            if confirmed && block_hash != self.proof_block {
                let Some(block) = coordinator.get_block(block_height, &block_hash)? else {
                    return self.wait(store, now, "waiting for advance proof block");
                };
                super::advance_funds::AdvanceFundsProtocol::send_spv(
                    context,
                    self.program,
                    self.expected.txid,
                    self.expected.committee_id,
                    slot,
                    self.expected.pegout_id.clone(),
                    block,
                )?;
                self.proof_block = block_hash;
            }
        }
        if !registered {
            let reason = if present {
                "invalid or mismatched registration"
            } else {
                "registration missing"
            };
            return self.wait(store, now, reason);
        }
        let message = context
            .globals
            .get_var(&id, &indexed_name(PEGOUT_ID, slot))?
            .and_then(|v| v.input().ok());
        if message.as_ref() != Some(&self.expected.pegout_id) {
            return self.wait(store, now, "dispute slot has a different pegout");
        }
        if !confirmed || coordinator.get_transaction(self.deposit)?.confirmations() == 0 {
            return self.wait(store, now, "waiting for confirmed advance and deposit");
        }
        let ProtocolType::DisputeCoreProtocol(core) =
            new_protocol_type(id, PROGRAM_TYPE_DISPUTE_CORE, self.my_idx, store.clone())?
        else {
            return Err(BitVMXError::InvalidMessageType);
        };
        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot);
        let signed = self.prepare(&context.key_manager.storage(), || {
            core.reimbursement_kickoff_tx(&name, context)
        })?;
        self.dispatch(store, coordinator, signed)
    }

    // The key store commits first. Keep the exact signed transaction in that transaction
    // so a restart between commits can finish registration without signing twice.
    fn prepare(
        &self,
        keys: &Storage,
        sign: impl FnOnce() -> Result<Signed, BitVMXError>,
    ) -> Result<Signed, BitVMXError> {
        if let Some(signed) = self.prepared(keys)? {
            return Ok(signed);
        }
        let signed = sign()?;
        if signed
            .0
            .input
            .first()
            .map(|i| (i.previous_output.txid, i.previous_output.vout as usize))
            != Some((self.deposit, self.expected.slot_index))
        {
            return Err(BitVMXError::InvalidState(
                "Unexpected kickoff parent".into(),
            ));
        }
        keys.set(key(self.slot())?, (&self.expected, &signed), None)?;
        Ok(signed)
    }

    fn prepared(&self, keys: &Storage) -> Result<Option<Signed>, BitVMXError> {
        let record: Option<(AdvanceFundsRegistered, Signed)> = keys.get(key(self.slot())?, None)?;
        match record {
            Some((data, signed)) if self.matches(&data) => Ok(Some(signed)),
            Some(_) => Err(BitVMXError::InvalidState(
                "Conflicting kickoff record".into(),
            )),
            None => Ok(None),
        }
    }

    fn dispatch(
        &mut self,
        store: &Storage,
        coordinator: &impl BitcoinCoordinatorApi,
        (tx, speedup): Signed,
    ) -> Result<bool, BitVMXError> {
        let slot = self.slot();
        let txid = tx.compute_txid();
        coordinator.dispatch(
            tx,
            speedup,
            Context::ProgramId(slot.0).to_string()?,
            None,
            Some(self.confirmations),
        )?;
        let mut slots = pending(store)?;
        slots.retain(|s| *s != slot);
        store.set(index()?, slots, None)?;
        self.released = true;
        self.save(store)?;
        info!(%txid, slot=slot.1, "Reimbursement kickoff dispatched");
        Ok(true)
    }

    pub(super) fn released(
        ctx: &ProtocolContext,
        keys: &Storage,
        slot: usize,
    ) -> Result<Signed, BitVMXError> {
        let hold = Self::load(storage(ctx)?, (ctx.id, slot))?
            .filter(|h| h.released)
            .ok_or(BitVMXError::KickoffPending)?;
        hold.prepared(keys)?
            .ok_or_else(|| BitVMXError::InvalidState("Missing released kickoff".into()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        program::variables::VariableTypes,
        test_utils::{TestProgramContextEnv, TestStorageDir},
    };
    use bitcoin::{absolute::LockTime, hashes::Hash, transaction::Version, PublicKey, TxIn};
    use key_manager::winternitz::WinternitzType;

    fn transaction(parent: Txid, slot: u32) -> Transaction {
        let mut input = TxIn::default();
        input.previous_output = bitcoin::OutPoint::new(parent, slot);
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![input],
            output: vec![],
        }
    }

    pub(crate) fn fixture() -> Hold {
        let operator_pubkey: PublicKey =
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .parse()
                .unwrap();
        Hold {
            program: Uuid::new_v4(),
            expected: AdvanceFundsRegistered {
                committee_id: Uuid::new_v4(),
                slot_index: 3,
                operator_pubkey,
                txid: Txid::from_byte_array([1; 32]),
                pegout_id: vec![7; 32],
            },
            proof_block: BlockHash::from_byte_array([2; 32]),
            deposit: Txid::from_byte_array([3; 32]),
            confirmations: 12,
            my_idx: 0,
            released: false,
            created_at: 0,
            alert_at: u64::MAX,
            retry_at: 0,
            chain_check_at: 0,
            waiting_registration: true,
        }
    }

    fn register(env: &TestProgramContextEnv, hold: &Hold, data: &AdvanceFundsRegistered) {
        env.context
            .globals
            .set_var(
                &hold.expected.committee_id,
                &AdvanceFundsRegistered::name(3),
                VariableTypes::String(serde_json::to_string(data).unwrap()),
            )
            .unwrap();
    }

    pub(crate) fn release_fixture(hold: &mut Hold, store: &Storage, keys: &Storage) -> Transaction {
        let tx = transaction(hold.deposit, hold.slot().1 as u32);
        hold.prepare(keys, || Ok((tx.clone(), None))).unwrap();
        hold.released = true;
        hold.save(store).unwrap();
        tx
    }

    #[test]
    fn kickoff_requires_exact_payment_and_registration_across_restart() {
        let env = TestProgramContextEnv::new("kickoff-hold").unwrap();
        let ctx = &env.context;
        let dir = TestStorageDir::new("kickoff-main");
        let mut hold = fixture();
        let slot = hold.slot();
        let store = dir.storage();
        hold.enqueue(&store).unwrap();
        assert!(!hold.poll(&store, ctx, 0, true).unwrap());
        drop(store);
        let store = dir.storage();
        assert_eq!(pending(&store).unwrap(), vec![slot]);
        let mut hold = Hold::load(&store, slot).unwrap().unwrap();
        let core = ProtocolContext::new(slot.0, "dispute", 0, store.clone());
        let keys = ctx.key_manager.storage();
        assert!(matches!(
            Hold::released(&core, &keys, slot.1),
            Err(BitVMXError::KickoffPending)
        ));
        ctx.globals
            .set_var(
                &slot.0,
                &indexed_name(PEGOUT_ID, slot.1),
                VariableTypes::Input(hold.expected.pegout_id.clone()),
            )
            .unwrap();
        let tx = transaction(hold.deposit, 3);
        hold.prepare(&keys, || Ok((tx.clone(), None))).unwrap();
        let btc = &ctx.bitcoin_coordinator;
        btc.set_transaction_status(
            hold.expected.txid,
            TransactionStatus::new(tx.clone(), 10, hold.proof_block, 12),
        );
        btc.set_transaction_status(
            hold.deposit,
            TransactionStatus::new(tx.clone(), 1, hold.proof_block, 21),
        );
        for i in 0..5 {
            let mut wrong = hold.expected.clone();
            match i {
                0 => wrong.committee_id = Uuid::nil(),
                1 => wrong.slot_index += 1,
                2 => {
                    wrong.operator_pubkey.inner = wrong
                        .operator_pubkey
                        .inner
                        .negate(&bitcoin::secp256k1::Secp256k1::new())
                }
                3 => wrong.pegout_id[0] ^= 1,
                _ => wrong.txid = Txid::all_zeros(),
            }
            register(&env, &hold, &wrong);
            assert!(!hold.poll(&store, ctx, 1, true).unwrap());
        }
        assert!(btc.dispatched().is_empty());
        register(&env, &hold, &hold.expected);
        assert!(hold.poll(&store, ctx, 2, true).unwrap());
        assert!(pending(&store).unwrap().is_empty());
        let mut restored = Hold::load(&store, slot).unwrap().unwrap();
        assert!(!restored.poll(&store, ctx, 3, true).unwrap());
        assert_eq!(btc.dispatched().len(), 1);
        assert_eq!(btc.dispatched()[0].confirmation_trigger, Some(12));
        assert_eq!(btc.dispatched()[0].tx, tx);
        assert_eq!(Hold::released(&core, &keys, 3).unwrap().0, tx);
    }

    #[test]
    fn kickoff_waits_for_deposit_and_payment_depth_then_retries_dispatch() {
        use bitcoin_coordinator::errors::BitcoinCoordinatorError;
        use bitvmx_transaction_monitor::errors::MonitorError;
        let env = TestProgramContextEnv::new("kickoff-deposit").unwrap();
        let ctx = &env.context;
        let dir = TestStorageDir::new("kickoff-main");
        let store = dir.storage();
        let mut hold = fixture();
        hold.enqueue(&store).unwrap();
        register(&env, &hold, &hold.expected);
        ctx.globals
            .set_var(
                &hold.slot().0,
                &indexed_name(PEGOUT_ID, 3),
                VariableTypes::Input(hold.expected.pegout_id.clone()),
            )
            .unwrap();
        let btc = &ctx.bitcoin_coordinator;
        let tx = transaction(hold.deposit, 3);
        let proof_block = hold.proof_block;
        let payment = |depth| TransactionStatus::new(tx.clone(), 10, proof_block, depth);
        btc.set_transaction_status(hold.expected.txid, payment(12));
        assert!(!hold.poll(&store, ctx, 0, true).unwrap());
        btc.set_transaction_status(hold.deposit, payment(1));
        btc.set_transaction_status(hold.expected.txid, payment(11));
        assert!(!hold.poll(&store, ctx, 1, true).unwrap());
        assert!(btc.dispatched().is_empty());
        assert!(hold.prepared(&ctx.key_manager.storage()).unwrap().is_none());
        btc.set_transaction_status(hold.expected.txid, payment(12));
        hold.prepare(&ctx.key_manager.storage(), || Ok((tx.clone(), None)))
            .unwrap();
        btc.fail_next_dispatch(BitcoinCoordinatorError::MonitorError(
            MonitorError::InvalidConfirmationTrigger(1, 2, 3),
        ));
        assert!(hold.poll(&store, ctx, 2, true).is_err());
        hold.backoff(&store, 2).unwrap();
        let mut restored = Hold::load(&store, hold.slot()).unwrap().unwrap();
        assert!(!restored.poll(&store, ctx, 3, true).unwrap());
        assert!(restored.poll(&store, ctx, 10_002, false).unwrap());
        assert_eq!(btc.dispatched().len(), 1);
    }

    #[test]
    fn kickoff_key_commit_preserves_prepared_transaction_when_main_commit_is_lost() {
        use super::super::{
            common::create_transaction_reference,
            dispute_core::PEGOUT_ID_KEY,
            scripts::verify_winternitz,
            types::{OP_INITIAL_DEPOSIT_TX, SPEEDUP_KEY},
        };
        use key_manager::key_type::BitcoinKeyType;
        use protocol_builder::{
            builder::Protocol,
            scripts::SignMode,
            types::{
                connection::InputSpec,
                input::{SighashType, SpendMode},
                output::AmountType,
                OutputType,
            },
        };
        let env = TestProgramContextEnv::new("kickoff-split").unwrap();
        let ctx = &env.context;
        let manager = &ctx.key_manager;
        let keys = manager.storage();
        let dir = TestStorageDir::new("kickoff-main");
        let store = dir.storage();
        let mut hold = fixture();
        let slot = hold.slot();
        hold.enqueue(&store).unwrap();
        let public = manager
            .next_winternitz(32, WinternitzType::HASH160)
            .unwrap();
        let index = public.derivation_index().unwrap();
        let key = manager.next_keypair(BitcoinKeyType::P2tr).unwrap();
        let core = ProtocolContext::new(
            slot.0,
            &format!("{PROGRAM_TYPE_DISPUTE_CORE}_{}", slot.0),
            0,
            store.clone(),
        );
        let mut protocol = Protocol::new(&core.protocol_name);
        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot.1);
        let leaf = verify_winternitz(
            &key,
            SignMode::Single,
            &indexed_name(PEGOUT_ID_KEY, slot.1),
            &public,
        )
        .unwrap();
        let output = OutputType::taproot(
            AmountType::Value(bitcoin::Amount::from_sat(100_000)),
            &key,
            &[leaf],
        )
        .unwrap();
        create_transaction_reference(
            &mut protocol,
            OP_INITIAL_DEPOSIT_TX,
            &mut vec![(hold.deposit, slot.1 as u32, None, Some(output))],
        )
        .unwrap();
        protocol.add_transaction(&name).unwrap();
        protocol
            .add_connection(
                "start_dispute_core",
                OP_INITIAL_DEPOSIT_TX,
                slot.1.into(),
                &name,
                InputSpec::Auto(SighashType::taproot_all(), SpendMode::ScriptsOnly),
                None,
                Some(hold.deposit),
            )
            .unwrap();
        protocol
            .add_transaction_output(
                &name,
                &OutputType::segwit_key(AmountType::Value(bitcoin::Amount::from_sat(90_000)), &key)
                    .unwrap(),
            )
            .unwrap();
        protocol
            .build_and_sign(manager, &core.protocol_name)
            .unwrap();
        protocol.save(store.clone()).unwrap();
        ctx.globals
            .set_var(&slot.0, SPEEDUP_KEY, VariableTypes::PubKey(key))
            .unwrap();
        ctx.globals
            .set_var(
                &slot.0,
                &indexed_name(PEGOUT_ID, slot.1),
                VariableTypes::Input(hold.expected.pegout_id.clone()),
            )
            .unwrap();
        register(&env, &hold, &hold.expected);
        let btc = &ctx.bitcoin_coordinator;
        for txid in [hold.deposit, hold.expected.txid] {
            btc.set_transaction_status(
                txid,
                TransactionStatus::new(transaction(hold.deposit, 3), 1, hold.proof_block, 12),
            );
        }
        store.begin_global_transaction().unwrap();
        keys.begin_global_transaction().unwrap();
        assert!(hold.poll(&store, ctx, 0, true).unwrap());
        keys.commit_global_transaction().unwrap();
        store.rollback_global_transaction().unwrap();
        let mut recovered = Hold::load(&store, slot).unwrap().unwrap();
        assert!(!recovered.released);
        assert_eq!(pending(&store).unwrap(), vec![slot]);
        assert!(recovered.poll(&store, ctx, 1, false).unwrap());
        let dispatched = btc.dispatched();
        assert!(!dispatched[0].tx.input[0].witness.is_empty());
        assert_eq!(dispatched[0].tx, dispatched[1].tx);
        assert_eq!(
            dispatched[0].tx.input[0].previous_output,
            bitcoin::OutPoint::new(hold.deposit, 3)
        );
        recovered.expected.pegout_id[0] ^= 1;
        assert!(recovered
            .prepare(&keys, || panic!("conflicting attempt"))
            .is_err());
        assert!(manager
            .sign_winternitz_message_by_index(
                &recovered.expected.pegout_id,
                WinternitzType::HASH160,
                index
            )
            .is_err());
    }

    #[test]
    fn pending_payment_refreshes_the_proof_without_another_notification() {
        let env = TestProgramContextEnv::new("kickoff-reconfirmed").unwrap();
        let ctx = &env.context;
        let dir = TestStorageDir::new("kickoff-main");
        let store = dir.storage();
        let mut hold = fixture();
        let payment = transaction(hold.deposit, 3);
        hold.expected.txid = payment.compute_txid();
        hold.enqueue(&store).unwrap();
        let btc = &ctx.bitcoin_coordinator;
        let hash = BlockHash::from_byte_array([42; 32]);
        btc.set_transaction_status(
            hold.expected.txid,
            TransactionStatus::new(payment.clone(), 10, hash, 12),
        );
        assert!(!hold.poll(&store, ctx, 0, true).unwrap());
        assert_ne!(hold.proof_block, hash);
        btc.block.replace(Some(bitcoin_coordinator::FullBlock {
            height: 10,
            hash,
            prev_hash: BlockHash::all_zeros(),
            txs: vec![transaction(hold.deposit, 1), payment],
            estimated_fee_rate: 1,
        }));
        assert!(!hold.poll(&store, ctx, 1, true).unwrap());
        assert_eq!(
            Hold::load(&store, hold.slot())
                .unwrap()
                .unwrap()
                .proof_block,
            hash
        );
        assert!(!hold.poll(&store, ctx, 2, true).unwrap());
        assert!(btc.dispatched().is_empty());
        ctx.broker_channel.tick().unwrap();
        let channel = ctx
            .broker_channel
            .create_local_channel(ctx.components_config.l2.clone())
            .unwrap();
        let messages = channel.get_all().unwrap();
        assert_eq!(messages.len(), 1);
        assert!(messages[0].msg.contains(&hash.to_string()));
    }
    fn build_deposit(env: &TestProgramContextEnv, store: &Rc<Storage>, hold: &Hold) {
        use super::super::{
            common::create_transaction_reference,
            types::{Committee, MemberData, OP_INITIAL_DEPOSIT_TX, SPEEDUP_KEY},
        };
        use crate::program::participant::ParticipantRole;
        use key_manager::key_type::BitcoinKeyType;
        use protocol_builder::{
            builder::Protocol,
            scripts::SignMode,
            types::{
                connection::InputSpec,
                input::{SighashType, SpendMode},
                output::AmountType,
                OutputType,
            },
        };
        let ctx = &env.context;
        let id = hold.slot().0;
        let name = format!("{PROGRAM_TYPE_DISPUTE_CORE}_{id}");
        let mut protocol = Protocol::new(&name);
        let manager = &ctx.key_manager;
        let key = manager.next_keypair(BitcoinKeyType::P2tr).unwrap();
        let committee = Committee {
            members: vec![MemberData {
                role: ParticipantRole::Prover,
                take_key: hold.expected.operator_pubkey,
                dispute_key: key,
            }],
            take_aggregated_key: key,
            dispute_aggregated_key: key,
            packet_size: 4,
            stream_denomination: 100_000,
            settings: Default::default(),
        };
        ctx.globals
            .set_var(
                &hold.expected.committee_id,
                &Committee::name(),
                VariableTypes::String(serde_json::to_string(&committee).unwrap()),
            )
            .unwrap();
        ctx.globals
            .set_var(&id, SPEEDUP_KEY, VariableTypes::PubKey(key))
            .unwrap();
        let output = OutputType::taproot(
            AmountType::Value(bitcoin::Amount::from_sat(100_000)),
            &key,
            &[],
        )
        .unwrap();
        create_transaction_reference(
            &mut protocol,
            "funding",
            &mut vec![(hold.deposit, 0, None, Some(output))],
        )
        .unwrap();
        protocol.add_transaction(OP_INITIAL_DEPOSIT_TX).unwrap();
        protocol
            .add_connection(
                "deposit",
                "funding",
                0usize.into(),
                OP_INITIAL_DEPOSIT_TX,
                InputSpec::Auto(
                    SighashType::taproot_all(),
                    SpendMode::All {
                        key_path_sign: SignMode::Single,
                    },
                ),
                None,
                Some(hold.deposit),
            )
            .unwrap();
        for _ in 0..5 {
            protocol
                .add_transaction_output(
                    OP_INITIAL_DEPOSIT_TX,
                    &OutputType::segwit_key(
                        AmountType::Value(bitcoin::Amount::from_sat(15_000)),
                        &key,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        protocol.build_and_sign(manager, &name).unwrap();
        protocol.save(store.clone()).unwrap();
    }

    #[test]
    fn kickoff_advance_news_is_bound_to_one_payment_and_refreshes_only_its_proof() {
        use super::super::advance_funds::AdvanceFundsProtocol;
        use crate::types::{NoOpReason, ResultDisposition};
        use protocol_builder::scripts::op_return_script;

        use crate::{program::program::Program, types::PROGRAM_TYPE_ADVANCE_FUNDS};
        use protocol_builder::builder::Protocol;
        let mut env = TestProgramContextEnv::new("kickoff-news").unwrap();
        let dir = TestStorageDir::new("kickoff-main");
        let store = dir.storage();
        let mut hold = fixture();
        let peers = vec![crate::program::participant::CommsAddress::new(
            env.context.comms.get_address(),
            env.context.comms.get_pubk_hash(),
        )];
        Program::new(
            hold.program,
            PROGRAM_TYPE_ADVANCE_FUNDS,
            peers,
            0,
            None,
            &mut env.context,
            store.clone(),
        )
        .unwrap();
        let program = Program::load(store.clone(), &hold.program)
            .unwrap()
            .unwrap();
        let ctx = &env.context;
        let name = format!("{PROGRAM_TYPE_ADVANCE_FUNDS}_{}", hold.program);
        let handler =
            AdvanceFundsProtocol::new(ProtocolContext::new(hold.program, &name, 0, store.clone()));
        let request = AdvanceFundsRequest {
            committee_id: hold.expected.committee_id,
            slot_index: 3,
            pegout_id: hold.expected.pegout_id.clone(),
            my_take_pubkey: hold.expected.operator_pubkey,
            user_pubkey: hold.expected.operator_pubkey,
            fee: 1,
        };
        ctx.globals
            .set_var(
                &hold.program,
                &AdvanceFundsRequest::name(),
                VariableTypes::String(serde_json::to_string(&request).unwrap()),
            )
            .unwrap();
        let btc = &ctx.bitcoin_coordinator;
        let mut payment = transaction(hold.deposit, 3);
        let bad = payment.compute_txid();
        btc.set_transaction_status(
            bad,
            TransactionStatus::new(payment.clone(), 10, hold.proof_block, 120),
        );
        assert!(matches!(
            handler.confirm_advance(ctx, bad),
            Err(BitVMXError::InvalidState(_))
        ));
        payment.output.push(bitcoin::TxOut::NULL);
        payment.output.push(bitcoin::TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: op_return_script(request.pegout_id.clone())
                .unwrap()
                .get_script()
                .clone(),
        });
        payment.output.push(bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(5_000),
            script_pubkey: bitcoin::ScriptBuf::new(),
        });
        let txid = payment.compute_txid();
        hold.expected.txid = txid;
        let confirm = |hash| {
            btc.set_transaction_status(txid, TransactionStatus::new(payment.clone(), 10, hash, 120))
        };
        confirm(hold.proof_block);
        assert!(matches!(
            handler.confirm_advance(ctx, txid).unwrap(),
            ResultDisposition::Retry(_)
        ));
        assert!(pending(&store).unwrap().is_empty());
        let mut graph = Protocol::new(&name);
        graph
            .add_external_transaction_with_txid(super::super::types::ADVANCE_FUNDS_TX, txid)
            .unwrap();
        graph.save(store.clone()).unwrap();
        let notify = || {
            program
                .notify_news(
                    txid,
                    None,
                    btc.get_transaction(txid).unwrap(),
                    String::new(),
                    ctx,
                )
                .unwrap()
        };
        build_deposit(&env, &store, &hold);
        btc.block.replace(Some(bitcoin_coordinator::FullBlock {
            height: 10,
            hash: hold.proof_block,
            prev_hash: BlockHash::all_zeros(),
            txs: vec![transaction(hold.deposit, 1), payment.clone()],
            estimated_fee_rate: 1,
        }));
        assert_eq!(notify(), ResultDisposition::Success);
        let slot = hold.slot();
        assert_eq!(pending(&store).unwrap(), vec![slot]);
        hold = Hold::load(&store, slot).unwrap().unwrap();
        assert_eq!(btc.dispatched().len(), 1);
        assert_eq!(btc.dispatched()[0].tx.compute_txid(), hold.deposit);
        let change = ctx
            .globals
            .get_var(
                &hold.expected.committee_id,
                super::super::types::ADVANCE_FUNDS_INPUT,
            )
            .unwrap()
            .unwrap()
            .utxo()
            .unwrap();
        assert_eq!((change.0, change.1, change.2), (txid, 2, Some(5000)));
        assert!(handler
            .save_pegout_id(ctx, slot.0, vec![9; 32], slot.1)
            .is_err());
        for released in [false, true] {
            hold.released = released;
            hold.save(&store).unwrap();
            assert!(matches!(
                notify(),
                ResultDisposition::NoOp(NoOpReason::Duplicate)
            ));
            let hash = BlockHash::from_byte_array([if released { 50 } else { 49 }; 32]);
            confirm(hash);
            btc.block.replace(Some(bitcoin_coordinator::FullBlock {
                height: 10,
                hash,
                prev_hash: BlockHash::all_zeros(),
                txs: vec![transaction(hold.deposit, 1), payment.clone()],
                estimated_fee_rate: 1,
            }));
            assert!(matches!(notify(), ResultDisposition::Success));
            hold = Hold::load(&store, slot).unwrap().unwrap();
            assert_eq!(hold.proof_block, hash);
            assert_eq!(hold.released, released);
        }
        assert_eq!(btc.dispatched().len(), 1);
        ctx.broker_channel.tick().unwrap();
        let channel = ctx
            .broker_channel
            .create_local_channel(ctx.components_config.l2.clone())
            .unwrap();
        let replies = channel.get_all().unwrap();
        assert_eq!(replies.len(), 6);
        for pair in replies.chunks_exact(2) {
            use crate::types::OutgoingBitVMXApiMessages as Message;
            assert!(matches!(
                Message::from_string(&pair[0].msg).unwrap(),
                Message::Variable(_, _, _)
            ));
            assert!(matches!(
                Message::from_string(&pair[1].msg).unwrap(),
                Message::Transaction(_, _, _)
            ));
        }
    }
}
