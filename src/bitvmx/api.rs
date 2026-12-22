use super::{BitVMX, Context, StoreKey, OUTPUT_PATTERN_CONTEXT};
use crate::comms_allow_list;
use crate::error_handling::is_fatal;
use crate::errors::BitVMXError;
use crate::expected_job::{ExpectedJobRegistration, ExpectedJobStatus, JOB_TIMEOUT_REASON};
use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::program::participant::CommsAddress;
use crate::program::program::Program;
use crate::program::protocols::protocol_handler::ProtocolHandler;
use crate::program::variables::VariableTypes;
use crate::spv_proof::get_spv_proof;
use crate::types::{
    IncomingBitVMXApiMessages, JobDispatcherType, OutgoingBitVMXApiMessages, ProgramStatus,
    ZKPExecution, FINAL_AGGREGATED_KEY, PROGRAM_TYPE_AGGREGATED_KEY, RSK_PEGIN_TAG,
};
use bitcoin::secp256k1::Message;
use bitcoin::{OutPoint, PublicKey, Transaction, Txid};
use bitcoin_coordinator::{errors::BitcoinCoordinatorError, MonitorTarget};
use bitvmx_broker::identification::allow_list::AllowList;
use bitvmx_broker::identification::identifier::Identifier;
use bitvmx_job_dispatcher_types::prover_messages::ProverJobType;
use bitvmx_transaction_monitor::errors::MonitorError;
use bitvmx_wallet::wallet::Destination;
use key_manager::{errors::KeyManagerError, key_type::BitcoinKeyType};
use protocol_builder::{
    errors::{GraphError, ProtocolBuilderError},
    graph::graph::GraphOptions,
};
use std::time::Duration;
use storage_backend::error::StorageError;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

impl<BC: BitcoinCoordinatorApi> BitVMX<BC> {
    fn add_new_program(&self, program_id: &Uuid) -> Result<(), BitVMXError> {
        let mut programs = self.get_programs()?;

        if programs.iter().any(|p| p.program_id == *program_id) {
            return Err(BitVMXError::ProgramAlreadyExists(*program_id));
        }

        programs.push(ProgramStatus::new(*program_id));

        self.store
            .set(StoreKey::Programs.get_key()?, programs, None)?;

        Ok(())
    }

    fn setup(
        &mut self,
        id: Uuid,
        program_type: String,
        peer_address: Vec<CommsAddress>,
        leader: u16,
        setup_timeout_secs: Option<u64>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        if self.program_exists(&id)? {
            return Ok(Some(Self::api_error(
                id,
                "Program already exists".to_string(),
            )));
        }

        info!("Setting up program: {:?} type {}", id, program_type);

        if let Err(error) = Program::setup(
            id,
            &program_type,
            peer_address,
            leader as usize,
            setup_timeout_secs.map(std::time::Duration::from_secs),
            &mut self.program_context,
            self.store.clone(),
        ) {
            if is_fatal(&error) {
                return Err(error);
            }

            return Ok(Some(Self::api_error(
                id,
                format!("Failed to set up program: {error}"),
            )));
        }

        self.add_new_program(&id)?;
        info!(
            "Program Setup Finished {}",
            self.program_context.comms.get_pubk_hash(),
        );

        Ok(None)
    }

    fn program_exists(&self, program_id: &Uuid) -> Result<bool, BitVMXError> {
        let programs = self.get_programs()?;
        Ok(programs.iter().any(|p| p.program_id == *program_id))
    }

    /// Persist an allow-list change, reply, and only then apply it in memory.
    fn mutate_allow_list<F>(&self, id: Uuid, from: Identifier, change: F) -> Result<(), BitVMXError>
    where
        F: Fn(&mut AllowList),
    {
        let allow_list = self.program_context.comms.get_allow_list();
        comms_allow_list::mutate(&self.store, &allow_list, change, |persisted| {
            self.reply(
                from,
                OutgoingBitVMXApiMessages::AllowListUpdated(id, persisted),
            )
        })?;
        Ok(())
    }

    fn ping(uuid: Uuid) -> OutgoingBitVMXApiMessages {
        OutgoingBitVMXApiMessages::Pong(uuid)
    }

    fn get_funding_address(&mut self, id: Uuid) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        debug!("Getting funding address uuid: {:?}", id);
        let Some(wallet) = self.wallet.as_mut() else {
            return Ok(OutgoingBitVMXApiMessages::ApiError(
                id,
                "Wallet not available".to_string(),
            ));
        };

        match wallet.receive_address() {
            Ok(address) => Ok(OutgoingBitVMXApiMessages::FundingAddress(
                id,
                address.into_unchecked(),
            )),
            Err(error) => {
                error!("Error getting funding address uuid: {:?}: {:?}", id, error);
                Ok(OutgoingBitVMXApiMessages::WalletError(
                    id,
                    error.to_string(),
                ))
            }
        }
    }

    fn get_funding_balance(&self, id: Uuid) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        debug!("Getting funding balance uuid: {:?}", id);
        let Some(wallet) = self.wallet.as_ref() else {
            return Ok(OutgoingBitVMXApiMessages::ApiError(
                id,
                "Wallet not available".to_string(),
            ));
        };

        if !wallet.is_ready {
            warn!("Wallet is not ready, to get funding balance uuid: {:?}", id);
            return Ok(OutgoingBitVMXApiMessages::WalletNotReady(id));
        }

        let balance = wallet.balance();
        Ok(OutgoingBitVMXApiMessages::FundingBalance(
            id,
            balance.trusted_spendable().to_sat(),
        ))
    }

    fn send_funds(
        &mut self,
        from: Identifier,
        id: Uuid,
        destination: Destination,
        fee_rate: Option<u64>,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        info!("Sending funds to {:?}", destination);
        let transaction = {
            let Some(wallet) = self.wallet.as_mut() else {
                return Ok(OutgoingBitVMXApiMessages::ApiError(
                    id,
                    "Wallet not available".to_string(),
                ));
            };

            if !wallet.is_ready {
                warn!("Wallet is not ready, to send funds uuid: {:?}", id);
                return Ok(OutgoingBitVMXApiMessages::WalletNotReady(id));
            }

            match wallet.create_tx(destination.clone(), fee_rate) {
                Ok(transaction) => transaction,
                Err(error) => {
                    error!(
                        "Failed sending funds to {:?}. Error: {:?}",
                        destination, error
                    );
                    return Ok(OutgoingBitVMXApiMessages::WalletError(
                        id,
                        error.to_string(),
                    ));
                }
            }
        };

        let txid = transaction.compute_txid();
        // TODO: Is this confirmation threshold of 1 appropriate here? What about stuck_in_mempool_blocks?
        self.dispatch_transaction(from, id, transaction.clone(), None, None)?;
        self.wallet
            .as_mut()
            .expect("wallet availability checked above")
            .update_with_tx(&transaction)?;

        Ok(OutgoingBitVMXApiMessages::FundsSent(id, txid))
    }

    fn get_var(&mut self, id: Uuid, key: &str) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        info!("Getting variable {}", key);
        let value = self.program_context.globals.get_var(&id, key)?;

        Ok(match value {
            Some(var) => OutgoingBitVMXApiMessages::Variable(id, key.to_string(), var),
            None => OutgoingBitVMXApiMessages::NotFound(id, key.to_string()),
        })
    }

    fn get_witness(
        &mut self,
        id: Uuid,
        key: &str,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        info!("Getting witness {}", key);
        let value = self.program_context.witness.get_witness(&id, key)?;

        Ok(match value {
            Some(witness) => OutgoingBitVMXApiMessages::Witness(id, key.to_string(), witness),
            None => OutgoingBitVMXApiMessages::NotFound(id, key.to_string()),
        })
    }

    fn setup_key(
        &mut self,
        id: Uuid,
        participants: Vec<CommsAddress>,
        participants_keys: Option<Vec<PublicKey>>,
        leader_idx: u16,
        setup_timeout_secs: Option<u64>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        info!("Setting up key for program: {:?}", id);

        // Check if program already exists BEFORE storing any data
        if self.program_exists(&id)? {
            return Ok(Some(OutgoingBitVMXApiMessages::ApiError(
                id,
                "Program already exists".to_string(),
            )));
        }

        // Check if participants vector is empty or leader_idx is out of bounds
        if participants.is_empty() {
            return Ok(Some(OutgoingBitVMXApiMessages::ApiError(
                id,
                "Participants list cannot be empty".to_string(),
            )));
        }

        if leader_idx as usize >= participants.len() {
            return Ok(Some(OutgoingBitVMXApiMessages::ApiError(
                id,
                "Leader index is out of bounds".to_string(),
            )));
        }

        let optional_keys = serde_json::to_string(&participants_keys)?;

        self.program_context.globals.set_var(
            &id,
            "optional_keys",
            VariableTypes::String(optional_keys),
        )?;

        let response = self.setup(
            id,
            PROGRAM_TYPE_AGGREGATED_KEY.to_string(),
            participants,
            leader_idx,
            setup_timeout_secs,
        )?;

        // A rejected setup leaves no program behind, so its keys must not linger either.
        if response.is_some() {
            self.program_context
                .globals
                .unset_var(&id, "optional_keys")?;
        }

        Ok(response)
    }

    fn api_error(id: Uuid, message: String) -> OutgoingBitVMXApiMessages {
        error!("{message}");
        OutgoingBitVMXApiMessages::ApiError(id, message)
    }

    /// A variable or witness key the storage layer rejects is an error in the request. Returning
    /// `Err` would roll the inbox back and retry the same request on every tick.
    fn answer_invalid_key(
        id: Uuid,
        error: BitVMXError,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        match error {
            BitVMXError::StorageError(StorageError::InvalidKey(reason)) => {
                Ok(Some(Self::api_error(id, reason)))
            }
            other => Err(other),
        }
    }

    fn key_manager_response<T, F>(
        id: Uuid,
        result: Result<T, KeyManagerError>,
        error_context: &str,
        success: F,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError>
    where
        F: FnOnce(T) -> OutgoingBitVMXApiMessages,
    {
        match result {
            Ok(value) => Ok(success(value)),
            Err(error) if error.is_storage_error() => Err(error.into()),
            Err(error) => Ok(Self::api_error(id, format!("{error_context}: {error}"))),
        }
    }

    fn get_key_pair(&mut self, id: Uuid) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let Some(aggregated) = self
            .program_context
            .globals
            .get_var(&id, FINAL_AGGREGATED_KEY)?
        else {
            return Ok(Self::api_error(
                id,
                format!("Aggregated key not found for id: {id}"),
            ));
        };

        let aggregated = match aggregated.pubkey() {
            Ok(public_key) => public_key,
            Err(error) => {
                return Ok(Self::api_error(
                    id,
                    format!("Failed to get public key from aggregated key: {error}"),
                ));
            }
        };

        let result = self
            .program_context
            .key_manager
            .get_key_pair_for_too_insecure(&aggregated);
        Self::key_manager_response(
            id,
            result,
            "Failed to get key pair for aggregated key",
            |pair| OutgoingBitVMXApiMessages::KeyPair(id, pair.0, pair.1),
        )
    }

    fn get_pub_key(
        &mut self,
        id: Uuid,
        new: bool,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let response = if new {
            let result = self
                .program_context
                .key_manager
                .next_keypair(BitcoinKeyType::P2tr);
            Self::key_manager_response(id, result, "Failed to generate public key", |public| {
                OutgoingBitVMXApiMessages::PubKey(id, public)
            })?
        } else {
            let Some(aggregated) = self
                .program_context
                .globals
                .get_var(&id, FINAL_AGGREGATED_KEY)?
            else {
                return Ok(Self::api_error(
                    id,
                    format!("Aggregated key not found for id: {id}"),
                ));
            };

            let aggregated = match aggregated.pubkey() {
                Ok(public_key) => public_key,
                Err(error) => {
                    return Ok(Self::api_error(
                        id,
                        format!("Failed to get public key from aggregated key: {error}"),
                    ));
                }
            };

            let result = self
                .program_context
                .key_manager
                .get_my_public_key(&aggregated);
            Self::key_manager_response(
                id,
                result,
                "Failed to get participant public key",
                |public| OutgoingBitVMXApiMessages::PubKey(id, public),
            )?
        };

        Ok(response)
    }

    fn get_even_pub_key(&mut self, id: Uuid) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let result = self
            .program_context
            .key_manager
            .next_keypair_adjusted(BitcoinKeyType::P2tr);
        Self::key_manager_response(
            id,
            result,
            "Failed to generate adjusted public key",
            |public| OutgoingBitVMXApiMessages::PubKey(id, public),
        )
    }

    fn sign_message(
        &mut self,
        id: Uuid,
        payload: Vec<u8>,
        public_key: PublicKey,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let message = match Message::from_digest_slice(&payload) {
            Ok(message) => message,
            Err(error) => {
                return Ok(Self::api_error(
                    id,
                    format!(
                        "Failed to sign message: invalid payload; expected a 32-byte digest: {error}"
                    ),
                ));
            }
        };

        let result = self
            .program_context
            .key_manager
            .sign_ecdsa_recoverable_message(&message, &public_key);
        Self::key_manager_response(
            id,
            result,
            &format!("Failed to sign message with public key {public_key}"),
            |signature| {
                let (recovery_id, compact) = signature.serialize_compact();
                let mut signature_r = [0; 32];
                let mut signature_s = [0; 32];
                signature_r.copy_from_slice(&compact[..32]);
                signature_s.copy_from_slice(&compact[32..]);

                OutgoingBitVMXApiMessages::SignedMessage(
                    id,
                    signature_r,
                    signature_s,
                    recovery_id.to_i32() as u8,
                )
            },
        )
    }

    fn encrypt_message(
        &mut self,
        id: Uuid,
        message: Vec<u8>,
        public_key: String,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let result = self
            .program_context
            .key_manager
            .encrypt_rsa_message(&message, &public_key);
        Self::key_manager_response(id, result, "Failed to encrypt message", |encrypted| {
            OutgoingBitVMXApiMessages::Encrypted(id, encrypted)
        })
    }

    fn decrypt_message(
        &mut self,
        id: Uuid,
        message: Vec<u8>,
        public_key: String,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let result = self
            .program_context
            .key_manager
            .decrypt_rsa_message(&message, &public_key);
        Self::key_manager_response(id, result, "Failed to decrypt message", |decrypted| {
            OutgoingBitVMXApiMessages::Decrypted(id, decrypted)
        })
    }

    fn get_aggregated_pubkey(
        &mut self,
        id: Uuid,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        info!("Getting aggregated pubkey for program: {:?}", id);

        // Read from globals (protocol-based approach via AggregatedKeyProtocol)
        Ok(
            if let Some(key_var) = self
                .program_context
                .globals
                .get_var(&id, FINAL_AGGREGATED_KEY)?
            {
                match key_var.pubkey() {
                    Ok(aggregated_pubkey) => {
                        info!("Found aggregated pubkey in globals for program: {:?}", id);
                        OutgoingBitVMXApiMessages::AggregatedPubkey(id, aggregated_pubkey)
                    }
                    Err(error) => Self::api_error(
                        id,
                        format!(
                            "Failed to resolve aggregated public key for program {id}: {error}"
                        ),
                    ),
                }
            } else {
                OutgoingBitVMXApiMessages::AggregatedPubkeyNotReady(id)
            },
        )
    }

    pub(super) fn fail_zkp_timeout(&mut self, id: Uuid, job_id: &str) -> Result<(), BitVMXError> {
        let reason = JOB_TIMEOUT_REASON.to_string();
        let execution: Option<ZKPExecution> = self
            .store
            .get(StoreKey::ZKPExecution(id).get_key()?, None)?;
        if let Some(execution) = execution {
            self.fail_zkp_result(id, job_id, execution.requester().clone(), reason)?;
        } else {
            self.program_context.expected_jobs.fail(job_id, reason)?;
        }
        Ok(())
    }

    fn generate_zkp(
        &mut self,
        from: Identifier,
        id: Uuid,
        input: Vec<u8>,
        elf_file_path: String,
        execution_timeout_secs: Option<u64>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        info!("Generating ZKP for input: {:?}", input);

        let registration = self.program_context.expected_jobs.send_dispatcher_job(
            &self.program_context.broker_channel,
            JobDispatcherType::ZKP,
            &self.config.components.prover,
            id.to_string(),
            ProverJobType::Prove(input, elf_file_path, format!("./zkp-jobs/{}", id)),
            execution_timeout_secs.map(Duration::from_secs),
        )?;

        match registration {
            // The result is pushed to the requester when the job settles.
            ExpectedJobRegistration::Registered => {
                self.store.set(
                    StoreKey::ZKPExecution(id).get_key()?,
                    ZKPExecution::new(from),
                    None,
                )?;
                Ok(None)
            }
            // A repeated request may come from a caller that lost the reply, so it
            // gets the current state: ProofNotReady while the job runs, otherwise
            // the result it settled with.
            ExpectedJobRegistration::AlreadyExists(_) => {
                self.get_zkp_execution_result(id).map(Some)
            }
        }
    }

    fn discard_dispatcher_job(
        &mut self,
        requester: &Identifier,
        request_id: Uuid,
        job_id: String,
        reason: String,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        use crate::expected_job::{ExpectedJobStatus, ExpectedJobTarget};

        if requester != &self.config.components.l2 {
            return Ok(Self::api_error(
                request_id,
                "Only the configured L2 operator may discard dispatcher jobs".to_string(),
            ));
        }

        let reason = reason.trim();
        if reason.is_empty() {
            return Ok(Self::api_error(
                request_id,
                "A dispatcher job discard reason is required".to_string(),
            ));
        }

        let Some(job) = self.program_context.expected_jobs.get(&job_id)? else {
            return Ok(Self::api_error(
                request_id,
                format!("Dispatcher job '{job_id}' was not found"),
            ));
        };
        if !matches!(job.target, ExpectedJobTarget::Program(_)) {
            return Ok(Self::api_error(
                request_id,
                format!("Dispatcher job '{job_id}' is not a runtime program job"),
            ));
        }

        match job.status {
            ExpectedJobStatus::Pending | ExpectedJobStatus::RetryPending(_) => {
                self.program_context
                    .expected_jobs
                    .discard(&job_id, reason.to_string())?;
                info!("Operator discarded dispatcher job '{}': {}", job_id, reason);
                Ok(OutgoingBitVMXApiMessages::JobDiscarded(request_id, job_id))
            }
            ExpectedJobStatus::Discarded(_) => {
                Ok(OutgoingBitVMXApiMessages::JobDiscarded(request_id, job_id))
            }
            status => Ok(Self::api_error(
                request_id,
                format!("Dispatcher job '{job_id}' cannot be discarded from status {status:?}"),
            )),
        }
    }

    pub(super) fn get_zkp_execution_result(
        &mut self,
        id: Uuid,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        info!("Checking if {} ZKP job is ready", id);
        let expected = self.program_context.expected_jobs.get(&id.to_string())?;
        let response = match expected.map(|job| job.status) {
            Some(ExpectedJobStatus::Completed) => {
                let execution: Option<ZKPExecution> = self
                    .store
                    .get(StoreKey::ZKPExecution(id).get_key()?, None)?;
                match execution.and_then(ZKPExecution::into_output) {
                    Some(output) => {
                        info!("Getting ZKP execution result for job: {}", id);
                        let (proof, journal) = output.into_parts();
                        OutgoingBitVMXApiMessages::ZKPResult(id, proof, journal)
                    }
                    None => Self::api_error(
                        id,
                        format!("Inconsistent ZKP data for job {id}: completed job has no output"),
                    ),
                }
            }
            Some(ExpectedJobStatus::Failed(reason) | ExpectedJobStatus::Discarded(reason)) => {
                OutgoingBitVMXApiMessages::ProofGenerationError(id, reason)
            }
            Some(ExpectedJobStatus::Pending | ExpectedJobStatus::RetryPending(_)) | None => {
                OutgoingBitVMXApiMessages::ProofNotReady(id)
            }
        };

        Ok(response)
    }

    fn subscription_response(
        id: Uuid,
        result: Result<(), BitcoinCoordinatorError>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        match result {
            Ok(()) => Ok(None),
            Err(BitcoinCoordinatorError::MonitorError(
                error @ (MonitorError::InvalidConfirmationTrigger(_, _, _)
                | MonitorError::InvalidSubscription(_)),
            )) => Ok(Some(Self::api_error(
                id,
                format!("Failed to subscribe: {error}"),
            ))),
            Err(error) => Err(error.into()),
        }
    }

    fn subscribe_to_tx(
        &mut self,
        from: Identifier,
        id: Uuid,
        txid: Txid,
        confirmation_threshold: Option<u32>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        info!(
            "Subscribing to transaction: {:?} from: {} id: {}",
            txid, from, id
        );
        let result = self.program_context.bitcoin_coordinator.monitor(
            &[MonitorTarget::Transaction(txid)],
            Context::RequestId(id, from).to_string()?,
            confirmation_threshold,
        );

        Self::subscription_response(id, result)
    }

    fn subscribe_to_spending_utxo(
        &mut self,
        from: Identifier,
        id: Uuid,
        txid: Txid,
        vout: u32,
        confirmation_threshold: Option<u32>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        info!(
            "Subscribing to spending of UTXO: {:?}:{} from: {} id: {}",
            txid, vout, from, id
        );
        let result = self.program_context.bitcoin_coordinator.monitor(
            &[MonitorTarget::SpendingUtxo(OutPoint { txid, vout })],
            Context::RequestId(id, from).to_string()?,
            confirmation_threshold,
        );

        Self::subscription_response(id, result)
    }

    fn subscribe_to_output_pattern(
        &mut self,
        id: Uuid,
        filter: bitcoin_coordinator::OutputPatternFilter,
        confirmation_threshold: Option<u32>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        let result = self.program_context.bitcoin_coordinator.monitor(
            &[MonitorTarget::OutputPattern(filter)],
            OUTPUT_PATTERN_CONTEXT.to_string(),
            confirmation_threshold,
        );
        Self::subscription_response(id, result)
    }

    fn get_transaction(
        &mut self,
        id: Uuid,
        txid: Txid,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let tx_status = self
            .program_context
            .bitcoin_coordinator
            .get_transaction(txid)?;
        Ok(OutgoingBitVMXApiMessages::Transaction(id, tx_status, None))
    }

    fn dispatch_transaction(
        &mut self,
        from: Identifier,
        id: Uuid,
        tx: Transaction,
        confirmation_threshold: Option<u32>,
        stuck_in_mempool_blocks: Option<u32>,
    ) -> Result<(), BitVMXError> {
        info!("Dispatching transaction: {:?} for instance: {:?}", tx, id);

        self.program_context
            .bitcoin_coordinator
            .dispatch_without_speedup(
                tx,
                Context::RequestId(id, from).to_string()?,
                None,
                confirmation_threshold,
                stuck_in_mempool_blocks,
            )?;

        Ok(())
    }

    fn load_program_or_not_found(
        &self,
        id: Uuid,
    ) -> Result<Result<Program, OutgoingBitVMXApiMessages>, BitVMXError> {
        match self.load_program(&id)? {
            Some(program) => Ok(Ok(program)),
            None => {
                warn!("Program {} not found", id);
                Ok(Err(OutgoingBitVMXApiMessages::NotFound(
                    id,
                    format!("Program not found: {id}"),
                )))
            }
        }
    }

    fn get_hashed_message(
        &mut self,
        id: Uuid,
        name: String,
        vout: u32,
        leaf: u32,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let mut program = match self.load_program_or_not_found(id)? {
            Ok(program) => program,
            Err(response) => return Ok(response),
        };

        match program.protocol.get_hashed_message(&name, vout, leaf) {
            Ok(hashed) => Ok(OutgoingBitVMXApiMessages::HashedMessage(
                id, name, vout, leaf, hashed,
            )),
            Err(error) if is_fatal(&error) => Err(error),
            Err(error) => Ok(Self::api_error(
                id,
                format!("Failed to get hashed message: {error}"),
            )),
        }
    }

    fn get_transaction_info_by_name(
        &self,
        id: Uuid,
        name: String,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let program = match self.load_program_or_not_found(id)? {
            Ok(program) => program,
            Err(response) => return Ok(response),
        };

        match program.get_transaction_by_name(&name, &self.program_context) {
            Ok(transaction) => Ok(OutgoingBitVMXApiMessages::TransactionInfo(
                id,
                name,
                transaction,
            )),
            Err(error @ BitVMXError::KickoffPending) => {
                debug!(%id, %name, %error, "Transaction lookup pending");
                Ok(OutgoingBitVMXApiMessages::NotFound(id, error.to_string()))
            }
            Err(error) if is_fatal(&error) => Err(error),
            Err(error) => {
                error!(
                    "Transaction not found: {} in program {:?}. Error: {}",
                    name, id, error
                );
                Ok(OutgoingBitVMXApiMessages::NotFound(
                    id,
                    format!("Transaction not found: {name}"),
                ))
            }
        }
    }

    fn dispatch_response(
        id: Uuid,
        result: Result<(), BitVMXError>,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        match result {
            Ok(()) => Ok(None),
            Err(error @ BitVMXError::KickoffPending) => {debug!(%id, %error, "Transaction dispatch pending"); Ok(Some(OutgoingBitVMXApiMessages::ApiError(id, error.to_string())))},
            Err(
                error @ BitVMXError::BitcoinCoordinatorError(
                    BitcoinCoordinatorError::MonitorError(
                        MonitorError::InvalidConfirmationTrigger(_, _, _),
                    ),
                ),
            ) => Ok(Some(Self::api_error(
                id,
                format!("Failed to dispatch transaction: {error}"),
            ))),
            Err(BitVMXError::InvalidTransactionName(name)) => Ok(Some(Self::api_error(
                id,
                format!("Failed to dispatch transaction: transaction not found: {name}"),
            ))),
            Err(BitVMXError::ProtocolBuilderError(
                ProtocolBuilderError::MissingTransaction(name, protocol),
            )) => Ok(Some(Self::api_error(
                id,
                format!(
                    "Failed to dispatch transaction: transaction {name} not found in protocol {protocol}"
                ),
            ))),
            Err(BitVMXError::ProtocolBuilderError(
                ProtocolBuilderError::GraphBuildingError(GraphError::MissingTransaction(name)),
            )) => Ok(Some(Self::api_error(
                id,
                format!("Failed to dispatch transaction: transaction not found: {name}"),
            ))),
            Err(error) => Err(error),
        }
    }

    fn dispatch_transaction_name(
        &mut self,
        id: Uuid,
        name: &str,
    ) -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
        let mut program = match self.load_program_or_not_found(id)? {
            Ok(program) => program,
            Err(response) => return Ok(Some(response)),
        };

        let result = program.dispatch_transaction_name(name, &mut self.program_context);
        Self::dispatch_response(id, result)
    }

    fn get_protocol_visualization(
        &self,
        id: Uuid,
    ) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let program = match self.load_program_or_not_found(id)? {
            Ok(program) => program,
            Err(response) => return Ok(response),
        };

        match program
            .protocol
            .load_protocol()
            .and_then(|protocol| protocol.visualize(GraphOptions::EdgeArrows))
        {
            Ok(visualization) => Ok(OutgoingBitVMXApiMessages::ProtocolVisualization(
                id,
                visualization,
            )),
            Err(error) => {
                let error = BitVMXError::from(error);
                if is_fatal(&error) {
                    return Err(error);
                }
                Ok(Self::api_error(
                    id,
                    format!("Error visualizing protocol: {error}"),
                ))
            }
        }
    }

    fn get_spv_proof(&mut self, txid: Txid) -> Result<OutgoingBitVMXApiMessages, BitVMXError> {
        let block = self
            .program_context
            .bitcoin_coordinator
            .get_confirming_block(txid)?;

        match block {
            Some(block) => {
                let proof = match get_spv_proof(txid, block) {
                    Ok(proof) => Some(proof),
                    Err(error) => {
                        warn!("Failed to build SPV proof for txid {}: {}", txid, error);
                        None
                    }
                };
                Ok(OutgoingBitVMXApiMessages::SPVProof(txid, proof))
            }
            None => {
                warn!("Transaction {} is not confirmed, no SPV proof yet", txid);
                Ok(OutgoingBitVMXApiMessages::SPVProof(txid, None))
            }
        }
    }

    pub(super) fn handle_api_message(
        &mut self,
        msg: String,
        from: Identifier,
    ) -> Result<(), BitVMXError> {
        let Some(decoded) =
            Self::discard_if_malformed(serde_json::from_str::<IncomingBitVMXApiMessages>(&msg))
        else {
            return Ok(());
        };
        debug!("< {:?}", decoded);

        let reply_to = from.clone();
        let result = (|| -> Result<Option<OutgoingBitVMXApiMessages>, BitVMXError> {
            match decoded {
                IncomingBitVMXApiMessages::GetHashedMessage(id, name, vout, leaf) => {
                    self.get_hashed_message(id, name, vout, leaf).map(Some)
                }
                IncomingBitVMXApiMessages::GetCommInfo(id) => {
                    Ok(Some(OutgoingBitVMXApiMessages::CommInfo(
                        id,
                        CommsAddress {
                            address: self.public_address(),
                            pubkey_hash: self.program_context.comms.get_pubk_hash(),
                            pubkey_pem: self.program_context.rsa_public_key.clone(),
                        },
                    )))
                }
                IncomingBitVMXApiMessages::Ping(id) => Ok(Some(Self::ping(id))),
                IncomingBitVMXApiMessages::SetVar(id, key, value) => {
                    debug!("Setting variable {}: {:?}", key, value);
                    self.program_context
                        .globals
                        .set_var(&id, &key, value)
                        .map(|()| None)
                        .or_else(|error| Self::answer_invalid_key(id, error))
                }
                IncomingBitVMXApiMessages::SetWitness(id, key, value) => {
                    debug!("Setting witness {}: {:?}", key, value);
                    self.program_context
                        .witness
                        .set_witness(&id, &key, value)
                        .map(|()| None)
                        .or_else(|error| Self::answer_invalid_key(id, error))
                }
                IncomingBitVMXApiMessages::SetFundingUtxo(_id, utxo) => {
                    info!("Setting funding utxo {:?}", utxo);
                    self.program_context.bitcoin_coordinator.add_funding(utxo)?;
                    Ok(None)
                }
                IncomingBitVMXApiMessages::GetFundingAddress(id) => {
                    self.get_funding_address(id).map(Some)
                }
                IncomingBitVMXApiMessages::GetFundingBalance(id) => {
                    self.get_funding_balance(id).map(Some)
                }
                IncomingBitVMXApiMessages::SendFunds(id, destination, fee_rate) => self
                    .send_funds(from.clone(), id, destination, fee_rate)
                    .map(Some),
                IncomingBitVMXApiMessages::GetVar(id, key) => self
                    .get_var(id, &key)
                    .map(Some)
                    .or_else(|error| Self::answer_invalid_key(id, error)),
                IncomingBitVMXApiMessages::GetWitness(id, key) => self
                    .get_witness(id, &key)
                    .map(Some)
                    .or_else(|error| Self::answer_invalid_key(id, error)),
                IncomingBitVMXApiMessages::GetTransaction(id, txid) => {
                    self.get_transaction(id, txid).map(Some)
                }
                IncomingBitVMXApiMessages::GetTransactionInfoByName(id, name) => {
                    self.get_transaction_info_by_name(id, name).map(Some)
                }
                IncomingBitVMXApiMessages::Setup(
                    id,
                    program_type,
                    participants,
                    leader,
                    setup_timeout_secs,
                ) => self.setup(id, program_type, participants, leader, setup_timeout_secs),
                IncomingBitVMXApiMessages::SubscribeToTransaction(
                    id,
                    txid,
                    confirmation_threshold,
                ) => self.subscribe_to_tx(from, id, txid, confirmation_threshold),
                IncomingBitVMXApiMessages::SubscribeToSpendingUTXO(
                    id,
                    txid,
                    vout,
                    confirmation_threshold,
                ) => self.subscribe_to_spending_utxo(from, id, txid, vout, confirmation_threshold),
                IncomingBitVMXApiMessages::SubscribeToOutputPattern(
                    id,
                    filter,
                    confirmation_threshold,
                ) => self.subscribe_to_output_pattern(id, filter, confirmation_threshold),
                IncomingBitVMXApiMessages::SubscribeToRskPegin(id, confirmation_threshold) => self
                    .subscribe_to_output_pattern(
                        id,
                        bitcoin_coordinator::OutputPatternFilter {
                            output_index: 1,
                            tag: RSK_PEGIN_TAG.to_vec(),
                            max_outputs: None,
                        },
                        confirmation_threshold,
                    ),
                IncomingBitVMXApiMessages::GetSPVProof(_id, txid) => {
                    self.get_spv_proof(txid).map(Some)
                }
                IncomingBitVMXApiMessages::DispatchTransactionName(id, name) => {
                    self.dispatch_transaction_name(id, &name)
                }
                IncomingBitVMXApiMessages::DispatchTransaction(
                    id,
                    tx,
                    confirmation_threshold,
                    stuck_in_mempool_blocks,
                ) => {
                    let result = self.dispatch_transaction(
                        from,
                        id,
                        tx,
                        confirmation_threshold,
                        stuck_in_mempool_blocks,
                    );
                    Self::dispatch_response(id, result)
                }
                IncomingBitVMXApiMessages::SetupKey(
                    id,
                    participants,
                    participants_keys,
                    leader_idx,
                    setup_timeout_secs,
                ) => self.setup_key(
                    id,
                    participants,
                    participants_keys,
                    leader_idx,
                    setup_timeout_secs,
                ),
                IncomingBitVMXApiMessages::GetKeyPair(id) => self.get_key_pair(id).map(Some),
                IncomingBitVMXApiMessages::GetPubKey(id, new) => {
                    self.get_pub_key(id, new).map(Some)
                }
                IncomingBitVMXApiMessages::GetEvenPubKey(id) => self.get_even_pub_key(id).map(Some),
                IncomingBitVMXApiMessages::SignMessage(id, payload, public_key) => {
                    self.sign_message(id, payload, public_key).map(Some)
                }
                IncomingBitVMXApiMessages::GetAggregatedPubkey(id) => {
                    self.get_aggregated_pubkey(id).map(Some)
                }
                IncomingBitVMXApiMessages::GenerateZKP(
                    id,
                    input,
                    elf_file_path,
                    execution_timeout_secs,
                ) => {
                    match self.generate_zkp(from, id, input, elf_file_path, execution_timeout_secs)
                    {
                        Err(error @ BitVMXError::DispatcherJobConflict(_)) => {
                            Ok(Some(Self::api_error(id, error.to_string())))
                        }
                        result => result,
                    }
                }
                IncomingBitVMXApiMessages::GetZKPExecutionResult(id) => {
                    self.get_zkp_execution_result(id).map(Some)
                }
                IncomingBitVMXApiMessages::DiscardDispatcherJob(id, job_id, reason) => self
                    .discard_dispatcher_job(&from, id, job_id, reason)
                    .map(Some),
                IncomingBitVMXApiMessages::Encrypt(id, message, public_key) => {
                    self.encrypt_message(id, message, public_key).map(Some)
                }
                IncomingBitVMXApiMessages::Decrypt(id, message, public_key) => {
                    self.decrypt_message(id, message, public_key).map(Some)
                }
                IncomingBitVMXApiMessages::Backup(id, backup_path, dek_path, password) => {
                    let response = match self.store.backup(&backup_path, &dek_path, password) {
                        Ok(_) => OutgoingBitVMXApiMessages::BackupResult(
                            id,
                            true,
                            "Backup successful".to_string(),
                        ),
                        Err(error) => {
                            OutgoingBitVMXApiMessages::BackupResult(id, false, error.to_string())
                        }
                    };
                    Ok(Some(response))
                }
                IncomingBitVMXApiMessages::GetProtocolVisualization(id) => {
                    self.get_protocol_visualization(id).map(Some)
                }
                IncomingBitVMXApiMessages::ListAllowList(id) => {
                    let allow_list = self.program_context.comms.get_allow_list();
                    let (entries, allow_all) = comms_allow_list::snapshot(&allow_list)?;
                    Ok(Some(OutgoingBitVMXApiMessages::AllowListEntries(
                        id, entries, allow_all,
                    )))
                }
                IncomingBitVMXApiMessages::AddToAllowList(id, pubk_hash, addr) => {
                    info!("Allowing comms peer {} from {:?}", pubk_hash, addr);
                    self.mutate_allow_list(id, from, |allow_list| {
                        allow_list.add_entry(pubk_hash.clone(), addr)
                    })?;
                    Ok(None)
                }
                IncomingBitVMXApiMessages::RemoveFromAllowList(id, pubk_hash) => {
                    info!("Removing comms peer {}", pubk_hash);
                    self.mutate_allow_list(id, from, |allow_list| allow_list.remove(&pubk_hash))?;
                    Ok(None)
                }
                IncomingBitVMXApiMessages::SetAllowAll(id, allow_all) => {
                    info!("Setting comms allow_all to {}", allow_all);
                    self.mutate_allow_list(id, from, |allow_list| {
                        allow_list.set_allow_all(allow_all)
                    })?;
                    Ok(None)
                }
                IncomingBitVMXApiMessages::Shutdown(_id) => {
                    info!("Shutdown message received. Initiating shutdown...");
                    self.shutdown()?;
                    Ok(None)
                }
                #[cfg(feature = "testpanic")]
                IncomingBitVMXApiMessages::Test(s) => {
                    if s == "panic" {
                        panic!("test-induced panic");
                    }
                    if s == "fatal" {
                        use storage_backend::error::StorageError as KVStorageError;
                        return Err(BitVMXError::from(KVStorageError::WriteError));
                    }
                    Ok(None)
                }
            }
        })();

        match result {
            Ok(Some(response)) => self.reply(reply_to, response),
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::variables::WitnessTypes;
    use crate::test_utils::{BitcoinCoordinatorMock, TestBitVMXEnv};
    use bitcoin::{absolute::LockTime, transaction::Version, Amount, ScriptBuf, TxOut};
    use bitcoin_coordinator::coordinator::BitcoinCoordinator;

    type BitVMX = super::BitVMX<BitcoinCoordinator>;
    type MockBitVMX = super::BitVMX<BitcoinCoordinatorMock>;
    #[cfg(feature = "union")]
    #[test]
    fn pending_kickoff_requests_receive_terminal_replies() {
        use crate::program::protocols::union::{
            common::indexed_name, types::REIMBURSEMENT_KICKOFF_TX,
        };
        let mut env = TestBitVMXEnv::new("api-kickoff-held").unwrap();
        use crate::program::protocols::union::kickoff::tests::{fixture, release_fixture};
        let mut hold = fixture();
        let id = hold.slot().0;
        let store = env.bitvmx.get_store();
        Program::setup(
            id,
            crate::types::PROGRAM_TYPE_DISPUTE_CORE,
            vec![crate::bitvmx::test_support::self_address(&env)],
            0,
            None,
            &mut env.bitvmx.program_context,
            store.clone(),
        )
        .unwrap();
        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, 3);
        let request = |node: &mut MockBitVMX| {
            send_api(
                node,
                IncomingBitVMXApiMessages::GetTransactionInfoByName(id, name.clone()),
            )
            .unwrap();
            send_api(
                node,
                IncomingBitVMXApiMessages::DispatchTransactionName(id, name.clone()),
            )
            .unwrap();
        };
        request(&mut env.bitvmx);
        hold.enqueue(&store).unwrap();
        request(&mut env.bitvmx);
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetVar(
                id,
                "check".into(),
                VariableTypes::String("ready".into()),
            ),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::GetVar(id, "check".into()),
        )
        .unwrap();
        let replies = api_replies(&mut env.bitvmx);
        let pending = BitVMXError::KickoffPending.to_string();
        for pair in replies[..4].chunks_exact(2) {
            assert!(
                matches!(&pair[0], OutgoingBitVMXApiMessages::NotFound(pid, msg) if *pid == id && msg == &pending)
            );
            assert!(
                matches!(&pair[1], OutgoingBitVMXApiMessages::ApiError(pid, msg) if *pid == id && msg == &pending)
            );
        }
        assert!(
            matches!(replies.last(), Some(OutgoingBitVMXApiMessages::Variable(_, _, VariableTypes::String(value))) if value == "ready")
        );
        assert!(env.coordinator_mock().dispatched().is_empty());
        let tx = release_fixture(&mut hold, &store, &env.bitvmx.key_store);
        env.bitvmx
            .program_context
            .globals
            .set_var(&id, "requested_confirmations", VariableTypes::Number(12))
            .unwrap();
        request(&mut env.bitvmx);
        assert!(
            matches!(api_replies(&mut env.bitvmx).last(), Some(OutgoingBitVMXApiMessages::TransactionInfo(pid, label, issued)) if *pid == id && *label == name && *issued == tx)
        );
        let dispatches = env.coordinator_mock().dispatched();
        assert_eq!(dispatches.len(), 1);
        assert_eq!(dispatches[0].tx, tx);
        assert_eq!(dispatches[0].confirmation_trigger, Some(12));
    }

    fn dummy_transaction() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    fn send_api(
        bitvmx: &mut MockBitVMX,
        request: IncomingBitVMXApiMessages,
    ) -> Result<(), BitVMXError> {
        let sender = bitvmx.config.components.l2.clone();
        bitvmx.handle_api_message(request.to_string()?, sender)
    }

    fn api_replies(bitvmx: &mut MockBitVMX) -> Vec<OutgoingBitVMXApiMessages> {
        bitvmx.program_context.broker_channel.tick().unwrap();
        let channel = bitvmx
            .program_context
            .broker_channel
            .create_local_channel(bitvmx.config.components.l2.clone())
            .unwrap();
        channel
            .get_all()
            .unwrap()
            .into_iter()
            .map(|message| OutgoingBitVMXApiMessages::from_string(&message.msg).unwrap())
            .collect()
    }

    #[test]
    fn invalid_subscription_confirmation_threshold_is_an_api_error() {
        let id = Uuid::new_v4();
        let error = BitcoinCoordinatorError::MonitorError(
            MonitorError::InvalidConfirmationTrigger(200, 6, 100),
        );

        let response = BitVMX::subscription_response(id, Err(error))
            .unwrap()
            .expect("terminal API response");

        match response {
            OutgoingBitVMXApiMessages::ApiError(response_id, message) => {
                assert_eq!(response_id, id);
                assert_eq!(
                    message,
                    "Failed to subscribe: Invalid confirmation trigger 200: it must be at least the finality of 6 and at most the maximum of 100"
                );
            }
            other => panic!("expected ApiError, got {other:?}"),
        }
    }

    #[test]
    fn subscription_infrastructure_errors_propagate() {
        let id = Uuid::new_v4();
        let error = BitcoinCoordinatorError::Internal("coordinator unavailable".to_string());

        assert!(matches!(
            BitVMX::subscription_response(id, Err(error)),
            Err(BitVMXError::BitcoinCoordinatorError(
                BitcoinCoordinatorError::Internal(message)
            )) if message == "coordinator unavailable"
        ));
    }

    #[test]
    fn successful_subscription_has_no_immediate_response() {
        assert!(BitVMX::subscription_response(Uuid::new_v4(), Ok(()))
            .unwrap()
            .is_none());
    }

    fn expect_dispatch_api_error(error: BitVMXError) -> String {
        let response = BitVMX::dispatch_response(Uuid::new_v4(), Err(error))
            .unwrap()
            .expect("terminal API response");
        match response {
            OutgoingBitVMXApiMessages::ApiError(_, message) => message,
            other => panic!("expected ApiError, got {other:?}"),
        }
    }

    #[test]
    fn invalid_dispatch_confirmation_threshold_is_an_api_error() {
        let error = BitVMXError::BitcoinCoordinatorError(BitcoinCoordinatorError::MonitorError(
            MonitorError::InvalidConfirmationTrigger(200, 6, 100),
        ));

        assert_eq!(
            expect_dispatch_api_error(error),
            "Failed to dispatch transaction: Failed to use Bitcoin Coordinator: Monitor Error: Invalid confirmation trigger 200: it must be at least the finality of 6 and at most the maximum of 100"
        );
    }

    #[test]
    fn invalid_dispatch_transaction_name_is_an_api_error() {
        let message =
            expect_dispatch_api_error(BitVMXError::InvalidTransactionName("unknown".to_string()));
        assert_eq!(
            message,
            "Failed to dispatch transaction: transaction not found: unknown"
        );
    }

    #[test]
    fn missing_protocol_transaction_is_an_api_error() {
        let error = BitVMXError::ProtocolBuilderError(ProtocolBuilderError::GraphBuildingError(
            GraphError::MissingTransaction("unknown".to_string()),
        ));

        assert_eq!(
            expect_dispatch_api_error(error),
            "Failed to dispatch transaction: transaction not found: unknown"
        );
    }

    #[test]
    fn dispatch_infrastructure_errors_propagate() {
        let error = BitVMXError::BitcoinCoordinatorError(BitcoinCoordinatorError::Internal(
            "coordinator unavailable".to_string(),
        ));

        assert!(matches!(
            BitVMX::dispatch_response(Uuid::new_v4(), Err(error)),
            Err(BitVMXError::BitcoinCoordinatorError(
                BitcoinCoordinatorError::Internal(message)
            )) if message == "coordinator unavailable"
        ));
    }

    #[test]
    fn basic_dispatcher_requests_round_trip_state_and_replies() {
        let mut env = TestBitVMXEnv::new("api-basic-requests").unwrap();
        let id = Uuid::new_v4();
        let variable = VariableTypes::String("value".to_string());
        let witness = WitnessTypes::Secret(vec![1, 2, 3]);

        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetVar(id, "var".to_string(), variable),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetWitness(id, "witness".to_string(), witness),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::GetVar(id, "var".to_string()),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::GetWitness(id, "witness".to_string()),
        )
        .unwrap();
        let ping_id = Uuid::new_v4();
        send_api(&mut env.bitvmx, IncomingBitVMXApiMessages::Ping(ping_id)).unwrap();
        let comm_id = Uuid::new_v4();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::GetCommInfo(comm_id),
        )
        .unwrap();

        let replies = api_replies(&mut env.bitvmx);
        assert_eq!(replies.len(), 4);
        assert!(
            matches!(&replies[0], OutgoingBitVMXApiMessages::Variable(response_id, key, VariableTypes::String(value)) if *response_id == id && key == "var" && value == "value")
        );
        assert!(
            matches!(&replies[1], OutgoingBitVMXApiMessages::Witness(response_id, key, WitnessTypes::Secret(value)) if *response_id == id && key == "witness" && value == &vec![1, 2, 3])
        );
        assert!(
            matches!(&replies[2], OutgoingBitVMXApiMessages::Pong(response_id) if *response_id == ping_id)
        );
        assert!(
            matches!(&replies[3], OutgoingBitVMXApiMessages::CommInfo(response_id, address)
                if *response_id == comm_id
                    && address.pubkey_pem == env.bitvmx.program_context.rsa_public_key
                    && crate::helper::compute_pubkey_hash(&address.pubkey_pem).unwrap() == address.pubkey_hash)
        );
    }

    #[test]
    fn missing_values_and_wallet_return_terminal_responses() {
        let mut env = TestBitVMXEnv::new("api-missing-values").unwrap();
        let id = Uuid::new_v4();

        for request in [
            IncomingBitVMXApiMessages::GetVar(id, "missing-var".to_string()),
            IncomingBitVMXApiMessages::GetWitness(id, "missing-witness".to_string()),
            IncomingBitVMXApiMessages::GetFundingAddress(id),
            IncomingBitVMXApiMessages::GetFundingBalance(id),
        ] {
            send_api(&mut env.bitvmx, request).unwrap();
        }

        let replies = api_replies(&mut env.bitvmx);
        assert!(
            matches!(&replies[0], OutgoingBitVMXApiMessages::NotFound(_, key) if key == "missing-var")
        );
        assert!(
            matches!(&replies[1], OutgoingBitVMXApiMessages::NotFound(_, key) if key == "missing-witness")
        );
        assert!(
            matches!(&replies[2], OutgoingBitVMXApiMessages::ApiError(_, message) if message == "Wallet not available")
        );
        assert!(
            matches!(&replies[3], OutgoingBitVMXApiMessages::ApiError(_, message) if message == "Wallet not available")
        );
    }

    #[test]
    fn rejected_setup_key_does_not_keep_optional_keys() {
        let mut env = TestBitVMXEnv::new("api-setup-rejected-keys").unwrap();
        let id = Uuid::new_v4();
        let stranger = CommsAddress::new(
            env.bitvmx.program_context.comms.get_address(),
            "ab".repeat(32),
        );

        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetupKey(id, vec![stranger], Some(vec![]), 0, None),
        )
        .unwrap();

        let replies = api_replies(&mut env.bitvmx);
        assert!(
            matches!(
                replies.as_slice(),
                [OutgoingBitVMXApiMessages::ApiError(reply_id, message)]
                    if *reply_id == id && message.contains("Peer not found")
            ),
            "unexpected replies: {replies:?}"
        );
        assert!(!env.bitvmx.program_exists(&id).unwrap());
        assert!(env
            .bitvmx
            .program_context
            .globals
            .get_var(&id, "optional_keys")
            .unwrap()
            .is_none());
    }

    #[test]
    fn setup_key_validation_and_duplicate_program_are_terminal() {
        let mut env = TestBitVMXEnv::new("api-setup-validation").unwrap();
        let empty_id = Uuid::new_v4();
        let leader_id = Uuid::new_v4();
        let duplicate_id = Uuid::new_v4();
        let participant = CommsAddress::new(
            env.bitvmx.program_context.comms.get_address(),
            env.bitvmx.program_context.comms.get_pubk_hash(),
        );

        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetupKey(empty_id, vec![], None, 0, None),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetupKey(
                leader_id,
                vec![participant.clone()],
                None,
                1,
                None,
            ),
        )
        .unwrap();
        env.bitvmx.add_new_program(&duplicate_id).unwrap();
        assert!(env.bitvmx.program_exists(&duplicate_id).unwrap());
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::SetupKey(duplicate_id, vec![participant], None, 0, None),
        )
        .unwrap();
        assert!(matches!(
            env.bitvmx.add_new_program(&duplicate_id),
            Err(BitVMXError::ProgramAlreadyExists(id)) if id == duplicate_id
        ));

        let messages: Vec<_> = api_replies(&mut env.bitvmx)
            .into_iter()
            .map(|response| match response {
                OutgoingBitVMXApiMessages::ApiError(_, message) => message,
                other => panic!("expected ApiError, got {other:?}"),
            })
            .collect();
        assert_eq!(
            messages,
            [
                "Participants list cannot be empty",
                "Leader index is out of bounds",
                "Program already exists",
            ]
        );
    }

    #[test]
    fn zkp_result_reports_each_persisted_state() {
        let mut env = TestBitVMXEnv::new("api-zkp-results").unwrap();
        let id = Uuid::new_v4();

        assert!(matches!(
            env.bitvmx.get_zkp_execution_result(id).unwrap(),
            OutgoingBitVMXApiMessages::ProofNotReady(response_id) if response_id == id
        ));
        env.bitvmx
            .program_context
            .expected_jobs
            .register(id.to_string(), JobDispatcherType::ZKP)
            .unwrap();
        env.bitvmx
            .program_context
            .expected_jobs
            .fail(&id.to_string(), "FAILED".to_string())
            .unwrap();
        assert!(matches!(
            env.bitvmx.get_zkp_execution_result(id).unwrap(),
            OutgoingBitVMXApiMessages::ProofGenerationError(response_id, message)
                if response_id == id && message == "FAILED"
        ));

        env.bitvmx
            .program_context
            .expected_jobs
            .complete(&id.to_string())
            .unwrap();
        assert!(matches!(
            env.bitvmx.get_zkp_execution_result(id).unwrap(),
            OutgoingBitVMXApiMessages::ApiError(response_id, message)
                if response_id == id && message.contains("completed job has no output")
        ));
        env.bitvmx
            .store
            .set(
                StoreKey::ZKPExecution(id).get_key().unwrap(),
                ZKPExecution::with_output(
                    env.bitvmx.config.components.l2.clone(),
                    vec![1],
                    vec![2],
                ),
                None,
            )
            .unwrap();
        assert!(matches!(
            env.bitvmx.get_zkp_execution_result(id).unwrap(),
            OutgoingBitVMXApiMessages::ZKPResult(response_id, seal, journal)
                if response_id == id && seal == vec![1] && journal == vec![2]
        ));
    }

    #[test]
    fn terminal_zkp_output_remains_queryable_after_facility_reconstruction() {
        let mut env = TestBitVMXEnv::new("api-zkp-terminal-history").unwrap();
        let id = Uuid::new_v4();
        let job_id = id.to_string();
        let store = env.bitvmx.store.clone();

        env.bitvmx
            .program_context
            .expected_jobs
            .register(job_id.clone(), JobDispatcherType::ZKP)
            .unwrap();
        env.bitvmx
            .store
            .set(
                StoreKey::ZKPExecution(id).get_key().unwrap(),
                ZKPExecution::with_output(
                    env.bitvmx.config.components.l2.clone(),
                    vec![1, 2],
                    vec![3, 4],
                ),
                None,
            )
            .unwrap();
        env.bitvmx
            .program_context
            .expected_jobs
            .complete(&job_id)
            .unwrap();

        // Recreate the storage-backed facilities as a restart would. Both the
        // terminal transport record and its associated domain output remain.
        env.bitvmx.program_context.expected_jobs =
            crate::expected_job::ExpectedJobs::new(store.clone());
        env.bitvmx.program_context.operation_timeouts =
            crate::operation_timeout::OperationTimeouts::new(store);

        assert!(matches!(
            env.bitvmx.get_zkp_execution_result(id).unwrap(),
            OutgoingBitVMXApiMessages::ZKPResult(response_id, seal, journal)
                if response_id == id && seal == vec![1, 2] && journal == vec![3, 4]
        ));
    }

    #[test]
    fn key_crypto_and_aggregated_key_responses_cover_success_and_validation() {
        let mut env = TestBitVMXEnv::new("api-key-operations").unwrap();
        let id = Uuid::new_v4();

        assert!(matches!(
            env.bitvmx.get_aggregated_pubkey(id).unwrap(),
            OutgoingBitVMXApiMessages::AggregatedPubkeyNotReady(response_id) if response_id == id
        ));
        env.bitvmx
            .program_context
            .globals
            .set_var(&id, FINAL_AGGREGATED_KEY, VariableTypes::Number(1))
            .unwrap();
        assert!(
            matches!(env.bitvmx.get_aggregated_pubkey(id).unwrap(), OutgoingBitVMXApiMessages::ApiError(_, message) if message.contains("Failed to resolve"))
        );

        let public_key = match env.bitvmx.get_pub_key(id, true).unwrap() {
            OutgoingBitVMXApiMessages::PubKey(_, key) => key,
            other => panic!("expected PubKey, got {other:?}"),
        };
        env.bitvmx
            .program_context
            .globals
            .set_var(&id, FINAL_AGGREGATED_KEY, VariableTypes::PubKey(public_key))
            .unwrap();
        assert!(matches!(
            env.bitvmx.get_aggregated_pubkey(id).unwrap(),
            OutgoingBitVMXApiMessages::AggregatedPubkey(response_id, key)
                if response_id == id && key == public_key
        ));
        assert!(
            matches!(env.bitvmx.sign_message(id, vec![1], public_key).unwrap(), OutgoingBitVMXApiMessages::ApiError(_, message) if message.contains("expected a 32-byte digest"))
        );

        let rsa_key = env.bitvmx.program_context.rsa_public_key.clone();
        let encrypted = match env
            .bitvmx
            .encrypt_message(id, b"secret".to_vec(), rsa_key.clone())
            .unwrap()
        {
            OutgoingBitVMXApiMessages::Encrypted(_, encrypted) => encrypted,
            other => panic!("expected Encrypted, got {other:?}"),
        };
        assert!(matches!(
            env.bitvmx.decrypt_message(id, encrypted, rsa_key).unwrap(),
            OutgoingBitVMXApiMessages::Decrypted(response_id, plaintext)
                if response_id == id && plaintext == b"secret"
        ));
    }

    fn assert_decrypt_failed(reply: OutgoingBitVMXApiMessages, id: Uuid) {
        match reply {
            OutgoingBitVMXApiMessages::ApiError(reply_id, message) => {
                assert_eq!(reply_id, id);
                assert!(message.starts_with("Failed to decrypt message"));
            }
            other => panic!("expected ApiError, got {:?}", other),
        }
    }

    #[test]
    fn decrypt_answers_the_plaintext() -> Result<(), BitVMXError> {
        let mut env = TestBitVMXEnv::new("decrypt-ok")?;
        let pub_key = env.bitvmx.program_context.rsa_public_key.clone();
        let ciphertext = env
            .bitvmx
            .program_context
            .key_manager
            .encrypt_rsa_message(b"203.0.113.7:61180", &pub_key)?;
        let id = Uuid::new_v4();

        match env.bitvmx.decrypt_message(id, ciphertext, pub_key)? {
            OutgoingBitVMXApiMessages::Decrypted(reply_id, plaintext) => {
                assert_eq!(reply_id, id);
                assert_eq!(plaintext, b"203.0.113.7:61180");
            }
            other => panic!("expected Decrypted, got {:?}", other),
        }
        Ok(())
    }

    #[test]
    fn decrypt_for_a_key_this_node_lacks_is_answered_with_an_error() -> Result<(), BitVMXError> {
        use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};

        let mut env = TestBitVMXEnv::new("decrypt-unknown-key")?;
        let peer_key = rsa::RsaPrivateKey::from_pkcs8_pem(
            &bitvmx_settings::settings::decrypt_or_read_file("config/keys/op_2.key")?,
        )
        .unwrap()
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
        let ciphertext = env
            .bitvmx
            .program_context
            .key_manager
            .encrypt_rsa_message(b"addr", &peer_key)?;
        let id = Uuid::new_v4();

        let reply = env.bitvmx.decrypt_message(id, ciphertext, peer_key)?;

        assert_decrypt_failed(reply, id);
        Ok(())
    }

    #[test]
    fn decrypt_with_an_invalid_public_key_is_answered_with_an_error() -> Result<(), BitVMXError> {
        let mut env = TestBitVMXEnv::new("decrypt-bad-pem")?;
        let id = Uuid::new_v4();

        let reply = env
            .bitvmx
            .decrypt_message(id, vec![7u8; 256], "not a pem".to_string())?;

        assert_decrypt_failed(reply, id);
        Ok(())
    }

    #[test]
    fn failed_decrypt_is_reported_and_the_next_api_request_is_processed() {
        let mut env = TestBitVMXEnv::new("api-decrypt-failed").unwrap();
        let id = Uuid::new_v4();
        let ping_id = Uuid::new_v4();
        let key = env.bitvmx.program_context.rsa_public_key.clone();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::Decrypt(id, vec![7; 256], key),
        )
        .unwrap();
        send_api(&mut env.bitvmx, IncomingBitVMXApiMessages::Ping(ping_id)).unwrap();
        let replies = api_replies(&mut env.bitvmx);
        assert!(
            matches!(&replies[0], OutgoingBitVMXApiMessages::ApiError(reply_id, _) if *reply_id == id)
        );
        assert!(
            matches!(&replies[1], OutgoingBitVMXApiMessages::Pong(reply_id) if *reply_id == ping_id)
        );
    }

    #[test]
    fn missing_program_queries_return_not_found() {
        let mut env = TestBitVMXEnv::new("api-missing-program").unwrap();
        let id = Uuid::new_v4();

        for request in [
            IncomingBitVMXApiMessages::GetHashedMessage(id, "tx".to_string(), 0, 0),
            IncomingBitVMXApiMessages::GetTransactionInfoByName(id, "tx".to_string()),
            IncomingBitVMXApiMessages::GetProtocolVisualization(id),
            IncomingBitVMXApiMessages::DispatchTransactionName(id, "tx".to_string()),
        ] {
            send_api(&mut env.bitvmx, request).unwrap();
        }

        assert!(api_replies(&mut env.bitvmx).iter().all(
            |response| matches!(response, OutgoingBitVMXApiMessages::NotFound(response_id, _) if *response_id == id)
        ));
    }

    #[test]
    fn subscription_variants_are_forwarded_to_the_mock_without_replies() {
        let mut env = TestBitVMXEnv::new("api-subscription-variants").unwrap();
        let id = Uuid::new_v4();
        let txid = dummy_transaction().compute_txid();
        let filter = bitcoin_coordinator::OutputPatternFilter {
            output_index: 2,
            tag: vec![1, 2],
            max_outputs: Some(3),
        };

        for request in [
            IncomingBitVMXApiMessages::SubscribeToSpendingUTXO(id, txid, 4, Some(2)),
            IncomingBitVMXApiMessages::SubscribeToOutputPattern(id, filter.clone(), Some(3)),
            IncomingBitVMXApiMessages::SubscribeToRskPegin(id, Some(4)),
        ] {
            send_api(&mut env.bitvmx, request).unwrap();
        }

        let monitored = env.coordinator_mock().monitored();
        // NewBlock is only registered once the first tick catches up, and this test never ticks.
        assert_eq!(monitored.len(), 3);
        assert!(matches!(
            &monitored[0].targets[..],
            [MonitorTarget::SpendingUtxo(outpoint)]
                if outpoint.txid == txid && outpoint.vout == 4
        ));
        assert_eq!(monitored[0].confirmation_trigger, Some(2));
        assert_eq!(
            monitored[1].targets,
            vec![MonitorTarget::OutputPattern(filter.clone())]
        );
        assert_eq!(monitored[1].context, OUTPUT_PATTERN_CONTEXT);
        assert_eq!(monitored[1].confirmation_trigger, Some(3));
        assert!(matches!(
            &monitored[2].targets[..],
            [MonitorTarget::OutputPattern(monitored_filter)]
                if monitored_filter.output_index == 1 && monitored_filter.tag == RSK_PEGIN_TAG
        ));
        assert_eq!(monitored[2].context, OUTPUT_PATTERN_CONTEXT);
        assert_eq!(monitored[2].confirmation_trigger, Some(4));
        assert!(api_replies(&mut env.bitvmx).is_empty());
    }

    #[test]
    fn transaction_and_spv_queries_use_the_staged_coordinator_status() {
        let mut env = TestBitVMXEnv::new("api-transaction-status").unwrap();
        let id = Uuid::new_v4();
        let txid = dummy_transaction().compute_txid();
        let status = bitcoin_coordinator::TransactionStatus::NotFound;
        env.coordinator_mock()
            .set_transaction_status(txid, status.clone());

        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::GetTransaction(id, txid),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::GetSPVProof(id, txid),
        )
        .unwrap();

        let replies = api_replies(&mut env.bitvmx);
        assert!(matches!(
            &replies[0],
            OutgoingBitVMXApiMessages::Transaction(response_id, response_status, None)
                if *response_id == id && response_status == &status
        ));
        assert!(matches!(
            &replies[1],
            OutgoingBitVMXApiMessages::SPVProof(response_txid, None)
                if *response_txid == txid
        ));
    }

    #[test]
    fn dispatcher_turns_mocked_invalid_subscription_into_a_reply() {
        let mut env = TestBitVMXEnv::new("api-invalid-subscription").unwrap();
        let id = Uuid::new_v4();
        let txid = dummy_transaction().compute_txid();
        env.coordinator_mock()
            .fail_next_monitor(BitcoinCoordinatorError::MonitorError(
                MonitorError::InvalidConfirmationTrigger(5, 6, 100),
            ));
        let sender = env.bitvmx.config.components.l2.clone();
        let request = IncomingBitVMXApiMessages::SubscribeToTransaction(id, txid, Some(5));

        env.bitvmx
            .handle_api_message(request.to_string().unwrap(), sender)
            .unwrap();

        assert!(matches!(
            api_replies(&mut env.bitvmx).as_slice(),
            [OutgoingBitVMXApiMessages::ApiError(response_id, message)]
                if *response_id == id && message.contains("Failed to subscribe")
        ));
    }

    #[test]
    fn mocked_subscription_infrastructure_failure_propagates_without_a_reply() {
        let mut env = TestBitVMXEnv::new("api-subscription-outage").unwrap();
        let id = Uuid::new_v4();
        env.coordinator_mock()
            .fail_next_monitor(BitcoinCoordinatorError::Internal(
                "coordinator unavailable".to_string(),
            ));
        let sender = env.bitvmx.config.components.l2.clone();
        let request = IncomingBitVMXApiMessages::SubscribeToTransaction(
            id,
            dummy_transaction().compute_txid(),
            Some(1),
        );

        assert!(matches!(
            env.bitvmx
                .handle_api_message(request.to_string().unwrap(), sender),
            Err(BitVMXError::BitcoinCoordinatorError(
                BitcoinCoordinatorError::Internal(message)
            )) if message == "coordinator unavailable"
        ));
        assert!(api_replies(&mut env.bitvmx).is_empty());
    }

    #[test]
    fn dispatcher_turns_mocked_invalid_dispatch_into_a_reply() {
        let mut env = TestBitVMXEnv::new("api-invalid-dispatch").unwrap();
        let id = Uuid::new_v4();
        env.coordinator_mock()
            .fail_next_dispatch(BitcoinCoordinatorError::MonitorError(
                MonitorError::InvalidConfirmationTrigger(5, 6, 100),
            ));
        let sender = env.bitvmx.config.components.l2.clone();
        let request =
            IncomingBitVMXApiMessages::DispatchTransaction(id, dummy_transaction(), Some(5), None);

        env.bitvmx
            .handle_api_message(request.to_string().unwrap(), sender)
            .unwrap();

        assert!(matches!(
            api_replies(&mut env.bitvmx).as_slice(),
            [OutgoingBitVMXApiMessages::ApiError(response_id, message)]
                if *response_id == id && message.contains("Failed to dispatch transaction")
        ));
        assert!(env.coordinator_mock().dispatched().is_empty());
    }

    #[test]
    fn successful_dispatch_is_forwarded_to_the_mock_without_a_reply() {
        let mut env = TestBitVMXEnv::new("api-dispatch-success").unwrap();
        let id = Uuid::new_v4();
        let transaction = dummy_transaction();
        let sender = env.bitvmx.config.components.l2.clone();
        let request = IncomingBitVMXApiMessages::DispatchTransaction(
            id,
            transaction.clone(),
            Some(2),
            Some(7),
        );

        env.bitvmx
            .handle_api_message(request.to_string().unwrap(), sender)
            .unwrap();

        let dispatched = env.coordinator_mock().dispatched();
        assert_eq!(dispatched.len(), 1);
        assert_eq!(dispatched[0].tx, transaction);
        assert_eq!(dispatched[0].confirmation_trigger, Some(2));
        assert_eq!(dispatched[0].stuck_in_mempool_blocks, Some(7));
        assert!(api_replies(&mut env.bitvmx).is_empty());
    }

    #[test]
    fn repeated_zkp_request_reports_not_ready_without_redispatch() {
        let mut env = TestBitVMXEnv::new("api-zkp-repeat").unwrap();
        let prover = env
            .bitvmx
            .program_context
            .broker_channel
            .create_local_channel(env.bitvmx.config.components.prover.clone())
            .unwrap();
        let id = Uuid::new_v4();
        let request =
            IncomingBitVMXApiMessages::GenerateZKP(id, vec![1, 2, 3], "test.elf".to_string(), None);

        send_api(&mut env.bitvmx, request.clone()).unwrap();
        send_api(&mut env.bitvmx, request).unwrap();
        env.bitvmx.program_context.broker_channel.tick().unwrap();

        assert_eq!(prover.get_all().unwrap().len(), 1);
        assert!(matches!(
            env.bitvmx
                .program_context
                .expected_jobs
                .get(&id.to_string())
                .unwrap()
                .unwrap()
                .status,
            crate::expected_job::ExpectedJobStatus::Pending
        ));
        let execution: ZKPExecution = env
            .bitvmx
            .store
            .get(StoreKey::ZKPExecution(id).get_key().unwrap(), None)
            .unwrap()
            .unwrap();
        assert_eq!(execution.requester(), &env.bitvmx.config.components.l2);
        assert!(execution.into_output().is_none());
        // Only the repeated request is answered, so the caller knows it arrived.
        assert!(matches!(
            api_replies(&mut env.bitvmx).as_slice(),
            [OutgoingBitVMXApiMessages::ProofNotReady(response_id)] if *response_id == id
        ));
    }

    #[test]
    fn repeated_zkp_request_for_finished_job_replies_with_its_result() {
        let mut env = TestBitVMXEnv::new("api-zkp-repeat-finished").unwrap();
        let prover = env
            .bitvmx
            .program_context
            .broker_channel
            .create_local_channel(env.bitvmx.config.components.prover.clone())
            .unwrap();
        let generate = |id| {
            IncomingBitVMXApiMessages::GenerateZKP(id, vec![1, 2, 3], "test.elf".to_string(), None)
        };

        let completed = Uuid::new_v4();
        send_api(&mut env.bitvmx, generate(completed)).unwrap();
        env.bitvmx
            .store
            .set(
                StoreKey::ZKPExecution(completed).get_key().unwrap(),
                ZKPExecution::with_output(
                    env.bitvmx.config.components.l2.clone(),
                    vec![4],
                    vec![5],
                ),
                None,
            )
            .unwrap();
        env.bitvmx
            .program_context
            .expected_jobs
            .complete(&completed.to_string())
            .unwrap();

        let failed = Uuid::new_v4();
        send_api(&mut env.bitvmx, generate(failed)).unwrap();
        env.bitvmx
            .program_context
            .expected_jobs
            .fail(&failed.to_string(), "FAILED: boom".to_string())
            .unwrap();

        // The caller lost the pushed results and asks again.
        send_api(&mut env.bitvmx, generate(completed)).unwrap();
        send_api(&mut env.bitvmx, generate(failed)).unwrap();

        assert!(matches!(
            api_replies(&mut env.bitvmx).as_slice(),
            [
                OutgoingBitVMXApiMessages::ZKPResult(completed_id, seal, journal),
                OutgoingBitVMXApiMessages::ProofGenerationError(failed_id, reason),
            ] if *completed_id == completed
                && *seal == vec![4]
                && *journal == vec![5]
                && *failed_id == failed
                && reason == "FAILED: boom"
        ));
        // A finished job is answered from storage, never dispatched again.
        assert_eq!(prover.get_all().unwrap().len(), 2);
    }

    #[test]
    fn zkp_timeout_fails_the_request_and_notifies_the_requester() {
        let mut env = TestBitVMXEnv::new("api-zkp-timeout").unwrap();
        let id = Uuid::new_v4();
        let request = IncomingBitVMXApiMessages::GenerateZKP(
            id,
            vec![1, 2, 3],
            "test.elf".to_string(),
            Some(0),
        );

        send_api(&mut env.bitvmx, request).unwrap();
        assert!(env.bitvmx.process_operation_timeouts().unwrap());

        assert!(matches!(
            env.bitvmx
                .program_context
                .expected_jobs
                .get(&id.to_string())
                .unwrap()
                .unwrap()
                .status,
            ExpectedJobStatus::Failed(ref reason) if reason.contains("timed out")
        ));
        assert!(matches!(
            api_replies(&mut env.bitvmx).as_slice(),
            [OutgoingBitVMXApiMessages::ProofGenerationError(response_id, reason)]
                if *response_id == id && reason.contains("timed out")
        ));
    }

    #[test]
    fn operator_can_idempotently_discard_a_retrying_runtime_job() {
        let mut env = TestBitVMXEnv::new("api-discard-dispatcher-job").unwrap();
        let job_id = Context::ProgramStep(Uuid::new_v4(), "execute-round-1".to_string())
            .to_string()
            .unwrap();
        env.bitvmx
            .program_context
            .expected_jobs
            .register(job_id.clone(), JobDispatcherType::Emulator)
            .unwrap();
        env.bitvmx
            .program_context
            .expected_jobs
            .retry_pending(&job_id, "emulator failed".to_string())
            .unwrap();

        let first_request = Uuid::new_v4();
        let second_request = Uuid::new_v4();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::DiscardDispatcherJob(
                first_request,
                job_id.clone(),
                "operator intervention".to_string(),
            ),
        )
        .unwrap();
        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::DiscardDispatcherJob(
                second_request,
                job_id.clone(),
                "repeated request".to_string(),
            ),
        )
        .unwrap();

        let replies = api_replies(&mut env.bitvmx);
        assert!(matches!(
            &replies[0],
            OutgoingBitVMXApiMessages::JobDiscarded(id, discarded) if *id == first_request && discarded == &job_id
        ));
        assert!(matches!(
            &replies[1],
            OutgoingBitVMXApiMessages::JobDiscarded(id, discarded) if *id == second_request && discarded == &job_id
        ));
        assert!(matches!(
            env.bitvmx
                .program_context
                .expected_jobs
                .get(&job_id)
                .unwrap()
                .unwrap()
                .status,
            crate::expected_job::ExpectedJobStatus::Discarded(ref reason)
                if reason == "operator intervention"
        ));
    }

    #[test]
    fn discard_dispatcher_job_rejects_non_runtime_jobs() {
        let mut env = TestBitVMXEnv::new("api-discard-non-runtime-job").unwrap();
        let job_id = Uuid::new_v4().to_string();
        env.bitvmx
            .program_context
            .expected_jobs
            .register(job_id.clone(), JobDispatcherType::ZKP)
            .unwrap();
        let request_id = Uuid::new_v4();

        send_api(
            &mut env.bitvmx,
            IncomingBitVMXApiMessages::DiscardDispatcherJob(
                request_id,
                job_id.clone(),
                "not needed".to_string(),
            ),
        )
        .unwrap();

        let replies = api_replies(&mut env.bitvmx);
        assert!(matches!(
            &replies[0],
            OutgoingBitVMXApiMessages::ApiError(id, message)
                if *id == request_id && message.contains("not a runtime program job")
        ));
        assert!(matches!(
            env.bitvmx
                .program_context
                .expected_jobs
                .get(&job_id)
                .unwrap()
                .unwrap()
                .status,
            crate::expected_job::ExpectedJobStatus::Pending
        ));
    }

    #[test]
    fn mocked_transaction_query_failure_propagates() {
        let mut env = TestBitVMXEnv::new("api-transaction-outage").unwrap();
        env.coordinator_mock()
            .fail_next_get_transaction(BitcoinCoordinatorError::Internal(
                "bitcoin RPC unavailable".to_string(),
            ));
        let sender = env.bitvmx.config.components.l2.clone();
        let request = IncomingBitVMXApiMessages::GetTransaction(
            Uuid::new_v4(),
            dummy_transaction().compute_txid(),
        );

        assert!(matches!(
            env.bitvmx
                .handle_api_message(request.to_string().unwrap(), sender),
            Err(BitVMXError::BitcoinCoordinatorError(
                BitcoinCoordinatorError::Internal(message)
            )) if message == "bitcoin RPC unavailable"
        ));
        assert!(api_replies(&mut env.bitvmx).is_empty());
    }
}
