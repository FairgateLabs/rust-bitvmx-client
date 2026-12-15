use crate::ports::bitcoin_coordinator::BitcoinCoordinatorApi;
use crate::{
    comms_helper::CommsMessageType,
    errors::BitVMXError,
    program::{
        participant::{CommsAddress, ParticipantKeyDeclaration, ParticipantKeys},
        protocols::protocol_handler::{ProtocolHandler, ProtocolType},
        setup::{decode_contribution, SetupStep, MY_KEYS},
        variables::VariableTypes,
    },
    types::{PeerSetupFaultReason, ProgramContext, ResultDisposition, RetryReason},
};
use serde_json::Value;
use tracing::{debug, info};

/// Template step for exchanging public keys in MuSig2 protocols.
///
/// This step orchestrates the key generation and exchange process by:
/// 1. Calling the protocol's `generate_keys()` method to create protocol-specific keys
/// 2. Serializing and exchanging the keys with other participants
/// 3. Verifying and storing received keys from all participants
/// 4. Aggregating all keys when the step completes
///
/// The generated keys are stored in globals with the following conventions:
/// - Own keys: "my_keys"
/// - Participant i keys: "participant_{i}_keys"
#[derive(Debug, Clone, Default)]
pub struct KeysStep;

impl KeysStep {
    pub fn new() -> Self {
        Self
    }

    fn collect_participant_keys<BC: BitcoinCoordinatorApi>(
        &self,
        protocol_id: &uuid::Uuid,
        participants: &[CommsAddress],
        context: &ProgramContext<BC>,
    ) -> Result<Vec<ParticipantKeys>, BitVMXError> {
        participants
            .iter()
            .enumerate()
            .map(|(idx, _)| {
                let keys_json = self.get_participant_data(&context.globals, protocol_id, idx)?;

                let declaration: ParticipantKeyDeclaration = serde_json::from_str(&keys_json)?;
                Ok(declaration.into())
            })
            .collect()
    }

    fn compute_aggregated_keys<BC: BitcoinCoordinatorApi>(
        my_keys: &ParticipantKeys,
        all_keys: &[ParticipantKeys],
        context: &mut ProgramContext<BC>,
    ) -> Result<std::collections::HashMap<String, bitcoin::PublicKey>, BitVMXError> {
        for (idx, participant_keys) in all_keys.iter().enumerate() {
            if participant_keys.aggregated != my_keys.aggregated {
                return Err(BitVMXError::InvalidMessage(format!(
                    "Participant {} has an inconsistent aggregated key set",
                    idx
                )));
            }
        }

        let mut computed_aggregated = std::collections::HashMap::new();

        for agg_name in &my_keys.aggregated {
            let my_key = *my_keys.get_public(agg_name).map_err(|_| {
                BitVMXError::InvalidMessage(format!(
                    "My key '{}' not found or not a PublicKey type",
                    agg_name
                ))
            })?;

            let mut aggregated_pub_keys = all_keys
                .iter()
                .map(|participant_keys| {
                    participant_keys
                        .mapping
                        .get(agg_name)
                        .ok_or_else(|| {
                            BitVMXError::InvalidMessage(format!(
                                "Participant missing key '{}' for aggregation",
                                agg_name
                            ))
                        })?
                        .public()
                        .copied()
                        .ok_or_else(|| {
                            BitVMXError::InvalidMessage(format!(
                                "Participant key '{}' is not a PublicKey type",
                                agg_name
                            ))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;

            aggregated_pub_keys.sort();

            // The single-participant shortcut bypasses the key manager's MuSig2
            // validation, so explicitly validate membership here.
            if !aggregated_pub_keys.contains(&my_key) {
                return Err(BitVMXError::InvalidMessage(format!(
                    "My key '{}' is not present in the participant keys",
                    agg_name
                )));
            }

            let aggregated_key = if aggregated_pub_keys.len() == 1 {
                debug!("KeysStep: Single participant, using own key directly");
                my_key
            } else {
                context
                    .key_manager
                    .new_musig2_session(aggregated_pub_keys, my_key)?
            };

            computed_aggregated.insert(agg_name.clone(), aggregated_key);
            debug!(
                "KeysStep: Computed aggregated key '{}': {}",
                agg_name, aggregated_key
            );
        }

        Ok(computed_aggregated)
    }

    fn store_my_keys<BC: BitcoinCoordinatorApi>(
        protocol_id: &uuid::Uuid,
        my_keys: &ParticipantKeys,
        context: &ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        context.globals.set_var(
            protocol_id,
            MY_KEYS,
            VariableTypes::String(serde_json::to_string(my_keys)?),
        )
    }
}

fn has_malformed_winternitz_key(keys: &ParticipantKeyDeclaration) -> bool {
    keys.mapping
        .values()
        .filter_map(|key| key.winternitz())
        .any(|key| key.validate().is_err())
}

impl SetupStep for KeysStep {
    fn step_name(&self) -> &str {
        "keys"
    }

    fn accepted_message_type(&self) -> CommsMessageType {
        CommsMessageType::Keys
    }

    fn generate_data<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &mut ProtocolType,
        context: &mut ProgramContext<BC>,
    ) -> Result<Option<(serde_json::Value, CommsMessageType)>, BitVMXError> {
        let protocol_id = protocol.context().id;

        debug!("KeysStep: Generating keys for protocol {}", protocol_id);

        // Protocols generate only the material that participants declare to
        // one another. Derived key material is added locally after exchange.
        let declaration = protocol.generate_keys(context)?;

        // Validate that keys were generated
        if declaration.mapping.is_empty() && declaration.aggregated.is_empty() {
            info!("KeysStep: Protocol did not generate any keys, using empty defaults");
        }

        debug!(
            "KeysStep: Generated {} individual keys and {} aggregated keys",
            declaration.mapping.len(),
            declaration.aggregated.len()
        );

        // Save the declaration as local key state with no derived keys yet.
        let keys = ParticipantKeys::from(declaration.clone());
        Self::store_my_keys(&protocol_id, &keys, context)?;

        let serialized = serde_json::to_value(&declaration)?;
        debug!("KeysStep: Serialized");

        Ok(Some((serialized, CommsMessageType::Keys)))
    }

    fn verify_received_impl<BC: BitcoinCoordinatorApi>(
        &self,
        data: Value,
        from_participant: &CommsAddress,
        idx: usize,
        protocol: &ProtocolType,
        context: &mut ProgramContext<BC>,
        _your_data: bool,
    ) -> Result<ResultDisposition, BitVMXError> {
        let protocol_id = protocol.context().id;

        debug!(
            "KeysStep: Verifying keys from participant {}",
            from_participant.pubkey_hash
        );

        // Deserialize only the wire-safe declaration. In particular, reject
        // peer-supplied locally derived fields such as computed_aggregated.
        let keys: ParticipantKeyDeclaration = match decode_contribution(data, from_participant) {
            Ok(keys) => keys,
            Err(outcome) => return Ok(outcome),
        };

        debug!(
            "KeysStep: Received {} individual keys and {} aggregated keys",
            keys.mapping.len(),
            keys.aggregated.len()
        );

        let Some(my_keys) = super::load_my_keys(&protocol_id, context)? else {
            return Ok(ResultDisposition::Retry(
                RetryReason::MissingSetupPrerequisite,
            ));
        };
        if keys.aggregated != my_keys.aggregated
            || keys.aggregated.iter().any(|name| {
                keys.mapping
                    .get(name)
                    .and_then(|key| key.public())
                    .is_none()
            })
            || has_malformed_winternitz_key(&keys)
        {
            return Ok(ResultDisposition::fail_peer_reason(
                from_participant.pubkey_hash.clone(),
                PeerSetupFaultReason::InvalidSetupContribution,
            ));
        }

        // Save to globals with the convention "participant_{idx}_keys"
        self.store_participant_data(
            &context.globals,
            &protocol_id,
            idx,
            &serde_json::to_string(&keys)?,
        )?;

        debug!(
            "KeysStep: Stored keys from participant {} at index {}",
            from_participant.pubkey_hash, idx
        );

        Ok(ResultDisposition::Success)
    }

    fn on_step_complete<BC: BitcoinCoordinatorApi>(
        &self,
        protocol: &ProtocolType,
        participants: &[CommsAddress],
        context: &mut ProgramContext<BC>,
    ) -> Result<(), BitVMXError> {
        let protocol_id = protocol.context().id;

        debug!("KeysStep: Step complete, aggregating all participant keys");

        let all_keys = self.collect_participant_keys(&protocol_id, participants, context)?;
        let mut my_keys =
            super::require_my_keys(&protocol_id, context, "my_keys not found in globals")?;
        let mut computed_aggregated = Self::compute_aggregated_keys(&my_keys, &all_keys, context)?;

        computed_aggregated.extend(protocol.get_pregenerated_aggregated_keys(context)?);
        my_keys.computed_aggregated = computed_aggregated;
        Self::store_my_keys(&protocol_id, &my_keys, context)?;

        debug!(
            "KeysStep: Completed with {} participants, computed {} aggregated keys",
            all_keys.len(),
            my_keys.computed_aggregated.len()
        );

        protocol.build(all_keys, my_keys.computed_aggregated, context)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::PublicKey;
    use key_manager::key_type::BitcoinKeyType;
    use key_manager::winternitz::{WinternitzPublicKey, WinternitzType};

    use crate::program::participant::PublicKeyType;
    use std::rc::Rc;
    use storage_backend::storage::Storage;
    use uuid::Uuid;

    use crate::program::protocols::protocol_handler::new_protocol_type;
    use crate::test_utils::{TestProgramContextEnv, TestStorageDir};
    use crate::types::{
        NoOpReason, PeerSetupFault, PeerSetupFaultReason, FINAL_AGGREGATED_KEY,
        PROGRAM_TYPE_AGGREGATED_KEY, PROGRAM_TYPE_GC_GENERATION,
    };
    use std::collections::HashSet;

    fn protocol(name: &str, id: Uuid, storage: Rc<Storage>) -> ProtocolType {
        new_protocol_type(id, name, 0, storage).unwrap()
    }

    fn set_optional_generated_key<BC: BitcoinCoordinatorApi>(
        id: &Uuid,
        context: &ProgramContext<BC>,
    ) {
        context
            .globals
            .set_var(
                id,
                "optional_keys",
                VariableTypes::String(
                    serde_json::to_string(&Option::<Vec<PublicKey>>::None).unwrap(),
                ),
            )
            .unwrap();
    }

    fn stored_keys<BC: BitcoinCoordinatorApi>(
        id: &Uuid,
        name: &str,
        context: &ProgramContext<BC>,
    ) -> ParticipantKeys {
        serde_json::from_str(
            &context
                .globals
                .get_var(id, name)
                .unwrap()
                .unwrap()
                .string()
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn generates_verifies_and_completes_single_participant_keys() {
        let mut env = TestProgramContextEnv::new("keys-step-lifecycle").unwrap();
        let dir = TestStorageDir::new("keys-step-protocol");
        let id = Uuid::new_v4();
        let mut protocol = protocol(PROGRAM_TYPE_AGGREGATED_KEY, id, dir.storage());
        let participant = env.self_address().unwrap();
        let participants = vec![participant.clone()];
        let step = KeysStep::new();
        set_optional_generated_key(&id, &env.context);

        assert_eq!(step.step_name(), "keys");
        let (data, msg_type) = step
            .generate_data(&mut protocol, &mut env.context)
            .unwrap()
            .unwrap();
        assert_eq!(msg_type, CommsMessageType::Keys);
        let generated: ParticipantKeyDeclaration = serde_json::from_value(data.clone()).unwrap();
        assert_eq!(generated.mapping.len(), 1);
        assert_eq!(generated.aggregated, HashSet::from([id.to_string()]));
        assert_eq!(
            stored_keys(&id, MY_KEYS, &env.context),
            generated.clone().into()
        );

        assert!(!step
            .can_advance(&protocol, &participants, &env.context)
            .unwrap());
        assert_eq!(
            step.verify_received(
                data,
                msg_type,
                &participant,
                &protocol,
                &participants,
                &mut env.context,
                true,
            )
            .unwrap(),
            ResultDisposition::Success
        );
        assert!(step
            .can_advance(&protocol, &participants, &env.context)
            .unwrap());

        step.on_step_complete(&protocol, &participants, &mut env.context)
            .unwrap();

        let completed = stored_keys(&id, MY_KEYS, &env.context);
        let aggregate = completed.computed_aggregated[&id.to_string()];
        assert_eq!(
            aggregate,
            *ParticipantKeys::from(generated)
                .get_public(&id.to_string())
                .unwrap()
        );
        assert_eq!(
            env.context
                .globals
                .get_var(&id, FINAL_AGGREGATED_KEY)
                .unwrap()
                .unwrap()
                .pubkey()
                .unwrap(),
            aggregate
        );
    }

    #[test]
    fn handles_empty_generation_and_rejects_invalid_received_data() {
        let mut env = TestProgramContextEnv::new("keys-step-validation").unwrap();
        let dir = TestStorageDir::new("keys-step-validation-protocol");
        let step = KeysStep::new();
        let storage = dir.storage();

        let empty_id = Uuid::new_v4();
        let mut empty_protocol = protocol(PROGRAM_TYPE_GC_GENERATION, empty_id, storage.clone());
        let (empty_data, empty_type) = step
            .generate_data(&mut empty_protocol, &mut env.context)
            .unwrap()
            .unwrap();
        assert_eq!(empty_type, CommsMessageType::Keys);
        assert_eq!(
            serde_json::from_value::<ParticipantKeyDeclaration>(empty_data).unwrap(),
            ParticipantKeyDeclaration::empty()
        );

        let id = Uuid::new_v4();
        let protocol = protocol(PROGRAM_TYPE_AGGREGATED_KEY, id, storage);
        let participant = env.self_address().unwrap();
        let participants = vec![participant.clone()];
        let valid = serde_json::to_value(ParticipantKeyDeclaration::empty()).unwrap();

        assert_eq!(
            step.verify_received(
                valid.clone(),
                CommsMessageType::PublicNonces,
                &participant,
                &protocol,
                &participants,
                &mut env.context,
                false,
            )
            .unwrap(),
            ResultDisposition::Retry(RetryReason::SetupNotReady)
        );
        assert!(!step
            .has_participant_data(&env.context.globals, &id, 0)
            .unwrap());
        assert_eq!(
            step.verify_received(
                valid.clone(),
                CommsMessageType::Keys,
                &participant,
                &protocol,
                &participants,
                &mut env.context,
                false,
            )
            .unwrap(),
            ResultDisposition::Retry(RetryReason::MissingSetupPrerequisite)
        );

        assert_eq!(
            step.verify_received(
                serde_json::json!({"not": "participant keys"}),
                CommsMessageType::Keys,
                &participant,
                &protocol,
                &participants,
                &mut env.context,
                false,
            )
            .unwrap(),
            ResultDisposition::fail_peer(PeerSetupFault {
                peer: participant.pubkey_hash.clone(),
                reason: PeerSetupFaultReason::MalformedMessage,
            })
        );

        let injected_derived_key = serde_json::json!({
            "mapping": {},
            "aggregated": [],
            "computed_aggregated": {}
        });
        assert_eq!(
            step.verify_received(
                injected_derived_key,
                CommsMessageType::Keys,
                &participant,
                &protocol,
                &participants,
                &mut env.context,
                false,
            )
            .unwrap(),
            ResultDisposition::fail_peer(PeerSetupFault {
                peer: participant.pubkey_hash.clone(),
                reason: PeerSetupFaultReason::MalformedMessage,
            })
        );

        let mut outsider = participant.clone();
        outsider.pubkey_hash = "unknown-participant".to_string();
        assert_eq!(
            step.verify_received(
                valid,
                CommsMessageType::Keys,
                &outsider,
                &protocol,
                &participants,
                &mut env.context,
                false,
            )
            .unwrap(),
            ResultDisposition::NoOp(NoOpReason::UnauthorizedSender)
        );
    }

    #[test]
    fn rejects_received_winternitz_keys_that_do_not_match_their_message_size() {
        let mut env = TestProgramContextEnv::new("keys-step-winternitz").unwrap();
        let dir = TestStorageDir::new("keys-step-winternitz-protocol");
        let step = KeysStep::new();
        let id = Uuid::new_v4();
        let mut protocol = protocol(PROGRAM_TYPE_GC_GENERATION, id, dir.storage());
        step.generate_data(&mut protocol, &mut env.context).unwrap();
        let participant = env.self_address().unwrap();
        let participants = vec![participant.clone()];

        let key = env
            .context
            .key_manager
            .next_winternitz(32, WinternitzType::HASH160)
            .unwrap();
        let edited = |edit: &dyn Fn(&mut Value)| {
            let mut value = serde_json::to_value(&key).unwrap();
            edit(&mut value);
            serde_json::from_value::<WinternitzPublicKey>(value).unwrap()
        };
        let extra_hash = edited(&|value| {
            let hashes = value["hashes"].as_array_mut().unwrap();
            hashes.push(hashes[0].clone());
        });
        let missing_hashes = edited(&|value| {
            value["hashes"].as_array_mut().unwrap().truncate(10);
        });
        let declaration = |key: WinternitzPublicKey| {
            serde_json::to_value(
                ParticipantKeyDeclaration::new(
                    vec![("wots".to_string(), PublicKeyType::Winternitz(key))],
                    vec![],
                )
                .unwrap(),
            )
            .unwrap()
        };
        let mut verify = |data: Value| {
            step.verify_received(
                data,
                CommsMessageType::Keys,
                &participant,
                &protocol,
                &participants,
                &mut env.context,
                false,
            )
            .unwrap()
        };

        for malformed in [extra_hash, missing_hashes] {
            assert_eq!(
                verify(declaration(malformed)),
                ResultDisposition::fail_peer(PeerSetupFault {
                    peer: participant.pubkey_hash.clone(),
                    reason: PeerSetupFaultReason::InvalidSetupContribution,
                })
            );
        }
        assert_eq!(verify(declaration(key.clone())), ResultDisposition::Success);
    }

    #[test]
    fn aggregation_rejects_malformed_key_sets() {
        let mut env = TestProgramContextEnv::new("keys-step-malformed-sets").unwrap();
        let name = "aggregate".to_string();
        let key = env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let valid =
            ParticipantKeys::new(vec![(name.clone(), key.into())], vec![name.clone()]).unwrap();

        let inconsistent = ParticipantKeys::empty().unwrap();
        assert!(matches!(
            KeysStep::compute_aggregated_keys(&valid, &[inconsistent], &mut env.context),
            Err(BitVMXError::InvalidMessage(message)) if message.contains("inconsistent")
        ));

        let missing_own_key = ParticipantKeys::new(vec![], vec![name.clone()]).unwrap();
        assert!(matches!(
            KeysStep::compute_aggregated_keys(
                &missing_own_key,
                &[missing_own_key.clone()],
                &mut env.context,
            ),
            Err(BitVMXError::InvalidMessage(message)) if message.contains("My key")
        ));

        let participant_missing_mapping = ParticipantKeys::new(vec![], vec![name]).unwrap();
        assert!(matches!(
            KeysStep::compute_aggregated_keys(
                &valid,
                &[participant_missing_mapping],
                &mut env.context,
            ),
            Err(BitVMXError::InvalidMessage(message)) if message.contains("missing key")
        ));
    }

    #[test]
    fn aggregation_uses_musig_for_multiple_participants() {
        let mut env = TestProgramContextEnv::new("keys-step-multisig").unwrap();
        let name = "aggregate".to_string();
        let first = env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let second = env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let my_keys =
            ParticipantKeys::new(vec![(name.clone(), first.into())], vec![name.clone()]).unwrap();
        let other_keys =
            ParticipantKeys::new(vec![(name.clone(), second.into())], vec![name.clone()]).unwrap();

        let computed = KeysStep::compute_aggregated_keys(
            &my_keys,
            &[my_keys.clone(), other_keys],
            &mut env.context,
        )
        .unwrap();
        assert!(computed.contains_key(&name));
    }

    #[test]
    fn completion_rejects_missing_or_inconsistent_keys() {
        let mut env = TestProgramContextEnv::new("keys-step-completion-errors").unwrap();
        let dir = TestStorageDir::new("keys-step-completion-errors-protocol");
        let step = KeysStep::new();
        let storage = dir.storage();
        let participant = env.self_address().unwrap();
        let participants = vec![participant];

        let missing_id = Uuid::new_v4();
        let missing_protocol = protocol(PROGRAM_TYPE_AGGREGATED_KEY, missing_id, storage.clone());
        let err = step
            .on_step_complete(&missing_protocol, &participants, &mut env.context)
            .unwrap_err();
        assert!(
            matches!(err, BitVMXError::InvalidMessage(message) if message.contains("Missing keys"))
        );

        let id = Uuid::new_v4();
        let protocol = protocol(PROGRAM_TYPE_AGGREGATED_KEY, id, storage);
        let name = id.to_string();
        let my_key = env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let other_key = env
            .context
            .key_manager
            .next_keypair(BitcoinKeyType::P2tr)
            .unwrap();
        let my_keys =
            ParticipantKeys::new(vec![(name.clone(), my_key.into())], vec![name.clone()]).unwrap();
        let participant_keys =
            ParticipantKeys::new(vec![(name.clone(), other_key.into())], vec![name.clone()])
                .unwrap();
        env.context
            .globals
            .set_var(
                &id,
                MY_KEYS,
                VariableTypes::String(serde_json::to_string(&my_keys).unwrap()),
            )
            .unwrap();
        step.store_participant_data(
            &env.context.globals,
            &id,
            0,
            &serde_json::to_string(&ParticipantKeyDeclaration::from(&participant_keys)).unwrap(),
        )
        .unwrap();

        let err = step
            .on_step_complete(&protocol, &participants, &mut env.context)
            .unwrap_err();
        assert!(
            matches!(err, BitVMXError::InvalidMessage(message) if message.contains("not present"))
        );
    }
}
