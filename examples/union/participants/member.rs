use crate::wallet::helper::print_link;
use crate::{
    macros::wait_for_message_blocking,
    setup::{
        accept_pegin_setup::AcceptPegInSetup, advance_funds_setup::AdvanceFunds,
        dispute_channel_setup::DisputeChannelSetup, dispute_core_setup::DisputeCoreSetup,
        full_penalization_setup::FullPenalizationSetup, reject_pegin_setup::RejectPegin,
        user_take_setup::UserTakeSetup,
    },
    wait_until_msg,
};
use anyhow::Result;
use bitcoin::{address::NetworkUnchecked, PublicKey, ScriptBuf, Transaction, Txid};
use bitvmx_broker::identification::allow_list::AllowList;
// use bitvmx_client::bitvmx::SEND_NEW_BLOCK_NEWS;
use bitvmx_client::{
    client::BitVMXClient,
    config::Config,
    program::{
        participant::{CommsAddress, ParticipantRole},
        protocols::union::{
            common::{
                get_advance_funds_pid, get_dispute_core_pid, get_dispute_pair_aggregated_key_pid,
                get_dispute_pair_key_name, indexed_name,
            },
            dispute_core::PEGOUT_ID,
            types::{
                AdvanceFundsRegistered, MemberData, PacketSettings, PegInAccepted, PegOutAccepted,
                ADVANCE_FUNDS_INPUT, PEGOUT_ACCEPTED, REIMBURSEMENT_KICKOFF_TX,
            },
        },
        variables::{PartialUtxo, VariableTypes},
    },
    types::{IncomingBitVMXApiMessages, OutgoingBitVMXApiMessages::*},
};
use bitvmx_wallet::wallet::Destination;
use core::clone::Clone;
use protocol_builder::types::{OutputType, Utxo};
use std::collections::HashMap;
use std::thread;
use tracing::{debug, info};
use uuid::Uuid;

#[derive(Clone)]
pub struct FundingAmount {
    pub speedup: u64,
    pub protocol_funding: u64,
    pub advance_funds: u64,
}

pub struct FundingUtxos {
    pub speedup: PartialUtxo,
    pub operator_funding: PartialUtxo,
    pub advance_funds: PartialUtxo,
}

#[derive(Clone)]
pub struct Keyring {
    pub take_pubkey: Option<PublicKey>,
    pub dispute_pubkey: Option<PublicKey>,
    pub take_aggregated_key: Option<PublicKey>,
    pub dispute_aggregated_key: Option<PublicKey>,
    pub communication_pubkey: Option<PublicKey>,
    pub pairwise_keys: HashMap<CommsAddress, PublicKey>,
}

#[derive(Clone)]
pub struct Member {
    pub id: String,
    pub role: ParticipantRole,
    pub config: Config,
    pub address: Option<CommsAddress>,
    pub bitvmx: BitVMXClient,
    pub keyring: Keyring,
}

impl Member {
    pub fn new(id: &str, role: ParticipantRole) -> Result<Self> {
        let config = Config::new(Some(format!("config/{}.yaml", id)))?;
        let allow_list = AllowList::from_file(&config.broker.allow_list)?;
        let bitvmx = BitVMXClient::new(
            &config.components,
            &config.broker,
            &config.testing.l2,
            allow_list,
        )?;

        // Uncomment if NewBlock messages to L2 are required
        // bitvmx.set_global_var(SEND_NEW_BLOCK_NEWS, VariableTypes::Bool(true))?;

        Ok(Self {
            id: id.to_string(),
            role,
            config,
            address: None,
            bitvmx,
            keyring: Keyring {
                take_pubkey: None,
                dispute_pubkey: None,
                take_aggregated_key: None,
                dispute_aggregated_key: None,
                communication_pubkey: None,
                pairwise_keys: HashMap::new(),
            },
        })
    }

    pub fn get_peer_info(&mut self) -> Result<CommsAddress> {
        self.bitvmx.get_comm_info(Uuid::new_v4())?;
        thread::sleep(std::time::Duration::from_secs(5));
        let addr = wait_until_msg!(&self.bitvmx, CommInfo(_, _addr) => _addr);

        self.address = Some(addr.clone());
        Ok(addr)
    }

    pub fn setup_member_keys(&mut self) -> Result<(PublicKey, PublicKey, PublicKey)> {
        // TODO what id should we use for these keys?
        let id = Uuid::new_v4();
        self.bitvmx.get_pubkey(id, true)?;
        let take_pubkey = wait_until_msg!(&self.bitvmx, PubKey(_, _key) => _key);
        debug!(id = self.id, take_pubkey = ?take_pubkey, "Take pubkey");

        let id = Uuid::new_v4();
        self.bitvmx.get_pubkey(id, true)?;
        let dispute_pubkey = wait_until_msg!(&self.bitvmx, PubKey(_, _key) => _key);
        debug!(id = self.id, dispute_pubkey = ?dispute_pubkey, "Dispute pubkey");

        let id = Uuid::new_v4();
        self.bitvmx.get_pubkey(id, true)?;
        let communication_pubkey = wait_until_msg!(&self.bitvmx, PubKey(_, _key) => _key);
        debug!(id = self.id, communication_pubkey = ?communication_pubkey, "Communication pubkey");

        self.keyring.take_pubkey = Some(take_pubkey);
        self.keyring.dispute_pubkey = Some(dispute_pubkey);
        self.keyring.communication_pubkey = Some(communication_pubkey);

        info!(
            "Member keys setup complete: take_pubkey: {}, dispute_pubkey: {}, communication_pubkey: {}",
            take_pubkey.to_string(),
            dispute_pubkey.to_string(),
            communication_pubkey.to_string()
        );

        Ok((take_pubkey, dispute_pubkey, communication_pubkey))
    }

    // pub fn setup_member_keys(&mut self) -> Result<(PublicKey, PublicKey, PublicKey)> {
    //     // For regtest/testing, use deterministic UUIDs based on member id so keys are reproducible
    //     // This allows cross-system testing with smart contracts
    //     let is_deterministic = self.config.bitcoin.network == bitcoin::Network::Regtest;

    //     let (take_key_id, dispute_key_id, comm_key_id) = if is_deterministic {
    //         // Use deterministic UUIDs based on member ID for reproducibility
    //         // Hash the member ID string to get a u32
    //         let id_hash: u32 = self.id.bytes().fold(0u32, |acc, b| acc.wrapping_add(b as u32));

    //         (
    //             Uuid::parse_str(&format!("00000000-0000-0000-0000-{:012x}", (id_hash as u64) << 8 | 1)).unwrap(),
    //             Uuid::parse_str(&format!("00000000-0000-0000-0000-{:012x}", (id_hash as u64) << 8 | 2)).unwrap(),
    //             Uuid::parse_str(&format!("00000000-0000-0000-0000-{:012x}", (id_hash as u64) << 8 | 3)).unwrap(),
    //         )
    //     } else {
    //         (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4())
    //     };

    //     self.bitvmx.get_pubkey(take_key_id, true)?;
    //     let take_pubkey = wait_until_msg!(&self.bitvmx, PubKey(_, _key) => _key);
    //     debug!(id = self.id, take_pubkey = ?take_pubkey, take_key_uuid = ?take_key_id, "Take pubkey");

    //     self.bitvmx.get_pubkey(dispute_key_id, true)?;
    //     let dispute_pubkey = wait_until_msg!(&self.bitvmx, PubKey(_, _key) => _key);
    //     debug!(id = self.id, dispute_pubkey = ?dispute_pubkey, dispute_key_uuid = ?dispute_key_id, "Dispute pubkey");

    //     self.bitvmx.get_pubkey(comm_key_id, true)?;
    //     let communication_pubkey = wait_until_msg!(&self.bitvmx, PubKey(_, _key) => _key);
    //     debug!(id = self.id, communication_pubkey = ?communication_pubkey, comm_key_uuid = ?comm_key_id, "Communication pubkey");

    //     self.keyring.take_pubkey = Some(take_pubkey);
    //     self.keyring.dispute_pubkey = Some(dispute_pubkey);
    //     self.keyring.communication_pubkey = Some(communication_pubkey);

    //     info!(
    //         "Member keys setup complete: take_pubkey: {}, dispute_pubkey: {}, communication_pubkey: {}",
    //         take_pubkey.to_string(),
    //         dispute_pubkey.to_string(),
    //         communication_pubkey.to_string()
    //     );

    //     Ok((take_pubkey, dispute_pubkey, communication_pubkey))
    // }

    pub fn setup_committee_keys(
        &mut self,
        addresses: &Vec<CommsAddress>,
        members: &Vec<MemberData>,
        take_aggregation_id: Uuid,
        dispute_aggregation_id: Uuid,
        committee_id: Uuid,
    ) -> Result<()> {
        self.make_aggregated_keys(
            addresses,
            members,
            take_aggregation_id,
            dispute_aggregation_id,
        )?;

        self.make_pairwise_keys(addresses, members, committee_id)?;

        Ok(())
    }

    pub fn setup_dispute_core(
        &mut self,
        committee_id: Uuid,
        members: &Vec<MemberData>,
        funding_utxos_per_member: &HashMap<PublicKey, PartialUtxo>,
        addresses: &Vec<CommsAddress>,
        stream_denomination: u64,
        settings: PacketSettings,
    ) -> Result<()> {
        info!(
            id = self.id,
            "Setting up dispute core for member {}", self.id
        );

        DisputeCoreSetup::setup(
            committee_id,
            &self.id,
            &members.clone(),
            self.keyring.take_aggregated_key.unwrap(),
            self.keyring.dispute_aggregated_key.unwrap(),
            &self.bitvmx,
            funding_utxos_per_member,
            addresses,
            stream_denomination,
            settings,
        )?;

        for i in 0..members.len() {
            // Wait for the dispute core setup to complete
            let program_id =
                wait_until_msg!(&self.bitvmx, SetupCompleted(_program_id) => _program_id);
            info!(id = self.id, program_id = ?program_id, "Dispute core setup completed for operator index {}", i);
        }

        Ok(())
    }

    pub fn setup_dispute_channel(
        &mut self,
        committee_id: Uuid,
        members: &Vec<MemberData>,
        addresses: &Vec<CommsAddress>,
    ) -> Result<()> {
        info!(
            id = self.id,
            "Setting up dispute channels for member {}", self.id
        );

        let total_setups = DisputeChannelSetup::setup(
            self.get_my_index(addresses)?,
            &self.keyring.pairwise_keys,
            &self.bitvmx,
            members,
            committee_id,
            addresses,
        )?;

        let wait_time = total_setups as u64 * 20; // Assuming each setup takes around 5 seconds, adjust as needed
        info!(
            "Waiting {} seconds to complete {} dispute channel setups...",
            wait_time, total_setups
        );
        thread::sleep(std::time::Duration::from_secs(wait_time));

        for i in 0..total_setups {
            info!(
                id = self.id,
                "Waiting for dispute channel setup {} to complete...",
                i + 1
            );
            let program_id =
                wait_until_msg!(&self.bitvmx, SetupCompleted(_program_id) => _program_id);
            info!(id = self.id, program_id = ?program_id, "Dispute channel setup completed. Number: {}. Missing: {}", i + 1, total_setups - i - 1);
        }

        info!(
            id = self.id,
            "Dispute channels {} setups completed", total_setups
        );
        Ok(())
    }

    fn get_my_index(&self, addresses: &Vec<CommsAddress>) -> Result<usize> {
        let my_address = self.address()?.clone();
        for (index, addr) in addresses.iter().enumerate() {
            if *addr == my_address {
                return Ok(index);
            }
        }
        Err(anyhow::anyhow!(
            "Member address {} not found in addresses list for {}",
            my_address,
            self.id
        ))
    }

    pub fn accept_pegin(
        &mut self,
        members: &Vec<MemberData>,
        request_pegin_txid: Txid,
        request_pegin_amount: u64,
        accept_pegin_sighash: &[u8],
        committee_id: Uuid,
        slot_index: usize,
        rootstock_address: String,
        reimbursement_pubkey: PublicKey,
        addresses: &Vec<CommsAddress>,
    ) -> Result<PegInAccepted> {
        info!(id = self.id, "Accepting peg-in");
        AcceptPegInSetup::setup(
            &self.id,
            &self.role,
            members,
            request_pegin_txid,
            request_pegin_amount,
            accept_pegin_sighash,
            self.keyring.take_aggregated_key.unwrap(),
            &self.bitvmx,
            committee_id,
            slot_index,
            rootstock_address,
            reimbursement_pubkey,
            addresses,
        )?;

        // Sent to L2 right before SetupCompleted
        let pegin_accepted = self.wait_for_json_variable("pegin_accepted")?;

        let program_id = wait_until_msg!(&self.bitvmx, SetupCompleted(_program_id) => _program_id);
        info!(id = "AcceptPegInSetup", program_id = ?program_id, "Accept pegin setup completed (from member)");

        Ok(pegin_accepted)
    }

    pub fn setup_full_penalization(
        &mut self,
        committee_id: Uuid,
        addresses: &Vec<CommsAddress>,
    ) -> Result<()> {
        info!(id = self.id, "Setting up full penalization protocol");
        FullPenalizationSetup::setup(&self.id, &self.bitvmx, committee_id, addresses)?;

        let program_id = wait_until_msg!(&self.bitvmx, SetupCompleted(_program_id) => _program_id);
        info!(id = "FullPenalizationSetup", program_id = ?program_id, "Full penalization setup completed (from member)");

        Ok(())
    }

    pub fn request_pegout(
        &mut self,
        committee_id: Uuid,
        slot_index: usize,
        amount: u64,
        pegout_id: Vec<u8>,
        user_pubkey: PublicKey,
        user_take_sighash: &[u8],
        addresses: &Vec<CommsAddress>,
    ) -> Result<PegOutAccepted> {
        UserTakeSetup::setup(
            committee_id,
            slot_index,
            amount,
            pegout_id,
            user_pubkey,
            user_take_sighash,
            self.keyring.take_aggregated_key.unwrap(),
            &self.id,
            &self.bitvmx,
            addresses,
        )?;

        // Sent to L2 right before SetupCompleted
        let pegout_accepted = self.wait_for_json_variable(PEGOUT_ACCEPTED)?;

        // Wait for the UserTake setup to complete
        let program_id = wait_until_msg!(&self.bitvmx, SetupCompleted(_program_id) => _program_id);
        info!(id = self.id, program_id = ?program_id, "UserTake setup completed (from member)");

        Ok(pegout_accepted)
    }

    /// Waits for the JSON `Variable` named `name` that a protocol sends to L2.
    fn wait_for_json_variable<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<T> {
        let msg = wait_for_message_blocking(
            &self.bitvmx,
            |msg| matches!(msg, Variable(_, var_name, _) if var_name == name),
        )?;
        match msg {
            Variable(_, _, VariableTypes::String(json)) => Ok(serde_json::from_str(&json)?),
            _ => Err(anyhow::anyhow!(
                "Expected {} String variable, got {:?}",
                name,
                msg
            )),
        }
    }

    pub fn advance_funds(
        &mut self,
        committee_id: Uuid,
        slot_index: usize,
        user_pubkey: PublicKey,
        pegout_id: Vec<u8>,
        selected_operator_pubkey: PublicKey,
        fee: u64,
    ) -> Result<()> {
        info!(
            id = self.id,
            "Advancing funds to user public key {}",
            user_pubkey.to_string()
        );

        let protocol_id = get_advance_funds_pid(committee_id, slot_index);

        AdvanceFunds::setup(
            &self.bitvmx,
            protocol_id,
            committee_id,
            slot_index,
            user_pubkey,
            selected_operator_pubkey,
            self.keyring.take_pubkey.unwrap(),
            pegout_id.clone(),
            self.address()?.clone(),
            fee,
        )?;

        Ok(())
    }

    pub fn advance_funds_registered(
        &self,
        committee_id: Uuid,
        slot_index: usize,
        pegout_id: Vec<u8>,
        operator_pubkey: &PublicKey,
        txid: &Txid,
    ) -> Result<()> {
        let key = AdvanceFundsRegistered::name(slot_index);
        let data = AdvanceFundsRegistered {
            committee_id: committee_id,
            slot_index,
            pegout_id: pegout_id.clone(),
            operator_pubkey: operator_pubkey.clone(),
            txid: txid.clone(),
        };

        self.bitvmx.set_var(
            committee_id,
            &key,
            VariableTypes::String(serde_json::to_string(&data)?),
        )
    }

    fn make_aggregated_keys(
        &mut self,
        addresses: &Vec<CommsAddress>,
        members: &Vec<MemberData>,
        take_aggregation_id: Uuid,
        dispute_aggregation_id: Uuid,
    ) -> Result<()> {
        let members_take_pubkeys: Vec<PublicKey> = members.iter().map(|m| m.take_key).collect();
        let members_dispute_pubkeys: Vec<PublicKey> =
            members.iter().map(|m| m.dispute_key).collect();

        let take_aggregated_key = self.setup_key(
            take_aggregation_id,
            addresses.clone(),
            Some(members_take_pubkeys),
        )?;

        self.keyring.take_aggregated_key = Some(take_aggregated_key);

        let dispute_aggregated_key = self.setup_key(
            dispute_aggregation_id,
            addresses.clone(),
            Some(members_dispute_pubkeys),
        )?;

        self.keyring.dispute_aggregated_key = Some(dispute_aggregated_key);

        Ok(())
    }

    fn make_pairwise_keys(
        &mut self,
        addresses: &Vec<CommsAddress>,
        members: &Vec<MemberData>,
        committee_id: Uuid,
    ) -> Result<()> {
        let my_address = self.address()?.clone();
        let my_index = self.get_my_index(addresses)?;
        let my_role = members[my_index].role.clone();
        let prover = my_role == ParticipantRole::Prover;

        for partner_index in 0..members.len() {
            if partner_index == my_index
                || (!prover && members[partner_index].role != ParticipantRole::Prover)
            {
                // Skip myself and watchtowers pairs
                continue;
            }

            let partner_address = addresses[partner_index].clone();

            // Setup participants in deterministic order, the one with the lower index first
            let participants = if my_index < partner_index {
                vec![my_address.clone(), partner_address.clone()]
            } else {
                vec![partner_address.clone(), my_address.clone()]
            };

            // Deterministic id: committee_id + ordered indices + tag
            let aggregation_id =
                get_dispute_pair_aggregated_key_pid(committee_id, my_index, partner_index);
            let pairwise_key = self.setup_key(aggregation_id, participants.to_vec(), None)?;

            self.bitvmx.set_var(
                committee_id,
                &get_dispute_pair_key_name(my_index, partner_index),
                VariableTypes::PubKey(pairwise_key.clone()),
            )?;

            self.keyring
                .pairwise_keys
                .insert(partner_address.clone(), pairwise_key);

            let pair_members = format!("{}<>{}", my_index, partner_index);
            info!(
                members = %pair_members,
                pair_id = ?aggregation_id,
                peer = ?partner_address,
                key = %pairwise_key.to_string(),
                "Generated dispute-channel pair aggregated key"
            );
        }
        Ok(())
    }

    fn setup_key(
        &mut self,
        aggregation_id: Uuid,
        addresses: Vec<CommsAddress>,
        public_keys: Option<Vec<PublicKey>>,
    ) -> Result<PublicKey> {
        debug!(
            id = self.id,
            aggregation_id = ?aggregation_id,
            addresses = ?addresses,
            "Setting up aggregated key"
        );

        self.bitvmx
            .setup_key(aggregation_id, addresses, public_keys, 0, None)?;

        let aggregated_key = wait_until_msg!(&self.bitvmx, AggregatedPubkey(_, _key) => _key);
        debug!(
            id = self.id,
            "Key setup complete {}",
            aggregated_key.to_string()
        );

        Ok(aggregated_key)
    }

    /// Get own address
    fn address(&self) -> Result<&CommsAddress> {
        self.address
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Member address not set for {}", self.id))
    }

    pub fn get_funding_address(&self) -> Result<bitcoin::Address<NetworkUnchecked>> {
        self.bitvmx.get_funding_address(Uuid::new_v4())?;
        thread::sleep(std::time::Duration::from_secs(1));
        let address = wait_until_msg!(&self.bitvmx, FundingAddress(_, _address) => _address);
        Ok(address)
    }

    pub fn get_funding_balance(&self) -> Result<u64> {
        self.bitvmx.get_funding_balance(Uuid::new_v4())?;
        thread::sleep(std::time::Duration::from_secs(1));
        let amount = wait_until_msg!(&self.bitvmx, FundingBalance(_, _amount) => _amount);
        Ok(amount)
    }

    pub fn send_funds(&self, amount: u64, address: String, fee_rate: Option<u64>) -> Result<Txid> {
        self.bitvmx.send_funds(
            Uuid::new_v4(),
            Destination::Address(address, amount),
            fee_rate,
        )?;
        self.bitvmx.get_funding_address(Uuid::new_v4())?;
        thread::sleep(std::time::Duration::from_secs(1));
        let txid = wait_until_msg!(&self.bitvmx, FundsSent(_, _txid) => _txid);
        Ok(txid)
    }

    pub fn init_funds(&mut self, amounts: FundingAmount) -> Result<FundingUtxos> {
        let id = Uuid::new_v4();
        let fee_rate = self.get_fee_rate();
        let public_key = self.keyring.dispute_pubkey.unwrap();

        // Send funds to the public key
        info!(
            "Funding dispute pubkey of {} with: {}",
            self.id,
            amounts.speedup + amounts.protocol_funding + amounts.advance_funds
        );

        self.bitvmx.send_funds(
            id,
            Destination::Batch(vec![
                Destination::P2WPKH(public_key, amounts.speedup),
                Destination::P2WPKH(public_key, amounts.protocol_funding),
                Destination::P2WPKH(public_key, amounts.advance_funds),
            ]),
            Some(fee_rate),
        )?;

        thread::sleep(std::time::Duration::from_secs(2));
        let txid = wait_until_msg!(
            &self.bitvmx,
            FundsSent(_, _txid) => _txid
        );

        info!("Funded. Txid: {}", txid);
        print_link(self.config.bitcoin.network, txid);

        let wpkh = public_key.wpubkey_hash().expect("key is compressed");
        let script_pubkey = ScriptBuf::new_p2wpkh(&wpkh);
        let speedup_ot = OutputType::SegwitPublicKey {
            value: amounts.speedup.into(),
            script_pubkey: script_pubkey.clone(),
            public_key: public_key,
        };
        let operator_funding_ot = OutputType::SegwitPublicKey {
            value: amounts.protocol_funding.into(),
            script_pubkey: script_pubkey.clone(),
            public_key: public_key,
        };
        let advance_funds_ot = OutputType::SegwitPublicKey {
            value: amounts.advance_funds.into(),
            script_pubkey: script_pubkey.clone(),
            public_key: public_key,
        };

        // Output indexes should match the order in the Destination::Batch above
        Ok(FundingUtxos {
            speedup: (txid, 0, Some(amounts.speedup), Some(speedup_ot)),
            operator_funding: (
                txid,
                1,
                Some(amounts.protocol_funding),
                Some(operator_funding_ot),
            ),
            advance_funds: (txid, 2, Some(amounts.advance_funds), Some(advance_funds_ot)),
        })
    }

    pub fn set_advance_funds_input(&mut self, committee_id: Uuid, utxo: PartialUtxo) -> Result<()> {
        self.bitvmx
            .set_var(committee_id, ADVANCE_FUNDS_INPUT, VariableTypes::Utxo(utxo))?;

        Ok(())
    }

    pub fn set_speedup_funding_utxo(&mut self, utxo: Utxo) -> Result<()> {
        self.bitvmx
            .send_message(IncomingBitVMXApiMessages::SetFundingUtxo(
                Uuid::new_v4(),
                utxo,
            ))?;

        Ok(())
    }

    fn get_fee_rate(&self) -> u64 {
        if self.config.bitcoin.network == bitcoin::Network::Regtest {
            10
        } else {
            1
        }
    }

    pub fn dispatch_transaction_by_name(
        &self,
        protocol_id: Uuid,
        tx_name: String,
    ) -> Result<Transaction> {
        self.bitvmx
            .get_transaction_by_name(protocol_id, tx_name.clone())?;
        let reply = wait_for_message_blocking(&self.bitvmx, |message| match message {
            TransactionInfo(id, name, _) => *id == protocol_id && *name == tx_name,
            NotFound(id, _) => *id == protocol_id,
            _ => false,
        })?;
        let TransactionInfo(_, _, tx) = reply else {
            anyhow::bail!("Transaction {tx_name} is unavailable for program {protocol_id}");
        };
        info!(
            "Protocol handler {} dispatching {}",
            protocol_id,
            tx_name.clone()
        );

        // This method also dispatch speedup transactions if applicable
        self.bitvmx
            .dispatch_transaction_name(protocol_id, tx_name)?;
        thread::sleep(std::time::Duration::from_secs(1));
        Ok(tx)
    }

    pub fn dispatch_reimbursement(
        &self,
        committee_id: Uuid,
        slot_index: usize,
        pegout_id: Vec<u8>,
    ) -> Result<()> {
        let protocol_id = get_dispute_core_pid(committee_id, &self.keyring.take_pubkey.unwrap());

        self.bitvmx.set_var(
            protocol_id,
            &indexed_name(PEGOUT_ID, slot_index),
            VariableTypes::Input(pegout_id.clone()),
        )?;

        let name = indexed_name(REIMBURSEMENT_KICKOFF_TX, slot_index);

        let tx = self.dispatch_transaction_by_name(protocol_id, name)?;
        let txid = tx.compute_txid();
        info!("Dispatched reimbursement kickoff tx: {}", txid);

        Ok(())
    }

    pub fn wait_for_spv_proof(&self, txid: Txid) -> Result<()> {
        let status = wait_until_msg!(&self.bitvmx, Transaction(_, _status, _) => _status);

        info!(
            "Sent {} transaction with {} confirmations.",
            txid,
            status.confirmations()
        );

        info!("Waiting for SPV proof...",);
        let _ = self.bitvmx.get_spv_proof(Uuid::new_v4(), txid);
        let spv_proof = wait_until_msg!(
            &self.bitvmx,
            SPVProof(_, Some(_spv_proof)) => _spv_proof
        );
        info!("SPV proof: {:?}", spv_proof);
        Ok(())
    }

    pub fn reject_pegin(
        &self,
        committee_id: Uuid,
        request_pegin_txid: Txid,
        member_index: usize,
    ) -> Result<()> {
        RejectPegin::setup(
            &self.bitvmx,
            Uuid::new_v4(),
            committee_id,
            member_index,
            request_pegin_txid,
            self.address()?.clone(),
        )?;

        let program_id = wait_until_msg!(&self.bitvmx, SetupCompleted(_program_id) => _program_id);
        info!(id = self.id, program_id = ?program_id, "RejectPegin setup completed for operator index {}", member_index);
        Ok(())
    }
}
