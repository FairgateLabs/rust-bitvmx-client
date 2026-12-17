//! Shared with `rust-bitvmx-client-types` — this file is copied verbatim on release.
//! Node-only code does not belong here; put it in the sibling `mod.rs`.

use serde::{de::DeserializeOwned, Serialize};
use uuid::Uuid;

use crate::{
    errors::BitVMXError,
    program::{participant::ParticipantRole, variables::VariableTypes},
    types::IncomingBitVMXApiMessages,
};

use super::types::{
    AdvanceFundsRegistered, AdvanceFundsRequest, Committee, DisputeCoreData, DisputeTxNotification,
    FullPenalizationData, FundsAdvanceSPV, FundsAdvanced, InitData, MerkleTree, PegInRequest,
    PegOutAccepted, PegOutRequest, PenalizedMember, RejectPeginData, UnionSPVNotification,
    ADVANCE_FUNDS_REQUEST, COMMITTEE, DISPUTE_CORE_DATA, DISPUTE_TX_NOTIFICATION,
    FULL_PENALIZATION_DATA, FUNDS_ADVANCED, FUNDS_ADVANCE_SPV, INIT_DATA, MERKLE_TREE,
    PEGIN_REQUEST, PEGOUT_ACCEPTED, PEGOUT_REQUEST, REJECT_PEGIN_DATA, UNION_SPV_NOTIFICATION,
};

/// Transport for union messages carried over `IncomingBitVMXApiMessages::SetVar`/`GetVar`.
/// `KEY` must always name an existing `pub const` from `union::types` — never a re-typed literal.
pub trait UnionMessage: Serialize + DeserializeOwned + Sized {
    const KEY: &'static str;

    fn to_set_var(&self, id: Uuid) -> Result<IncomingBitVMXApiMessages, BitVMXError> {
        Ok(IncomingBitVMXApiMessages::SetVar(
            id,
            Self::KEY.to_string(),
            VariableTypes::String(serde_json::to_string(self)?),
        ))
    }

    fn get_var_msg(id: Uuid) -> IncomingBitVMXApiMessages {
        IncomingBitVMXApiMessages::GetVar(id, Self::KEY.to_string())
    }

    fn from_var(value: &VariableTypes) -> Result<Self, BitVMXError> {
        match value {
            VariableTypes::String(json) => Ok(serde_json::from_str(json)?),
            other => Err(BitVMXError::InvalidVariableType(format!("{:?}", other))),
        }
    }
}

impl UnionMessage for Committee {
    const KEY: &'static str = COMMITTEE;
}

impl UnionMessage for DisputeCoreData {
    const KEY: &'static str = DISPUTE_CORE_DATA;
}

impl UnionMessage for InitData {
    const KEY: &'static str = INIT_DATA;
}

impl UnionMessage for PegInRequest {
    const KEY: &'static str = PEGIN_REQUEST;
}

impl UnionMessage for RejectPeginData {
    const KEY: &'static str = REJECT_PEGIN_DATA;
}

impl UnionMessage for PegOutRequest {
    const KEY: &'static str = PEGOUT_REQUEST;
}

impl UnionMessage for PegOutAccepted {
    const KEY: &'static str = PEGOUT_ACCEPTED;
}

impl UnionMessage for AdvanceFundsRequest {
    const KEY: &'static str = ADVANCE_FUNDS_REQUEST;
}

impl UnionMessage for FundsAdvanced {
    const KEY: &'static str = FUNDS_ADVANCED;
}

impl UnionMessage for FundsAdvanceSPV {
    const KEY: &'static str = FUNDS_ADVANCE_SPV;
}

impl UnionMessage for UnionSPVNotification {
    const KEY: &'static str = UNION_SPV_NOTIFICATION;
}

impl UnionMessage for DisputeTxNotification {
    const KEY: &'static str = DISPUTE_TX_NOTIFICATION;
}

impl UnionMessage for FullPenalizationData {
    const KEY: &'static str = FULL_PENALIZATION_DATA;
}

impl UnionMessage for MerkleTree {
    const KEY: &'static str = MERKLE_TREE;
}

impl AdvanceFundsRegistered {
    pub fn key(slot_index: usize) -> String {
        Self::name(slot_index)
    }
}

impl PenalizedMember {
    pub fn key(index: usize, role: &ParticipantRole) -> String {
        Self::name(index, role)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Guards the pairing between each `UnionMessage::KEY` const and the type's own `name()`.
    /// `round_trip_via_set_var` compares the emitted key against the same const it was built
    /// from, so it stays green even if an impl is wired to the wrong const (e.g. `InitData` ->
    /// `PEGIN_REQUEST`). `name()` is derived independently, so this is the only mechanical
    /// guard against that mis-pairing.
    #[test]
    fn key_matches_name() {
        assert_eq!(Committee::KEY, Committee::name());
        assert_eq!(DisputeCoreData::KEY, DisputeCoreData::name());
        assert_eq!(InitData::KEY, InitData::name());
        assert_eq!(PegInRequest::KEY, PegInRequest::name());
        assert_eq!(RejectPeginData::KEY, RejectPeginData::name());
        assert_eq!(PegOutRequest::KEY, PegOutRequest::name());
        assert_eq!(PegOutAccepted::KEY, PegOutAccepted::name());
        assert_eq!(AdvanceFundsRequest::KEY, AdvanceFundsRequest::name());
        assert_eq!(FundsAdvanced::KEY, FundsAdvanced::name());
        assert_eq!(FundsAdvanceSPV::KEY, FundsAdvanceSPV::name());
        assert_eq!(UnionSPVNotification::KEY, UnionSPVNotification::name());
        assert_eq!(FullPenalizationData::KEY, FullPenalizationData::name());
        assert_eq!(MerkleTree::KEY, MerkleTree::name());
    }

    #[test]
    fn round_trip_via_set_var() {
        let committee_id = Uuid::new_v4();
        let msg = FullPenalizationData { committee_id };

        let set_var = msg.to_set_var(Uuid::nil()).unwrap();
        let payload = match set_var {
            IncomingBitVMXApiMessages::SetVar(id, key, value) => {
                assert_eq!(id, Uuid::nil());
                assert_eq!(key, FullPenalizationData::KEY);
                value
            }
            other => panic!("unexpected variant: {:?}", other),
        };

        let round_tripped = FullPenalizationData::from_var(&payload).unwrap();
        assert_eq!(round_tripped.committee_id, committee_id);
    }

    #[test]
    fn merkle_tree_round_trips_via_set_var() {
        let txid: bitcoin::Txid = "12".repeat(32).parse().unwrap();
        let message = MerkleTree {
            committee_id: Uuid::new_v4(),
            merkle_root: format!("0x{}", "34".repeat(32)),
            proofs: std::collections::BTreeMap::from([(
                txid,
                vec![format!("0x{}", "56".repeat(32))],
            )]),
        };
        let program_id = Uuid::new_v4();
        let IncomingBitVMXApiMessages::SetVar(id, key, value) =
            message.to_set_var(program_id).unwrap()
        else {
            panic!("Expected SetVar");
        };
        assert_eq!(id, program_id);
        assert_eq!(key, MERKLE_TREE);
        assert_eq!(MerkleTree::from_var(&value).unwrap(), message);
        let json: serde_json::Value = serde_json::from_str(&value.string().unwrap()).unwrap();
        assert_eq!(json["merkle_root"], message.merkle_root);
        assert_eq!(
            json["proofs"][txid.to_string()][0],
            message.proofs[&txid][0]
        );
    }
}
