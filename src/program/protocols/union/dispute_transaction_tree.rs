//! Commitment to WT_INIT_CHALLENGE, OP_COSIGN and both claim-success transactions.

use bitcoin::{hashes::Hash, Txid};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use uuid::Uuid;

use super::types::MerkleTree;
use crate::errors::BitVMXError;

/// Stored in the FullPenalization program's globals. The ordered leaves are retained so
/// inclusion paths can be constructed later without loading the DisputeCore graphs.
pub const DISPUTE_TX_MERKLE_TREE: &str = "DISPUTE_TX_MERKLE_TREE";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisputeTransactionTree {
    txids: Vec<Txid>,
    #[serde(with = "hash_hex")]
    root: [u8; 32],
    /// Retain the nodes built by `new` for all subsequent proof requests. Storage keeps
    /// just txids/root; deserializing reconstructs and validates the nodes once.
    #[serde(skip)]
    nodes: Vec<[u8; 32]>,
}

impl<'de> Deserialize<'de> for DisputeTransactionTree {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct StoredTree {
            txids: Vec<Txid>,
            #[serde(with = "hash_hex")]
            root: [u8; 32],
        }
        let stored = StoredTree::deserialize(deserializer)?;
        let tree = Self::new(stored.txids).map_err(serde::de::Error::custom)?;
        if tree.root != stored.root {
            return Err(serde::de::Error::custom(
                "Stored Merkle root does not match its txids",
            ));
        }
        Ok(tree)
    }
}

impl DisputeTransactionTree {
    /// Matches OpenZeppelin's `StandardMerkleTree.of(values, ["bytes32"],
    /// { sortLeaves: false })`, where each value is a txid in Bitcoin display byte order.
    ///
    /// Leaves are keccak256(keccak256(abi.encode(txid))). Parents hash the concatenation
    /// of their two hashes sorted lexicographically. The complete binary tree has no
    /// duplicated padding nodes. The txid list retains member/operator insertion order;
    /// sorted sibling hashing proves membership, not a leaf's position in that list.
    /// Root JSON is conventional EVM `0x`-prefixed hex, without Bitcoin byte reversal.
    pub fn new(txids: Vec<Txid>) -> Result<Self, BitVMXError> {
        let nodes = Self::make_tree(&txids)?;
        let root = nodes[0];
        Ok(Self { txids, root, nodes })
    }

    pub fn txids(&self) -> &[Txid] {
        &self.txids
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// The txid bytes match `BtcHelper.hash256` in the contracts (display byte order).
    /// Solidity: `keccak256(bytes.concat(keccak256(abi.encode(txid))))`.
    pub fn leaf_hash(txid: Txid) -> [u8; 32] {
        let mut bytes = txid.to_byte_array();
        bytes.reverse();
        Keccak256::digest(Keccak256::digest(bytes)).into()
    }

    /// Sibling hashes from the leaf upwards, ready for
    /// `MerkleProof.verify(proof, root, leaf_hash(txid))`. No path bits are needed.
    /// `tx_index` indexes the original `txids()` list, not a sorted list.
    pub fn proof(&self, tx_index: usize) -> Result<Vec<[u8; 32]>, BitVMXError> {
        if tx_index >= self.txids.len() {
            return Err(BitVMXError::InvalidParameter(format!(
                "Dispute transaction index {tx_index} is out of range"
            )));
        }
        Ok(self.proof_at(tx_index))
    }

    /// Generate the txid-to-proof map using the retained nodes, without hashing again.
    pub fn proofs(&self) -> BTreeMap<Txid, Vec<[u8; 32]>> {
        self.txids
            .iter()
            .enumerate()
            .map(|(index, txid)| (*txid, self.proof_at(index)))
            .collect()
    }

    /// Build the wire payload without rebuilding the tree for each leaf.
    pub fn to_message(&self, committee_id: Uuid) -> MerkleTree {
        let to_hex = |hash| format!("0x{}", hex::encode(hash));
        MerkleTree {
            committee_id,
            merkle_root: to_hex(self.root),
            proofs: self
                .txids
                .iter()
                .enumerate()
                .map(|(index, txid)| {
                    (
                        *txid,
                        self.proof_at(index).into_iter().map(to_hex).collect(),
                    )
                })
                .collect(),
        }
    }

    fn proof_at(&self, tx_index: usize) -> Vec<[u8; 32]> {
        let mut index = self.nodes.len() - 1 - tx_index;
        let mut proof = Vec::new();
        while index > 0 {
            let sibling = if index % 2 == 1 { index + 1 } else { index - 1 };
            proof.push(self.nodes[sibling]);
            index = (index - 1) / 2;
        }
        proof
    }

    fn make_tree(txids: &[Txid]) -> Result<Vec<[u8; 32]>, BitVMXError> {
        if txids.is_empty() {
            return Err(BitVMXError::InvalidParameter(
                "Dispute transaction tree has no leaves".to_string(),
            ));
        }
        // OpenZeppelin's complete binary tree: root at 0, children at 2i+1/2i+2,
        // with the input leaves placed from the end of the array backwards.
        let mut tree = vec![[0; 32]; 2 * txids.len() - 1];
        for (index, txid) in txids.iter().enumerate() {
            let leaf_index = tree.len() - 1 - index;
            tree[leaf_index] = Self::leaf_hash(*txid);
        }
        for index in (0..txids.len() - 1).rev() {
            tree[index] = hash_pair(tree[2 * index + 1], tree[2 * index + 2]);
        }
        Ok(tree)
    }
}

fn hash_pair(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = Keccak256::new();
    hasher.update(first);
    hasher.update(second);
    hasher.finalize().into()
}

mod hash_hex {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(hash: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{}", hex::encode(hash)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let value = String::deserialize(deserializer)?;
        let hex = value.strip_prefix("0x").ok_or_else(|| {
            D::Error::custom("Expected 0x-prefixed Keccak root; rebuild legacy SHA256d trees")
        })?;
        let mut hash = [0; 32];
        hex::decode_to_slice(hex, &mut hash).map_err(D::Error::custom)?;
        Ok(hash)
    }
}

pub(super) fn validate_member_count(member_count: usize) -> Result<(), BitVMXError> {
    if member_count > usize::from(u8::MAX) + 1 {
        return Err(BitVMXError::InvalidParameter(
            "Dispute transaction markers support at most 256 members (uint8 indices)".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_leaves_and_proofs_match_openzeppelin_standard_merkle_tree() {
        #[derive(Deserialize)]
        struct Fixture {
            cases: Vec<Vector>,
        }
        #[derive(Deserialize)]
        struct Vector {
            txids: Vec<String>,
            root: String,
            leaves: Vec<String>,
            proofs: Vec<Vec<String>>,
        }
        // Generated independently by the real @openzeppelin/merkle-tree@1.0.8 package,
        // with sortLeaves:false. Non-palindromic txids exercise contract byte order.
        let fixture: Fixture =
            serde_json::from_str(include_str!("tests/fixtures/dispute_merkle_oz.json")).unwrap();
        let to_hex = |hash| format!("0x{}", hex::encode(hash));
        for vector in fixture.cases {
            let txids: Vec<Txid> = vector
                .txids
                .iter()
                .map(|txid| txid.strip_prefix("0x").unwrap().parse().unwrap())
                .collect();
            let tree = DisputeTransactionTree::new(txids.clone()).unwrap();
            let proofs = tree.proofs();
            let committee_id = Uuid::new_v4();
            let message = tree.to_message(committee_id);
            assert_eq!(message.committee_id, committee_id);
            assert_eq!(message.merkle_root, vector.root);
            assert_eq!(proofs.len(), txids.len());
            assert_eq!(message.proofs.len(), txids.len());
            assert_eq!(to_hex(tree.root()), vector.root);
            let stored = serde_json::to_value(&tree).unwrap();
            assert_eq!(stored["root"], vector.root);
            assert!(stored.get("nodes").is_none());
            let restored: DisputeTransactionTree = serde_json::from_value(stored).unwrap();
            assert_eq!(restored.proofs(), proofs);
            for (index, txid) in txids.iter().enumerate() {
                assert_eq!(
                    to_hex(DisputeTransactionTree::leaf_hash(*txid)),
                    vector.leaves[index]
                );
                let proof = tree.proof(index).unwrap();
                assert_eq!(proofs[txid], proof);
                assert_eq!(message.proofs[txid], vector.proofs[index]);
                assert_eq!(
                    proof.iter().copied().map(to_hex).collect::<Vec<_>>(),
                    vector.proofs[index]
                );
                let wrong_txid = Txid::from_byte_array([255; 32]);
                assert_ne!(
                    proof
                        .iter()
                        .copied()
                        .fold(DisputeTransactionTree::leaf_hash(wrong_txid), hash_pair),
                    tree.root()
                );
                if !proof.is_empty() {
                    let mut corrupted = proof;
                    corrupted[0][0] ^= 1;
                    assert_ne!(
                        corrupted
                            .into_iter()
                            .fold(DisputeTransactionTree::leaf_hash(*txid), hash_pair),
                        tree.root()
                    );
                }
            }
        }
    }

    #[test]
    fn root_encoding_rejects_legacy_and_malformed_hashes() {
        let tree = DisputeTransactionTree::new(vec![Txid::from_byte_array([42; 32])]).unwrap();
        let mut json = serde_json::to_value(&tree).unwrap();
        for root in [
            "ab".repeat(32),
            "0x12".to_string(),
            format!("0x{}", "zz".repeat(32)),
            format!("0x{}", "ab".repeat(32)), // Well-formed, but inconsistent with the txids.
        ] {
            json["root"] = root.into();
            assert!(serde_json::from_value::<DisputeTransactionTree>(json.clone()).is_err());
        }
    }

    #[test]
    fn tree_preserves_txid_list_and_sorts_sibling_pairs() {
        let txids: Vec<_> = (0..6)
            .map(|i| Txid::from_byte_array(std::array::from_fn(|j| i * 32 + j as u8)))
            .collect();
        let tree = DisputeTransactionTree::new(txids.clone()).unwrap();
        assert_eq!(tree.txids(), txids);
        let decoded: DisputeTransactionTree =
            serde_json::from_str(&serde_json::to_string(&tree).unwrap()).unwrap();
        assert_eq!(decoded, tree);

        let mut reordered = txids.clone();
        reordered.swap(0, 1);
        assert_eq!(
            DisputeTransactionTree::new(reordered.clone())
                .unwrap()
                .root(),
            tree.root()
        );
        // Moving leaves across sibling groups still affects the root.
        reordered.swap(0, 2);
        assert_ne!(
            DisputeTransactionTree::new(reordered).unwrap().root(),
            tree.root()
        );
        for (index, txid) in txids.iter().enumerate() {
            let computed = tree
                .proof(index)
                .unwrap()
                .into_iter()
                .fold(DisputeTransactionTree::leaf_hash(*txid), hash_pair);
            assert_eq!(computed, tree.root());
        }
        assert!(tree.proof(txids.len()).is_err());
    }

    #[test]
    fn empty_tree_is_rejected_and_single_leaf_uses_standard_leaf_hash() {
        assert!(DisputeTransactionTree::new(vec![]).is_err());
        let txid = Txid::from_byte_array([42; 32]);
        let tree = DisputeTransactionTree::new(vec![txid]).unwrap();
        assert_eq!(tree.root(), DisputeTransactionTree::leaf_hash(txid));
        assert!(tree.proof(0).unwrap().is_empty());
        assert!(tree.proof(usize::MAX).is_err());
        assert!(validate_member_count(256).is_ok());
        assert!(validate_member_count(257).is_err());
    }
}
