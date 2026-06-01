//! Anchoring federation — bind the identity registry to the chain through the BSV-canonical
//! Merkle tree(s).
//!
//! The sparse-Merkle registry ([`idattr_smt`]) produces a 32-byte **registry root** after every
//! batch of enrolments. Those roots are appended to an [`EpochLog`]; the log is committed by a
//! **list Merkle tree** — the real Merkle Proof Entity (`vaa-merkle`, WO 2022/100946 A1) — whose
//! single root, the **anchor root**, is what gets published on-chain. Because only that one root
//! is anchored, the chain footprint is constant no matter how many identities exist.
//!
//! Federation: the same epoch log is committed by *every* configured [`MerkleBackend`] — here the
//! real `vaa-merkle` and an **independent** re-implementation of the BSV algorithm ([`NativeBsv`])
//! — and [`federation_agrees`] checks they produce the identical anchor root. Agreement across an
//! independent path is the interop guarantee; the other trees in the workspace (the scarcity-system
//! chain tree, the triple-entry `tee_merkle`, the AnchorChain TS tree) plug in behind the same trait.
//!
//! A proof therefore composes two hops: SMT inclusion (identity → registry root) and list-Merkle
//! inclusion (registry root → anchor root). A verifier with only the on-chain anchor root can check
//! both.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use sha2::{Digest, Sha256};

/// A 32-byte hash (internal byte order, as BSV concatenates).
pub type Hash = [u8; 32];

/// BSV double-SHA-256 of `data`.
#[must_use]
pub fn double_sha256(data: &[u8]) -> Hash {
    let first = Sha256::digest(data);
    Sha256::digest(first).into()
}

fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    double_sha256(&buf)
}

/// An inclusion path in a list Merkle tree: the leaf index and the ordered sibling hashes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerklePath {
    /// Index of the proved leaf.
    pub index: usize,
    /// Sibling hashes from the leaf level up to (excluding) the root.
    pub siblings: Vec<Hash>,
}

impl MerklePath {
    /// Reconstruct the root this path implies for `leaf` (BSV bit-order rule).
    #[must_use]
    pub fn reconstruct(&self, leaf: &Hash) -> Hash {
        let mut cur = *leaf;
        let mut idx = self.index;
        for sib in &self.siblings {
            cur = if idx & 1 == 0 {
                hash_pair(&cur, sib)
            } else {
                hash_pair(sib, &cur)
            };
            idx >>= 1;
        }
        cur
    }

    /// Verify `leaf` is committed by `root` under this path.
    #[must_use]
    pub fn verify(&self, leaf: &Hash, root: &Hash) -> bool {
        &self.reconstruct(leaf) == root
    }
}

/// A list Merkle backend that can commit a slice of leaves and prove membership.
pub trait MerkleBackend {
    /// Human-readable backend name.
    fn name(&self) -> &'static str;
    /// The Merkle root over `leaves`, or `None` if empty.
    fn root(&self, leaves: &[Hash]) -> Option<Hash>;
    /// A membership path for `leaves[index]`, or `None` if out of range / empty.
    fn proof(&self, leaves: &[Hash], index: usize) -> Option<MerklePath>;
}

/// The real Merkle Proof Entity (`vaa-merkle`, WO 2022/100946 A1) over the BSV block tree.
#[derive(Debug, Default, Clone, Copy)]
pub struct VaaMerkle;

impl MerkleBackend for VaaMerkle {
    fn name(&self) -> &'static str {
        "vaa-merkle (WO 2022/100946 A1)"
    }
    fn root(&self, leaves: &[Hash]) -> Option<Hash> {
        vaa_merkle::merkle_root(leaves).ok()
    }
    fn proof(&self, leaves: &[Hash], index: usize) -> Option<MerklePath> {
        let p = vaa_merkle::merkle_proof(leaves, index).ok()?;
        Some(MerklePath {
            index: p.leaf_index,
            siblings: p.siblings,
        })
    }
}

/// An **independent** re-implementation of the BSV list-Merkle algorithm (double-SHA-256 with the
/// odd-node duplication rule). Used to cross-check `vaa-merkle` and as a second federated tree.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeBsv;

impl MerkleBackend for NativeBsv {
    fn name(&self) -> &'static str {
        "native-bsv (independent)"
    }
    fn root(&self, leaves: &[Hash]) -> Option<Hash> {
        if leaves.is_empty() {
            return None;
        }
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().unwrap());
            }
            level = level.chunks_exact(2).map(|p| hash_pair(&p[0], &p[1])).collect();
        }
        Some(level[0])
    }
    fn proof(&self, leaves: &[Hash], index: usize) -> Option<MerklePath> {
        if index >= leaves.len() {
            return None;
        }
        let mut siblings = Vec::new();
        let mut level = leaves.to_vec();
        let mut idx = index;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(*level.last().unwrap());
            }
            siblings.push(level[idx ^ 1]);
            level = level.chunks_exact(2).map(|p| hash_pair(&p[0], &p[1])).collect();
            idx >>= 1;
        }
        Some(MerklePath { index, siblings })
    }
}

/// An append-only log of identity-registry roots, one per epoch. The list Merkle tree over this
/// log yields the anchor root that is published on-chain.
#[derive(Debug, Default, Clone)]
pub struct EpochLog {
    roots: Vec<Hash>,
}

impl EpochLog {
    /// A fresh, empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a registry root, returning its epoch index.
    pub fn append(&mut self, registry_root: Hash) -> usize {
        self.roots.push(registry_root);
        self.roots.len() - 1
    }

    /// The registry roots, indexed by epoch.
    #[must_use]
    pub fn roots(&self) -> &[Hash] {
        &self.roots
    }

    /// Number of epochs recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.roots.len()
    }

    /// Whether no epoch has been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// The anchor root under `backend` — the value to publish on-chain.
    #[must_use]
    pub fn anchor_root<B: MerkleBackend>(&self, backend: &B) -> Option<Hash> {
        backend.root(&self.roots)
    }

    /// A proof that the registry root at `epoch` is committed by the anchor root.
    #[must_use]
    pub fn prove_epoch<B: MerkleBackend>(&self, epoch: usize, backend: &B) -> Option<MerklePath> {
        backend.proof(&self.roots, epoch)
    }
}

/// Compute the anchor root with every backend and report whether they all agree (and on what).
#[must_use]
pub fn federation_agrees(log: &EpochLog, backends: &[&dyn MerkleBackend]) -> (bool, Vec<(&'static str, Option<Hash>)>) {
    let results: Vec<(&'static str, Option<Hash>)> =
        backends.iter().map(|b| (b.name(), b.root(log.roots()))).collect();
    let agree = results
        .first()
        .map(|(_, first)| results.iter().all(|(_, r)| r == first) && first.is_some())
        .unwrap_or(false);
    (agree, results)
}

/// The on-chain anchoring step.
///
/// Publishing the anchor root reuses the existing BSV transaction machinery (the scarcity-system
/// `chain` crate / `overlay-broadcast`) to commit `anchor_root` via the note-anchoring template
/// (never `OP_RETURN`, per SCARCITY REQ-CHAIN-0003) and broadcast it to the running Teranode regtest
/// node. That step needs a **funded regtest key** and the **live node** (RPC at
/// [`REGTEST_RPC`]); it is intentionally not performed here — see the workspace README. This type
/// captures exactly what would be anchored so the off-chain pipeline is fully testable.
pub mod regtest {
    use super::Hash;

    /// Default Teranode regtest JSON-RPC endpoint used by the rest of this workspace.
    pub const REGTEST_RPC: &str = "http://127.0.0.1:9292";

    /// A fully-prepared anchoring intent: the root to publish and how many epochs it commits.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct AnchorIntent {
        /// The anchor root to commit on-chain.
        pub anchor_root: Hash,
        /// Number of registry epochs this root commits.
        pub epoch_count: usize,
    }

    impl AnchorIntent {
        /// Hex of the anchor root (display/internal order as stored).
        #[must_use]
        pub fn anchor_hex(&self) -> String {
            self.anchor_root.iter().map(|b| format!("{b:02x}")).collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idattr_smt::Smt;

    // tiny helper to fabricate distinct roots
    fn root_of(tag: &[u8]) -> Hash {
        double_sha256(tag)
    }

    #[test]
    fn vaa_and_native_agree_on_roots_and_proofs() {
        let leaves: Vec<Hash> = (0u8..7).map(|i| root_of(&[i])).collect();
        let vaa = VaaMerkle;
        let nat = NativeBsv;
        assert_eq!(vaa.root(&leaves), nat.root(&leaves));
        let root = vaa.root(&leaves).unwrap();
        for i in 0..leaves.len() {
            let pv = vaa.proof(&leaves, i).unwrap();
            let pn = nat.proof(&leaves, i).unwrap();
            assert_eq!(pv, pn, "independent backends produce identical proofs");
            assert!(pv.verify(&leaves[i], &root));
        }
    }

    #[test]
    fn epoch_log_anchors_registry_roots_and_proves_them() {
        // Build several registry epochs from a real SMT.
        let mut log = EpochLog::new();
        let mut smt = Smt::new();
        let mut epoch_roots = Vec::new();
        for e in 0..5u32 {
            smt.insert(
                &idattr_smt::derive_key(&e.to_le_bytes()),
                &root_of(&e.to_le_bytes()),
            );
            let r = smt.root();
            epoch_roots.push(r);
            log.append(r);
        }
        let backend = VaaMerkle;
        let anchor = log.anchor_root(&backend).unwrap();
        for (epoch, r) in epoch_roots.iter().enumerate() {
            let path = log.prove_epoch(epoch, &backend).unwrap();
            assert!(path.verify(r, &anchor), "epoch {epoch} links to anchor");
        }
        // a wrong registry root does not verify against the anchor
        assert!(!log
            .prove_epoch(0, &backend)
            .unwrap()
            .verify(&root_of(b"wrong"), &anchor));
    }

    #[test]
    fn federation_reports_agreement() {
        let mut log = EpochLog::new();
        for e in 0..9u32 {
            log.append(root_of(&e.to_le_bytes()));
        }
        let vaa = VaaMerkle;
        let nat = NativeBsv;
        let backends: [&dyn MerkleBackend; 2] = [&vaa, &nat];
        let (agree, results) = federation_agrees(&log, &backends);
        assert!(agree, "all backends agree: {results:?}");
        assert_eq!(results.len(), 2);
    }
}
