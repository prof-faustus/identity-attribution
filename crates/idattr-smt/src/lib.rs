//! Indefinite-scale **sparse Merkle tree** over a 256-bit keyspace — the registry
//! spine for secure identity attribution.
//!
//! ## Why a sparse tree (the "10 billion+ / indefinite" requirement)
//!
//! A list Merkle tree (e.g. the BSV block tree in `vaa-merkle`) materialises every
//! leaf, so its cost grows with the population. This tree instead fixes a full binary
//! tree of depth **256** — one leaf for every possible 256-bit key — so the keyspace is
//! `2^256 ≈ 1.16e77` identities. That is not "ten billion": it is effectively unbounded.
//!
//! It stays cheap because the overwhelming majority of subtrees are **empty and identical**.
//! The hash of an empty subtree at each depth is precomputed once ([`empty_subtree`]), so:
//!
//! - storage is proportional only to the number of **occupied** leaves, not the keyspace;
//! - an insert touches exactly `DEPTH` nodes (`O(256)`), independent of population;
//! - a proof is `DEPTH` siblings, of which only the non-empty ones are transmitted.
//!
//! Combined with deterministic on-demand key derivation (a caller hashes an identity to a
//! [`Key`]) and root-only on-chain anchoring, the registry generalises to *any* identity in
//! the space without ever enumerating it.
//!
//! ## What it proves
//!
//! - **Inclusion** — key `k` is bound to value-hash `v`: [`Smt::prove`] with the leaf present.
//! - **Non-inclusion** — key `k` is absent (its leaf is the canonical empty leaf): the same
//!   proof shape with [`LeafValue::Absent`]. Non-inclusion is what lets a verifier reject a
//!   revoked or never-enrolled identity, not merely fail to find one.
//!
//! Verification ([`verify`]) is stateless — it needs only the key, the claimed leaf state,
//! the proof, and the anchored root — so a thin verifier (or an on-chain checker) needs no
//! copy of the tree.
//!
//! ## Hashing
//!
//! SHA-256 with one-byte domain separation: `0x00` for leaves, `0x01` for internal nodes.
//! The empty leaf is the all-zero digest. Domain separation makes leaf and internal
//! pre-images disjoint, so no second-preimage can move a value between levels.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::OnceLock;

/// A 32-byte SHA-256 digest.
pub type Hash = [u8; 32];

/// A 256-bit identity key (the path from root to leaf, MSB-first).
pub type Key = [u8; 32];

/// The depth of the tree: one bit of the key per level.
pub const DEPTH: usize = 256;

const LEAF_DOMAIN: u8 = 0x00;
const NODE_DOMAIN: u8 = 0x01;

/// The canonical empty leaf — an absent key resolves to this value.
pub const EMPTY_LEAF: Hash = [0u8; 32];

/// Hash a populated leaf: `H(0x00 || key || value)`. The key is bound into the leaf so a
/// sibling value can never be replayed at a different key.
#[must_use]
pub fn hash_leaf(key: &Key, value: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([LEAF_DOMAIN]);
    h.update(key);
    h.update(value);
    h.finalize().into()
}

/// Hash an internal node: `H(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([NODE_DOMAIN]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The hash of a wholly-empty subtree rooted at `depth` (`0` = whole-tree root,
/// `DEPTH` = an empty leaf). Computed once and cached for the life of the process.
#[must_use]
pub fn empty_subtree(depth: usize) -> Hash {
    static TABLE: OnceLock<[Hash; DEPTH + 1]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [EMPTY_LEAF; DEPTH + 1];
        // t[DEPTH] = empty leaf; t[d] = H(t[d+1] || t[d+1]) walking up to the root.
        for d in (0..DEPTH).rev() {
            t[d] = hash_node(&t[d + 1], &t[d + 1]);
        }
        t
    });
    table[depth]
}

/// The root of an empty registry (no keys enrolled).
#[must_use]
pub fn empty_root() -> Hash {
    empty_subtree(0)
}

/// Bit `i` of `key`, MSB-first (`i = 0` is the most-significant bit of byte 0).
#[inline]
fn bit(key: &Key, i: usize) -> u8 {
    (key[i / 8] >> (7 - (i % 8))) & 1
}

/// `key` truncated to its top `depth` bits, lower bits zeroed — the canonical path of an
/// internal node at `depth`.
#[inline]
fn truncate(key: &Key, depth: usize) -> Key {
    let mut out = [0u8; 32];
    let full = depth / 8;
    out[..full].copy_from_slice(&key[..full]);
    let rem = depth % 8;
    if rem != 0 {
        let mask = 0xffu8 << (8 - rem);
        out[full] = key[full] & mask;
    }
    out
}

/// Whether a leaf is present (with its value-hash) or absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeafValue<'a> {
    /// The key is enrolled with this value-hash (inclusion).
    Present(&'a Hash),
    /// The key is not enrolled — its leaf is [`EMPTY_LEAF`] (non-inclusion).
    Absent,
}

/// A compressed sparse-Merkle proof: only the siblings that differ from the empty-subtree
/// hash at their depth are carried. The omitted siblings are reconstructed by the verifier
/// from [`empty_subtree`], so a proof in a near-empty tree is a handful of hashes regardless
/// of the 256-deep path.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Proof {
    /// The key this proof is about.
    pub key: Key,
    /// Non-empty siblings as `(depth_of_child, sibling_hash)`. `depth_of_child` is the depth
    /// of the node whose sibling this is (`1..=DEPTH`); the root is depth `0`.
    pub siblings: Vec<(u16, Hash)>,
}

impl Proof {
    /// Reconstruct the root this proof implies for the given leaf state, without a tree.
    #[must_use]
    pub fn reconstruct_root(&self, leaf: LeafValue<'_>) -> Hash {
        let map: HashMap<u16, Hash> = self.siblings.iter().copied().collect();
        let mut cur = match leaf {
            LeafValue::Present(v) => hash_leaf(&self.key, v),
            LeafValue::Absent => EMPTY_LEAF,
        };
        // Walk from the leaf (depth DEPTH) up to the root (depth 0). At step d we combine the
        // node at depth d+1 with its sibling to form the node at depth d.
        for d in (0..DEPTH).rev() {
            let child_depth = (d + 1) as u16;
            let sib = map
                .get(&child_depth)
                .copied()
                .unwrap_or_else(|| empty_subtree(d + 1));
            cur = if bit(&self.key, d) == 0 {
                hash_node(&cur, &sib)
            } else {
                hash_node(&sib, &cur)
            };
        }
        cur
    }
}

/// Verify a proof statelessly: returns `true` iff `leaf` at `proof.key` reconstructs to
/// `root`. Use [`LeafValue::Present`] for inclusion and [`LeafValue::Absent`] for
/// non-inclusion (proof of absence / revocation).
#[must_use]
pub fn verify(proof: &Proof, leaf: LeafValue<'_>, root: &Hash) -> bool {
    &proof.reconstruct_root(leaf) == root
}

/// The sparse Merkle registry: a map of occupied nodes over the 256-deep tree.
#[derive(Clone, Debug, Default)]
pub struct Smt {
    /// Occupied nodes only, keyed by `(depth, truncated_path)`. Anything absent resolves to
    /// the empty-subtree hash at that depth.
    nodes: HashMap<(u16, Key), Hash>,
    /// Count of occupied leaves (enrolled keys).
    len: usize,
}

impl Smt {
    /// A fresh, empty registry. Its root is [`empty_root`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of enrolled keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no key is enrolled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The current Merkle root, committing every enrolled key. Cheap: a single map lookup.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.get(0, &[0u8; 32])
    }

    /// Look up the node at `(depth, path)`, defaulting to the empty-subtree hash.
    #[inline]
    fn get(&self, depth: usize, path: &Key) -> Hash {
        self.nodes
            .get(&(depth as u16, *path))
            .copied()
            .unwrap_or_else(|| empty_subtree(depth))
    }

    /// Store (or, when equal to the empty default, prune) a node.
    #[inline]
    fn set(&mut self, depth: usize, path: Key, value: Hash) {
        if value == empty_subtree(depth) {
            self.nodes.remove(&(depth as u16, path));
        } else {
            self.nodes.insert((depth as u16, path), value);
        }
    }

    /// Enrol or update `key` with value-hash `value`. Touches exactly `DEPTH` nodes.
    /// Returns the new root.
    pub fn insert(&mut self, key: &Key, value: &Hash) -> Hash {
        let leaf = hash_leaf(key, value);
        let was_present = self.nodes.contains_key(&(DEPTH as u16, *key));
        self.set(DEPTH, *key, leaf);
        if !was_present {
            self.len += 1;
        }
        self.recompute_path(key);
        self.root()
    }

    /// Remove `key` (its leaf reverts to empty — this is what makes a later non-inclusion
    /// proof of `key` succeed, e.g. on revocation). Returns the new root.
    pub fn remove(&mut self, key: &Key) -> Hash {
        let was_present = self.nodes.remove(&(DEPTH as u16, *key)).is_some();
        if was_present {
            self.len -= 1;
        }
        self.recompute_path(key);
        self.root()
    }

    /// Recompute every internal node on `key`'s path from the leaf up to the root.
    fn recompute_path(&mut self, key: &Key) {
        for d in (0..DEPTH).rev() {
            let on_path = truncate(key, d + 1);
            let sibling = flip_bit(&on_path, d);
            let on_hash = self.get(d + 1, &on_path);
            let sib_hash = self.get(d + 1, &sibling);
            let (left, right) = if bit(key, d) == 0 {
                (on_hash, sib_hash)
            } else {
                (sib_hash, on_hash)
            };
            let parent = hash_node(&left, &right);
            self.set(d, truncate(key, d), parent);
        }
    }

    /// Whether `key` is enrolled.
    #[must_use]
    pub fn contains(&self, key: &Key) -> bool {
        self.nodes.contains_key(&(DEPTH as u16, *key))
    }

    /// Produce a proof for `key`. If enrolled, it is an inclusion proof (verify with
    /// [`LeafValue::Present`]); if not, a non-inclusion proof (verify with
    /// [`LeafValue::Absent`]).
    #[must_use]
    pub fn prove(&self, key: &Key) -> Proof {
        let mut siblings = Vec::new();
        for d in 0..DEPTH {
            let sibling_path = flip_bit(&truncate(key, d + 1), d);
            let sib = self.get(d + 1, &sibling_path);
            if sib != empty_subtree(d + 1) {
                siblings.push(((d + 1) as u16, sib));
            }
        }
        Proof {
            key: *key,
            siblings,
        }
    }
}

/// `path` with the bit at position `pos` (MSB-first) flipped.
#[inline]
fn flip_bit(path: &Key, pos: usize) -> Key {
    let mut out = *path;
    out[pos / 8] ^= 1 << (7 - (pos % 8));
    out
}

/// Derive a registry [`Key`] from arbitrary identity bytes: `SHA-256(0x02 || id)`.
/// Lets a caller address any of the `2^256` leaves deterministically from a handle, without
/// the registry pre-allocating anything.
#[must_use]
pub fn derive_key(identity: &[u8]) -> Key {
    let mut h = Sha256::new();
    h.update([0x02]);
    h.update(identity);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vhash(b: &[u8]) -> Hash {
        let mut h = Sha256::new();
        h.update(b);
        h.finalize().into()
    }

    #[test]
    fn empty_root_is_stable_and_nonzero() {
        let r = empty_root();
        assert_eq!(Smt::new().root(), r);
        assert_ne!(r, EMPTY_LEAF, "empty root is a hash, not the zero leaf");
        // empty[DEPTH] is the empty leaf; empty[DEPTH-1] = H(leaf||leaf), etc.
        assert_eq!(empty_subtree(DEPTH), EMPTY_LEAF);
        assert_eq!(
            empty_subtree(DEPTH - 1),
            hash_node(&EMPTY_LEAF, &EMPTY_LEAF)
        );
    }

    #[test]
    fn insert_then_inclusion_proof_verifies() {
        let mut t = Smt::new();
        let k = derive_key(b"alice");
        let v = vhash(b"alice-credential-commitment");
        let root = t.insert(&k, &v);
        assert!(t.contains(&k));
        assert_eq!(t.len(), 1);

        let proof = t.prove(&k);
        assert!(verify(&proof, LeafValue::Present(&v), &root));
        // wrong value must fail
        let v2 = vhash(b"different");
        assert!(!verify(&proof, LeafValue::Present(&v2), &root));
    }

    #[test]
    fn absent_key_has_valid_non_inclusion_proof() {
        let mut t = Smt::new();
        t.insert(&derive_key(b"alice"), &vhash(b"a"));
        let root = t.root();

        let missing = derive_key(b"never-enrolled");
        assert!(!t.contains(&missing));
        let proof = t.prove(&missing);
        // proves absence against the same root
        assert!(verify(&proof, LeafValue::Absent, &root));
        // ...and you cannot pass off absence as a (fake) inclusion
        assert!(!verify(&proof, LeafValue::Present(&vhash(b"a")), &root));
    }

    #[test]
    fn remove_makes_inclusion_fail_and_non_inclusion_succeed() {
        let mut t = Smt::new();
        let k = derive_key(b"bob");
        let v = vhash(b"bob-cred");
        t.insert(&k, &v);
        let root_before = t.root();
        assert!(verify(&t.prove(&k), LeafValue::Present(&v), &root_before));

        let root_after = t.remove(&k);
        assert!(!t.contains(&k));
        // against the NEW root, bob is provably absent (revocation semantics)
        assert!(verify(&t.prove(&k), LeafValue::Absent, &root_after));
        // and the old inclusion proof no longer matches the new root
        assert!(!verify(&t.prove(&k), LeafValue::Present(&v), &root_after));
    }

    #[test]
    fn many_keys_each_prove_independently() {
        let mut t = Smt::new();
        let mut entries = Vec::new();
        for i in 0..1000u32 {
            let id = format!("id-{i}");
            let k = derive_key(id.as_bytes());
            let v = vhash(id.as_bytes());
            t.insert(&k, &v);
            entries.push((k, v));
        }
        assert_eq!(t.len(), 1000);
        let root = t.root();
        for (k, v) in &entries {
            assert!(verify(&t.prove(k), LeafValue::Present(v), &root));
        }
        // a key not inserted is provably absent
        let missing = derive_key(b"id-not-present");
        assert!(verify(&t.prove(&missing), LeafValue::Absent, &root));
    }

    #[test]
    fn root_is_order_independent() {
        let ids: Vec<Key> = (0..50u32).map(|i| derive_key(&i.to_le_bytes())).collect();
        let vals: Vec<Hash> = (0..50u32).map(|i| vhash(&i.to_le_bytes())).collect();

        let mut a = Smt::new();
        for i in 0..50 {
            a.insert(&ids[i], &vals[i]);
        }
        let mut b = Smt::new();
        for i in (0..50).rev() {
            b.insert(&ids[i], &vals[i]);
        }
        assert_eq!(a.root(), b.root(), "root depends on contents, not order");
    }

    #[test]
    fn truncate_and_bit_are_consistent() {
        let k = derive_key(b"x");
        assert_eq!(truncate(&k, 0), [0u8; 32]);
        assert_eq!(truncate(&k, DEPTH), k);
        // truncate keeps exactly the top d bits
        for d in [1usize, 7, 8, 9, 100, 255] {
            let tr = truncate(&k, d);
            for i in 0..d {
                assert_eq!(bit(&tr, i), bit(&k, i), "bit {i} preserved at depth {d}");
            }
            for i in d..DEPTH {
                assert_eq!(bit(&tr, i), 0, "bit {i} zeroed at depth {d}");
            }
        }
    }

    mod property {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn inclusion_and_non_inclusion_roundtrip(
                present in prop::collection::vec(any::<u64>(), 1..40),
                absent in any::<u64>(),
            ) {
                let mut t = Smt::new();
                let mut kv = Vec::new();
                for n in &present {
                    let k = derive_key(&n.to_le_bytes());
                    let v = vhash(&n.to_le_bytes());
                    t.insert(&k, &v);
                    kv.push((k, v));
                }
                let root = t.root();
                for (k, v) in &kv {
                    prop_assert!(verify(&t.prove(k), LeafValue::Present(v), &root));
                }
                let ak = derive_key(&absent.to_le_bytes());
                if !t.contains(&ak) {
                    prop_assert!(verify(&t.prove(&ak), LeafValue::Absent, &root));
                }
            }

            #[test]
            fn tampered_proof_fails(seed in any::<u64>()) {
                let mut t = Smt::new();
                for i in 0..8u64 {
                    let n = seed.wrapping_add(i);
                    t.insert(&derive_key(&n.to_le_bytes()), &vhash(&n.to_le_bytes()));
                }
                let root = t.root();
                let k = derive_key(&seed.to_le_bytes());
                let v = vhash(&seed.to_le_bytes());
                let mut proof = t.prove(&k);
                prop_assert!(verify(&proof, LeafValue::Present(&v), &root));
                if !proof.siblings.is_empty() {
                    proof.siblings[0].1[0] ^= 1;
                    prop_assert!(!verify(&proof, LeafValue::Present(&v), &root));
                }
            }
        }
    }
}
