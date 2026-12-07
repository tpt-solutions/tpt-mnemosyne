//! RFC 6962 Merkle tree with domain-separated hashing, incremental append,
//! inclusion proofs and consistency proofs (verifier logic follows RFC 9162 §2.1).
//!
//! Hashing:
//! - leaf: `SHA-256(0x00 || data)`
//! - node: `SHA-256(0x01 || left || right)`
//! - empty tree: `SHA-256("")`
//!
//! The tree shape splits each range at the largest power of two below its length,
//! so the root can be computed from a stack of perfect subtrees (O(log n) per append).
//! Proof generation works on the stored leaf hashes and is O(n).

use alloc::vec;
use alloc::vec::Vec;

use crate::sha256::sha256;

/// A 32-byte SHA-256 digest.
pub type Digest = [u8; 32];

/// Hash of a leaf: `SHA-256(0x00 || data)`.
pub fn leaf_hash(data: &[u8]) -> Digest {
    let mut buf = Vec::with_capacity(data.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(data);
    sha256(&buf)
}

/// Hash of an interior node: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &Digest, right: &Digest) -> Digest {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

/// Root of an empty tree.
pub fn empty_root() -> Digest {
    sha256(&[])
}

/// Largest power of two strictly less than `n`. Requires `n >= 2`.
fn split_point(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// Merkle tree hash of a list of leaf hashes (RFC 6962 MTH).
fn mth(leaves: &[Digest]) -> Digest {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// Inclusion path for leaf `m` in a tree over `leaves` (RFC 6962 PATH).
/// Ordered from the leaf level up to the root.
fn inclusion_path(m: usize, leaves: &[Digest]) -> Vec<Digest> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = split_point(leaves.len());
    if m < k {
        let mut path = inclusion_path(m, &leaves[..k]);
        path.push(mth(&leaves[k..]));
        path
    } else {
        let mut path = inclusion_path(m - k, &leaves[k..]);
        path.push(mth(&leaves[..k]));
        path
    }
}

/// Sub-proof for the first `m` leaves of a tree over `leaves` (RFC 6962 SUBPROOF).
fn sub_proof(m: usize, leaves: &[Digest], complete_subtree: bool) -> Vec<Digest> {
    if m == leaves.len() {
        return if complete_subtree {
            Vec::new()
        } else {
            vec![mth(leaves)]
        };
    }
    let k = split_point(leaves.len());
    if m <= k {
        let mut proof = sub_proof(m, &leaves[..k], complete_subtree);
        proof.push(mth(&leaves[k..]));
        proof
    } else {
        let mut proof = sub_proof(m - k, &leaves[k..], false);
        proof.push(mth(&leaves[..k]));
        proof
    }
}

/// Verifies an inclusion proof: that `leaf` is at `index` in a tree of `size` leaves
/// whose root is `root`.
///
/// The root does not by itself commit to `size`: a path can be valid for a
/// different size under the same root. Callers must take `size` from a source
/// that binds it (a signed checkpoint, or the size recorded with the root).
pub fn verify_inclusion(
    leaf: &Digest,
    index: u64,
    size: u64,
    proof: &[Digest],
    root: &Digest,
) -> bool {
    if index >= size {
        return false;
    }
    let mut fnode = index;
    let mut snode = size - 1;
    let mut r = *leaf;
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && &r == root
}

/// Verifies a consistency proof: that the tree of `old_size` leaves with root
/// `old_root` is a prefix of the tree of `new_size` leaves with root `new_root`.
///
/// The verifier walks the same split decisions as the prover, using only the two
/// sizes. At each level it knows whether the supplied sibling hash is a left child
/// (it feeds both the old and new roots) or a right child (only the new root).
/// The proof must have exactly one element per level, so a proof of the wrong
/// length is rejected.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Digest,
    new_root: &Digest,
    proof: &[Digest],
) -> bool {
    if old_size > new_size {
        return false;
    }
    if old_size == 0 {
        return proof.is_empty();
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }

    // Walk down from (old_size, new_size), recording the side of each sibling.
    // `true` = the sibling is a left child (old and new roots both use it).
    let mut sides_top_down: Vec<bool> = Vec::new();
    let (mut m, mut n) = (old_size, new_size);
    let mut complete = true; // the old tree is a complete subtree of this node
    while m != n {
        let k = split(n);
        if m <= k {
            sides_top_down.push(false);
            n = k;
        } else {
            sides_top_down.push(true);
            m -= k;
            n -= k;
            complete = false;
        }
    }

    // Innermost value: the old root when the old tree is a complete subtree
    // (old_size is a power of two), otherwise the first proof element.
    let (innermost, siblings): (Digest, &[Digest]) = if complete {
        (*old_root, proof)
    } else {
        match proof.split_first() {
            Some((first, rest)) => (*first, rest),
            None => return false,
        }
    };
    if siblings.len() != sides_top_down.len() {
        return false;
    }

    // Proof elements run from the bottom of the tree up, so pair them with the
    // levels in reverse.
    let mut fr = innermost;
    let mut sr = innermost;
    for (side_is_left, c) in sides_top_down.iter().rev().zip(siblings.iter()) {
        if *side_is_left {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
        } else {
            sr = node_hash(&sr, c);
        }
    }
    &fr == old_root && &sr == new_root
}

/// Split point for a range of `n` leaves, as used by the tree shape. For `n == 1`
/// there is nothing to split and the caller never asks.
fn split(n: u64) -> u64 {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// An append-only Merkle tree over leaf hashes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MerkleTree {
    leaves: Vec<Digest>,
    // Perfect subtrees (size, root), largest first. Used to compute the root in O(log n).
    peaks: Vec<(usize, Digest)>,
}

impl MerkleTree {
    /// Creates an empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of leaves.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Whether the tree has no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// The stored hash of leaf `index`.
    pub fn leaf(&self, index: usize) -> Option<&Digest> {
        self.leaves.get(index)
    }

    /// Appends a leaf hash and returns its index. Only appends exist; nothing is
    /// removed or rewritten.
    pub fn push(&mut self, leaf: Digest) -> u64 {
        let index = self.leaves.len() as u64;
        self.leaves.push(leaf);
        self.peaks.push((1, leaf));
        while self.peaks.len() >= 2 {
            let n = self.peaks.len();
            if self.peaks[n - 2].0 != self.peaks[n - 1].0 {
                break;
            }
            let (rs, r) = self.peaks.pop().expect("length checked");
            let (ls, l) = self.peaks.pop().expect("length checked");
            self.peaks.push((ls + rs, node_hash(&l, &r)));
        }
        index
    }

    /// Current root.
    pub fn root(&self) -> Digest {
        let mut iter = self.peaks.iter().rev();
        match iter.next() {
            None => empty_root(),
            Some(&(_, last)) => iter.fold(last, |acc, &(_, left)| node_hash(&left, &acc)),
        }
    }

    /// Root of the first `size` leaves.
    pub fn root_at(&self, size: usize) -> Option<Digest> {
        if size > self.leaves.len() {
            return None;
        }
        Some(mth(&self.leaves[..size]))
    }

    /// Inclusion proof for leaf `index` in the current tree.
    pub fn inclusion_proof(&self, index: usize) -> Option<Vec<Digest>> {
        if index >= self.leaves.len() {
            return None;
        }
        Some(inclusion_path(index, &self.leaves))
    }

    /// Consistency proof from a tree of `old_size` leaves to the current tree.
    pub fn consistency_proof(&self, old_size: usize) -> Option<Vec<Digest>> {
        self.consistency_proof_between(old_size, self.leaves.len())
    }

    /// Consistency proof from the first `old_size` leaves to the first `new_size` leaves.
    pub fn consistency_proof_between(
        &self,
        old_size: usize,
        new_size: usize,
    ) -> Option<Vec<Digest>> {
        if new_size > self.leaves.len() || old_size > new_size {
            return None;
        }
        if old_size == 0 || old_size == new_size {
            return Some(Vec::new());
        }
        Some(sub_proof(old_size, &self.leaves[..new_size], true))
    }

    /// Inclusion proof for leaf `index` in the tree of the first `size` leaves.
    pub fn inclusion_proof_at(&self, index: usize, size: usize) -> Option<Vec<Digest>> {
        if index >= size || size > self.leaves.len() {
            return None;
        }
        Some(inclusion_path(index, &self.leaves[..size]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_of(n: usize) -> MerkleTree {
        let mut t = MerkleTree::new();
        for i in 0..n {
            t.push(leaf_hash(&(i as u64).to_be_bytes()));
        }
        t
    }

    #[test]
    fn incremental_root_matches_reference_mth() {
        for n in 0..=70 {
            let t = tree_of(n);
            assert_eq!(t.root(), mth(&t.leaves), "size {n}");
        }
    }

    #[test]
    fn empty_and_single_leaf() {
        assert_eq!(MerkleTree::new().root(), empty_root());
        let t = tree_of(1);
        assert_eq!(t.root(), t.leaves[0]);
    }

    #[test]
    fn every_inclusion_proof_verifies() {
        for n in 1..=40 {
            let t = tree_of(n);
            let root = t.root();
            for i in 0..n {
                let proof = t.inclusion_proof(i).unwrap();
                assert!(
                    verify_inclusion(&t.leaves[i], i as u64, n as u64, &proof, &root),
                    "size {n} index {i}"
                );
            }
        }
    }

    #[test]
    fn inclusion_rejects_wrong_leaf_index_or_root() {
        let t = tree_of(13);
        let root = t.root();
        let proof = t.inclusion_proof(5).unwrap();
        let good = t.leaves[5];
        assert!(verify_inclusion(&good, 5, 13, &proof, &root));
        assert!(!verify_inclusion(
            &leaf_hash(b"forged"),
            5,
            13,
            &proof,
            &root
        ));
        assert!(!verify_inclusion(&good, 6, 13, &proof, &root));
        assert!(!verify_inclusion(&good, 5, 13, &proof, &empty_root()));
        let mut bad = proof.clone();
        bad[0][0] ^= 1;
        assert!(!verify_inclusion(&good, 5, 13, &bad, &root));
    }

    #[test]
    fn every_consistency_proof_verifies() {
        for n in 1..=40 {
            let t = tree_of(n);
            let new_root = t.root();
            for m in 0..=n {
                let old_root = t.root_at(m).unwrap();
                let proof = t.consistency_proof(m).unwrap();
                assert!(
                    verify_consistency(m as u64, n as u64, &old_root, &new_root, &proof),
                    "old {m} new {n}"
                );
            }
        }
    }

    #[test]
    fn consistency_rejects_rewritten_prefix() {
        let honest = tree_of(12);
        let mut rewritten = MerkleTree::new();
        for i in 0..12usize {
            let data = if i == 4 {
                b"altered".to_vec()
            } else {
                (i as u64).to_be_bytes().to_vec()
            };
            rewritten.push(leaf_hash(&data));
        }
        let old_root = honest.root_at(8).unwrap();
        let proof = rewritten.consistency_proof(8).unwrap();
        assert!(!verify_consistency(
            8,
            12,
            &old_root,
            &rewritten.root(),
            &proof
        ));
        // The honest proof still verifies against the honest root.
        let honest_proof = honest.consistency_proof(8).unwrap();
        assert!(verify_consistency(
            8,
            12,
            &old_root,
            &honest.root(),
            &honest_proof
        ));
    }

    #[test]
    fn prefix_proofs_match_the_tree_at_that_size() {
        let t = tree_of(30);
        for size in 1..=30usize {
            let root = t.root_at(size).unwrap();
            for i in 0..size {
                let p = t.inclusion_proof_at(i, size).unwrap();
                assert!(verify_inclusion(
                    &t.leaves[i],
                    i as u64,
                    size as u64,
                    &p,
                    &root
                ));
            }
        }
        for m in 0..=30usize {
            for n in m..=30usize {
                let p = t.consistency_proof_between(m, n).unwrap();
                assert!(verify_consistency(
                    m as u64,
                    n as u64,
                    &t.root_at(m).unwrap(),
                    &t.root_at(n).unwrap(),
                    &p
                ));
            }
        }
        assert!(t.inclusion_proof_at(30, 30).is_none());
        assert!(t.consistency_proof_between(5, 31).is_none());
    }

    #[test]
    fn consistency_rejects_tampered_proof_and_truncation() {
        let t = tree_of(20);
        let old_root = t.root_at(7).unwrap();
        let mut proof = t.consistency_proof(7).unwrap();
        assert!(verify_consistency(7, 20, &old_root, &t.root(), &proof));
        proof[0][31] ^= 0x80;
        assert!(!verify_consistency(7, 20, &old_root, &t.root(), &proof));
        // A claim that the older, larger tree is a prefix of a smaller one fails.
        assert!(!verify_consistency(20, 7, &t.root(), &old_root, &[]));
    }
}
