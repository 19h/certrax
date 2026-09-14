//! RFC 6962 binary Merkle hashing, compact frontiers, and proof verification.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub type Hash32 = [u8; 32];

#[inline]
pub fn hash_leaf(leaf_input: &[u8]) -> Hash32 {
    let mut hash = Sha256::new();
    hash.update([0]);
    hash.update(leaf_input);
    hash.finalize().into()
}

#[inline]
pub fn hash_children(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut hash = Sha256::new();
    hash.update([1]);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

#[inline]
pub fn empty_root() -> Hash32 {
    Sha256::digest([]).into()
}

/// Compact range `[0, size)`. Level `i` contains the complete `2^i` subtree
/// selected by bit `i` of `size`. At most 64 hashes are retained.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MerkleFrontier {
    size: u64,
    levels: Vec<Option<Hash32>>,
}

impl Default for MerkleFrontier {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleFrontier {
    pub const fn new() -> Self {
        Self {
            size: 0,
            levels: Vec::new(),
        }
    }

    pub fn from_parts(size: u64, levels: Vec<Option<Hash32>>) -> Result<Self> {
        if levels.len() > 64 {
            return Err(Error::SourceProtocol(format!(
                "Merkle frontier has {} levels, maximum is 64",
                levels.len()
            )));
        }
        for level in 0..64 {
            let expected = size & (1_u64 << level) != 0;
            let present = levels.get(level).is_some_and(Option::is_some);
            if present != expected {
                return Err(Error::SourceProtocol(format!(
                    "Merkle frontier level {level} presence does not match size {size}"
                )));
            }
        }
        Ok(Self { size, levels })
    }

    /// The rightmost leaf's inclusion path is exactly the occupied subtrees
    /// of the preceding prefix, in increasing height order.
    pub fn from_last_leaf_proof(
        size: u64,
        leaf_hash: Hash32,
        proof: &[Hash32],
        root: &Hash32,
    ) -> Result<Self> {
        if size == 0 || proof.len() != (size - 1).count_ones() as usize {
            return Err(Error::SourceProtocol(
                "invalid rightmost leaf proof length".to_owned(),
            ));
        }
        let mut nodes = proof.iter();
        let levels = (0..64)
            .map(|level| {
                if (size - 1) & (1_u64 << level) != 0 {
                    nodes.next().copied()
                } else {
                    None
                }
            })
            .collect();
        let mut frontier = Self::from_parts(size - 1, levels)?;
        frontier.append_leaf_hash(leaf_hash)?;
        if frontier.root()? != *root {
            return Err(Error::SourceProtocol(
                "bootstrap frontier does not match signed root".to_owned(),
            ));
        }
        Ok(frontier)
    }

    #[inline]
    pub const fn size(&self) -> u64 {
        self.size
    }

    pub fn levels(&self) -> &[Option<Hash32>] {
        &self.levels
    }

    pub fn append_leaf_input(&mut self, leaf_input: &[u8]) -> Result<()> {
        self.append_leaf_hash(hash_leaf(leaf_input))
    }

    pub fn append_leaf_hash(&mut self, mut hash: Hash32) -> Result<()> {
        if self.size == u64::MAX {
            return Err(Error::SourceProtocol(
                "Merkle frontier cannot exceed u64::MAX leaves".to_owned(),
            ));
        }
        let mut occupied = self.size;
        let mut level = 0usize;
        while occupied & 1 == 1 {
            let left = self
                .levels
                .get_mut(level)
                .and_then(Option::take)
                .ok_or_else(|| {
                    Error::SourceProtocol(format!(
                        "Merkle frontier is missing occupied level {level}"
                    ))
                })?;
            hash = hash_children(&left, &hash);
            occupied >>= 1;
            level += 1;
        }
        if level == self.levels.len() {
            self.levels.push(Some(hash));
        } else {
            self.levels[level] = Some(hash);
        }
        self.size += 1;
        while self.levels.last().is_some_and(Option::is_none) {
            self.levels.pop();
        }
        Ok(())
    }

    pub fn root(&self) -> Result<Hash32> {
        if self.size == 0 {
            return Ok(empty_root());
        }
        let mut accumulator = None;
        for hash in self.levels.iter().flatten() {
            accumulator = Some(match accumulator {
                None => *hash,
                Some(right) => hash_children(hash, &right),
            });
        }
        accumulator.ok_or_else(|| {
            Error::SourceProtocol("non-empty Merkle frontier has no hashes".to_owned())
        })
    }
}

/// RFC 6962 §2.1.2 consistency verification. Success proves that `old_root`
/// represents a prefix of `new_root`; it does not verify either STH signature.
pub fn verify_consistency_proof(
    old_size: u64,
    new_size: u64,
    old_root: &Hash32,
    new_root: &Hash32,
    proof: &[Hash32],
) -> Result<()> {
    if old_size > new_size {
        return Err(Error::SourceProtocol(format!(
            "consistency proof regresses from {old_size} to {new_size}"
        )));
    }
    if old_size == 0 {
        if !proof.is_empty() {
            return Err(Error::SourceProtocol(
                "empty-tree consistency proof must be empty".to_owned(),
            ));
        }
        return Ok(());
    }
    if old_size == new_size {
        if !proof.is_empty() || old_root != new_root {
            return Err(Error::SourceProtocol(
                "equal-size consistency proof has a root mismatch or proof nodes".to_owned(),
            ));
        }
        return Ok(());
    }

    let mut old_node = old_size - 1;
    let mut new_node = new_size - 1;
    while old_node & 1 == 1 {
        old_node >>= 1;
        new_node >>= 1;
    }

    let (mut old_hash, mut new_hash, remaining) = if old_node == 0 {
        (*old_root, *old_root, proof)
    } else {
        let (first, remaining) = proof.split_first().ok_or_else(|| {
            Error::SourceProtocol("consistency proof is missing its first node".to_owned())
        })?;
        (*first, *first, remaining)
    };

    for node in remaining {
        if new_node == 0 {
            return Err(Error::SourceProtocol(
                "consistency proof contains excess nodes".to_owned(),
            ));
        }
        if old_node & 1 == 1 || old_node == new_node {
            old_hash = hash_children(node, &old_hash);
            new_hash = hash_children(node, &new_hash);
            while old_node != 0 && old_node & 1 == 0 {
                old_node >>= 1;
                new_node >>= 1;
            }
        } else {
            new_hash = hash_children(&new_hash, node);
        }
        old_node >>= 1;
        new_node >>= 1;
    }

    if new_node != 0 || &old_hash != old_root || &new_hash != new_root {
        return Err(Error::SourceProtocol(
            "consistency proof does not reconstruct both roots".to_owned(),
        ));
    }
    Ok(())
}

/// RFC 6962 §2.1.1 audit-path verification for one already-hashed leaf.
pub fn verify_inclusion_proof(
    leaf_hash: &Hash32,
    leaf_index: u64,
    tree_size: u64,
    proof: &[Hash32],
    expected_root: &Hash32,
) -> Result<()> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(Error::SourceProtocol(format!(
            "leaf index {leaf_index} is outside tree size {tree_size}"
        )));
    }
    let mut index = leaf_index;
    let mut last = tree_size - 1;
    let mut hash = *leaf_hash;
    for node in proof {
        if last == 0 {
            return Err(Error::SourceProtocol(
                "inclusion proof contains excess nodes".to_owned(),
            ));
        }
        if index & 1 == 1 || index == last {
            hash = hash_children(node, &hash);
            while index != 0 && index & 1 == 0 {
                index >>= 1;
                last >>= 1;
            }
        } else {
            hash = hash_children(&hash, node);
        }
        index >>= 1;
        last >>= 1;
    }
    if last != 0 || &hash != expected_root {
        return Err(Error::SourceProtocol(
            "inclusion proof does not reconstruct the expected root".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_hash(leaves: &[Hash32]) -> Hash32 {
        match leaves {
            [] => empty_root(),
            [leaf] => *leaf,
            _ => {
                let split = largest_power_of_two_less_than(leaves.len());
                hash_children(&tree_hash(&leaves[..split]), &tree_hash(&leaves[split..]))
            }
        }
    }

    fn largest_power_of_two_less_than(value: usize) -> usize {
        debug_assert!(value > 1);
        1usize << ((usize::BITS - 1 - (value - 1).leading_zeros()) as usize)
    }

    fn consistency_proof(old_size: usize, leaves: &[Hash32]) -> Vec<Hash32> {
        fn subproof(old_size: usize, leaves: &[Hash32], complete: bool) -> Vec<Hash32> {
            if old_size == leaves.len() {
                return if complete {
                    Vec::new()
                } else {
                    vec![tree_hash(leaves)]
                };
            }
            let split = largest_power_of_two_less_than(leaves.len());
            if old_size <= split {
                let mut proof = subproof(old_size, &leaves[..split], complete);
                proof.push(tree_hash(&leaves[split..]));
                proof
            } else {
                let mut proof = subproof(old_size - split, &leaves[split..], false);
                proof.push(tree_hash(&leaves[..split]));
                proof
            }
        }
        subproof(old_size, leaves, true)
    }

    fn inclusion_proof(index: usize, leaves: &[Hash32]) -> Vec<Hash32> {
        if leaves.len() == 1 {
            return Vec::new();
        }
        let split = largest_power_of_two_less_than(leaves.len());
        if index < split {
            let mut proof = inclusion_proof(index, &leaves[..split]);
            proof.push(tree_hash(&leaves[split..]));
            proof
        } else {
            let mut proof = inclusion_proof(index - split, &leaves[split..]);
            proof.push(tree_hash(&leaves[..split]));
            proof
        }
    }

    #[test]
    fn bootstrap_rightmost_proof_matches_prefix_and_future_appends() {
        let leaves: Vec<_> = (0_u64..1025).map(|n| hash_leaf(&n.to_be_bytes())).collect();
        for size in 1..leaves.len() {
            let root = tree_hash(&leaves[..size]);
            let proof = inclusion_proof(size - 1, &leaves[..size]);
            let mut frontier =
                MerkleFrontier::from_last_leaf_proof(size as u64, leaves[size - 1], &proof, &root)
                    .unwrap();
            frontier.append_leaf_hash(leaves[size]).unwrap();
            assert_eq!(frontier.root().unwrap(), tree_hash(&leaves[..=size]));
            assert!(
                MerkleFrontier::from_last_leaf_proof(
                    size as u64,
                    hash_leaf(b"wrong"),
                    &proof,
                    &root
                )
                .is_err()
            );
            let mut extra = proof.clone();
            extra.push(root);
            assert!(
                MerkleFrontier::from_last_leaf_proof(size as u64, leaves[size - 1], &extra, &root)
                    .is_err()
            );
            if !proof.is_empty() {
                assert!(
                    MerkleFrontier::from_last_leaf_proof(
                        size as u64,
                        leaves[size - 1],
                        &proof[1..],
                        &root
                    )
                    .is_err()
                );
                let mut bad = proof;
                bad[0][0] ^= 1;
                assert!(
                    MerkleFrontier::from_last_leaf_proof(
                        size as u64,
                        leaves[size - 1],
                        &bad,
                        &root
                    )
                    .is_err()
                );
            }
        }
        assert!(MerkleFrontier::from_last_leaf_proof(0, leaves[0], &[], &empty_root()).is_err());
        // Exercise 64-bit size arithmetic without allocating enormous trees.
        for size in [1_u64 << 63, u64::MAX] {
            let prefix = size - 1;
            let levels: Vec<_> = (0..64)
                .map(|level| (prefix & (1 << level) != 0).then_some(hash_leaf(&[level as u8])))
                .collect();
            let proof: Vec<_> = levels.iter().flatten().copied().collect();
            let mut expected = MerkleFrontier::from_parts(prefix, levels).unwrap();
            expected.append_leaf_hash(leaves[0]).unwrap();
            let actual = MerkleFrontier::from_last_leaf_proof(
                size,
                leaves[0],
                &proof,
                &expected.root().unwrap(),
            )
            .unwrap();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn compact_frontier_matches_recursive_tree_hash_for_all_shapes() {
        let mut frontier = MerkleFrontier::new();
        let mut leaves = Vec::new();
        assert_eq!(frontier.root().unwrap(), empty_root());
        for value in 0_u8..=127 {
            let leaf = hash_leaf(&[value]);
            leaves.push(leaf);
            frontier.append_leaf_hash(leaf).unwrap();
            assert_eq!(frontier.size(), leaves.len() as u64);
            assert_eq!(frontier.root().unwrap(), tree_hash(&leaves));
            assert_eq!(
                MerkleFrontier::from_parts(frontier.size, frontier.levels.clone()).unwrap(),
                frontier
            );
        }
    }

    #[test]
    fn verifies_generated_consistency_proofs_exhaustively() {
        let leaves: Vec<_> = (0_u8..64).map(|value| hash_leaf(&[value])).collect();
        for new_size in 1..=leaves.len() {
            let new_root = tree_hash(&leaves[..new_size]);
            for old_size in 1..=new_size {
                let old_root = tree_hash(&leaves[..old_size]);
                let proof = consistency_proof(old_size, &leaves[..new_size]);
                verify_consistency_proof(
                    old_size as u64,
                    new_size as u64,
                    &old_root,
                    &new_root,
                    &proof,
                )
                .unwrap_or_else(|error| panic!("proof {old_size}->{new_size} failed: {error}"));
                if let Some(first) = proof.first() {
                    let mut corrupted = proof.clone();
                    corrupted[0] = hash_children(first, first);
                    assert!(
                        verify_consistency_proof(
                            old_size as u64,
                            new_size as u64,
                            &old_root,
                            &new_root,
                            &corrupted,
                        )
                        .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn verifies_generated_inclusion_proofs_for_unbalanced_trees() {
        let leaves: Vec<_> = (0_u8..63).map(|value| hash_leaf(&[value])).collect();
        for size in 1..=leaves.len() {
            let root = tree_hash(&leaves[..size]);
            for index in 0..size {
                let proof = inclusion_proof(index, &leaves[..size]);
                verify_inclusion_proof(&leaves[index], index as u64, size as u64, &proof, &root)
                    .unwrap();
            }
        }
    }
}
