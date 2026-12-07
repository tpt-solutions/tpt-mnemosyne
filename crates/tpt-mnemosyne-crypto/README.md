# tpt-mnemosyne-crypto

Hash primitives and an RFC 6962 Merkle tree for [tpt-mnemosyne](../../README.md), the verifiable agent memory ledger.

This crate is the bottom layer. It has no dependencies, builds with `no_std` (plus `alloc`), and implements its hash functions in-house, so no third-party code enters the supply chain.

## Contents

| Item | What it is |
|---|---|
| `sha256::sha256` | SHA-256 (FIPS 180-4) |
| `sha512::sha512` | SHA-512 (FIPS 180-4). Intended for the Ed25519 layer |
| `merkle_tree::MerkleTree` | Append-only Merkle tree with incremental root, inclusion proofs, consistency proofs, and proofs against any earlier size |
| `merkle_tree::{leaf_hash, node_hash, empty_root}` | Domain-separated hashing helpers |
| `merkle_tree::{verify_inclusion, verify_consistency}` | Stateless verifiers. They need no tree |
| `Digest` | `[u8; 32]` |

## Hashing rules

The Merkle tree uses RFC 6962 domain separation:

- leaf: `SHA-256(0x00 || data)`
- node: `SHA-256(0x01 || left || right)`
- empty tree: `SHA-256("")`

Domain separation stops a leaf from being confused with an interior node. The tree splits each range at the largest power of two below its length, so the root can be computed from a stack of perfect subtrees in O(log n) per append. Proof generation works from the stored leaf hashes and is O(n).

## Example

```rust
use tpt_mnemosyne_crypto::{MerkleTree, merkle_tree::{leaf_hash, verify_inclusion}};

let mut tree = MerkleTree::new();
for item in [b"a".as_slice(), b"b", b"c"] {
    tree.push(leaf_hash(item));
}

let root = tree.root();
let proof = tree.inclusion_proof(1).unwrap();

// The verifier needs the leaf, its index, the tree size and the root.
assert!(verify_inclusion(&leaf_hash(b"b"), 1, tree.len() as u64, &proof, &root));
```

## Limits

- **A root does not commit to a size.** Two trees of different sizes can share a root in some constructions. Verify proofs with the size you expect, or against a signed checkpoint. [`tpt-mnemosyne-checkpoint`](../tpt-mnemosyne-checkpoint/README.md) signs `(size, root)` together for this reason.
- **Proof generation is O(n)** per call. Appends and root reads are O(log n).
- **Not a general-purpose crypto library.** There is no HMAC, no HKDF, and no constant-time guarantee beyond what the hash code does by construction. Use a vetted library for anything secret-dependent.

## Features

None. The crate has no Cargo features and no dependencies.

## Test

```
cargo test -p tpt-mnemosyne-crypto
```

Coverage:

- SHA-256 and SHA-512 against NIST vectors, including padding boundaries and the one-million-`a` message. Outputs were also checked against a reference implementation.
- The incremental root against a reference tree for every size from 0 to 70.
- Inclusion and consistency proofs for every size up to 40, including prefix proofs.
- Rejection of rewritten, truncated and tampered history.

## Minimum supported Rust version

1.85, from the workspace `rust-version`.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
