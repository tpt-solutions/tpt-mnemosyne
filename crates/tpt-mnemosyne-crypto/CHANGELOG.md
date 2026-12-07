# Changelog

All notable changes to `tpt-mnemosyne-crypto` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- SHA-512 (`sha512::sha512`), in-house, checked against the NIST FIPS 180-4 vectors including the one-million-`a` message.
- Stateless verifiers `merkle_tree::verify_inclusion` and `merkle_tree::verify_consistency`, following RFC 9162 §2.1.
- `MerkleTree::root_at`, `inclusion_proof_at` and `consistency_proof_between`, for proofs against any earlier size.
- `#![warn(missing_docs)]` and rustdoc on every public item.

### Changed

- `merkle` is now `merkle_tree`, matching the layout in the specification.

## [0.0.0] (pre-release)

### Added

- SHA-256 (`sha256::sha256`), in-house, with NIST vectors and padding-boundary tests.
- RFC 6962-style Merkle tree (`MerkleTree`): domain-separated leaf and node hashing, incremental append, inclusion proofs and consistency proofs.
