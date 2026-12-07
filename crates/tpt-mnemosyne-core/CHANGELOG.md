# Changelog

All notable changes to `tpt-mnemosyne-core` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- `AgentId` and `SessionId`. `MemoryEntry` records the agent and session that wrote it, and its canonical encoding includes both.
- `MemoryProof`, a self-contained proof (entry, index, Merkle path, tree size, root) that verifies with `verify()` and no log.
- `MemoryLog::prove(index)`, which returns a `MemoryProof` against the current root.
- Entry kinds `KIND_NOTE`, `KIND_DECISION` and `KIND_REVOCATION`.
- `MemoryLog::verified_entries()`, which iterates only entries that carry a proof reference.
- Property tests (`proptest`) for root determinism, prefix stability under append, per-index proofs, single-bit tampering, and encoding round trips.
- `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, and rustdoc on every public item.

### Changed

- `MemoryEntry::new` and `MemoryEntry::verified` take `agent_id` and `session_id`. The canonical encoding changed to match, so logs written by the previous layout are not readable. No release has shipped.

## [0.0.0] (pre-release)

### Added

- Initial append-only `MemoryLog` and `MemoryEntry`, sealed by the Merkle tree in `tpt-mnemosyne-crypto`.
