# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

Work towards v0.1.0. Not yet tagged.

### Added

- `tpt-mnemosyne-crypto`: SHA-512 (NIST FIPS 180-4 vectors, including the one-million-`a` message).
- `tpt-mnemosyne-core`: `AgentId` and `SessionId`. `MemoryEntry` now records the agent and session that wrote it, and its canonical encoding includes both.
- `tpt-mnemosyne-core`: `MemoryProof`, a self-contained proof (entry, index, Merkle path, tree size, root) that verifies with `verify()` and no log.
- `tpt-mnemosyne-core`: `MemoryLog::prove(index)` returns a `MemoryProof` against the current root.
- `tpt-mnemosyne-core`: property tests (`proptest`) for root determinism, prefix stability under append, per-index proofs, single-bit tampering, and encoding round-trips.
- `tpt-mnemosyne-store`: the `Store` trait, with `write()` as its only mutating operation. `MemoryStore` (in memory) and `FileStore` (file-backed) implement it.
- `tpt-mnemosyne-query`: `ContentFilter` and `Query { agent_id, session_id, time_range, content_filter }`. Results are `MemoryProof`s, sorted by timestamp.
- `tpt-mnemosyne-query`: `verify_against_seal`, an independent check of a proof against a checkpoint's size and root.
- `tpt-mnemosyne-query`: `QueryError::AgentNotGranted`. A capability now names one agent, and a query for any other agent is refused.
- CI workflow: format, clippy, `cargo deny`, tests on x86_64, aarch64, Windows and macOS, a `no_std` build for `thumbv6m-none-eabi`, and tests on RISC-V under QEMU via `cross`.
- `rust-toolchain.toml` pinning Rust 1.100.0.
- `#![warn(missing_docs)]` on every crate, and rustdoc for every public item.
- `ARCHITECTURE.md`, the specification reformatted as Markdown.

### Changed

- `MemoryEntry::new` and `MemoryEntry::verified` take `agent_id` and `session_id`. The canonical encoding changed to match, so logs written by the previous layout are not readable. No release had shipped.
- `tpt-mnemosyne-crypto`: `merkle` is now `merkle_tree`, matching the specification's layout.
- `tpt-mnemosyne-store`: `FileStore::append` is now `FileStore::write`.
- `tpt-mnemosyne-query`: `ReadCapability::new` takes the agent. `Hit` is replaced by `MemoryProof`.

### Fixed

- The file-store crash-simulation tests wrote to the start of the file instead of appending to it.

## [0.0.0] (pre-release)

- Initial workspace: SHA-256, RFC 6962-style Merkle tree, core log, file store, Ed25519-signed checkpoints and audit bundles through `tpt-sign`, and capability-scoped queries.
