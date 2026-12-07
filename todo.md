# tpt-mnemosyne: Project Todo

Source: spec.txt (v0.1.0). Maintainer: TPT Solutions. License: MIT OR Apache-2.0.
Last reconciled with the repo: 2026-12-08 (third pass).

Status at last pass: 75 tests pass (`cargo test --workspace`), clippy and fmt are clean, `cargo deny check licenses` passes. The full `cargo deny check` fails on one sibling-repo manifest (see Blocked: tpt-sign).

## Decisions Locked In

- Dependency policy: MIT, BSD, Zlib, or zero-dependency crates. Dual `MIT OR Apache-2.0` crates are allowed (elect MIT). Apache-2.0-only and GPL/AGPL are banned.
- Dev-dependencies: `proptest` (MIT OR Apache-2.0) allowed for tests only.
- Core and crypto: `#![no_std]` + `alloc`. Zero external dependencies, except the tpt-* crates.
- tpt-* crates are real dependencies from Phase 1 (tpt-rust6, tpt-identity, tpt-logic, tpt-kernel, tpt-swarm, tpt-crucible-alloy, tpt-ml-proven). Each must be checked against the license policy before use.
- Ed25519 is implemented in pure Rust, which requires SHA-512 as well as SHA-256. **Exception (decided 2026-12-08):** signing goes through `tpt-sign` (`ed25519-dalek`) for now. The in-house Ed25519 is deferred, and the exception is recorded here until it is replaced.
- v0.1.0 storage scope: in-memory, file-based, and network (tpt-swarm).
- v0.1.0 capabilities: real enforcement. Tokens are signed with `tpt-sign` keys for now (`tpt-mnemosyne-capability`). Switching to tpt-identity is deferred: tpt-identity is Go, so it needs a service boundary, not a crate dependency.
- Out of v0.1.0: recursive upgrade verification (spec section 4) and regulatory compliance work. Both are in Phase 5.
- Merkle: one log per agent, RFC 6962-style leaf/node domain separation, with the RFC 6962 split (each range splits at its largest power of two). Decided 2026-12-08: the spec's "odd leaf promoted unchanged" wording is replaced by this shape, because it is the standard, interoperable one (RFC 6962 / 9162 verifiers accept it).
- Checkpoints: signed every N entries (N configurable, default 1000).
- Signatures cover the entry hash over all fields except the signature.
- VerificationProof is an opaque byte wrapper in core, so tpt-logic remains a separate concern.
- Immutability vs. privacy: v0.1.0 leaves an encryption seam in the data model. Crypto-shredding is in Phase 5.
- Assumption: tpt-mnemosyne is the whole platform in this repo.

## Open Conflicts (need a decision from the maintainer)

- **Signature type on entries.** The spec's `MemoryEntry` has `hash` and `signature` fields. The current entry has neither: the leaf hash is computed from the encoding, and entries are not signed individually. Confirm whether per-entry signatures are wanted.
- **MemoryContent.** The spec has `Text / Tensor / Structured / Proof` variants. The entry uses a `kind` tag and a raw payload. Confirm whether the variants are wanted.
- **Edge storage claim.** The spec says the file-based backend is "for edge deployments via tpt-crucible-alloy". tpt-crucible-alloy (in the tpt-crucible repo) is a microcontroller partitioning and firmware generator with no storage API and no mnemosyne reference. The file backend here is self-contained. Recommend: correct the spec wording rather than add a dependency that does not exist.

## Repos (cloned 2026-12-08 as siblings of this repo, from github.com/tpt-solutions)

- **tpt-rust6** (Rust, MIT OR Apache-2.0): candidate for the zero-copy reads in 2a. Not yet wired in.
- **tpt-kernel** (Rust, MIT OR Apache-2.0): candidate for the 3b service wiring. Not yet wired in.
- **tpt-ml-proven** (Rust, MIT OR Apache-2.0): candidate for `MemoryContent::Tensor` in 3b. Not yet wired in.
- **tpt-swarm** (LICENSE file present; Rust crates in `swarm-core/`): candidate for the network backend in 3a. Licence and API still to be checked before use.
- **tpt-identity** (Go, MIT OR Apache-2.0): cannot be a Rust crate dependency. Would need a service or protocol boundary. Deferred; see v0.1.0 capabilities above.
- **tpt-police** (TypeScript / Next.js, MIT): candidate for the 3c wedge. Needs a boundary decision: TypeScript cannot link the Rust crates directly.
- **tpt-healthcare-nz** (Apache-2.0 only per its badge): **banned** by the inbound policy. Not usable as a dependency or wedge target.
- **tpt-crucible-alloy** (in `tpt-crucible`, MIT OR Apache-2.0): no storage or mnemosyne integration. See Open Conflicts.

## Blocked

- **tpt-sign is not publishable as-is.** Its manifest has `tpt-primitives = { path = ... }` with no version, and it does not set `publish = false`. `cargo deny check` fails on it. Fix in the tpt-primitives repo: add `publish = false` to tpt-sign, or pin a version on the path dependency.

## Phase 0: Repository Setup

- [x] Run `git init` in the repo root (initialised; nothing committed yet)
- [x] Create root `Cargo.toml` as a workspace with the crates (five, including `tpt-mnemosyne-checkpoint`)
- [x] Create `rust-toolchain.toml` pinning a stable toolchain (1.100.0)
- [x] Add `LICENSE-MIT` and `LICENSE-APACHE`
- [x] Add `README.md` (overview, quickstart, crate table, test counts, dependency note)
- [x] Add `ARCHITECTURE.md` (copy of spec.txt, reformatted)
- [x] Add `.gitignore` (`target/`, editor files)
- [x] Add `deny.toml`: allow MIT, BSD-2/3-Clause, Zlib, and `MIT OR Apache-2.0`; deny Apache-2.0-only, GPL, and AGPL; fail on unknown licenses (`allow-wildcard-paths` set; see Blocked)
- [x] Add `.github/workflows/ci.yml`: build, test, clippy, fmt, `cargo deny check`. Written but not run on GitHub. The deny step fails until tpt-sign is fixed.
- [x] Add per-crate `Cargo.toml` files with license fields and `no_std` settings: `no_std` on `core`, `crypto`, and `query`. `store` and `checkpoint` use std by design.
- [x] Create the empty source files listed in spec section 7 (`ed25519.rs` is a placeholder, and `merkle.rs` was renamed `merkle_tree.rs`). Root `tests/` holds empty placeholders; the property tests live in `crates/tpt-mnemosyne-core/tests/`.
- [ ] Confirm the tpt-* crate sources are available and record their paths and licenses. Done for tpt-primitives and tpt-sign (licence `MIT OR Apache-2.0`, path dependencies). Not done for tpt-logic (present, not reviewed), and the rest are blocked (see above).

## Phase 1: Core and Crypto (Weeks 1-3)

### 1a. tpt-mnemosyne-core

- [x] Define the `AgentId`, `SessionId`, `Hash256`, and `Signature` types. `AgentId` and `SessionId` done. `Hash256` is the existing `Digest` alias. `Signature` comes from `tpt-sign` (the recorded exception); no core type is added yet.
- [ ] Define `MemoryContent` with `Text`, `Tensor`, `Structured`, and `Proof` variants (see Open Conflicts)
- [ ] Define `VerificationProof` as an opaque byte wrapper (`proof_ref` is a 32-byte hash; the wrapper is not yet defined)
- [x] Define `MemoryEntry` (`memory_entry.rs`), with `agent_id` and `session_id`
- [x] Define `MemoryLog` with `entries`, `merkle_root`, and `sequence_number` (`memory_log.rs`). The root is computed; `sequence_number` is `len()`.
- [x] Define `MemoryProof` (`proof.rs`), self-contained with `verify()`
- [ ] Add an encryption seam to the content model (payload wrapper; plaintext for now)
- [x] Add `#![no_std]` with `extern crate alloc` (core, crypto, and query; builds for `thumbv6m-none-eabi`)

### 1b. tpt-mnemosyne-crypto

- [x] Implement SHA-256 (`sha256.rs`) and test against NIST vectors
- [x] Implement SHA-512 (`sha512.rs`, internal to Ed25519) and test against NIST vectors (FIPS 180-4 vectors, including the million-`a` message)
- [ ] Implement Ed25519 (`ed25519.rs`): deferred. Signing uses `tpt-sign` as a recorded exception (see Decisions).
- [ ] Test Ed25519 against RFC 8032 test vectors: deferred with in-house Ed25519
- [x] Implement the incremental Merkle tree (`merkle_tree.rs`): leaf/node domain separation, RFC 6962 split, and recompute only the affected path. (Odd-leaf wording replaced by the RFC 6962 split; see Decisions.)
- [x] Implement checkpoint signing of the Merkle root every N entries. `checkpoint_due(log, interval)` with a default of 1000 (in `tpt-mnemosyne-checkpoint`).
- [ ] Constant-time review of Ed25519 scalar and field code: deferred with in-house Ed25519
- [ ] Wire the tpt-identity key type into signing (`Signature` and key types): deferred. tpt-identity is Go; signing uses `tpt-sign` keys (see Decisions).

### 1c. Tests

- [x] Property tests: the same entry sequence produces the same Merkle root every time (`core/tests/property_tests.rs`)
- [x] Property tests: appending changes only the affected path. Tested as prefix-root stability plus a verifying consistency proof. It does not check the internal node set directly.
- [x] Property tests: any single-bit change breaks verification (over the canonical encoding)
- [ ] Property tests: Ed25519 sign then verify round-trip, and rejection of tampered messages: deferred with in-house Ed25519
- [x] Unit tests for each hash primitive (SHA-256, SHA-512). Signature primitives: deferred.

### Milestone 1

- [x] You can create a memory log, append entries, and verify the Merkle root

## Phase 2: Store and Query (Weeks 4-6)

### 2a. tpt-mnemosyne-store

- [x] Define the store trait with `write()` only: no `update()` or `delete()` (`Store` in `lib.rs`)
- [x] Implement `memory_backend.rs` for tests and short-lived sessions
- [x] Implement `file_backend.rs`: append-only file log with fsync and crash-safe framing
- [x] Add a recovery routine that verifies the file on open and rejects tampered files
- [ ] Zero-copy reads through tpt-rust6 abstractions: tpt-rust6 is cloned; not yet wired in
- [x] Capability check on `write()`: the agent must hold a token for the target memory frame (`GuardedStore` in `tpt-mnemosyne-capability`; the guard runs before the inner store)

### 2b. tpt-mnemosyne-query

- [x] Implement `query(agent_id, session_id, time_range, content_filter)` as specified (`search` in `query.rs`)
- [x] Define `ContentFilter` and `QueryError`
- [x] Generate `MemoryProof` for each returned entry (`query.rs`)
- [x] Implement `proof_verification.rs`: an independent verifier that needs no store access (`verify_against_seal`)
- [x] Return results in chronological order by timestamp (stable: log order breaks ties)
- [x] Capability enforcement: callers see only their own memories or those delegated to them. Own-memory half done (`AgentNotGranted`, results filtered to the capability's agent). Delegated reads are covered by the capability chain: a delegated grant yields a `ReadCapability` for its grantee.

### 2c. Capability tokens (`tpt-mnemosyne-capability`, signed with tpt-sign keys)

- [x] Define the capability token format. `Token = Signed<Claims>`: grantee key, kinds, window, expiry. Signed with `tpt-sign` keys (recorded exception). tpt-identity keys are deferred.
- [x] Implement issue, verify, and expiry checks (`issue`, `verify_chain`; `now` is supplied by the caller)
- [x] Implement delegation: an agent can grant a sub-capability to another agent (`delegate`; only the grantee may sign, and the grant may only narrow)
- [x] Tests: no ambient authority; a delegated token cannot be widened (8 tests, including untrusted roots, tampering, expiry, widening, forged links and the write guard)

### Milestone 2

- [x] You can persist memories to disk and query them with cryptographic proofs, under signed capabilities

## Phase 3: Integration and The Wedge (Weeks 7-9)

### 3a. Network backend

- [ ] Implement the network storage backend over tpt-swarm nodes: tpt-swarm is cloned; licence and API still to be checked
- [ ] Replicate entries and verify Merkle roots across nodes: not started
- [ ] Test with two or more nodes, including node failure and recovery: not started

### 3b. Kernel and logic integration

- [ ] Wire the store as a user-space service in tpt-kernel with granted write frames: tpt-kernel is cloned; not started
- [ ] Integrate with tpt-logic: store the `VerificationProof` alongside each action. tpt-logic is present, but its proof format has not been read. The entry's `proof_ref` (32-byte hash) is the current attachment point. Needs a decision on what tpt-logic emits.
- [ ] Use tpt-ml-proven tensor types for `MemoryContent::Tensor`: tpt-ml-proven is cloned; not started

### 3c. The wedge

- [ ] Wire tpt-mnemosyne into tpt-police or tpt-healthcare-nz (pick one, confirm with maintainer): tpt-healthcare-nz is out (Apache-2.0 only). tpt-police is the only option, and it is TypeScript, so the boundary needs a decision first.
- [ ] Implement the verification loop from spec section 3: case file, summary, action, proof, append, sign: not started
- [ ] Scenario test: an external auditor queries a past memory and verifies the proof successfully. The proof-and-verify half is covered by the query and checkpoint tests; the scenario needs the wedge repo.

### Milestone 3

- [ ] The first real-world audit trail is mathematically proven: blocked on 3c

## Phase 4: Hardening and v0.1.0 Release

- [ ] Cross-architecture determinism: CI builds and tests on x86_64, ARM (aarch64), and RISC-V. The CI jobs are written (x86_64, aarch64, Windows, macOS, RISC-V via `cross`). None has run.
- [ ] RISC-V test runs under QEMU in CI. Written as a `cross test` job. Not run; the checkpoint crate's `tpt-sign` dependency has not been checked under `cross`.
- [ ] Fuzz the file backend parser and the proof verifier. Partial: proptest no-panic properties exist for the entry decoder and the file open path. `cargo-fuzz` (nightly) is not set up.
- [ ] Independent review of the Ed25519 and SHA implementations: needs a human reviewer; in-house Ed25519 is deferred
- [ ] `cargo deny check` passes in CI with no license violations. The licence gate passes. The full check fails on the tpt-sign manifest (see Blocked).
- [x] Documentation: rustdoc for every public item (`#![warn(missing_docs)]` on every crate, clean), README quickstart (a doctest checks it), ARCHITECTURE.md
- [ ] Changelog and version tag v0.1.0. `CHANGELOG.md` written under Unreleased. The tag is not created: it is an outward release action and needs your go-ahead.
- [x] Confirm LICENSE-MIT and LICENSE-APACHE are in every crate

## Phase 5: Post-v0.1.0 (rough outline)

- [ ] Recursive upgrade verification: old tpt-logic verifies new tpt-logic contracts, and both are recorded (spec section 4)
- [ ] Privacy: crypto-shredding of encrypted payloads to address right-to-correction and erasure (NZ Privacy Act 2020 and similar)
- [ ] Regulatory mapping for tpt-healthcare-nz, tpt-police, tpt-payments, and tpt-flight-control
- [ ] Deeper tpt-kernel integration and capability delegation across agents
- [ ] Performance work on the Merkle tree and zero-copy reads at scale
- [ ] External security audit (an external party, not something this repo can complete)
