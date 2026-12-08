# tpt-mnemosyne Architecture (v0.1.0)

This is the design specification for tpt-mnemosyne, reformatted from `spec.txt`. The wording is unchanged. If the two disagree, `spec.txt` is the reference until it is revised.

- **Repository:** tpt-mnemosyne
- **Maintainer:** TPT Solutions

## Dependency policy

- **Inbound:** strict. Only MIT, BSD, Zlib, or zero-dependency crates. No Apache-2.0.
- **Outbound:** standard Rust dual licence (MIT OR Apache-2.0).

## Objective

To provide a self-contained, append-only, cryptographically verifiable state machine for AI agent memory. It prevents context poisoning, prompt injection, historical alteration, and provides an immutable audit trail for regulatory compliance in tpt-healthcare-nz, tpt-police, tpt-payments, and tpt-flight-control.

## 1. Architectural mandate

Current AI systems suffer from "amnesia" or rely on unverified vector databases. An agent's context can be poisoned, altered, or retroactively modified, which is unacceptable in regulated industries.

tpt-mnemosyne solves this by providing:

- **Append-only immutability.** Once a memory is written, it cannot be altered or deleted. Only new memories can be appended.
- **Cryptographic chain of custody.** Every memory is hashed into a Merkle tree, creating an unbroken chain from the agent's first interaction to its current state.
- **Verifiable integrity.** Any query to the memory returns not just the data, but a cryptographic proof that the data has not been tampered with.
- **Capability-based access.** Runs as a user-space service in tpt-kernel, granted specific capability tokens to write to designated memory frames. No ambient authority.

This is not a vector database. This is a cryptographic ledger for agent cognition.

## 2. Workspace and crate breakdown

tpt-mnemosyne is a Cargo workspace consisting of four strictly bounded crates.

> **Implementation notes (2026-12-08):**
> - Edge storage: the file-based backend is self-contained. `tpt-crucible-alloy` (in the tpt-crucible repo) is a microcontroller partitioning and firmware generator with no storage API, so it is not a dependency.
> - Signing: signatures come from `tpt-sign` (`ed25519-dalek`) as a recorded exception. Signing uses tpt-sign keys, not tpt-identity (a Go service). In-house Ed25519 is deferred.
> - Each entry may carry an Ed25519 signature by its author's key over the SHA-256 of its other fields.
> - Merkle: RFC 6962 split, as recorded in `todo.md`.
>
> **Implementation note:** the workspace now has six crates. `tpt-mnemosyne-checkpoint` (signed checkpoints and audit bundles) was added beyond the four specified here. See `README.md`.

### Crate 1: tpt-mnemosyne-core (the foundation)

**Purpose:** defines the core append-only log data structure and Merkle tree hashing mechanism. Zero external dependencies. `no_std` compatible.

Key structs:

```rust
/// A single memory entry in the agent's context
pub struct MemoryEntry {
    pub timestamp: u64,           // Unix timestamp (nanoseconds)
    pub agent_id: AgentId,        // Cryptographic identity of the agent
    pub session_id: SessionId,    // Unique session identifier
    pub content: MemoryContent,   // The actual data (text, tensor, metadata)
    pub hash: Hash256,            // SHA-256 hash of the content
    pub signature: Signature,     // Cryptographic signature from tpt-identity
}

/// The content of a memory (flexible to support text, tensors, structured data)
pub enum MemoryContent {
    Text(String),
    Tensor(Vec<f64>),             // Raw tensor data from tpt-ml-proven
    Structured(Vec<u8>),          // Serialized structured data
    Proof(VerificationProof),     // Proof from tpt-logic that an action was verified
}

/// The append-only log structure
pub struct MemoryLog {
    pub entries: Vec<MemoryEntry>,
    pub merkle_root: Hash256,     // Root hash of the entire log
    pub sequence_number: u64,     // Monotonically increasing counter
}

/// A cryptographic proof that a specific memory exists in the log
pub struct MemoryProof {
    pub entry: MemoryEntry,
    pub merkle_path: Vec<Hash256>, // Path from leaf to root
    pub merkle_root: Hash256,      // Expected root hash
}
```

### Crate 2: tpt-mnemosyne-store (the persistence layer)

**Purpose:** zero-copy, high-performance storage backend. Integrates directly with tpt-rust6 for numeric substrate efficiency.

**Design:**

- **Append-only enforcement.** The store physically prevents deletion or modification of existing entries. The `write()` method only accepts new entries; there is no `update()` or `delete()`.
- **Capability-based access.** Runs as a user-space service in tpt-kernel. It is granted specific capability tokens to write to designated memory frames. An agent cannot write to another agent's memory space without explicit delegation.
- **Storage backends:**
  - In-memory: for testing and short-lived sessions
  - File-based: persistent storage on disk (for edge deployments via tpt-crucible-alloy)
  - Network: distributed storage across tpt-swarm nodes (for high-availability deployments)
- **Zero-copy reads.** When querying memories, the store returns references to the underlying data without copying, leveraging tpt-rust6's memory-safe abstractions.

### Crate 3: tpt-mnemosyne-crypto (the cryptographic engine)

**Purpose:** pure-Rust cryptographic primitives for signing memory checkpoints and verifying the chain of custody.

**Design:**

- **Self-contained.** No external cryptographic libraries (no ring, no openssl). Implements a minimal, auditable subset of cryptographic primitives in pure Rust.
- **Hashing.** SHA-256 for content hashing and Merkle tree construction.
- **Signing.** Ed25519 for signing memory entries (integrates with tpt-identity for agent authentication).
- **Merkle tree.** Incremental Merkle tree construction. When a new entry is appended, only the affected path from leaf to root is recomputed, not the entire tree.
- **Checkpointing.** Periodically signs the entire Merkle root with the agent's identity key, creating a "checkpoint" that can be independently verified by external auditors.

### Crate 4: tpt-mnemosyne-query (the retrieval engine)

**Purpose:** a deterministic, capability-based query engine that retrieves historical context with a mathematical proof of integrity.

**Query interface:**

```rust
pub fn query(
    &self,
    agent_id: AgentId,
    session_id: SessionId,
    time_range: (u64, u64),
    content_filter: Option<ContentFilter>,
) -> Result<Vec<MemoryProof>, QueryError>;
```

- **Proof generation.** Every query result includes a `MemoryProof` that the caller can independently verify. The proof demonstrates that the returned entries exist in the log and have not been tampered with.
- **Capability enforcement.** The query engine checks the caller's capability tokens before returning data. An agent can only query its own memories or memories explicitly shared via capability delegation.
- **Deterministic ordering.** Results are always returned in chronological order (by timestamp), ensuring reproducible behaviour across all hardware.

## 3. Data flow: the memory verification loop

How tpt-mnemosyne resolves a real issue in tpt-police:

1. **Agent interaction.** A law enforcement AI agent processes a case file. It extracts key facts, generates a summary, and proposes an action (for example, "Flag for human review").
2. **Verification.** Before the action is executed, tpt-logic verifies it against the `police_case_handling.contract`. The verification result, including the proof, is passed to tpt-mnemosyne.
3. **Memory append.** tpt-mnemosyne-store creates a `MemoryEntry` containing:
   - the original case file (as structured data)
   - the agent's summary
   - the proposed action
   - the `VerificationProof` from tpt-logic
   - the agent's identity (from tpt-identity)
   - a timestamp
4. **Hashing and signing.** tpt-mnemosyne-crypto hashes the content, signs it with the agent's Ed25519 key, and appends it to the Merkle tree.
5. **Storage.** The entry is written to the append-only log. The Merkle root is updated.
6. **Audit trail.** Six months later, an auditor queries the memory log for this case. tpt-mnemosyne-query returns the original entry along with a `MemoryProof`. The auditor independently verifies the Merkle path and confirms the data has not been altered since it was written. The chain of custody is mathematically proven.

## 4. Integration with tpt-logic

tpt-mnemosyne and tpt-logic form a closed verification loop:

- tpt-logic verifies actions before they are executed, ensuring they satisfy domain contracts.
- tpt-mnemosyne records the verification proof along with the action, creating an immutable audit trail.
- Future queries can retrieve not just the action, but the proof that it was verified at the time.
- **Recursive improvement.** When the system proposes an upgrade to tpt-logic itself, the old version verifies the new version's contracts, and tpt-mnemosyne records both the verification and the upgrade, creating a verifiable history of the system's evolution.

## 5. Supply chain and build rules

To maintain TPT Solutions' absolute control:

- **The `cargo deny` gate.** A strict `deny.toml` configuration must be added to the root of tpt-mnemosyne. It must hard-fail the CI build if any transitive dependency is licensed under Apache-2.0, GPL, or AGPL.
- **No std in the core.** tpt-mnemosyne-core and tpt-mnemosyne-crypto must be `#![no_std]`. This ensures they can be deployed directly into tpt-kernel user-space processes or embedded edge swarms (tpt-crucible-alloy) without pulling in the standard library.
- **Pure Rust cryptography.** No external cryptographic libraries. All hashing and signing must be implemented in pure Rust to maintain the strict dependency chain and enable full auditability.
- **Deterministic builds.** The Merkle tree construction must be deterministic across all platforms. The same sequence of entries must produce the same Merkle root on x86_64, ARM, and RISC-V.

## 6. Execution strategy

**Phase 1: the core and crypto (weeks 1-3)**

- Build tpt-mnemosyne-core. Define the `MemoryEntry`, `MemoryLog`, and `MemoryProof` structs.
- Build tpt-mnemosyne-crypto. Implement SHA-256 hashing and Ed25519 signing in pure Rust.
- Write exhaustive property-based tests to verify the Merkle tree construction is deterministic and correct.
- Milestone: you can create a memory log, append entries, and verify the Merkle root.

**Phase 2: the store and query (weeks 4-6)**

- Build tpt-mnemosyne-store. Implement the append-only file-based storage backend.
- Build tpt-mnemosyne-query. Implement the query interface with proof generation.
- Integrate with tpt-rust6 for zero-copy reads.
- Milestone: you can persist memories to disk and query them with cryptographic proofs.

**Phase 3: integration and the wedge (weeks 7-9)**

- Wire tpt-mnemosyne into tpt-police or tpt-healthcare-nz.
- Force a scenario where an agent's memory is queried by an external auditor, and the cryptographic proof is successfully verified.
- Integrate with tpt-logic to store verification proofs alongside actions.
- Milestone: the first real-world audit trail is mathematically proven. The Singularity map now includes immutable memory.

## 7. Repository structure

```
tpt-mnemosyne/
├── Cargo.toml                    # Workspace root
├── README.md                     # Overview and quickstart
├── ARCHITECTURE.md               # This design spec
├── crates/
│   ├── tpt-mnemosyne-core/       # Core data structures (no_std)
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── memory_entry.rs
│   │       ├── memory_log.rs
│   │       └── proof.rs
│   ├── tpt-mnemosyne-crypto/     # Cryptographic primitives (no_std)
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── sha256.rs
│   │       ├── ed25519.rs
│   │       └── merkle_tree.rs
│   ├── tpt-mnemosyne-store/      # Persistence layer
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── file_backend.rs
│   │       └── memory_backend.rs
│   └── tpt-mnemosyne-query/      # Query engine
│       ├── Cargo.toml
│       └── src/
│           ├── lib.rs
│           ├── query.rs
│           └── proof_verification.rs
├── tests/
│   ├── integration_tests.rs
│   └── property_tests.rs
└── deny.toml                     # Dependency license gate
```
