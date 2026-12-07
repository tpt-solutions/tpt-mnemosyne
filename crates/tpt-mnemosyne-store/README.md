# tpt-mnemosyne-store

Persistence for [tpt-mnemosyne](../../README.md) logs. A `Store` trait with one write operation, an in-memory backend, and a file backend that fsyncs every append and recovers from a torn tail after a crash.

This crate uses `std`, because it does file I/O. The log and proof types come from [`tpt-mnemosyne-core`](../tpt-mnemosyne-core/README.md).

## What it provides

| Item | Purpose |
|---|---|
| `Store` trait | `write(entry)` returns the new entry's index. `log()` returns the log for reads and proofs. There is no `update` or `delete` |
| `MemoryStore` | In-memory backend for tests and short-lived sessions. Nothing is persisted |
| `FileStore` | Append-only file backend. `open`, `write`, `log`, `path` |
| `RecoveryReport` | What `FileStore::open` found and repaired on startup |
| `StoreError` | `Io`, `Corrupt { offset }` and `EntryTooLarge` |
| `MAX_RECORD_BYTES` | Upper bound on one record: 16 MiB |

## File format

A file is a sequence of records. Each record is `[u32 big-endian length][canonical entry bytes]`.

- **Append** is one write followed by `sync_all`. An acknowledged write survives a crash.
- **Torn tail.** On open, a record cut short at the end of the file (a crash in the middle of an append) is discarded and the file is truncated to the last complete record. The truncation is reported in `RecoveryReport`. It is never silent.
- **Structural damage.** A complete record that does not decode, or whose length is out of range, is an error (`StoreError::Corrupt`). The store never guesses at what the bytes meant.
- **No self-authentication.** The file does not sign itself. Byte-level tampering that still decodes changes the Merkle root, so detect it by comparing the root with a checkpoint you already trust.

## Example

```rust
use tpt_mnemosyne_core::{AgentId, MemoryEntry, SessionId, KIND_DECISION};
use tpt_mnemosyne_store::{FileStore, Store};

let (mut store, report) = FileStore::open("memory.log")?;
if report.truncated_bytes > 0 {
    eprintln!("recovered from a torn write: {} bytes discarded", report.truncated_bytes);
}

let entry = MemoryEntry::new(
    42,                       // caller's logical clock
    AgentId([7; 32]),
    SessionId([1; 16]),
    KIND_DECISION,
    b"approved the scope change".to_vec(),
);
let index = store.write(entry)?;

let proof = store.log().prove(index as usize).unwrap();
assert!(proof.verify());
# Ok::<(), Box<dyn std::error::Error>>(())
```

`RecoveryReport` has two fields: `recovered` (complete records loaded) and `truncated_bytes` (bytes of a torn final record that were discarded).

## Limits

- **The whole log is held in memory.** Reopening replays the file. Memory use grows with the log.
- **No locking across processes.** Only one writer should hold a file open at a time.
- **Capability checks are not here.** A raw `Store` accepts any entry. Wrap it in `GuardedStore` from [`tpt-mnemosyne-capability`](../tpt-mnemosyne-capability/README.md) to enforce write scope.
- **Single-file, no rotation.** There is no compaction, segmenting or archival.

## Features

None. The crate has no Cargo features.

## Test

```
cargo test -p tpt-mnemosyne-store
```

- The memory backend.
- Reopen with the same root.
- Torn-tail recovery, including a torn length header.
- Structural corruption is reported, not repaired.
- Payload tampering changes the root.
- A property test that opening arbitrary bytes never panics.

## Minimum supported Rust version

1.85, from the workspace `rust-version`.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
