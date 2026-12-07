//! Persistence for `tpt-mnemosyne-core` logs.
//!
//! Every backend implements [`Store`], which has one write operation and no
//! update or delete. Entries are appended and the sealed history is never edited.
//!
//! Backends:
//! - [`MemoryStore`]: in memory, for tests and short-lived sessions.
//! - [`FileStore`]: append-only file with fsync on every write and torn-tail recovery.
//!
//! Capability checks on `write()` are not here yet (see the Phase 2c tasks in todo.md).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod file_backend;
pub mod memory_backend;

pub use file_backend::{FileStore, RecoveryReport, StoreError, MAX_RECORD_BYTES};
pub use memory_backend::MemoryStore;

use tpt_mnemosyne_core::{MemoryEntry, MemoryLog};

/// An append-only store of memory entries.
///
/// The trait has no `update` or `delete`. Callers can only add entries and read
/// the sealed log back.
pub trait Store {
    /// The error returned by a failed write.
    type Error;

    /// Appends `entry` and returns its index in the log.
    fn write(&mut self, entry: MemoryEntry) -> Result<u64, Self::Error>;

    /// The log as it is now, for reads and proofs.
    fn log(&self) -> &MemoryLog;
}
