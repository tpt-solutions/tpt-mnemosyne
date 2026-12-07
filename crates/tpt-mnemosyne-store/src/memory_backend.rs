//! In-memory backend for tests and short-lived sessions. Nothing is persisted.

use core::convert::Infallible;

use tpt_mnemosyne_core::{MemoryEntry, MemoryLog};

use crate::Store;

/// A memory log held in RAM.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    log: MemoryLog,
}

impl MemoryStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store for MemoryStore {
    type Error = Infallible;

    fn write(&mut self, entry: MemoryEntry) -> Result<u64, Infallible> {
        Ok(self.log.append(entry))
    }

    fn log(&self) -> &MemoryLog {
        &self.log
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_mnemosyne_core::{AgentId, SessionId, KIND_NOTE};

    #[test]
    fn writes_return_sequential_indices_and_seal_the_log() {
        let mut store = MemoryStore::new();
        let root_before = store.log().root();
        for i in 0..5 {
            let e = MemoryEntry::new(
                i,
                AgentId([1; 32]),
                SessionId([2; 16]),
                KIND_NOTE,
                vec![i as u8],
            );
            assert_eq!(store.write(e), Ok(i));
        }
        assert_eq!(store.log().len(), 5);
        assert_ne!(store.log().root(), root_before);
        let proof = store.log().prove(2).unwrap();
        assert!(proof.verify());
    }
}
