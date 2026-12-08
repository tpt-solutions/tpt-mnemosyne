//! File-backed, append-only persistence for `tpt-mnemosyne-core`.
//!
//! File format: a sequence of records, each `[u32 big-endian length][canonical entry bytes]`.
//!
//! - Append is one write followed by `sync_all`, so an acknowledged append survives a crash.
//! - On open, a record cut short at the end of the file (a crash mid-append) is
//!   discarded and the file is truncated back to the last complete record. This is
//!   reported in [`RecoveryReport`], never done silently.
//! - Structural damage that is not at the tail (a record that does not decode) is
//!   an error: [`StoreError::Corrupt`]. The store never guesses.
//!
//! The file does not authenticate itself. Byte-level tampering that still decodes
//! changes the Merkle root, so callers detect it by comparing the root with a
//! previously published checkpoint.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use tpt_mnemosyne_core::{MemoryEntry, MemoryLog};

/// Largest record body accepted on read, to bound allocation from a corrupt length.
pub const MAX_RECORD_BYTES: u32 = 16 * 1024 * 1024;

/// Errors from the store.
#[derive(Debug)]
pub enum StoreError {
    /// Underlying I/O failure.
    Io(io::Error),
    /// A complete record at `offset` does not decode, or its length is out of range.
    Corrupt {
        /// Byte offset of the bad record.
        offset: u64,
    },
    /// An entry is larger than [`MAX_RECORD_BYTES`].
    EntryTooLarge,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "I/O error: {e}"),
            StoreError::Corrupt { offset } => write!(f, "corrupt record at byte {offset}"),
            StoreError::EntryTooLarge => write!(f, "entry exceeds {MAX_RECORD_BYTES} bytes"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// What happened when the file was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Complete records loaded.
    pub recovered: u64,
    /// Bytes of a torn final record that were discarded.
    pub truncated_bytes: u64,
}

/// A memory log that is persisted to a file.
pub struct FileStore {
    path: PathBuf,
    file: File,
    log: MemoryLog,
}

impl FileStore {
    /// Opens or creates the store at `path`, loads its entries and recovers from a torn tail.
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, RecoveryReport), StoreError> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;

        let mut log = MemoryLog::new();
        let mut pos: usize = 0;
        let mut report = RecoveryReport::default();
        loop {
            let remaining = bytes.len() - pos;
            if remaining == 0 {
                break;
            }
            if remaining < 4 {
                report.truncated_bytes = remaining as u64;
                break;
            }
            let len =
                u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
            if len > MAX_RECORD_BYTES {
                return Err(StoreError::Corrupt { offset: pos as u64 });
            }
            let body_start = pos + 4;
            let body_end = body_start + len as usize;
            if body_end > bytes.len() {
                // Length says more bytes exist than the file has: a torn tail.
                report.truncated_bytes = (bytes.len() - pos) as u64;
                break;
            }
            let entry = MemoryEntry::decode(&bytes[body_start..body_end])
                .ok_or(StoreError::Corrupt { offset: pos as u64 })?;
            log.append(entry);
            report.recovered += 1;
            pos = body_end;
        }

        if report.truncated_bytes > 0 {
            file.set_len(pos as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;

        Ok((Self { path, file, log }, report))
    }

    /// Appends an entry durably: the bytes are on disk before this returns.
    pub fn write(&mut self, entry: MemoryEntry) -> Result<u64, StoreError> {
        let body = entry.encode();
        if body.len() > MAX_RECORD_BYTES as usize {
            return Err(StoreError::EntryTooLarge);
        }
        let mut record = Vec::with_capacity(4 + body.len());
        record.extend_from_slice(&(body.len() as u32).to_be_bytes());
        record.extend_from_slice(&body);
        self.file.write_all(&record)?;
        self.file.sync_all()?;
        Ok(self.log.append(entry))
    }

    /// The in-memory log, for reads, roots and proofs.
    pub fn log(&self) -> &MemoryLog {
        &self.log
    }

    /// The file this store writes to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl crate::Store for FileStore {
    type Error = StoreError;

    fn write(&mut self, entry: MemoryEntry) -> Result<u64, StoreError> {
        // The inherent method takes precedence here, so this is the durable write.
        FileStore::write(self, entry)
    }

    fn log(&self) -> &MemoryLog {
        FileStore::log(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_mnemosyne_core::{AgentId, SessionId, KIND_DECISION};

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!("mnemo-store-{}-{}.log", std::process::id(), name));
            let _ = std::fs::remove_file(&p);
            TempFile(p)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn entry(i: u64) -> MemoryEntry {
        MemoryEntry::verified(
            i,
            AgentId([1; 32]),
            SessionId([2; 16]),
            KIND_DECISION,
            format!("decision {i}").into_bytes(),
            [i as u8; 32],
        )
    }

    #[test]
    fn entries_survive_reopen_with_the_same_root() {
        let tmp = TempFile::new("reopen");
        let root = {
            let (mut store, report) = FileStore::open(&tmp.0).unwrap();
            assert_eq!(report, RecoveryReport::default());
            for i in 0..6 {
                store.write(entry(i)).unwrap();
            }
            store.log().root()
        };
        let (store, report) = FileStore::open(&tmp.0).unwrap();
        assert_eq!(report.recovered, 6);
        assert_eq!(report.truncated_bytes, 0);
        assert_eq!(store.log().len(), 6);
        assert_eq!(store.log().root(), root);
        assert_eq!(store.log().get(3), Some(&entry(3)));
    }

    #[test]
    fn torn_tail_is_discarded_and_reported() {
        let tmp = TempFile::new("torn");
        {
            let (mut store, _) = FileStore::open(&tmp.0).unwrap();
            for i in 0..3 {
                store.write(entry(i)).unwrap();
            }
        }
        let good_len = std::fs::metadata(&tmp.0).unwrap().len();
        // Simulate a crash mid-append: a length header with only part of its body.
        let mut f = OpenOptions::new().append(true).open(&tmp.0).unwrap();
        f.write_all(&100u32.to_be_bytes()).unwrap();
        f.write_all(&[1, 2, 3]).unwrap();
        drop(f);

        let (mut store, report) = FileStore::open(&tmp.0).unwrap();
        assert_eq!(report.recovered, 3);
        assert_eq!(report.truncated_bytes, 7);
        assert_eq!(std::fs::metadata(&tmp.0).unwrap().len(), good_len);
        // The store keeps working after recovery.
        store.write(entry(3)).unwrap();
        let (store, report) = FileStore::open(&tmp.0).unwrap();
        assert_eq!(report.recovered, 4);
        assert_eq!(store.log().len(), 4);
    }

    #[test]
    fn partial_length_header_is_a_torn_tail() {
        let tmp = TempFile::new("torn-header");
        {
            let (mut store, _) = FileStore::open(&tmp.0).unwrap();
            store.write(entry(0)).unwrap();
        }
        let mut f = OpenOptions::new().append(true).open(&tmp.0).unwrap();
        f.write_all(&[0, 0]).unwrap();
        drop(f);
        let (_, report) = FileStore::open(&tmp.0).unwrap();
        assert_eq!(report.recovered, 1);
        assert_eq!(report.truncated_bytes, 2);
    }

    #[test]
    fn structural_damage_mid_file_is_an_error() {
        let tmp = TempFile::new("corrupt");
        {
            let (mut store, _) = FileStore::open(&tmp.0).unwrap();
            store.write(entry(0)).unwrap();
            store.write(entry(1)).unwrap();
        }
        // Byte 4 is the first body byte (timestamp). Body byte 58 is the proof flag.
        let mut bytes = std::fs::read(&tmp.0).unwrap();
        bytes[4 + 58] = 7;
        std::fs::write(&tmp.0, &bytes).unwrap();
        match FileStore::open(&tmp.0) {
            Err(StoreError::Corrupt { offset }) => assert_eq!(offset, 0),
            other => panic!("expected Corrupt, got {:?}", other.map(|(_, r)| r)),
        }
    }

    #[test]
    fn payload_tampering_changes_the_root() {
        let tmp = TempFile::new("tamper");
        let honest_root = {
            let (mut store, _) = FileStore::open(&tmp.0).unwrap();
            store.write(entry(0)).unwrap();
            store.write(entry(1)).unwrap();
            store.log().root()
        };
        let mut bytes = std::fs::read(&tmp.0).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1; // flip a payload byte; the record still decodes
        std::fs::write(&tmp.0, &bytes).unwrap();
        let (store, report) = FileStore::open(&tmp.0).unwrap();
        assert_eq!(report.recovered, 2);
        assert_ne!(store.log().root(), honest_root);
    }
}

#[cfg(test)]
mod fuzz_like {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// Opening a file of arbitrary bytes never panics. It either recovers a
        /// consistent log or returns an error.
        #[test]
        fn open_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut p = std::env::temp_dir();
            p.push(format!("mnemo-fuzz-{}.log", std::process::id()));
            std::fs::write(&p, &bytes).unwrap();
            let result = FileStore::open(&p);
            if let Ok((store, report)) = &result {
                prop_assert_eq!(store.log().len() as u64, report.recovered);
            }
            drop(result);
            let _ = std::fs::remove_file(&p);
        }
    }
}
