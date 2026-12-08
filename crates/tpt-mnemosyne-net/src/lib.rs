//! Log replication for `tpt-mnemosyne` over TCP.
//!
//! A node serves its log. A client pulls whatever it is missing, and checks it
//! before it writes anything:
//!
//! 1. The node's checkpoint is signed by a key the client trusts.
//! 2. The client's own history is a prefix of the node's: a consistency proof
//!    links the client's root to the checkpoint root. A node with a rewritten
//!    history is refused.
//! 3. The new entries, appended to a copy of the client's log, reproduce the
//!    checkpoint root. Only then does the client write them, through [`Store::write`].
//!
//! Because nothing is written until all three checks pass, a failed or tampered
//! sync leaves the client's log unchanged. A client that loses its node can pull
//! from any other node that holds a verifiable extension of its log.
//!
//! The transport is plain TCP with length-free fixed framing (see [`Response`]).
//! It is not `tpt-swarm`: that crate is a libp2p gossipsub client for model
//! updates, and gossip is the wrong shape for ordered, proof-checked log sync.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};

use tpt_mnemosyne_checkpoint::{self as checkpoint, Checkpoint, CheckpointError};
use tpt_mnemosyne_core::{MemoryEntry, MemoryLog};
use tpt_mnemosyne_crypto::Digest;
use tpt_mnemosyne_store::Store;
use tpt_sign::{PublicKey, Signature, Signed, Signer};

/// Most entries one response may carry. Bounds the allocation a client makes.
pub const MAX_ENTRIES_PER_RESPONSE: u32 = 10_000;
/// Largest encoded entry accepted, in bytes.
pub const MAX_ENTRY_BYTES: u32 = 1 << 20;
/// Longest consistency proof accepted. A log of 2^64 entries needs at most 64 hashes.
pub const MAX_PROOF_LEN: u32 = 128;

/// Errors from replication.
#[derive(Debug)]
pub enum NetError {
    /// A socket or I/O error.
    Io(io::Error),
    /// The peer sent bytes that do not follow the wire format.
    Protocol(&'static str),
    /// The checkpoint is not signed by the trusted key, or its signature is bad.
    BadCheckpoint(CheckpointError),
    /// The node's history does not extend the client's: its prefix differs.
    NotAnExtension,
    /// The entries, appended in order, do not reproduce the checkpoint root.
    RootMismatch,
    /// The local store refused a write.
    Store(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Io(e) => write!(f, "I/O error: {e}"),
            NetError::Protocol(m) => write!(f, "protocol error: {m}"),
            NetError::BadCheckpoint(e) => write!(f, "checkpoint rejected: {e}"),
            NetError::NotAnExtension => f.write_str("node history does not extend the local log"),
            NetError::RootMismatch => f.write_str("entries do not reproduce the checkpoint root"),
            NetError::Store(m) => write!(f, "local store: {m}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(e: io::Error) -> Self {
        NetError::Io(e)
    }
}

/// What a client gained from one pull.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncReport {
    /// Entries appended to the local log.
    pub appended: u64,
    /// Size of the local log after the pull.
    pub size: u64,
}

/// A node's reply: a signed checkpoint, a proof, and the entries the client lacks.
///
/// Wire format, all integers big-endian:
///
/// - checkpoint size (8), root (32), signer key (32), signature (64)
/// - proof length (4), then that many hashes (32 each)
/// - entry count (4), then for each entry: length (4) and its canonical encoding
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The node's signed checkpoint over its whole log.
    pub signed: Signed<Checkpoint>,
    /// Consistency proof from the client's size to the checkpoint size.
    pub proof: Vec<Digest>,
    /// The entries from the client's size up to the checkpoint size, in order.
    pub entries: Vec<MemoryEntry>,
}

impl Response {
    /// Reads a response from `r`.
    pub fn read_from(r: &mut impl Read) -> Result<Self, NetError> {
        let size = read_u64(r)?;
        let root = read_array::<32>(r)?;
        let signer = read_array::<32>(r)?;
        let signature = read_array::<64>(r)?;
        let signed = Signed {
            object: Checkpoint { size, root },
            signer: PublicKey::from_bytes(signer),
            signature: Signature::from_bytes(signature),
        };

        let proof_len = read_u32(r)?;
        if proof_len > MAX_PROOF_LEN {
            return Err(NetError::Protocol("proof too long"));
        }
        let proof = (0..proof_len)
            .map(|_| read_array::<32>(r))
            .collect::<Result<Vec<_>, _>>()?;

        let count = read_u32(r)?;
        if count > MAX_ENTRIES_PER_RESPONSE {
            return Err(NetError::Protocol("too many entries"));
        }
        let mut entries = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let len = read_u32(r)?;
            if len > MAX_ENTRY_BYTES {
                return Err(NetError::Protocol("entry too large"));
            }
            let mut bytes = vec![0u8; len as usize];
            r.read_exact(&mut bytes)?;
            entries.push(MemoryEntry::decode(&bytes).ok_or(NetError::Protocol("malformed entry"))?);
        }
        Ok(Self {
            signed,
            proof,
            entries,
        })
    }

    /// Writes the response to `w`.
    pub fn write_to(&self, w: &mut impl Write) -> io::Result<()> {
        let cp = &self.signed.object;
        w.write_all(&cp.size.to_be_bytes())?;
        w.write_all(&cp.root)?;
        w.write_all(self.signed.signer.as_bytes())?;
        w.write_all(self.signed.signature.as_bytes())?;
        w.write_all(&(self.proof.len() as u32).to_be_bytes())?;
        for h in &self.proof {
            w.write_all(h)?;
        }
        w.write_all(&(self.entries.len() as u32).to_be_bytes())?;
        for e in &self.entries {
            let bytes = e.encode();
            w.write_all(&(bytes.len() as u32).to_be_bytes())?;
            w.write_all(&bytes)?;
        }
        Ok(())
    }
}

fn read_u64(r: &mut impl Read) -> Result<u64, NetError> {
    Ok(u64::from_be_bytes(read_array::<8>(r)?))
}

fn read_u32(r: &mut impl Read) -> Result<u32, NetError> {
    Ok(u32::from_be_bytes(read_array::<4>(r)?))
}

fn read_array<const N: usize>(r: &mut impl Read) -> Result<[u8; N], NetError> {
    let mut out = [0u8; N];
    r.read_exact(&mut out)?;
    Ok(out)
}

/// Builds the response a node sends to a client that holds `have` entries.
///
/// Fails if `have` is larger than the node's log: the client is ahead of this node.
pub fn build_response(log: &MemoryLog, signer: &Signer, have: u64) -> Result<Response, NetError> {
    let size = log.len() as u64;
    if have > size {
        return Err(NetError::Protocol("client is ahead of this node"));
    }
    let proof = if have == 0 || have == size {
        Vec::new()
    } else {
        log.prove_extension(have as usize, size as usize)
            .ok_or(NetError::Protocol("no consistency proof"))?
    };
    Ok(Response {
        signed: checkpoint::seal(signer, log),
        proof,
        entries: log.entries()[have as usize..].to_vec(),
    })
}

/// Checks a response against `local` and `trusted`, and returns the entries to
/// append. Nothing is written here: this is the verification step, on its own.
pub fn verify_response(
    local: &MemoryLog,
    resp: &Response,
    trusted: &PublicKey,
) -> Result<(), NetError> {
    let cp = checkpoint::verify(&resp.signed, trusted).map_err(NetError::BadCheckpoint)?;
    let have = local.len() as u64;
    if have > cp.size {
        return Err(NetError::NotAnExtension);
    }
    if have + resp.entries.len() as u64 != cp.size {
        return Err(NetError::Protocol(
            "entry count does not match the checkpoint size",
        ));
    }

    if have == cp.size {
        if local.root() != cp.root {
            return Err(NetError::NotAnExtension);
        }
    } else if have > 0
        && !MemoryLog::verify_extension(have, &local.root(), cp.size, &cp.root, &resp.proof)
    {
        return Err(NetError::NotAnExtension);
    }

    // Replay the new entries on a copy. Only a log that reproduces the signed root is written.
    let mut replay = local.clone();
    for e in &resp.entries {
        replay.append(e.clone());
    }
    if replay.root() != cp.root {
        return Err(NetError::RootMismatch);
    }
    Ok(())
}

/// Verifies `resp` and appends its entries to `store`. Returns what was gained.
pub fn apply<S: Store>(
    store: &mut S,
    resp: &Response,
    trusted: &PublicKey,
) -> Result<SyncReport, NetError>
where
    S::Error: fmt::Display,
{
    verify_response(store.log(), resp, trusted)?;
    for e in &resp.entries {
        store
            .write(e.clone())
            .map_err(|e| NetError::Store(e.to_string()))?;
    }
    Ok(SyncReport {
        appended: resp.entries.len() as u64,
        size: store.log().len() as u64,
    })
}

/// Pulls whatever `store` is missing from the node at `addr`.
///
/// Fails without writing anything if the node is unreachable, sends a bad
/// checkpoint, or its history does not extend `store`'s.
pub fn pull<S: Store, A: ToSocketAddrs>(
    store: &mut S,
    addr: A,
    trusted: &PublicKey,
) -> Result<SyncReport, NetError>
where
    S::Error: fmt::Display,
{
    let have = store.log().len() as u64;
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(&have.to_be_bytes())?;
    let resp = Response::read_from(&mut stream)?;
    apply(store, &resp, trusted)
}

/// Serves a node's log. Handles one connection at a time, in the calling thread.
///
/// Each connection sends the client's size, and gets a [`Response`] back. If
/// `max_connections` is `Some(n)`, returns after `n` connections.
pub fn serve(
    listener: &TcpListener,
    log: &Arc<Mutex<MemoryLog>>,
    signer: &Signer,
    max_connections: Option<usize>,
) -> io::Result<()> {
    for (served, conn) in listener.incoming().enumerate() {
        let mut stream = conn?;
        let _ = handle(&mut stream, log, signer);
        if max_connections.is_some_and(|n| served + 1 >= n) {
            break;
        }
    }
    Ok(())
}

fn handle(
    stream: &mut TcpStream,
    log: &Arc<Mutex<MemoryLog>>,
    signer: &Signer,
) -> Result<(), NetError> {
    let have = read_u64(stream)?;
    let guard = log
        .lock()
        .map_err(|_| NetError::Protocol("log lock poisoned"))?;
    let resp = build_response(&guard, signer, have)?;
    drop(guard);
    resp.write_to(stream)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use tpt_mnemosyne_core::{AgentId, SessionId, KIND_NOTE};
    use tpt_mnemosyne_store::{FileStore, MemoryStore};

    const SESSION: SessionId = SessionId([1; 16]);

    fn node_key() -> Signer {
        Signer::from_seed([42; 32])
    }

    fn entry(ts: u64) -> MemoryEntry {
        MemoryEntry::new(
            ts,
            AgentId([5; 32]),
            SESSION,
            KIND_NOTE,
            format!("note {ts}").into_bytes(),
        )
    }

    fn log_of(range: std::ops::Range<u64>) -> MemoryLog {
        let mut log = MemoryLog::new();
        for ts in range {
            log.append(entry(ts));
        }
        log
    }

    /// Starts a node on an ephemeral port, serving `n` connections.
    fn spawn_node(
        log: MemoryLog,
        n: usize,
    ) -> (
        std::net::SocketAddr,
        Arc<Mutex<MemoryLog>>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Mutex::new(log));
        let server_log = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            serve(&listener, &server_log, &node_key(), Some(n)).unwrap();
        });
        (addr, shared, handle)
    }

    #[test]
    fn an_empty_client_pulls_the_whole_log() {
        let node = log_of(0..6);
        let (addr, _log, server) = spawn_node(node.clone(), 1);
        let mut local = MemoryStore::new();
        let report = pull(&mut local, addr, &node_key().public_key()).unwrap();
        server.join().unwrap();
        assert_eq!(
            report,
            SyncReport {
                appended: 6,
                size: 6
            }
        );
        assert_eq!(local.log().root(), node.root());
    }

    #[test]
    fn a_client_catches_up_incrementally_and_matches_the_root() {
        let mut local = MemoryStore::new();
        let (addr, shared, server) = spawn_node(log_of(0..4), 2);
        pull(&mut local, addr, &node_key().public_key()).unwrap();
        assert_eq!(local.log().len(), 4);

        // The node grows; the client asks again and gets only the new entries.
        {
            let mut guard = shared.lock().unwrap();
            for ts in 4..9 {
                guard.append(entry(ts));
            }
        }
        let report = pull(&mut local, addr, &node_key().public_key()).unwrap();
        server.join().unwrap();
        assert_eq!(
            report,
            SyncReport {
                appended: 5,
                size: 9
            }
        );
        assert_eq!(local.log().root(), shared.lock().unwrap().root());
    }

    #[test]
    fn a_client_fails_over_to_another_node_that_extends_its_log() {
        // Node A replicated to the client up to 5 entries, then goes away.
        let full = log_of(0..8);
        let mut local = MemoryStore::new();
        let (addr_a, _, a) = spawn_node(log_of(0..5), 1);
        pull(&mut local, addr_a, &node_key().public_key()).unwrap();
        a.join().unwrap();

        // Node A is gone: pulling from its address now fails, and the client is unchanged.
        let before = local.log().root();
        assert!(matches!(
            pull(&mut local, addr_a, &node_key().public_key()),
            Err(NetError::Io(_))
        ));
        assert_eq!(local.log().root(), before);
        assert_eq!(local.log().len(), 5);

        // Node B holds the full history, which extends the client's log.
        let (addr_b, _, b) = spawn_node(full.clone(), 1);
        let report = pull(&mut local, addr_b, &node_key().public_key()).unwrap();
        b.join().unwrap();
        assert_eq!(
            report,
            SyncReport {
                appended: 3,
                size: 8
            }
        );
        assert_eq!(local.log().root(), full.root());
    }

    #[test]
    fn a_node_with_a_rewritten_history_is_refused() {
        let mut local = MemoryStore::new();
        let (addr, _, a) = spawn_node(log_of(0..5), 1);
        pull(&mut local, addr, &node_key().public_key()).unwrap();
        a.join().unwrap();

        // A node that rewrote entry 2, then grew: same size, different prefix.
        let mut forged = MemoryLog::new();
        for ts in 0..8 {
            if ts == 2 {
                forged.append(MemoryEntry::new(
                    2,
                    AgentId([9; 32]),
                    SESSION,
                    KIND_NOTE,
                    b"rewritten".to_vec(),
                ));
            } else {
                forged.append(entry(ts));
            }
        }
        let (addr_f, _, f) = spawn_node(forged, 1);
        let before = local.log().root();
        let err = pull(&mut local, addr_f, &node_key().public_key()).unwrap_err();
        f.join().unwrap();
        assert!(matches!(err, NetError::NotAnExtension), "got {err}");
        assert_eq!(local.log().root(), before, "nothing was written");
    }

    #[test]
    fn a_checkpoint_from_an_untrusted_key_is_refused() {
        let mut local = MemoryStore::new();
        let (addr, _, s) = spawn_node(log_of(0..3), 1);
        let stranger = Signer::from_seed([7; 32]).public_key();
        let err = pull(&mut local, addr, &stranger).unwrap_err();
        s.join().unwrap();
        assert!(matches!(err, NetError::BadCheckpoint(_)), "got {err}");
        assert_eq!(local.log().len(), 0);
    }

    #[test]
    fn a_tampered_entry_is_caught_before_anything_is_written() {
        let node = log_of(0..6);
        let mut resp = build_response(&node, &node_key(), 2).unwrap();
        resp.entries[1].payload = b"tampered".to_vec();

        let mut local = MemoryStore::new();
        for ts in 0..2 {
            local.write(entry(ts)).unwrap();
        }
        let before = local.log().root();
        let err = apply(&mut local, &resp, &node_key().public_key()).unwrap_err();
        assert!(matches!(err, NetError::RootMismatch), "got {err}");
        assert_eq!(local.log().root(), before);
    }

    #[test]
    fn a_tampered_proof_is_refused() {
        let node = log_of(0..6);
        let mut resp = build_response(&node, &node_key(), 2).unwrap();
        resp.proof[0][0] ^= 1;
        let mut local = MemoryStore::new();
        for ts in 0..2 {
            local.write(entry(ts)).unwrap();
        }
        let err = apply(&mut local, &resp, &node_key().public_key()).unwrap_err();
        assert!(matches!(err, NetError::NotAnExtension), "got {err}");
    }

    #[test]
    fn a_response_survives_the_wire() {
        let node = log_of(0..7);
        let resp = build_response(&node, &node_key(), 3).unwrap();
        let mut bytes = Vec::new();
        resp.write_to(&mut bytes).unwrap();
        let back = Response::read_from(&mut bytes.as_slice()).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn a_truncated_response_is_an_io_error_not_a_panic() {
        let node = log_of(0..4);
        let resp = build_response(&node, &node_key(), 0).unwrap();
        let mut bytes = Vec::new();
        resp.write_to(&mut bytes).unwrap();
        for cut in [0, 10, bytes.len() / 2, bytes.len() - 1] {
            assert!(
                Response::read_from(&mut &bytes[..cut]).is_err(),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn oversized_counts_are_refused_before_allocating() {
        let node = log_of(0..2);
        let mut bytes = Vec::new();
        build_response(&node, &node_key(), 0)
            .unwrap()
            .write_to(&mut bytes)
            .unwrap();
        // Entry count sits after size (8), root (32), signer (32), signature (64), proof length (4).
        let count_at = 8 + 32 + 32 + 64 + 4;
        bytes[count_at..count_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            Response::read_from(&mut bytes.as_slice()),
            Err(NetError::Protocol(_))
        ));
    }

    #[test]
    fn a_pull_into_a_file_store_persists_the_replicated_history() {
        let node = log_of(0..5);
        let (addr, _, s) = spawn_node(node.clone(), 1);
        let mut path = std::env::temp_dir();
        path.push(format!("mnemo-net-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let (mut local, _) = FileStore::open(&path).unwrap();
            pull(&mut local, addr, &node_key().public_key()).unwrap();
        }
        s.join().unwrap();
        let (reopened, report) = FileStore::open(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(report.recovered, 5);
        assert_eq!(reopened.log().root(), node.root());
    }
}
