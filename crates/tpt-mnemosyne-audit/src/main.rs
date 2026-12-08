//! `tpt-mnemosyne-audit`: a command-line audit log.
//!
//! Commands:
//!
//! - `append --store PATH --seed-file FILE --session HEX16 --timestamp N [--kind K]`
//!   Reads a payload from stdin and appends it as a signed entry. The write goes
//!   through the capability guard, with the platform key as both root and author.
//!   Prints `{"index":..,"size":..,"root":".."}`.
//! - `export --store PATH --seed-file FILE --out FILE`
//!   Seals the log with the platform key and writes a bundle.
//! - `verify --bundle FILE --trusted HEX32 --index N`
//!   Checks a bundle with only the trusted public key. It verifies the checkpoint
//!   signature, rebuilds the log, checks entry N's proof against the signed root,
//!   and checks the entry's signature. Prints the payload as hex on success.
//!
//! Exit status is 0 on success, 1 on a refused or failed check, 2 on bad usage.
//!
//! Concurrency: `append` and `export` take an exclusive lock file next to the
//! store, so concurrent callers queue rather than corrupt the file.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, Instant};

use tpt_mnemosyne_capability::{issue, sign_entry, verify_entry_signature, GuardedStore, Signer};
use tpt_mnemosyne_checkpoint as checkpoint;
use tpt_mnemosyne_core::{AgentId, MemoryEntry, SessionId};
use tpt_mnemosyne_query::Seal;
use tpt_mnemosyne_store::{FileStore, Store};
use tpt_sign::PublicKey;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(Failure::Usage(m)) => {
            eprintln!("usage error: {m}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Refused(m)) => {
            println!(
                "{}",
                json_obj(&[("ok", "false".into()), ("error", json_str(&m))])
            );
            ExitCode::from(1)
        }
    }
}

const USAGE: &str = "commands: append | export | verify (see --help in the crate docs)";

enum Failure {
    Usage(String),
    Refused(String),
}

type Res<T> = Result<T, Failure>;

fn usage<T>(m: impl Into<String>) -> Res<T> {
    Err(Failure::Usage(m.into()))
}

fn refused<T>(m: impl Into<String>) -> Res<T> {
    Err(Failure::Refused(m.into()))
}

fn run(args: &[String]) -> Res<String> {
    let (cmd, rest) = args
        .split_first()
        .ok_or_else(|| Failure::Usage("no command".into()))?;
    let opts = Opts::parse(rest)?;
    match cmd.as_str() {
        "append" => append(&opts),
        "export" => export(&opts),
        "verify" => verify(&opts),
        other => usage(format!("unknown command `{other}`")),
    }
}

/// `--name value` pairs.
struct Opts(Vec<(String, String)>);

impl Opts {
    fn parse(args: &[String]) -> Res<Self> {
        let mut out = Vec::new();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let name = flag
                .strip_prefix("--")
                .ok_or_else(|| Failure::Usage(format!("expected a --flag, got `{flag}`")))?;
            let value = it
                .next()
                .ok_or_else(|| Failure::Usage(format!("--{name} needs a value")))?;
            out.push((name.to_string(), value.clone()));
        }
        Ok(Self(out))
    }

    fn get(&self, name: &str) -> Res<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| Failure::Usage(format!("missing --{name}")))
    }

    fn get_or(&self, name: &str, default: &str) -> String {
        self.get(name).unwrap_or(default).to_string()
    }
}

fn append(o: &Opts) -> Res<String> {
    let signer = load_signer(o.get("seed-file")?)?;
    let session = SessionId(parse_hex::<16>(o.get("session")?)?);
    let timestamp: u64 = o
        .get("timestamp")?
        .parse()
        .map_err(|_| Failure::Usage("--timestamp must be an unsigned integer".into()))?;
    let kind: u16 = o
        .get_or("kind", "0")
        .parse()
        .map_err(|_| Failure::Usage("--kind must fit in u16".into()))?;
    let payload = read_stdin()?;

    let _lock = Lock::acquire(Path::new(o.get("store")?))?;
    let (file, _) =
        FileStore::open(o.get("store")?).map_err(|e| Failure::Refused(e.to_string()))?;

    // The platform is both root and author: it grants itself this kind, for all time.
    let me = AgentId(*signer.public_key().as_bytes());
    let grant = issue(&signer, me, &[kind], (0, u64::MAX), u64::MAX);
    let mut store = GuardedStore::new(file, signer.public_key(), vec![grant]);

    let entry = sign_entry(
        &signer,
        MemoryEntry::new(timestamp, me, session, kind, payload),
    );
    let index = store
        .write(entry)
        .map_err(|e| Failure::Refused(e.to_string()))?;
    let log = store.log();
    Ok(json_obj(&[
        ("ok", "true".into()),
        ("index", index.to_string()),
        ("size", log.len().to_string()),
        ("root", json_str(&hex(&log.root()))),
    ]))
}

fn export(o: &Opts) -> Res<String> {
    let signer = load_signer(o.get("seed-file")?)?;
    let _lock = Lock::acquire(Path::new(o.get("store")?))?;
    let (file, _) =
        FileStore::open(o.get("store")?).map_err(|e| Failure::Refused(e.to_string()))?;
    let log = file.log();
    let signed = checkpoint::seal(&signer, log);
    let bytes = checkpoint::export(&signed, log).map_err(|e| Failure::Refused(e.to_string()))?;
    std::fs::write(o.get("out")?, &bytes).map_err(|e| Failure::Refused(e.to_string()))?;
    Ok(json_obj(&[
        ("ok", "true".into()),
        ("size", log.len().to_string()),
        ("root", json_str(&hex(&log.root()))),
        ("signer", json_str(&hex(signed.signer.as_bytes()))),
    ]))
}

fn verify(o: &Opts) -> Res<String> {
    let trusted = PublicKey::from_bytes(parse_hex::<32>(o.get("trusted")?)?);
    let index: usize = o
        .get("index")?
        .parse()
        .map_err(|_| Failure::Usage("--index must be an unsigned integer".into()))?;
    let bytes = std::fs::read(o.get("bundle")?).map_err(|e| Failure::Refused(e.to_string()))?;

    let (signed, log) = checkpoint::import(&bytes, &trusted)
        .map_err(|e| Failure::Refused(format!("bundle rejected: {e}")))?;
    let cp = checkpoint::verify(&signed, &trusted)
        .map_err(|e| Failure::Refused(format!("checkpoint rejected: {e}")))?;
    let seal = Seal {
        size: cp.size,
        root: cp.root,
    };

    let proof = log
        .prove(index)
        .ok_or_else(|| Failure::Refused(format!("no entry at index {index}")))?;
    if !tpt_mnemosyne_query::verify_against_seal(&proof, &seal) {
        return refused(format!(
            "entry {index} does not prove against the signed checkpoint"
        ));
    }
    verify_entry_signature(&proof.entry).map_err(|e| Failure::Refused(format!("entry: {e}")))?;

    Ok(json_obj(&[
        ("ok", "true".into()),
        ("index", index.to_string()),
        ("size", cp.size.to_string()),
        ("root", json_str(&hex(&cp.root))),
        ("timestamp", proof.entry.timestamp.to_string()),
        ("kind", proof.entry.kind.to_string()),
        ("author", json_str(&hex(&proof.entry.agent_id.0))),
        ("payload_hex", json_str(&hex(&proof.entry.payload))),
    ]))
}

fn load_signer(path: &str) -> Res<Signer> {
    let text =
        std::fs::read_to_string(path).map_err(|e| Failure::Refused(format!("seed file: {e}")))?;
    Ok(Signer::from_seed(parse_hex::<32>(text.trim())?))
}

fn read_stdin() -> Res<Vec<u8>> {
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| Failure::Refused(format!("stdin: {e}")))?;
    Ok(buf)
}

fn parse_hex<const N: usize>(s: &str) -> Res<[u8; N]> {
    let s = s.trim();
    if s.len() != 2 * N {
        return usage(format!("expected {} hex digits, got {}", 2 * N, s.len()));
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| Failure::Usage("not hex".into()))?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_obj(fields: &[(&str, String)]) -> String {
    let body: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("{}:{}", json_str(k), v))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// An exclusive lock: a `.lock` file created with `create_new`. Removed on drop.
struct Lock(PathBuf);

impl Lock {
    fn acquire(store: &Path) -> Res<Self> {
        let mut path = store.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self(path));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        return refused(format!("store is locked: {}", path.display()));
                    }
                    sleep(Duration::from_millis(20));
                }
                Err(e) => return refused(format!("lock: {e}")),
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
