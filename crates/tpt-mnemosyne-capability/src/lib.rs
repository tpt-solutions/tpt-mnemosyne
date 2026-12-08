//! Signed, delegable capability tokens for `tpt-mnemosyne`.
//!
//! A token is a [`Signed<Claims>`]: a grant of read and write scope to one agent
//! (the grantee), signed by the issuer's key. A chain of tokens starts at a trusted
//! root key. Each later token is signed by the previous token's grantee, so an
//! agent can delegate only what it holds, and only narrower.
//!
//! Rules enforced here:
//!
//! 1. **Trusted root.** The first token must be signed by the root key the verifier
//!    trusts.
//! 2. **Holder signs.** Each delegated token is signed by the key whose public key
//!    equals the previous grantee's `AgentId`.
//! 3. **No widening.** A delegated token's kinds and window must be a subset of its
//!    parent's, and its expiry no later.
//! 4. **Expiry.** Every token in the chain must be unexpired at `now`. The caller
//!    supplies `now`: this crate never reads a clock.
//! 5. **Write guard.** A write is allowed only if the entry's author is the chain's
//!    final grantee, its kind is granted, and its timestamp is inside the window.
//!
//! Keys come from the TPT signing layer (`tpt-sign`). See `todo.md` for why this is
//! not `tpt-identity` yet.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use tpt_mnemosyne_core::{AgentId, MemoryEntry};
use tpt_mnemosyne_query::ReadCapability;
use tpt_mnemosyne_store::Store;
use tpt_primitives::id::IdClass;
use tpt_primitives::{Canonical, Identified};
pub use tpt_sign::{PublicKey, SignError, Signature, Signed, Signer};

/// Identity class for capability tokens. Its domain label stops a token signature
/// being replayed as a signature over any other TPT object.
pub struct CapabilityClass;

impl IdClass for CapabilityClass {
    const DOMAIN: &'static str = "tpt.mnemosyne.capability.v1";
}

/// What a token grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Public key of the agent that holds this grant (its `AgentId`).
    pub grantee: [u8; 32],
    /// Entry kinds the grant covers.
    pub kinds: Vec<u16>,
    /// Inclusive logical-time window the grant covers.
    pub window: (u64, u64),
    /// Logical time after which the grant is void (inclusive).
    pub expires: u64,
}

impl Canonical for Claims {
    const SCHEMA_VERSION: u16 = 1;
}

impl Identified for Claims {
    type Id = CapabilityClass;
}

/// A signed capability token.
pub type Token = Signed<Claims>;

/// Identity class for signed entries. Its domain label keeps an entry signature
/// from being replayed as a token or checkpoint signature.
pub struct EntryClass;

impl IdClass for EntryClass {
    const DOMAIN: &'static str = "tpt.mnemosyne.entry.v1";
}

/// The object an entry signature covers: the entry's signing digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryDigest {
    /// SHA-256 over every entry field except the signature.
    pub digest: [u8; 32],
}

impl Canonical for EntryDigest {
    const SCHEMA_VERSION: u16 = 1;
}

impl Identified for EntryDigest {
    type Id = EntryClass;
}

/// Signs `entry` as `signer`. The entry's author becomes the signer's key.
pub fn sign_entry(signer: &Signer, mut entry: MemoryEntry) -> MemoryEntry {
    entry.agent_id = AgentId(*signer.public_key().as_bytes());
    entry.signature = None;
    let signed = signer.sign(EntryDigest {
        digest: entry.signing_digest(),
    });
    entry.signature = Some(*signed.signature.as_bytes());
    entry
}

/// Checks that `entry` carries a valid signature by its author's key.
pub fn verify_entry_signature(entry: &MemoryEntry) -> Result<(), CapError> {
    let sig = entry.signature.ok_or(CapError::UnsignedEntry)?;
    let signed = Signed {
        object: EntryDigest {
            digest: entry.signing_digest(),
        },
        signer: PublicKey::from_bytes(entry.agent_id.0),
        signature: Signature::from_bytes(sig),
    };
    signed.verify().map_err(CapError::BadEntrySignature)
}

/// Why a token, chain, or write was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapError {
    /// The chain is empty.
    EmptyChain,
    /// The first token is not signed by the trusted root.
    UntrustedRoot,
    /// A token's signature does not verify.
    BadSignature(SignError),
    /// A delegated token is not signed by the previous grantee's key.
    WrongHolder,
    /// A delegated token widens its parent's kinds, window or expiry.
    Widened,
    /// A token has expired at `now`.
    Expired,
    /// A write is outside the grant: wrong author, kind, or time.
    OutOfScope,
    /// Delegation was attempted by a key that does not hold the parent token.
    NotHolder,
    /// The entry carries no signature.
    UnsignedEntry,
    /// The entry's signature does not verify under its author's key.
    BadEntrySignature(SignError),
}

impl core::fmt::Display for CapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CapError::EmptyChain => f.write_str("empty capability chain"),
            CapError::UntrustedRoot => f.write_str("capability is not rooted in a trusted key"),
            CapError::BadSignature(e) => write!(f, "capability signature: {e}"),
            CapError::WrongHolder => f.write_str("delegation not signed by the previous grantee"),
            CapError::Widened => f.write_str("delegation widens its parent grant"),
            CapError::Expired => f.write_str("capability has expired"),
            CapError::OutOfScope => f.write_str("write is outside the capability"),
            CapError::NotHolder => f.write_str("only the grantee may delegate a token"),
            CapError::UnsignedEntry => f.write_str("entry is not signed"),
            CapError::BadEntrySignature(e) => write!(f, "entry signature: {e}"),
        }
    }
}

impl std::error::Error for CapError {}

/// Issues a root token: `issuer` grants `grantee` the given scope.
pub fn issue(
    issuer: &Signer,
    grantee: AgentId,
    kinds: &[u16],
    window: (u64, u64),
    expires: u64,
) -> Token {
    issuer.sign(Claims {
        grantee: grantee.0,
        kinds: sorted_unique(kinds),
        window,
        expires,
    })
}

/// Delegates part of `parent` to `grantee`. `holder` must be the parent's grantee,
/// and the new grant must be no wider than the parent.
pub fn delegate(
    holder: &Signer,
    parent: &Token,
    grantee: AgentId,
    kinds: &[u16],
    window: (u64, u64),
    expires: u64,
) -> Result<Token, CapError> {
    if holder.public_key().as_bytes() != &parent.object.grantee {
        return Err(CapError::NotHolder);
    }
    let child = Claims {
        grantee: grantee.0,
        kinds: sorted_unique(kinds),
        window,
        expires,
    };
    check_narrowing(&parent.object, &child)?;
    Ok(holder.sign(child))
}

/// Checks a chain of tokens against `root` at logical time `now`, and returns the
/// final grant. The chain runs from the root token to the leaf the caller holds.
pub fn verify_chain(chain: &[Token], root: &PublicKey, now: u64) -> Result<Claims, CapError> {
    let first = chain.first().ok_or(CapError::EmptyChain)?;
    if &first.signer != root {
        return Err(CapError::UntrustedRoot);
    }
    for (i, token) in chain.iter().enumerate() {
        token.verify().map_err(CapError::BadSignature)?;
        if now > token.object.expires {
            return Err(CapError::Expired);
        }
        if i > 0 {
            let parent = &chain[i - 1].object;
            if token.signer.as_bytes() != &parent.grantee {
                return Err(CapError::WrongHolder);
            }
            check_narrowing(parent, &token.object)?;
        }
    }
    Ok(chain[chain.len() - 1].object.clone())
}

/// The read scope a verified grant gives, for the query engine.
pub fn read_capability(claims: &Claims) -> ReadCapability {
    ReadCapability::new(AgentId(claims.grantee), &claims.kinds, claims.window)
}

/// Checks that `entry` may be written under `chain`: its signature is valid, and it
/// falls inside the grant.
///
/// The entry's own timestamp is used as the logical time for expiry: entries carry
/// the caller's logical clock.
pub fn authorize_write(
    chain: &[Token],
    root: &PublicKey,
    entry: &MemoryEntry,
) -> Result<(), CapError> {
    verify_entry_signature(entry)?;
    let claims = verify_chain(chain, root, entry.timestamp)?;
    if entry.agent_id.0 != claims.grantee
        || !claims.kinds.contains(&entry.kind)
        || entry.timestamp < claims.window.0
        || entry.timestamp > claims.window.1
    {
        return Err(CapError::OutOfScope);
    }
    Ok(())
}

/// Errors from a [`GuardedStore`] write: either the guard refused, or the store failed.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardError<E> {
    /// The capability check refused the write. Nothing was written.
    Denied(CapError),
    /// The check passed, and the underlying store failed.
    Store(E),
}

impl<E: core::fmt::Display> core::fmt::Display for GuardError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GuardError::Denied(e) => write!(f, "write denied: {e}"),
            GuardError::Store(e) => write!(f, "store error: {e}"),
        }
    }
}

/// A store that refuses any write its capability chain does not cover.
///
/// It wraps any [`Store`]. The store never sees a denied write, so the check cannot
/// be skipped by calling the inner store directly, provided the inner store is
/// not also exposed.
pub struct GuardedStore<S> {
    inner: S,
    root: PublicKey,
    chain: Vec<Token>,
}

impl<S: Store> GuardedStore<S> {
    /// Wraps `inner`, so that writes need a chain rooted at `root`.
    pub fn new(inner: S, root: PublicKey, chain: Vec<Token>) -> Self {
        Self { inner, root, chain }
    }

    /// The wrapped store, for reads and proofs.
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: Store> Store for GuardedStore<S> {
    type Error = GuardError<S::Error>;

    fn write(&mut self, entry: MemoryEntry) -> Result<u64, Self::Error> {
        authorize_write(&self.chain, &self.root, &entry).map_err(GuardError::Denied)?;
        self.inner.write(entry).map_err(GuardError::Store)
    }

    fn log(&self) -> &tpt_mnemosyne_core::MemoryLog {
        self.inner.log()
    }
}

fn sorted_unique(kinds: &[u16]) -> Vec<u16> {
    let mut k = kinds.to_vec();
    k.sort_unstable();
    k.dedup();
    k
}

/// `child` may only narrow `parent`: its kinds and window sit inside the parent's,
/// and it expires no later.
fn check_narrowing(parent: &Claims, child: &Claims) -> Result<(), CapError> {
    let kinds_inside = child.kinds.iter().all(|k| parent.kinds.contains(k));
    let window_inside = child.window.0 >= parent.window.0 && child.window.1 <= parent.window.1;
    let expires_inside = child.expires <= parent.expires;
    if kinds_inside && window_inside && expires_inside {
        Ok(())
    } else {
        Err(CapError::Widened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpt_mnemosyne_core::{KIND_DECISION, KIND_NOTE, KIND_REVOCATION};
    use tpt_mnemosyne_store::MemoryStore;

    const SESSION: tpt_mnemosyne_core::SessionId = tpt_mnemosyne_core::SessionId([0; 16]);

    fn key(seed: u8) -> Signer {
        Signer::from_seed([seed; 32])
    }

    fn agent_of(s: &Signer) -> AgentId {
        AgentId(*s.public_key().as_bytes())
    }

    /// A signed entry written by `author`.
    fn entry(author: &Signer, ts: u64, kind: u16) -> MemoryEntry {
        sign_entry(
            author,
            MemoryEntry::new(ts, AgentId([0; 32]), SESSION, kind, vec![1]),
        )
    }

    fn entry_unsigned(agent: AgentId, ts: u64, kind: u16) -> MemoryEntry {
        MemoryEntry::new(ts, agent, SESSION, kind, vec![1])
    }

    #[test]
    fn a_root_token_verifies_and_yields_its_scope() {
        let root = key(1);
        let alice = key(2);
        let tok = issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100);
        let claims = verify_chain(std::slice::from_ref(&tok), &root.public_key(), 50).unwrap();
        assert_eq!(claims.grantee, agent_of(&alice).0);
        let cap = read_capability(&claims);
        assert_eq!(cap.agent(), agent_of(&alice));
        assert!(cap.allows_kind(KIND_NOTE) && !cap.allows_kind(KIND_DECISION));
    }

    #[test]
    fn a_token_from_an_untrusted_root_is_refused() {
        let root = key(1);
        let impostor = key(9);
        let alice = key(2);
        let tok = issue(&impostor, agent_of(&alice), &[KIND_NOTE], (0, 100), 100);
        assert_eq!(
            verify_chain(&[tok], &root.public_key(), 1),
            Err(CapError::UntrustedRoot)
        );
    }

    #[test]
    fn tampering_with_a_token_breaks_its_signature() {
        let root = key(1);
        let alice = key(2);
        let mut tok = issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100);
        tok.object.kinds.push(KIND_DECISION);
        assert!(matches!(
            verify_chain(&[tok], &root.public_key(), 1),
            Err(CapError::BadSignature(_))
        ));
    }

    #[test]
    fn expired_tokens_are_refused() {
        let root = key(1);
        let alice = key(2);
        let tok = issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100);
        assert_eq!(
            verify_chain(std::slice::from_ref(&tok), &root.public_key(), 101),
            Err(CapError::Expired)
        );
        assert!(verify_chain(&[tok], &root.public_key(), 100).is_ok());
    }

    #[test]
    fn delegation_can_narrow_but_not_widen() {
        let root = key(1);
        let alice = key(2);
        let bob = key(3);
        let parent = issue(
            &root,
            agent_of(&alice),
            &[KIND_NOTE, KIND_DECISION],
            (0, 100),
            100,
        );

        let narrower =
            delegate(&alice, &parent, agent_of(&bob), &[KIND_NOTE], (10, 50), 60).unwrap();
        let chain = vec![parent.clone(), narrower.clone()];
        let claims = verify_chain(&chain, &root.public_key(), 20).unwrap();
        assert_eq!(claims.grantee, agent_of(&bob).0);

        // Wider kinds, wider window, and later expiry are each refused.
        assert_eq!(
            delegate(
                &alice,
                &parent,
                agent_of(&bob),
                &[KIND_REVOCATION],
                (0, 10),
                10
            ),
            Err(CapError::Widened)
        );
        assert_eq!(
            delegate(&alice, &parent, agent_of(&bob), &[KIND_NOTE], (0, 200), 10),
            Err(CapError::Widened)
        );
        assert_eq!(
            delegate(&alice, &parent, agent_of(&bob), &[KIND_NOTE], (0, 10), 200),
            Err(CapError::Widened)
        );
    }

    #[test]
    fn only_the_grantee_can_delegate_and_only_the_grantee_can_sign_the_next_link() {
        let root = key(1);
        let alice = key(2);
        let bob = key(3);
        let mallory = key(4);
        let parent = issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100);
        assert_eq!(
            delegate(
                &mallory,
                &parent,
                agent_of(&bob),
                &[KIND_NOTE],
                (0, 100),
                100
            ),
            Err(CapError::NotHolder)
        );
        // A forged link signed by mallory, dressed up as bob's delegation from alice.
        let forged =
            delegate(&alice, &parent, agent_of(&bob), &[KIND_NOTE], (0, 100), 100).unwrap();
        let mut wrong_signer = forged.clone();
        wrong_signer.signer = mallory.public_key();
        assert!(verify_chain(&[parent, wrong_signer], &root.public_key(), 1).is_err());
    }

    #[test]
    fn authorize_write_checks_author_kind_and_time() {
        let root = key(1);
        let alice = key(2);
        let bob = key(3);
        let chain = vec![issue(&root, agent_of(&alice), &[KIND_NOTE], (10, 20), 100)];
        let pk = root.public_key();
        assert!(authorize_write(&chain, &pk, &entry(&alice, 15, KIND_NOTE)).is_ok());
        assert_eq!(
            authorize_write(&chain, &pk, &entry(&bob, 15, KIND_NOTE)),
            Err(CapError::OutOfScope),
            "another agent's author"
        );
        assert_eq!(
            authorize_write(&chain, &pk, &entry(&alice, 15, KIND_DECISION)),
            Err(CapError::OutOfScope),
            "ungranted kind"
        );
        assert_eq!(
            authorize_write(&chain, &pk, &entry(&alice, 25, KIND_NOTE)),
            Err(CapError::OutOfScope),
            "outside the window"
        );
    }

    #[test]
    fn guarded_store_writes_only_what_the_chain_covers() {
        let root = key(1);
        let alice = key(2);
        let chain = vec![issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100)];
        let mut store = GuardedStore::new(MemoryStore::new(), root.public_key(), chain);

        assert_eq!(store.write(entry(&alice, 1, KIND_NOTE)), Ok(0));
        let denied = store.write(entry(&alice, 2, KIND_DECISION));
        assert_eq!(denied, Err(GuardError::Denied(CapError::OutOfScope)));
        // The refused write never reached the log.
        assert_eq!(store.log().len(), 1);
        assert!(store.log().prove(0).unwrap().verify());
    }
    #[test]
    fn unsigned_entries_are_refused() {
        let root = key(1);
        let alice = key(2);
        let chain = vec![issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100)];
        let unsigned = entry_unsigned(agent_of(&alice), 5, KIND_NOTE);
        assert_eq!(
            authorize_write(&chain, &root.public_key(), &unsigned),
            Err(CapError::UnsignedEntry)
        );
    }

    #[test]
    fn a_tampered_entry_fails_its_signature() {
        let root = key(1);
        let alice = key(2);
        let chain = vec![issue(&root, agent_of(&alice), &[KIND_NOTE], (0, 100), 100)];
        let mut e = entry(&alice, 5, KIND_NOTE);
        e.payload = vec![9, 9];
        assert!(matches!(
            authorize_write(&chain, &root.public_key(), &e),
            Err(CapError::BadEntrySignature(_))
        ));
    }

    #[test]
    fn a_signature_cannot_be_moved_to_another_author() {
        let root = key(1);
        let alice = key(2);
        let bob = key(3);
        let mut e = entry(&alice, 5, KIND_NOTE);
        // Re-attribute alice's signed entry to bob: the signature no longer matches.
        e.agent_id = agent_of(&bob);
        assert!(matches!(
            verify_entry_signature(&e),
            Err(CapError::BadEntrySignature(_))
        ));
        let chain = vec![issue(&root, agent_of(&bob), &[KIND_NOTE], (0, 100), 100)];
        assert!(authorize_write(&chain, &root.public_key(), &e).is_err());
    }

    #[test]
    fn a_signed_entry_verifies_under_its_author() {
        let alice = key(2);
        let e = entry(&alice, 5, KIND_NOTE);
        assert_eq!(e.agent_id, agent_of(&alice));
        assert!(verify_entry_signature(&e).is_ok());
    }
}
