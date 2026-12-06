//! The policy gate every adapter uses, and the synthetic signing committee behind it.
//!
//! A [`PolicyGate`] stands in front of an existing (classical) signer or execution path. It
//! releases a request only if `t` distinct members of a qstate [`KeySet`] authorized the exact bytes
//! of that request (every half of the key set's suite verifies), and it releases each request at
//! most once (gate-level replay protection). Integration level: **application-level**. The gate
//! adds a post-quantum approval step *in front of* the chain; it does not change what the chain
//! accepts, so it protects nothing against an attacker who can forge the chain's own signature
//! scheme or who reaches the classical signer without going through the gate.
//!
//! [`SigningCommittee`] holds `n` evolving node keys ([`NodeKeyState`]) of one suite in one process:
//! a synthetic stand-in for `n` machines, used by the examples and by [`crate::eval`]. Its keys are
//! generated from a seed (reproducible) or the OS CSPRNG, never from real key material. In a real
//! deployment every member signs on its own machine (see `crates/qstate-node`).
//!
//! Domain separation: adapters wrap each chain digest with [`adapter_message`]
//! (`qstate/v1/adapters/<chain>/<kind>` tag, length-prefixed digest) and sign it under the FIPS
//! 204/205 context string [`adapter_context`] (`qstate/adapters/v1/<chain>`), so an authorization
//! for a Bitcoin sighash can never be presented as one for an Ethereum digest of the same bytes.

use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt;

use qstate::hash::{ds_message, sha3_256_ds, to_hex};
use qstate::policy::{self, Authorization, KeySet, KeySetTransition, ThresholdApproval};
use qstate::ratchet::{NodeKeyState, PendingEvolution};
use qstate::{MasterSeed, SignatureSuite};
use rand::rngs::{ChaCha20Rng, SysError, SysRng};
use rand_core::{SeedableRng, TryCryptoRng, TryRng};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{AdapterError, Rejected, Result};

/// FIPS 204/205 context string for adapter authorizations on `chain`: `qstate/adapters/v1/<chain>`.
pub fn adapter_context(chain: &str) -> Vec<u8> {
    format!("qstate/adapters/v1/{chain}").into_bytes()
}

/// The exact bytes a key set authorizes for a chain digest: `ds_message("adapters/<chain>/<kind>",
/// [digest])`, i.e. `qstate/v1/adapters/<chain>/<kind> ‖ 0x00 ‖ u64-LE len ‖ digest`.
pub fn adapter_message(chain: &str, kind: &str, digest: &[u8]) -> Vec<u8> {
    ds_message(&format!("adapters/{chain}/{kind}"), &[digest])
}

/// A successful gate decision (public data only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateApproval {
    /// SHA3-256 (`adapters/gate-request` tag) of context and message: the replay-protection key.
    pub request_hash: String,
    /// Which members of which key set approved.
    pub approval: ThresholdApproval,
}

/// Releases a request only with `t` valid authorizations, and each request at most once.
#[derive(Default)]
pub struct PolicyGate {
    released: HashSet<[u8; 32]>,
}

impl PolicyGate {
    /// A gate that has released nothing yet.
    pub fn new() -> Self {
        PolicyGate::default()
    }

    /// Replay-protection key of a request.
    pub fn request_hash(ctx: &[u8], message: &[u8]) -> [u8; 32] {
        sha3_256_ds("adapters/gate-request", &[ctx, message])
    }

    /// Check `auths` against `keyset` (strict threshold semantics of `qstate::policy::verify_threshold`:
    /// `>= t` distinct members, every supplied authorization valid; verified with
    /// `qstate::parallel::verify_threshold`) and release the request once.
    ///
    /// Rejections: a request already released (`replay`), fewer than `t` authorizations, an invalid
    /// or duplicate authorization, or a signer outside the key set.
    pub fn approve(
        &mut self,
        keyset: &KeySet,
        message: &[u8],
        ctx: &[u8],
        auths: &[Authorization],
    ) -> core::result::Result<GateApproval, Rejected> {
        let key = Self::request_hash(ctx, message);
        if self.released.contains(&key) {
            return Err(Rejected(format!("replay: request {} was already released by this gate", to_hex(&key[..8]))));
        }
        // Same strict semantics as `policy::verify_threshold`; the signatures are checked in parallel
        // on the current rayon pool (as `qstate::chain::Ledger` does).
        let approval = qstate::parallel::verify_threshold(keyset, message, ctx, auths)
            .map_err(|e| Rejected(format!("policy: {e}")))?;
        self.released.insert(key);
        Ok(GateApproval { request_hash: to_hex(&key), approval })
    }

    /// Number of requests released so far.
    pub fn released(&self) -> usize {
        self.released.len()
    }
}

impl fmt::Debug for PolicyGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyGate").field("released", &self.released.len()).finish()
    }
}

// ---------------------------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------------------------

/// Randomness for synthetic keys and hedged signing: a ChaCha20 stream derived from a seed
/// (reproducible runs) or the OS CSPRNG.
pub enum EvalRng {
    /// Seeded stream (research runs; not for real keys).
    Seeded(Box<ChaCha20Rng>),
    /// OS CSPRNG.
    Os(SysRng),
}

impl TryRng for EvalRng {
    type Error = SysError;

    fn try_next_u32(&mut self) -> core::result::Result<u32, SysError> {
        match self {
            EvalRng::Seeded(r) => Ok(r.try_next_u32().unwrap_or_else(|e: Infallible| match e {})),
            EvalRng::Os(r) => r.try_next_u32(),
        }
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, SysError> {
        match self {
            EvalRng::Seeded(r) => Ok(r.try_next_u64().unwrap_or_else(|e: Infallible| match e {})),
            EvalRng::Os(r) => r.try_next_u64(),
        }
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), SysError> {
        match self {
            EvalRng::Seeded(r) => {
                r.try_fill_bytes(dst).unwrap_or_else(|e: Infallible| match e {});
                Ok(())
            }
            EvalRng::Os(r) => r.try_fill_bytes(dst),
        }
    }
}

impl TryCryptoRng for EvalRng {}

impl fmt::Debug for EvalRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EvalRng::Seeded(_) => "EvalRng::Seeded(..)",
            EvalRng::Os(_) => "EvalRng::Os",
        })
    }
}

/// Root of all synthetic randomness in one run: `Some(seed)` gives independent, reproducible
/// ChaCha20 streams per label; `None` gives the OS CSPRNG everywhere.
#[derive(Clone)]
pub struct SeedRoot(Option<Zeroizing<[u8; 32]>>);

impl SeedRoot {
    /// Root for `seed` (`None` = OS randomness).
    pub fn new(seed: Option<u64>) -> Self {
        SeedRoot(seed.map(|s| Zeroizing::new(sha3_256_ds("adapters/seed-root", &[&s.to_le_bytes()]))))
    }

    /// Whether streams are reproducible.
    pub fn is_seeded(&self) -> bool {
        self.0.is_some()
    }

    /// Independent stream for `(label, ids)`.
    pub fn stream(&self, label: &str, ids: &[&[u8]]) -> EvalRng {
        match &self.0 {
            Some(root) => {
                let mut fields: Vec<&[u8]> = Vec::with_capacity(2 + ids.len());
                fields.push(root.as_slice());
                fields.push(label.as_bytes());
                fields.extend_from_slice(ids);
                let key = Zeroizing::new(sha3_256_ds("adapters/seed-stream", &fields));
                EvalRng::Seeded(Box::new(ChaCha20Rng::from_seed(*key)))
            }
            None => EvalRng::Os(SysRng),
        }
    }
}

impl fmt::Debug for SeedRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SeedRoot({})", if self.is_seeded() { "seeded" } else { "os" })
    }
}

// ---------------------------------------------------------------------------------------------
// Signing committee
// ---------------------------------------------------------------------------------------------

/// `n` evolving node keys of one suite and their current `t`-of-`n` [`KeySet`], in one process.
pub struct SigningCommittee {
    suite: SignatureSuite,
    nodes: Vec<NodeKeyState>,
    keyset: KeySet,
    root: SeedRoot,
    rotations: Vec<(KeySetTransition, Vec<Authorization>)>,
}

/// A prepared (not yet committed) rotation of every member's key.
pub struct PendingRotation {
    evolutions: Vec<PendingEvolution>,
    transition: KeySetTransition,
}

impl PendingRotation {
    /// The key set transition (epoch `e` to `e + 1`) the current members must authorize.
    pub fn transition(&self) -> &KeySetTransition {
        &self.transition
    }
}

impl fmt::Debug for PendingRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRotation").field("transition", &self.transition).finish_non_exhaustive()
    }
}

impl SigningCommittee {
    /// Generate `n` synthetic node keys of `suite` at epoch 0 and the `t`-of-`n` key set.
    /// `seed = Some(s)` makes the keys reproducible (research runs only).
    pub fn generate(n: u8, t: u8, suite: SignatureSuite, seed: Option<u64>) -> Result<Self> {
        if n == 0 || t == 0 || t > n {
            return Err(AdapterError::Invalid(format!("need 1 <= t <= n; got t = {t}, n = {n}")));
        }
        let root = SeedRoot::new(seed);
        let nodes = (0..n)
            .map(|i| {
                let mut rng = root.stream("committee-node-seed", &[&[i]]);
                Ok(NodeKeyState::new(MasterSeed::from_rng(&mut rng)?, 0, suite))
            })
            .collect::<Result<Vec<_>>>()?;
        let keyset = KeySet::new(0, t, nodes.iter().map(|s| s.public_key().clone()).collect())?;
        Ok(SigningCommittee { suite, nodes, keyset, root, rotations: Vec::new() })
    }

    /// Suite of every member key.
    pub fn suite(&self) -> SignatureSuite {
        self.suite
    }

    /// Current key set.
    pub fn keyset(&self) -> &KeySet {
        &self.keyset
    }

    /// Number of members.
    pub fn n(&self) -> u8 {
        self.nodes.len() as u8
    }

    /// Threshold of the current key set.
    pub fn threshold(&self) -> u8 {
        self.keyset.threshold()
    }

    /// Randomness root of this committee.
    pub fn seed_root(&self) -> &SeedRoot {
        &self.root
    }

    /// Member `i`'s secret state. Secret: for application wiring (examples, custody ceremony); never
    /// serialize or print it.
    pub fn node(&self, i: u8) -> Option<&NodeKeyState> {
        self.nodes.get(i as usize)
    }

    /// Members `signers` authorize `msg` under `ctx`, in parallel on the current rayon pool.
    /// `label` must be unique per request: with a seeded committee it selects the hedging
    /// randomness stream of each signature (reuse is harmless for ML-DSA / SLH-DSA, it only
    /// repeats signatures).
    pub fn authorize(&self, signers: &[u8], msg: &[u8], ctx: &[u8], label: &[u8]) -> Result<Vec<Authorization>> {
        signers
            .par_iter()
            .map(|&i| {
                let node = self
                    .nodes
                    .get(i as usize)
                    .ok_or_else(|| AdapterError::Invalid(format!("signer {i} is not a committee member")))?;
                let epoch = self.keyset.epoch().to_le_bytes();
                let mut rng = self.root.stream("committee-sign", &[label, &epoch, &[i]]);
                Ok(self.keyset.authorize_with_rng(i, node.secret_key(), msg, ctx, &mut rng)?)
            })
            .collect()
    }

    /// Prepare a rotation in which every member ratchets its key forward with fresh entropy
    /// (seeded stream or OS). The current keys stay usable until [`SigningCommittee::commit_rotation`].
    pub fn prepare_rotation(&self) -> Result<PendingRotation> {
        let epoch = self.keyset.epoch().to_le_bytes();
        let evolutions = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, node)| {
                let mut fresh = Zeroizing::new([0u8; 32]);
                self.root
                    .stream("committee-rotate", &[&epoch, &[i as u8]])
                    .try_fill_bytes(fresh.as_mut_slice())
                    .map_err(|_| qstate::Error::Rng)?;
                Ok(node.prepare_evolve(fresh.as_slice())?)
            })
            .collect::<Result<Vec<_>>>()?;
        let statements: Vec<_> = evolutions.iter().map(|p| *p.statement()).collect();
        let new_keys = evolutions.iter().map(|p| p.next_public_key().clone()).collect();
        let transition = KeySetTransition::from_rotations(&self.keyset, &statements, new_keys)?;
        Ok(PendingRotation { evolutions, transition })
    }

    /// Commit a prepared rotation: every old key is erased and the new key set becomes current.
    ///
    /// Before erasing, the first `t` members authorize the transition's policy-level signing
    /// message (`KeySetTransition::signing_message`, context `qstate::policy::TRANSITION_CTX`); the
    /// pair is kept in [`SigningCommittee::rotations`] so other relying parties (for example a
    /// custody vault) can follow the rotation with `KeySet::apply_transition`.
    pub fn commit_rotation(&mut self, pending: PendingRotation) -> Result<()> {
        let PendingRotation { evolutions, transition } = pending;
        if transition.from_fingerprint() != self.keyset.fingerprint() {
            return Err(AdapterError::Invalid("rotation was not prepared from the current key set".into()));
        }
        let signers: Vec<u8> = (0..self.keyset.threshold()).collect();
        let label = [b"rotation-proof".as_slice(), &self.keyset.epoch().to_le_bytes()].concat();
        let proof = self.authorize(&signers, &transition.signing_message(), policy::TRANSITION_CTX, &label)?;
        let old = std::mem::take(&mut self.nodes);
        let mut next = Vec::with_capacity(old.len());
        for (node, ev) in old.into_iter().zip(evolutions) {
            next.push(node.commit(ev)?);
        }
        self.nodes = next;
        self.keyset = transition.new_keyset().clone();
        self.rotations.push((transition, proof));
        Ok(())
    }

    /// Every committed rotation with `t` old-key authorizations of its transition, oldest first.
    pub fn rotations(&self) -> &[(KeySetTransition, Vec<Authorization>)] {
        &self.rotations
    }
}

impl fmt::Debug for SigningCommittee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningCommittee")
            .field("suite", &self.suite.id())
            .field("n", &self.nodes.len())
            .field("t", &self.keyset.threshold())
            .field("epoch", &self.keyset.epoch())
            .field("keyset", &to_hex(&self.keyset.fingerprint()[..8]))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qstate::MlDsaLevel;

    const FAST: SignatureSuite = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44);

    #[test]
    fn gate_releases_once_with_threshold() {
        let c = SigningCommittee::generate(5, 3, FAST, Some(7)).unwrap();
        let ctx = adapter_context("test");
        let msg = adapter_message("test", "digest", &[0xab; 32]);
        let auths = c.authorize(&[0, 2, 4], &msg, &ctx, b"r1").unwrap();
        let mut gate = PolicyGate::new();
        let ok = gate.approve(c.keyset(), &msg, &ctx, &auths).unwrap();
        assert_eq!(ok.approval.signers, vec![0, 2, 4]);
        let again = gate.approve(c.keyset(), &msg, &ctx, &auths).unwrap_err();
        assert!(again.0.starts_with("replay"), "{again}");
        assert_eq!(gate.released(), 1);
    }

    #[test]
    fn gate_rejects_short_quorum_wrong_context_and_other_digest() {
        let c = SigningCommittee::generate(4, 3, FAST, Some(8)).unwrap();
        let ctx = adapter_context("test");
        let msg = adapter_message("test", "digest", &[1; 32]);
        let mut gate = PolicyGate::new();
        let two = c.authorize(&[0, 1], &msg, &ctx, b"a").unwrap();
        assert!(gate.approve(c.keyset(), &msg, &ctx, &two).unwrap_err().0.contains("threshold"));
        let three = c.authorize(&[0, 1, 2], &msg, &ctx, b"b").unwrap();
        // Same authorizations, different chain context: rejected.
        assert!(gate.approve(c.keyset(), &msg, &adapter_context("other"), &three).is_err());
        // Same authorizations, different digest: rejected.
        let other = adapter_message("test", "digest", &[2; 32]);
        assert!(gate.approve(c.keyset(), &other, &ctx, &three).is_err());
        // The same digest under another adapter kind is a different message.
        assert_ne!(adapter_message("a", "k", &[1]), adapter_message("b", "k", &[1]));
        assert!(gate.approve(c.keyset(), &msg, &ctx, &three).is_ok());
    }

    #[test]
    fn seeded_committee_is_reproducible_and_rotation_changes_every_key() {
        let a = SigningCommittee::generate(3, 2, FAST, Some(42)).unwrap();
        let b = SigningCommittee::generate(3, 2, FAST, Some(42)).unwrap();
        let c = SigningCommittee::generate(3, 2, FAST, Some(43)).unwrap();
        assert_eq!(a.keyset().fingerprint(), b.keyset().fingerprint());
        assert_ne!(a.keyset().fingerprint(), c.keyset().fingerprint());

        let mut a = a;
        let before = a.keyset().clone();
        let pending = a.prepare_rotation().unwrap();
        // The transition is valid only with t current authorizations.
        let msg = pending.transition().signing_message();
        let auths = a.authorize(&[0, 1], &msg, qstate::policy::TRANSITION_CTX, b"rot").unwrap();
        let next = before.apply_transition(pending.transition(), &auths).unwrap();
        a.commit_rotation(pending).unwrap();
        assert_eq!(a.keyset(), &next);
        // The recorded proof lets a third party follow the rotation.
        let (tr, proof) = &a.rotations()[0];
        assert_eq!(&before.apply_transition(tr, proof).unwrap(), a.keyset());
        assert_eq!(a.keyset().epoch(), 1);
        for (old, new) in before.members().iter().zip(a.keyset().members()) {
            assert_ne!(old.fingerprint(), new.fingerprint());
        }
    }

    #[test]
    fn invalid_parameters_are_refused() {
        assert!(SigningCommittee::generate(3, 4, FAST, None).is_err());
        assert!(SigningCommittee::generate(0, 0, FAST, None).is_err());
        let c = SigningCommittee::generate(2, 1, FAST, None).unwrap();
        assert!(c.authorize(&[5], b"m", b"c", b"l").is_err());
    }
}
