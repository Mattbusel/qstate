//! Distributed authorization at the policy layer (DESIGN.md Layer A).
//!
//! No audited, standardized threshold protocol exists for ML-DSA or SLH-DSA (research gap G1), so
//! qstate never splits a signing key. An account or committee is instead controlled by a [`KeySet`]:
//! `n` independent public keys of one [`SignatureSuite`] (hybrid ML-DSA + SLH-DSA by default) and a
//! threshold `t`. An action is authorized by `t`
//! **distinct** members, each producing an ordinary hybrid signature with its own key. No private
//! key is ever reconstructed or combined. The price is size: `t` full hybrid signatures instead of
//! one threshold signature.
//!
//! # Binding
//!
//! Member `i` never signs the bare message. It signs
//!
//! ```text
//! qstate/v1/policy-authorization ‖ 0x00 ‖ len‖keyset_fingerprint ‖ len‖LE64(keyset_epoch)
//!                                       ‖ len‖t ‖ len‖i ‖ len‖msg
//! ```
//!
//! with the caller's FIPS 204/205 context string. The key set fingerprint commits to the epoch, the
//! threshold and every member key, so an authorization is valid for exactly one key set at one
//! epoch: after a rotation, authorizations made under the old key set are rejected even by members
//! whose key did not change.
//!
//! # Rotation
//!
//! A [`KeySetTransition`] replaces the key set at epoch `e` with a new one at epoch `e + 1`. It is
//! valid only with `>= t` authorizations from members of the **current** key set, so a single
//! compromised node (or any coalition below `t`) cannot rotate the keys on its own. Nodes sign the
//! transition with their *old* keys before erasing them ([`crate::ratchet::NodeKeyState::prepare_evolve`]
//! then `commit`). The transition does not prove that the new members hold their keys (no proof of
//! possession): a bad transition can lock an account, but only `t` current members can make one.

use core::fmt;
use std::collections::HashSet;

use rand::rngs::SysRng;
use rand_core::TryCryptoRng;

use crate::hash::{ds_message, sha3_256_ds, to_hex};
use crate::hybrid::{self, HybridSignature};
use crate::keys::{HybridPublicKey, HybridSecretKey};
use crate::ratchet::RotationStatement;
use crate::suite::SignatureSuite;
use crate::{Error, Result};

/// Version byte of the [`KeySet`] encoding.
pub const KEYSET_VERSION: u8 = 1;
/// Fixed header of [`KeySet::to_bytes`]: version, epoch (LE64), threshold, member count.
pub const KEYSET_HEADER_LEN: usize = 1 + 8 + 1 + 1;
/// Version byte of the [`KeySetTransition`] encoding.
pub const TRANSITION_VERSION: u8 = 1;
/// Fixed header of [`KeySetTransition::to_bytes`]: version, from epoch (LE64), from fingerprint.
pub const TRANSITION_HEADER_LEN: usize = 1 + 8 + 32;
/// FIPS context string used for key set transition authorizations.
pub const TRANSITION_CTX: &[u8] = b"qstate/v1/keyset-transition";

// ---------------------------------------------------------------------------------------------
// KeySet
// ---------------------------------------------------------------------------------------------

/// `t`-of-`n` set of independent public keys, valid for one epoch.
///
/// Invariants (checked by [`KeySet::new`] and [`KeySet::from_bytes`]): `1 <= t <= n <= 255`, and no
/// two members share an ML-DSA verifying key or an SLH-DSA verifying key (two members derived from
/// one master seed would otherwise count twice; this also catches one seed used under two suites
/// that share a half). Members normally share one [`SignatureSuite`] ([`KeySet::suite`]); mixed sets
/// are accepted, as the pre-suite API accepted SHAKE-256f and 256s members together, but such a set is
/// only as strong as its weakest member's suite ([`KeySet::min_nist_category`]). Each authorization is
/// verified under its own member's key and suite. Public data: `Clone`, plain `PartialEq`.
#[derive(Clone, PartialEq, Eq)]
pub struct KeySet {
    epoch: u64,
    threshold: u8,
    members: Vec<HybridPublicKey>,
    fingerprint: [u8; 32],
}

impl KeySet {
    /// Build and validate a key set. Member `i` signs as `signer_index = i`.
    ///
    /// `t = 1` is allowed (a single-key account) but then one compromised member suffices.
    pub fn new(epoch: u64, threshold: u8, members: Vec<HybridPublicKey>) -> Result<Self> {
        let n = members.len();
        if n == 0 || n > 255 || threshold == 0 || threshold as usize > n {
            return Err(Error::InvalidParams { t: threshold as usize, n });
        }
        let mut ml_seen: HashSet<&[u8]> = HashSet::with_capacity(n);
        let mut slh_seen: HashSet<&[u8]> = HashSet::with_capacity(n);
        for (i, pk) in members.iter().enumerate() {
            // Absent halves are empty and never collide.
            let (ml, slh) = (pk.ml_dsa_bytes(), pk.slh_dsa_bytes());
            if (!ml.is_empty() && !ml_seen.insert(ml)) || (!slh.is_empty() && !slh_seen.insert(slh)) {
                return Err(Error::Policy(format!(
                    "member {i} reuses an ML-DSA or SLH-DSA verifying key of another member"
                )));
            }
        }
        let fingerprint = sha3_256_ds("keyset-fingerprint", &[&Self::encode(epoch, threshold, &members)]);
        Ok(KeySet { epoch, threshold, members, fingerprint })
    }

    fn encode(epoch: u64, threshold: u8, members: &[HybridPublicKey]) -> Vec<u8> {
        let body: usize = members.iter().map(|pk| pk.as_bytes().len()).sum();
        let mut out = Vec::with_capacity(KEYSET_HEADER_LEN + body);
        out.push(KEYSET_VERSION);
        out.extend_from_slice(&epoch.to_le_bytes());
        out.push(threshold);
        out.push(members.len() as u8);
        for pk in members {
            out.extend_from_slice(pk.as_bytes());
        }
        out
    }

    /// Canonical encoding: version ‖ epoch (LE64) ‖ t ‖ n ‖ n × encoded public key. Each member
    /// encoding starts with its version and suite code, which fix its length
    /// ([`SignatureSuite::encoded_public_key_len`]); for the default suite this is byte-for-byte the
    /// pre-suite encoding (`n` × [`crate::keys::PUBLIC_KEY_LEN`] bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        Self::encode(self.epoch, self.threshold, &self.members)
    }

    /// Strict decoding: known version, exactly `n` member keys each strictly decoded (length from its
    /// own suite code), no trailing bytes, and the [`KeySet::new`] invariants (distinct keys, valid
    /// threshold).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < KEYSET_HEADER_LEN {
            return Err(Error::Encoding("key set shorter than header"));
        }
        if bytes[0] != KEYSET_VERSION {
            return Err(Error::Encoding("unsupported key set version"));
        }
        let epoch = u64::from_le_bytes(bytes[1..9].try_into().expect("8 bytes"));
        let threshold = bytes[9];
        let n = bytes[10] as usize;
        let mut rest = &bytes[KEYSET_HEADER_LEN..];
        let mut members = Vec::with_capacity(n);
        for _ in 0..n {
            if rest.len() < 2 {
                return Err(Error::Encoding("key set member truncated"));
            }
            let len = SignatureSuite::from_code(rest[1])?.encoded_public_key_len();
            if rest.len() < len {
                return Err(Error::Encoding("key set member truncated"));
            }
            let (member, tail) = rest.split_at(len);
            members.push(HybridPublicKey::from_bytes(member)?);
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(Error::Encoding("trailing bytes after key set members"));
        }
        Self::new(epoch, threshold, members)
    }

    /// Epoch this key set is valid for.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Number of distinct member authorizations required.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The signature suite of the members, if they all use the same one (`None` for a mixed set).
    pub fn suite(&self) -> Option<SignatureSuite> {
        let first = self.members[0].suite();
        self.members.iter().all(|m| m.suite() == first).then_some(first)
    }

    /// Lowest NIST category among the members' suites ([`SignatureSuite::nist_category`]).
    pub fn min_nist_category(&self) -> u8 {
        self.members.iter().map(|m| m.suite().nist_category()).min().expect("a key set has members")
    }

    /// Number of members `n`.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Always false: a key set has at least one member.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// All member public keys, in signer-index order.
    pub fn members(&self) -> &[HybridPublicKey] {
        &self.members
    }

    /// Member `index`, if it exists.
    pub fn member(&self, index: u8) -> Option<&HybridPublicKey> {
        self.members.get(index as usize)
    }

    /// Signer index of `pk`, if it is a member.
    pub fn position(&self, pk: &HybridPublicKey) -> Option<u8> {
        self.members.iter().position(|m| m == pk).map(|i| i as u8)
    }

    /// SHA3-256(`qstate/v1/keyset-fingerprint` ‖ encoding): commits to epoch, threshold and members.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The exact message member `signer_index` signs to authorize `msg` under this key set.
    pub fn authorization_message(&self, signer_index: u8, msg: &[u8]) -> Vec<u8> {
        ds_message(
            "policy-authorization",
            &[&self.fingerprint, &self.epoch.to_le_bytes(), &[self.threshold], &[signer_index], msg],
        )
    }

    /// Member `signer_index` authorizes `msg` under context `ctx` (hedged, OS randomness).
    ///
    /// Fails with [`Error::Policy`] if `sk` is not the key of member `signer_index`, so a node
    /// cannot accidentally sign for a key set it does not belong to.
    pub fn authorize(&self, signer_index: u8, sk: &HybridSecretKey, msg: &[u8], ctx: &[u8]) -> Result<Authorization> {
        self.authorize_with_rng(signer_index, sk, msg, ctx, &mut SysRng)
    }

    /// [`KeySet::authorize`] with a caller-supplied CSPRNG (reproducible benchmarks and tests).
    pub fn authorize_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        signer_index: u8,
        sk: &HybridSecretKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Authorization> {
        match self.member(signer_index) {
            Some(pk) if pk == sk.public_key() => {}
            Some(_) => {
                return Err(Error::Policy(format!(
                    "signing key is not member {signer_index} of key set epoch {}",
                    self.epoch
                )));
            }
            None => return Err(self.out_of_range(signer_index)),
        }
        let sig = hybrid::sign_with_rng(sk, &self.authorization_message(signer_index, msg), ctx, rng)?;
        Ok(Authorization { signer_index, sig })
    }

    /// True iff `auth` is a valid signature by member `auth.signer_index` on `msg` under this key set
    /// (every half of the key set's suite verifies: both ML-DSA and SLH-DSA for hybrid suites).
    pub fn verify_authorization(&self, msg: &[u8], ctx: &[u8], auth: &Authorization) -> bool {
        match self.member(auth.signer_index) {
            Some(pk) => hybrid::verify(pk, &self.authorization_message(auth.signer_index, msg), ctx, &auth.sig),
            None => false,
        }
    }

    /// Structural checks shared by the sequential and parallel threshold verifiers, done before
    /// any (expensive) signature verification: at most `n` authorizations, every signer index in
    /// range, no signer twice, at least `t` supplied.
    pub(crate) fn precheck(&self, auths: &[Authorization]) -> Result<()> {
        let n = self.members.len();
        if auths.len() > n {
            return Err(Error::Policy(format!("{} authorizations for a {n}-member key set", auths.len())));
        }
        let mut seen = [false; 256];
        for a in auths {
            let i = a.signer_index;
            if i as usize >= n {
                return Err(self.out_of_range(i));
            }
            if core::mem::replace(&mut seen[i as usize], true) {
                return Err(Error::Policy(format!("duplicate signer index {i}")));
            }
        }
        let need = self.threshold as usize;
        if auths.len() < need {
            return Err(Error::ThresholdNotMet { need, got: auths.len() });
        }
        Ok(())
    }

    /// Turn per-authorization verification results into the verdict (strict: every supplied
    /// authorization must verify).
    pub(crate) fn tally(&self, auths: &[Authorization], results: &[bool]) -> Result<ThresholdApproval> {
        debug_assert_eq!(auths.len(), results.len());
        if let Some((a, _)) = auths.iter().zip(results).find(|(_, ok)| !**ok) {
            return Err(Error::Policy(format!("authorization from member {} does not verify", a.signer_index)));
        }
        let mut signers: Vec<u8> = auths.iter().map(|a| a.signer_index).collect();
        signers.sort_unstable();
        Ok(ThresholdApproval { keyset_epoch: self.epoch, keyset_fingerprint: self.fingerprint, signers })
    }

    fn out_of_range(&self, i: u8) -> Error {
        Error::Policy(format!("signer index {i} out of range ({}-member key set)", self.members.len()))
    }

    /// Check that `transition` starts from exactly this key set (epoch and fingerprint) and moves
    /// forward exactly one epoch. Signatures are not checked here.
    pub fn check_transition(&self, transition: &KeySetTransition) -> Result<()> {
        if transition.from_epoch != self.epoch {
            return Err(Error::EpochMismatch { expected: self.epoch, found: transition.from_epoch });
        }
        if transition.from_fingerprint != self.fingerprint {
            return Err(Error::Policy("transition was prepared for a different key set".into()));
        }
        let to = self.epoch.checked_add(1).ok_or(Error::EpochOverflow)?;
        if transition.new_keyset.epoch != to {
            return Err(Error::EpochMismatch { expected: to, found: transition.new_keyset.epoch });
        }
        Ok(())
    }

    /// Member `signer_index` authorizes `transition` (checked against this key set first).
    pub fn authorize_transition(
        &self,
        signer_index: u8,
        sk: &HybridSecretKey,
        transition: &KeySetTransition,
    ) -> Result<Authorization> {
        self.check_transition(transition)?;
        self.authorize(signer_index, sk, &transition.signing_message(), TRANSITION_CTX)
    }

    /// Validate `transition` against this key set and its authorizations; on success return the new
    /// key set. Requires `>= t` distinct, valid authorizations from members of **this** key set.
    pub fn apply_transition(&self, transition: &KeySetTransition, auths: &[Authorization]) -> Result<KeySet> {
        self.check_transition(transition)?;
        verify_threshold(self, &transition.signing_message(), TRANSITION_CTX, auths)?;
        Ok(transition.new_keyset.clone())
    }
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("epoch", &self.epoch)
            .field("suite", &self.suite().map_or_else(|| "mixed".to_owned(), |s| s.id()))
            .field("threshold", &self.threshold)
            .field("members", &self.members.len())
            .field("fingerprint", &to_hex(&self.fingerprint))
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// Authorization and threshold verification
// ---------------------------------------------------------------------------------------------

/// One member's approval: a signature over [`KeySet::authorization_message`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Authorization {
    /// Index of the signing member in the key set.
    pub signer_index: u8,
    /// Signature by that member (of the key set's suite).
    pub sig: HybridSignature,
}

impl Authorization {
    /// Encoding: signer index ‖ [`HybridSignature::to_bytes`].
    pub fn to_bytes(&self) -> Vec<u8> {
        let sig = self.sig.to_bytes();
        let mut out = Vec::with_capacity(1 + sig.len());
        out.push(self.signer_index);
        out.extend_from_slice(&sig);
        out
    }

    /// Strict decoding of [`Authorization::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (&signer_index, rest) = bytes.split_first().ok_or(Error::Encoding("empty authorization"))?;
        Ok(Authorization { signer_index, sig: HybridSignature::from_bytes(rest)? })
    }
}

/// Successful threshold verification: which members of which key set approved.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ThresholdApproval {
    /// Epoch of the key set that approved.
    pub keyset_epoch: u64,
    /// Fingerprint of the key set that approved.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_hex::array32"))]
    pub keyset_fingerprint: [u8; 32],
    /// Signer indices that approved, ascending.
    pub signers: Vec<u8>,
}

/// Threshold verification (sequential; see [`crate::parallel::verify_threshold`] for the rayon
/// version with identical semantics).
///
/// Accepts iff `auths` holds at least `t` authorizations from **distinct** members of `keyset`
/// and **every** supplied authorization is valid (every half of the suite) on `msg` bound to this key
/// set's epoch and fingerprint. Strictness (no invalid extras) keeps verdicts canonical; a coordinator that
/// collects signatures filters first with [`KeySet::verify_authorization`].
///
/// Errors: [`Error::ThresholdNotMet`] (fewer than `t` supplied), [`Error::Policy`] (duplicate or
/// out-of-range signer, more than `n` authorizations, or an authorization that does not verify).
pub fn verify_threshold(keyset: &KeySet, msg: &[u8], ctx: &[u8], auths: &[Authorization]) -> Result<ThresholdApproval> {
    keyset.precheck(auths)?;
    let results: Vec<bool> = auths.iter().map(|a| keyset.verify_authorization(msg, ctx, a)).collect();
    keyset.tally(auths, &results)
}

// ---------------------------------------------------------------------------------------------
// KeySetTransition
// ---------------------------------------------------------------------------------------------

/// Proposal to replace the key set at `from_epoch` (identified by fingerprint) with `new_keyset`
/// at `from_epoch + 1`. Valid only with `>= t` authorizations from the current key set
/// ([`KeySet::apply_transition`]).
#[derive(Clone, PartialEq, Eq)]
pub struct KeySetTransition {
    from_epoch: u64,
    from_fingerprint: [u8; 32],
    new_keyset: KeySet,
}

impl KeySetTransition {
    /// Propose new members and threshold for the epoch after `current`.
    pub fn new(current: &KeySet, new_threshold: u8, new_members: Vec<HybridPublicKey>) -> Result<Self> {
        let to = current.epoch.checked_add(1).ok_or(Error::EpochOverflow)?;
        let new_keyset = KeySet::new(to, new_threshold, new_members)?;
        Ok(KeySetTransition { from_epoch: current.epoch, from_fingerprint: current.fingerprint, new_keyset })
    }

    /// Transition in which every member evolved its own key (membership and threshold unchanged).
    ///
    /// Checks, for each member `i`, that `statements[i]` (from [`crate::ratchet`]) retires exactly
    /// the current key of member `i` and introduces exactly `new_keys[i]`.
    pub fn from_rotations(
        current: &KeySet,
        statements: &[RotationStatement],
        new_keys: Vec<HybridPublicKey>,
    ) -> Result<Self> {
        let n = current.len();
        if statements.len() != n || new_keys.len() != n {
            return Err(Error::Policy(format!(
                "need one rotation statement and one new key per member ({n}); got {} and {}",
                statements.len(),
                new_keys.len()
            )));
        }
        for (i, ((st, old), new)) in statements.iter().zip(&current.members).zip(&new_keys).enumerate() {
            if st.old_fingerprint != old.fingerprint()
                || st.new_fingerprint != new.fingerprint()
                || st.suite != new.suite()
            {
                return Err(Error::Policy(format!("rotation statement {i} does not match member {i}")));
            }
        }
        Self::new(current, current.threshold, new_keys)
    }

    /// Epoch being retired.
    pub fn from_epoch(&self) -> u64 {
        self.from_epoch
    }

    /// Fingerprint of the key set being retired.
    pub fn from_fingerprint(&self) -> [u8; 32] {
        self.from_fingerprint
    }

    /// Epoch being entered.
    pub fn to_epoch(&self) -> u64 {
        self.new_keyset.epoch
    }

    /// The proposed key set.
    pub fn new_keyset(&self) -> &KeySet {
        &self.new_keyset
    }

    /// Canonical encoding: version ‖ from epoch (LE64) ‖ from fingerprint ‖ new key set encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let ks = self.new_keyset.to_bytes();
        let mut out = Vec::with_capacity(TRANSITION_HEADER_LEN + ks.len());
        out.push(TRANSITION_VERSION);
        out.extend_from_slice(&self.from_epoch.to_le_bytes());
        out.extend_from_slice(&self.from_fingerprint);
        out.extend_from_slice(&ks);
        out
    }

    /// Strict decoding of [`KeySetTransition::to_bytes`] (also checks `to = from + 1`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < TRANSITION_HEADER_LEN {
            return Err(Error::Encoding("key set transition shorter than header"));
        }
        if bytes[0] != TRANSITION_VERSION {
            return Err(Error::Encoding("unsupported key set transition version"));
        }
        let from_epoch = u64::from_le_bytes(bytes[1..9].try_into().expect("8 bytes"));
        let from_fingerprint: [u8; 32] = bytes[9..41].try_into().expect("32 bytes");
        let new_keyset = KeySet::from_bytes(&bytes[TRANSITION_HEADER_LEN..])?;
        if from_epoch.checked_add(1) != Some(new_keyset.epoch) {
            return Err(Error::Encoding("key set transition must advance exactly one epoch"));
        }
        Ok(KeySetTransition { from_epoch, from_fingerprint, new_keyset })
    }

    /// Message the current members authorize: `qstate/v1/keyset-transition ‖ 0x00 ‖ len ‖ encoding`.
    pub fn signing_message(&self) -> Vec<u8> {
        ds_message("keyset-transition", &[&self.to_bytes()])
    }
}

#[cfg(feature = "serde")]
crate::serde_hex::serde_as_hex_encoding!(KeySet, |ks| ks.to_bytes());
#[cfg(feature = "serde")]
crate::serde_hex::serde_as_hex_encoding!(KeySetTransition, |t| t.to_bytes());

impl fmt::Debug for KeySetTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySetTransition")
            .field("from_epoch", &self.from_epoch)
            .field("from_fingerprint", &to_hex(&self.from_fingerprint))
            .field("new_keyset", &self.new_keyset)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{MasterSeed, PUBLIC_KEY_LEN, SlhParams};
    use crate::ratchet::NodeKeyState;
    use crate::suite::{MlDsaLevel, SlhDsaParams};

    const P: SlhParams = SlhParams::Shake256f;
    const CTX: &[u8] = b"qstate-policy-test";
    const MSG: &[u8] = b"pay 5 to carol";

    fn key(b: u8) -> HybridSecretKey {
        HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), P)
    }

    fn keys(base: u8, n: u8) -> Vec<HybridSecretKey> {
        (0..n).map(|i| key(base + i)).collect()
    }

    fn keyset(epoch: u64, t: u8, sks: &[HybridSecretKey]) -> KeySet {
        KeySet::new(epoch, t, sks.iter().map(|k| k.public_key().clone()).collect()).unwrap()
    }

    fn auths(ks: &KeySet, sks: &[HybridSecretKey], who: &[u8], msg: &[u8]) -> Vec<Authorization> {
        who.iter().map(|&i| ks.authorize(i, &sks[i as usize], msg, CTX).unwrap()).collect()
    }

    #[test]
    fn keyset_validation() {
        let sks = keys(1, 3);
        let pks: Vec<_> = sks.iter().map(|k| k.public_key().clone()).collect();
        assert!(matches!(KeySet::new(0, 0, pks.clone()), Err(Error::InvalidParams { .. })));
        assert!(matches!(KeySet::new(0, 4, pks.clone()), Err(Error::InvalidParams { .. })));
        assert!(matches!(KeySet::new(0, 1, vec![]), Err(Error::InvalidParams { .. })));
        let mut dup = pks.clone();
        dup.push(pks[1].clone());
        assert!(matches!(KeySet::new(0, 2, dup), Err(Error::Policy(_))));
        // Same master seed under the other SLH parameter set shares the ML-DSA key: rejected.
        let twin = HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [1; 32]), SlhParams::Shake256s);
        let mut shared = pks.clone();
        shared.push(twin.public_key().clone());
        assert!(matches!(KeySet::new(0, 2, shared), Err(Error::Policy(_))));
        let ks = KeySet::new(0, 3, pks.clone()).unwrap();
        assert_eq!((ks.threshold(), ks.len(), ks.epoch()), (3, 3, 0));
        assert_eq!(ks.position(&pks[2]), Some(2));
        assert_eq!(ks.position(key(50).public_key()), None);
        // Fingerprint commits to epoch and threshold.
        assert_ne!(ks.fingerprint(), KeySet::new(1, 3, pks.clone()).unwrap().fingerprint());
        assert_ne!(ks.fingerprint(), KeySet::new(0, 2, pks).unwrap().fingerprint());
    }

    #[test]
    fn keyset_encoding_is_strict() {
        let ks = keyset(9, 2, &keys(10, 3));
        let bytes = ks.to_bytes();
        assert_eq!(bytes.len(), KEYSET_HEADER_LEN + 3 * PUBLIC_KEY_LEN);
        let back = KeySet::from_bytes(&bytes).unwrap();
        assert_eq!(back, ks);
        assert_eq!(back.fingerprint(), ks.fingerprint());
        assert!(KeySet::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(KeySet::from_bytes(&long).is_err());
        let mut bad_version = bytes.clone();
        bad_version[0] = 2;
        assert!(KeySet::from_bytes(&bad_version).is_err());
        let mut bad_count = bytes.clone();
        bad_count[10] = 2;
        assert!(KeySet::from_bytes(&bad_count).is_err());
        let mut bad_t = bytes.clone();
        bad_t[9] = 4;
        assert!(matches!(KeySet::from_bytes(&bad_t), Err(Error::InvalidParams { .. })));
        assert!(KeySet::from_bytes(&[]).is_err());
    }

    #[test]
    fn t_distinct_valid_members_accepted() {
        let sks = keys(20, 5);
        let ks = keyset(0, 3, &sks);
        let a = auths(&ks, &sks, &[4, 0, 2], MSG);
        let ok = verify_threshold(&ks, MSG, CTX, &a).unwrap();
        assert_eq!(ok.signers, vec![0, 2, 4]);
        assert_eq!((ok.keyset_epoch, ok.keyset_fingerprint), (0, ks.fingerprint()));
        // More than t valid, distinct authorizations is fine too.
        let mut more = a.clone();
        more.push(ks.authorize(1, &sks[1], MSG, CTX).unwrap());
        assert_eq!(verify_threshold(&ks, MSG, CTX, &more).unwrap().signers, vec![0, 1, 2, 4]);
    }

    #[test]
    fn t_minus_one_rejected() {
        let sks = keys(30, 5);
        let ks = keyset(0, 3, &sks);
        let a = auths(&ks, &sks, &[1, 3], MSG);
        assert_eq!(verify_threshold(&ks, MSG, CTX, &a).unwrap_err(), Error::ThresholdNotMet { need: 3, got: 2 });
        assert_eq!(verify_threshold(&ks, MSG, CTX, &[]).unwrap_err(), Error::ThresholdNotMet { need: 3, got: 0 });
    }

    #[test]
    fn duplicate_signer_rejected() {
        let sks = keys(40, 5);
        let ks = keyset(0, 3, &sks);
        // Same authorization twice.
        let mut a = auths(&ks, &sks, &[0, 1], MSG);
        a.push(a[0].clone());
        assert!(matches!(verify_threshold(&ks, MSG, CTX, &a), Err(Error::Policy(m)) if m.contains("duplicate")));
        // Two genuinely different (hedged) signatures from the same member still count once.
        let mut b = auths(&ks, &sks, &[0, 1], MSG);
        b.push(ks.authorize(1, &sks[1], MSG, CTX).unwrap());
        assert_ne!(b[1].sig, b[2].sig);
        assert!(matches!(verify_threshold(&ks, MSG, CTX, &b), Err(Error::Policy(m)) if m.contains("duplicate")));
    }

    #[test]
    fn mislabeled_out_of_range_and_non_member_rejected() {
        let sks = keys(50, 4);
        let ks = keyset(0, 2, &sks);
        // Member 1's signature claimed as member 2.
        let mut a = auths(&ks, &sks, &[0, 1], MSG);
        a[1].signer_index = 2;
        assert!(matches!(verify_threshold(&ks, MSG, CTX, &a), Err(Error::Policy(m)) if m.contains("does not verify")));
        // Index outside the key set.
        let mut b = auths(&ks, &sks, &[0, 1], MSG);
        b[1].signer_index = 9;
        assert!(matches!(verify_threshold(&ks, MSG, CTX, &b), Err(Error::Policy(m)) if m.contains("out of range")));
        // More authorizations than members.
        let mut c = auths(&ks, &sks, &[0, 1, 2, 3], MSG);
        c.push(c[0].clone());
        assert!(matches!(verify_threshold(&ks, MSG, CTX, &c), Err(Error::Policy(_))));
        // An outsider cannot produce an authorization through the API...
        let outsider = key(99);
        assert!(matches!(ks.authorize(0, &outsider, MSG, CTX), Err(Error::Policy(_))));
        assert!(ks.authorize(7, &sks[0], MSG, CTX).is_err());
        // ...and a hand-made one does not verify.
        let forged = Authorization {
            signer_index: 3,
            sig: hybrid::sign(&outsider, &ks.authorization_message(3, MSG), CTX).unwrap(),
        };
        let mut d = auths(&ks, &sks, &[0], MSG);
        d.push(forged);
        assert!(verify_threshold(&ks, MSG, CTX, &d).is_err());
    }

    #[test]
    fn authorizations_bound_to_message_ctx_epoch_and_keyset() {
        let sks = keys(60, 3);
        let ks = keyset(4, 2, &sks);
        let a = auths(&ks, &sks, &[0, 2], MSG);
        assert!(verify_threshold(&ks, MSG, CTX, &a).is_ok());
        assert!(verify_threshold(&ks, b"pay 500 to carol", CTX, &a).is_err());
        assert!(verify_threshold(&ks, MSG, b"other-ctx", &a).is_err());
        // Same members, different epoch or threshold: different key set, authorizations rejected.
        let pks: Vec<_> = ks.members().to_vec();
        assert!(verify_threshold(&KeySet::new(5, 2, pks.clone()).unwrap(), MSG, CTX, &a).is_err());
        assert!(verify_threshold(&KeySet::new(4, 1, pks.clone()).unwrap(), MSG, CTX, &a).is_err());
        // A bare hybrid signature on MSG (not on the authorization message) is not an authorization.
        let bare = Authorization { signer_index: 0, sig: hybrid::sign(&sks[0], MSG, CTX).unwrap() };
        assert!(!ks.verify_authorization(MSG, CTX, &bare));
    }

    #[test]
    fn authorization_encoding() {
        let sks = keys(70, 2);
        let ks = keyset(0, 1, &sks);
        let a = ks.authorize(1, &sks[1], MSG, CTX).unwrap();
        let bytes = a.to_bytes();
        assert_eq!(Authorization::from_bytes(&bytes).unwrap(), a);
        assert!(Authorization::from_bytes(&[]).is_err());
        assert!(Authorization::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    /// Five ratcheting nodes, 3-of-5, rotate from epoch 0 to 1.
    struct Rotated {
        old: KeySet,
        new: KeySet,
        transition: KeySetTransition,
        old_auths_on_msg: Vec<Authorization>,
        old_states_pending: Vec<(NodeKeyState, crate::ratchet::PendingEvolution)>,
    }

    fn rotate_setup(base: u8) -> Rotated {
        let nodes: Vec<NodeKeyState> =
            (0..5).map(|i| NodeKeyState::new(MasterSeed::from_bytes(&mut [base + i; 32]), 0, P)).collect();
        let old = KeySet::new(0, 3, nodes.iter().map(|n| n.public_key().clone()).collect()).unwrap();
        let old_auths_on_msg: Vec<Authorization> =
            [0u8, 1, 2].iter().map(|&i| old.authorize(i, nodes[i as usize].secret_key(), MSG, CTX).unwrap()).collect();
        let pending: Vec<_> = nodes.iter().map(|n| n.prepare_evolve(&[base, 0xEE]).unwrap()).collect();
        let statements: Vec<RotationStatement> = pending.iter().map(|p| *p.statement()).collect();
        let new_keys = pending.iter().map(|p| p.next_public_key().clone()).collect();
        let transition = KeySetTransition::from_rotations(&old, &statements, new_keys).unwrap();
        let new = transition.new_keyset().clone();
        Rotated { old, new, transition, old_auths_on_msg, old_states_pending: nodes.into_iter().zip(pending).collect() }
    }

    #[test]
    fn rotation_with_t_current_signatures() {
        let r = rotate_setup(80);
        let tauths: Vec<Authorization> = [1u8, 3, 4]
            .iter()
            .map(|&i| {
                r.old.authorize_transition(i, r.old_states_pending[i as usize].0.secret_key(), &r.transition).unwrap()
            })
            .collect();
        let new = r.old.apply_transition(&r.transition, &tauths).unwrap();
        assert_eq!(new, r.new);
        assert_eq!((new.epoch(), new.threshold(), new.len()), (1, 3, 5));
        // Transition encoding round-trips and is strict.
        let enc = r.transition.to_bytes();
        assert_eq!(KeySetTransition::from_bytes(&enc).unwrap(), r.transition);
        assert!(KeySetTransition::from_bytes(&enc[..enc.len() - 1]).is_err());
        let mut bad_epoch = enc.clone();
        bad_epoch[1..9].copy_from_slice(&5u64.to_le_bytes());
        assert!(KeySetTransition::from_bytes(&bad_epoch).is_err());
        // Replaying the same transition against the new key set fails (wrong epoch).
        assert!(matches!(new.apply_transition(&r.transition, &tauths), Err(Error::EpochMismatch { .. })));
    }

    #[test]
    fn rotation_by_fewer_than_t_rejected() {
        let r = rotate_setup(90);
        let two: Vec<Authorization> = [0u8, 2]
            .iter()
            .map(|&i| {
                r.old.authorize_transition(i, r.old_states_pending[i as usize].0.secret_key(), &r.transition).unwrap()
            })
            .collect();
        assert_eq!(
            r.old.apply_transition(&r.transition, &two).unwrap_err(),
            Error::ThresholdNotMet { need: 3, got: 2 }
        );
        // A compromised node signing three times is still one signer.
        let s0 = r.old_states_pending[0].0.secret_key();
        let triple: Vec<Authorization> =
            (0..3).map(|_| r.old.authorize_transition(0, s0, &r.transition).unwrap()).collect();
        assert!(matches!(r.old.apply_transition(&r.transition, &triple), Err(Error::Policy(_))));
        // Authorizations by the *new* keys (not yet current members) do not count. Re-derive the
        // evolved states from the same seeds and entropy to get the new secret keys.
        let new_signed: Vec<Authorization> = [0u8, 1, 2]
            .iter()
            .map(|&i| {
                let (evolved, _) =
                    NodeKeyState::new(MasterSeed::from_bytes(&mut [90 + i; 32]), 0, P).evolve(&[90, 0xEE]).unwrap();
                assert_eq!(evolved.public_key(), r.old_states_pending[i as usize].1.next_public_key());
                let msg = r.old.authorization_message(i, &r.transition.signing_message());
                Authorization { signer_index: i, sig: evolved.sign(&msg, TRANSITION_CTX).unwrap() }
            })
            .collect();
        assert!(matches!(
            r.old.apply_transition(&r.transition, &new_signed),
            Err(Error::Policy(m)) if m.contains("does not verify")
        ));
        // A transition for a different key set at the same epoch is refused before any signature.
        let other = keyset(0, 3, &keys(150, 5));
        assert!(matches!(other.check_transition(&r.transition), Err(Error::Policy(_))));
    }

    #[test]
    fn old_keyset_signers_rejected_after_rotation() {
        let r = rotate_setup(100);
        let tauths: Vec<Authorization> = [0u8, 1, 2]
            .iter()
            .map(|&i| {
                r.old.authorize_transition(i, r.old_states_pending[i as usize].0.secret_key(), &r.transition).unwrap()
            })
            .collect();
        let new = r.old.apply_transition(&r.transition, &tauths).unwrap();
        // Authorizations made under the old key set (epoch 0) are not valid under the new one.
        assert!(verify_threshold(&r.old, MSG, CTX, &r.old_auths_on_msg).is_ok());
        assert!(verify_threshold(&new, MSG, CTX, &r.old_auths_on_msg).is_err());
        // Old keys cannot authorize under the new key set, even with a correctly bound message.
        for (i, (old_state, _)) in r.old_states_pending.iter().enumerate() {
            assert!(new.authorize(i as u8, old_state.secret_key(), MSG, CTX).is_err());
        }
        let forged: Vec<Authorization> = (0u8..3)
            .map(|i| Authorization {
                signer_index: i,
                sig: hybrid::sign(
                    r.old_states_pending[i as usize].0.secret_key(),
                    &new.authorization_message(i, MSG),
                    CTX,
                )
                .unwrap(),
            })
            .collect();
        assert!(verify_threshold(&new, MSG, CTX, &forged).is_err());
        // Nodes commit (old keys erased) and the new keys authorize.
        let committed: Vec<NodeKeyState> =
            r.old_states_pending.into_iter().map(|(s, p)| s.commit(p).unwrap()).collect();
        let fresh: Vec<Authorization> = [2u8, 3, 4]
            .iter()
            .map(|&i| new.authorize(i, committed[i as usize].secret_key(), MSG, CTX).unwrap())
            .collect();
        assert_eq!(verify_threshold(&new, MSG, CTX, &fresh).unwrap().keyset_epoch, 1);
    }

    #[test]
    fn unchanged_member_key_still_epoch_bound() {
        // Member 0 keeps its key across the rotation; its epoch-0 authorization is still rejected.
        let sks = keys(110, 3);
        let ks0 = keyset(0, 2, &sks);
        let replacement = key(120);
        let t = KeySetTransition::new(
            &ks0,
            2,
            vec![sks[0].public_key().clone(), sks[1].public_key().clone(), replacement.public_key().clone()],
        )
        .unwrap();
        // Signatures on the transition message under the wrong FIPS context do not count.
        let wrong_ctx = auths(&ks0, &sks, &[0, 1], &t.signing_message());
        assert!(ks0.apply_transition(&t, &wrong_ctx).is_err());
        let ta: Vec<Authorization> =
            [0u8, 1].iter().map(|&i| ks0.authorize_transition(i, &sks[i as usize], &t).unwrap()).collect();
        let ks1 = ks0.apply_transition(&t, &ta).unwrap();
        let old0 = ks0.authorize(0, &sks[0], MSG, CTX).unwrap();
        assert!(!ks1.verify_authorization(MSG, CTX, &old0));
        assert!(ks1.verify_authorization(MSG, CTX, &ks1.authorize(0, &sks[0], MSG, CTX).unwrap()));
    }

    #[test]
    fn from_rotations_checks_each_statement() {
        let nodes: Vec<NodeKeyState> =
            (0..3).map(|i| NodeKeyState::new(MasterSeed::from_bytes(&mut [130 + i; 32]), 0, P)).collect();
        let ks = KeySet::new(0, 2, nodes.iter().map(|n| n.public_key().clone()).collect()).unwrap();
        let pending: Vec<_> = nodes.iter().map(|n| n.prepare_evolve(b"x").unwrap()).collect();
        let mut st: Vec<RotationStatement> = pending.iter().map(|p| *p.statement()).collect();
        let new_keys: Vec<HybridPublicKey> = pending.iter().map(|p| p.next_public_key().clone()).collect();
        assert!(KeySetTransition::from_rotations(&ks, &st, new_keys.clone()).is_ok());
        st.swap(0, 1);
        assert!(KeySetTransition::from_rotations(&ks, &st, new_keys.clone()).is_err());
        assert!(KeySetTransition::from_rotations(&ks, &st[..2], new_keys[..2].to_vec()).is_err());
    }

    #[test]
    fn single_algorithm_and_mixed_key_sets() {
        let ml = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa44);
        let slh = SignatureSuite::SlhDsaOnly(SlhDsaParams::Sha2_128f);
        for suite in [ml, slh] {
            let sks: Vec<HybridSecretKey> = (0..3)
                .map(|i| HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [160 + i; 32]), suite))
                .collect();
            // Empty (absent) halves never count as reused keys.
            let ks = keyset(2, 2, &sks);
            assert_eq!(ks.suite(), Some(suite));
            let bytes = ks.to_bytes();
            assert_eq!(bytes.len(), KEYSET_HEADER_LEN + 3 * suite.encoded_public_key_len());
            assert_eq!(KeySet::from_bytes(&bytes).unwrap(), ks);
            assert!(KeySet::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            let a = auths(&ks, &sks, &[0, 2], MSG);
            assert_eq!(verify_threshold(&ks, MSG, CTX, &a).unwrap().signers, vec![0, 2]);
            assert!(verify_threshold(&ks, MSG, CTX, &a[..1]).is_err());
            // The same seed under the same suite is still a duplicate.
            let mut dup: Vec<_> = ks.members().to_vec();
            dup.push(dup[0].clone());
            assert!(matches!(KeySet::new(0, 2, dup), Err(Error::Policy(_))));
        }
        // Mixed key sets are accepted (as SHAKE-256f + 256s sets were before suites), report no single
        // suite and the weakest category, decode from their self-delimiting encoding, and verify each
        // authorization under its own member's suite.
        let a = HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [170; 32]), ml);
        let b = HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [171; 32]), slh);
        let c = key(172);
        let mixed_keys = [c, a, b];
        let mixed = keyset(0, 2, &mixed_keys);
        assert_eq!(mixed.suite(), None);
        assert_eq!(mixed.min_nist_category(), 1);
        assert_eq!(KeySet::from_bytes(&mixed.to_bytes()).unwrap(), mixed);
        let a2 = auths(&mixed, &mixed_keys, &[1, 2], MSG);
        assert_eq!(verify_threshold(&mixed, MSG, CTX, &a2).unwrap().signers, vec![1, 2]);
        // One seed under two suites that share the ML-DSA-87 half is a duplicate member.
        let ml87 = HybridSecretKey::from_seed(
            &MasterSeed::from_bytes(&mut [172; 32]),
            SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa87),
        );
        assert!(matches!(
            KeySet::new(0, 1, vec![mixed_keys[0].public_key().clone(), ml87.public_key().clone()]),
            Err(Error::Policy(m)) if m.contains("reuses")
        ));
        // An authorization of another suite never counts for a member, even with a shared key half.
        let ks = KeySet::new(0, 1, vec![mixed_keys[0].public_key().clone()]).unwrap();
        let foreign = Authorization {
            signer_index: 0,
            sig: hybrid::sign(&ml87, &ks.authorization_message(0, MSG), CTX).unwrap(),
        };
        assert!(!ks.verify_authorization(MSG, CTX, &foreign));
        assert!(verify_threshold(&ks, MSG, CTX, &[foreign]).is_err());
    }
}
