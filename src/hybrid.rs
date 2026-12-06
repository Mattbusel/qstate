//! Hybrid signatures: every message is signed with ML-DSA-87 (FIPS 204, lattice) **and**
//! SLH-DSA-SHAKE-256f/s (FIPS 205, hash-based); a signature is valid only if **both** verify.
//!
//! # What the combination claims
//!
//! The two halves are **not independent**. Both secret keys are derived from one 32-byte
//! [`crate::keys::MasterSeed`] through SHAKE256, and SLH-DSA's `PK.seed`, itself a SHAKE256 output of
//! that master seed, is published in every [`HybridPublicKey`]. The claim is therefore:
//!
//! * the pair is unforgeable if SLH-DSA-SHAKE-256 is secure (which rests on SHAKE256), **or**
//! * if ML-DSA-87 is secure (Module-LWE/SIS; FIPS 204's own analysis also models SHAKE as a random
//!   oracle) **and** SHAKE256 behaves as a one-way PRF for the shared-seed derivation in
//!   [`crate::keys`], so that no published SLH-DSA value reveals the master seed.
//!
//! SHAKE256 is a common dependency of both branches: a break that inverted the published `PK.seed`
//! would expose the master seed and with it both secret keys. The construction hedges against a
//! failure of the lattice assumptions, not against a failure of SHAKE256. Independent halves would
//! need two independently sampled seeds, which the ratchet and custody layers would then both have
//! to carry (a trade-off recorded in DESIGN.md, not taken). Nothing here proves quantum resistance
//! of the combination beyond what each standard claims.
//!
//! # Erasure caveat for ML-DSA signing (DESIGN.md gaps G3, G4)
//!
//! `ml-dsa` 0.1.2 does not zeroize the per-signature intermediates of signing: the hedging value
//! `rnd` (`raw_sign_randomized`), the private seed `rho''` and the mask vector `y`
//! (`try_raw_sign_mu`) are stack locals that are left in memory (checked in the 0.1.2 source; only
//! the sampling buffers and the key types zeroize). Every signature publishes `z = y + c·s1` and
//! enough to recompute the challenge `c`, so a leftover `y` together with the public `z` gives `c·s1`
//! and, since `c` is almost always invertible mod `q`, the secret vector `s1`; fault-attack work on
//! Dilithium reports that the key part recovered this way suffices to sign arbitrary messages with a
//! modified signing algorithm (Bruinderink and Pessl, TCHES 2018; Ravi et al., AsiaCCS 2019; see
//! `docs/PAPER.md` for the references). Consequences here:
//! zeroizing a key or ratcheting past it does not protect that key's ML-DSA half against a later
//! memory read that finds such residue, so a snapshot taken during or after a signing operation,
//! before the stack is overwritten, must be counted as a compromise of that key epoch's ML-DSA key.
//! It does not reveal the master seed or any later key (`s1` is a SHAKE256 output of the seed), and a
//! hybrid forgery also needs the SLH-DSA half; whether `slh-dsa` 0.2.0 leaves comparable residue has
//! not been examined. Not mitigated in code: scrubbing the stack from safe Rust cannot be verified
//! here, and the fix belongs upstream (zeroize `y`, `rho''` and `rnd` in `ml-dsa`).
//!
//! # Details
//! * FIPS **context strings** (`ctx`, at most 255 bytes) are passed to both algorithms unchanged.
//! * Both halves use **hedged** signing: ML-DSA's 32-byte `rnd` and SLH-DSA's `opt_rand` come from
//!   the RNG (OS CSPRNG by default) and are mixed with the secret key by each algorithm.
//! * Non-separability: both algorithms sign the same bound message
//!   `qstate/v1/hybrid-sig ‖ 0x00 ‖ version ‖ param id ‖ len(msg) ‖ msg`, not the raw message, so a
//!   half stripped from a hybrid signature does not verify as a plain single-algorithm signature
//!   on `msg`.
//! * Verification always evaluates both halves (no short-circuit) and combines the results
//!   with `subtle::Choice`.

use core::fmt;

use ml_dsa::MlDsa87;
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use subtle::Choice;
use zeroize::Zeroizing;

use crate::hash::{TAG_PREFIX, to_hex};
use crate::keys::{
    HybridPublicKey, HybridSecretKey, ML_DSA_87_SIG_LEN, SlhParams, SlhSigningKey, SlhVerifyingKey,
};
use crate::{Error, Result};

/// Version byte of the [`HybridSignature`] encoding.
pub const SIGNATURE_VERSION: u8 = 1;
/// Maximum FIPS 204/205 context string length.
pub const MAX_CONTEXT_LEN: usize = 255;

/// A hybrid signature: one ML-DSA-87 signature and one SLH-DSA signature over the same bound
/// message.
///
/// Fields are public (they are public data); [`verify`] checks every length itself.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    /// SLH-DSA parameter set of the `slh_dsa` half.
    pub params: SlhParams,
    /// Encoded ML-DSA-87 signature (4627 bytes).
    pub ml_dsa: Vec<u8>,
    /// Encoded SLH-DSA signature (49 856 bytes for 256f, 29 792 for 256s).
    pub slh_dsa: Vec<u8>,
}

impl HybridSignature {
    /// Length of the encoding for a parameter set: version ‖ param id ‖ ML-DSA sig ‖ SLH-DSA sig.
    pub const fn encoded_len(params: SlhParams) -> usize {
        2 + ML_DSA_87_SIG_LEN + params.signature_len()
    }

    /// Canonical encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.ml_dsa.len() + self.slh_dsa.len());
        out.push(SIGNATURE_VERSION);
        out.push(self.params.id());
        out.extend_from_slice(&self.ml_dsa);
        out.extend_from_slice(&self.slh_dsa);
        out
    }

    /// Strict decoding: exact total length for the declared parameter set, known version.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 2 {
            return Err(Error::Encoding("hybrid signature shorter than header"));
        }
        if bytes[0] != SIGNATURE_VERSION {
            return Err(Error::Encoding("unsupported hybrid signature version"));
        }
        let params = SlhParams::from_id(bytes[1])?;
        let expected = Self::encoded_len(params);
        if bytes.len() != expected {
            return Err(Error::LengthMismatch { expected, found: bytes.len() });
        }
        Ok(HybridSignature {
            params,
            ml_dsa: bytes[2..2 + ML_DSA_87_SIG_LEN].to_vec(),
            slh_dsa: bytes[2 + ML_DSA_87_SIG_LEN..].to_vec(),
        })
    }
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = |v: &[u8]| to_hex(&v[..v.len().min(8)]);
        f.debug_struct("HybridSignature")
            .field("params", &self.params)
            .field("ml_dsa", &format_args!("{} bytes, {}..", self.ml_dsa.len(), head(&self.ml_dsa)))
            .field("slh_dsa", &format_args!("{} bytes, {}..", self.slh_dsa.len(), head(&self.slh_dsa)))
            .finish()
    }
}

/// Per-half verification outcome, for diagnostics and research tooling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// ML-DSA-87 half verified.
    pub ml_dsa: bool,
    /// SLH-DSA half verified.
    pub slh_dsa: bool,
}

impl VerifyReport {
    /// The hybrid verdict: both halves verified.
    pub fn valid(&self) -> bool {
        (Choice::from(self.ml_dsa as u8) & Choice::from(self.slh_dsa as u8)).into()
    }
}

/// The message actually given to both algorithms (see module docs).
fn bound_message(params: SlhParams, msg: &[u8]) -> Vec<u8> {
    const PURPOSE: &[u8] = b"hybrid-sig";
    let mut m = Vec::with_capacity(TAG_PREFIX.len() + PURPOSE.len() + 1 + 2 + 8 + msg.len());
    m.extend_from_slice(TAG_PREFIX);
    m.extend_from_slice(PURPOSE);
    m.push(0);
    m.push(SIGNATURE_VERSION);
    m.push(params.id());
    m.extend_from_slice(&(msg.len() as u64).to_le_bytes());
    m.extend_from_slice(msg);
    m
}

/// Sign `msg` under context `ctx` with hedged randomness from the OS CSPRNG.
pub fn sign(sk: &HybridSecretKey, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
    sign_with_rng(sk, msg, ctx, &mut SysRng)
}

/// Sign with a caller-supplied CSPRNG (e.g. a seeded generator for reproducible benchmarks).
/// The randomness only hedges: both algorithms also mix in secret key material.
pub fn sign_with_rng<R: TryCryptoRng + ?Sized>(
    sk: &HybridSecretKey,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<HybridSignature> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong(ctx.len()));
    }
    let inner = sk.inner()?;
    let params = sk.params();
    let m = bound_message(params, msg);

    // ML-DSA-87, FIPS 204 Algorithm 2 (hedged): `sign_randomized` draws `rnd` from `rng`.
    // `expanded_key()` is the only route in ml-dsa 0.1.2 from a seed-based SigningKey to
    // context-string signing with caller randomness.
    let ml_sig = inner
        .ml
        .expanded_key()
        .sign_randomized(&m, ctx, rng)
        .map_err(|_| Error::Signing("ML-DSA-87 (rng failure or rejection-sampling bound)"))?
        .encode();

    // SLH-DSA, FIPS 205 Algorithm 22 (hedged): `opt_rand` is n = 32 fresh bytes.
    let mut opt_rand = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(opt_rand.as_mut_slice()).map_err(|_| Error::Rng)?;
    let slh_sig = match &inner.slh {
        SlhSigningKey::F(k) => k.try_sign_with_context(&m, ctx, Some(opt_rand.as_slice())).map(|s| s.to_vec()),
        SlhSigningKey::S(k) => k.try_sign_with_context(&m, ctx, Some(opt_rand.as_slice())).map(|s| s.to_vec()),
    }
    .map_err(|_| Error::Signing("SLH-DSA"))?;

    Ok(HybridSignature { params, ml_dsa: ml_sig.as_slice().to_vec(), slh_dsa: slh_sig })
}

/// Evaluate both halves independently and report each result.
///
/// A half whose structure is invalid (wrong length, undecodable, parameter set different from the
/// key's) counts as failed; the other half is still evaluated. A context string over 255 bytes
/// fails both (neither standard defines verification for it).
pub fn verify_report(pk: &HybridPublicKey, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> VerifyReport {
    if ctx.len() > MAX_CONTEXT_LEN {
        return VerifyReport { ml_dsa: false, slh_dsa: false };
    }
    // The bound message always uses the key's own parameter set. A signature labelled with a
    // different set fails the SLH half (parameter mismatch); the ML-DSA half is judged on its own.
    let m = bound_message(pk.params(), msg);

    let ml_ok = sig.ml_dsa.len() == ML_DSA_87_SIG_LEN
        && match ml_dsa::Signature::<MlDsa87>::try_from(sig.ml_dsa.as_slice()) {
            Ok(s) => pk.ml().verify_with_context(&m, ctx, &s),
            Err(_) => false,
        };

    let slh_ok = sig.params == pk.params()
        && sig.slh_dsa.len() == pk.params().signature_len()
        && match pk.slh() {
            SlhVerifyingKey::F(vk) => slh_dsa::Signature::<slh_dsa::Shake256f>::try_from(sig.slh_dsa.as_slice())
                .is_ok_and(|s| vk.try_verify_with_context(&m, ctx, &s).is_ok()),
            SlhVerifyingKey::S(vk) => slh_dsa::Signature::<slh_dsa::Shake256s>::try_from(sig.slh_dsa.as_slice())
                .is_ok_and(|s| vk.try_verify_with_context(&m, ctx, &s).is_ok()),
        };

    VerifyReport { ml_dsa: ml_ok, slh_dsa: slh_ok }
}

/// Hybrid verification: true iff both ML-DSA-87 and SLH-DSA verify. Both are always evaluated.
pub fn verify(pk: &HybridPublicKey, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> bool {
    verify_report(pk, msg, ctx, sig).valid()
}

impl HybridSecretKey {
    /// Shorthand for [`sign`].
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<HybridSignature> {
        sign(self, msg, ctx)
    }
}

impl HybridPublicKey {
    /// Shorthand for [`verify`].
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &HybridSignature) -> bool {
        verify(self, msg, ctx, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{MasterSeed, SLH_SHAKE_256F_SIG_LEN, SLH_SHAKE_256S_SIG_LEN};
    use zeroize::Zeroize;

    const CTX: &[u8] = b"qstate-test";
    const MSG: &[u8] = b"transfer 10 units from A to B";

    fn key(b: u8, params: SlhParams) -> HybridSecretKey {
        HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), params)
    }

    #[test]
    fn sign_verify_roundtrip_256f() {
        let sk = key(1, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        assert_eq!(sig.ml_dsa.len(), ML_DSA_87_SIG_LEN);
        assert_eq!(sig.slh_dsa.len(), SLH_SHAKE_256F_SIG_LEN);
        let r = verify_report(sk.public_key(), MSG, CTX, &sig);
        assert_eq!(r, VerifyReport { ml_dsa: true, slh_dsa: true });
        assert!(sk.public_key().verify(MSG, CTX, &sig));
        // Empty context and empty message are fine.
        let sig2 = sk.sign(b"", b"").unwrap();
        assert!(verify(sk.public_key(), b"", b"", &sig2));
    }

    #[test]
    fn sign_verify_roundtrip_256s() {
        let sk = key(2, SlhParams::Shake256s);
        let sig = sign(&sk, MSG, CTX).unwrap();
        assert_eq!(sig.slh_dsa.len(), SLH_SHAKE_256S_SIG_LEN);
        assert!(verify(sk.public_key(), MSG, CTX, &sig));
        let enc = sig.to_bytes();
        assert_eq!(enc.len(), HybridSignature::encoded_len(SlhParams::Shake256s));
        assert_eq!(HybridSignature::from_bytes(&enc).unwrap(), sig);
    }

    #[test]
    fn tampering_each_half_is_detected_independently() {
        let sk = key(3, SlhParams::Shake256f);
        let pk = sk.public_key();
        let sig = sign(&sk, MSG, CTX).unwrap();

        for pos in [0usize, 100, ML_DSA_87_SIG_LEN - 1] {
            let mut bad = sig.clone();
            bad.ml_dsa[pos] ^= 0x01;
            let r = verify_report(pk, MSG, CTX, &bad);
            assert!(!r.ml_dsa, "ML-DSA byte {pos}");
            assert!(r.slh_dsa, "SLH half still evaluated and valid");
            assert!(!r.valid());
        }
        for pos in [0usize, 1000, SLH_SHAKE_256F_SIG_LEN - 1] {
            let mut bad = sig.clone();
            bad.slh_dsa[pos] ^= 0x80;
            let r = verify_report(pk, MSG, CTX, &bad);
            assert!(r.ml_dsa, "ML half still evaluated and valid");
            assert!(!r.slh_dsa, "SLH-DSA byte {pos}");
            assert!(!verify(pk, MSG, CTX, &bad));
        }
        // Truncated halves fail structurally, without panicking.
        let mut short = sig.clone();
        short.ml_dsa.pop();
        assert!(!verify_report(pk, MSG, CTX, &short).ml_dsa);
        let mut short = sig.clone();
        short.slh_dsa.truncate(10);
        assert!(!verify_report(pk, MSG, CTX, &short).slh_dsa);
        // Swapping in halves from another signature of the same key/message is fine for each half
        // individually (each is a valid signature), so mixing two valid signatures verifies.
        let other = sign(&sk, MSG, CTX).unwrap();
        let mixed = HybridSignature { params: sig.params, ml_dsa: sig.ml_dsa.clone(), slh_dsa: other.slh_dsa };
        assert!(verify(pk, MSG, CTX, &mixed));
    }

    #[test]
    fn wrong_message_ctx_key_and_params_fail() {
        let sk = key(4, SlhParams::Shake256f);
        let pk = sk.public_key();
        let sig = sign(&sk, MSG, CTX).unwrap();
        assert_eq!(
            verify_report(pk, b"transfer 99 units", CTX, &sig),
            VerifyReport { ml_dsa: false, slh_dsa: false }
        );
        assert_eq!(verify_report(pk, MSG, b"other-ctx", &sig), VerifyReport { ml_dsa: false, slh_dsa: false });
        assert_eq!(verify_report(pk, MSG, b"", &sig), VerifyReport { ml_dsa: false, slh_dsa: false });

        let other = key(5, SlhParams::Shake256f);
        assert_eq!(
            verify_report(other.public_key(), MSG, CTX, &sig),
            VerifyReport { ml_dsa: false, slh_dsa: false }
        );

        // Same seed, other SLH parameter set: different key, different bound message.
        let other_params = key(4, SlhParams::Shake256s);
        assert!(!verify(other_params.public_key(), MSG, CTX, &sig));
        let mut relabeled = sig.clone();
        relabeled.params = SlhParams::Shake256s;
        assert!(!verify(pk, MSG, CTX, &relabeled));
    }

    #[test]
    fn stripped_half_is_not_a_plain_signature_on_msg() {
        use ml_dsa::signature::Keypair;
        // Re-derive the bare ML-DSA verifying key and check the ML half against the raw message.
        let sk = key(6, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        let inner = sk.inner().unwrap();
        let vk = inner.ml.verifying_key();
        let s = ml_dsa::Signature::<MlDsa87>::try_from(sig.ml_dsa.as_slice()).unwrap();
        assert!(!vk.verify_with_context(MSG, CTX, &s));
        assert!(vk.verify_with_context(&bound_message(SlhParams::Shake256f, MSG), CTX, &s));
    }

    #[test]
    fn context_length_limit() {
        let sk = key(7, SlhParams::Shake256f);
        let long = [0u8; 256];
        assert_eq!(sign(&sk, MSG, &long).unwrap_err(), Error::ContextTooLong(256));
        let max = [1u8; 255];
        let sig = sign(&sk, MSG, &max).unwrap();
        assert!(verify(sk.public_key(), MSG, &max, &sig));
        assert!(!verify(sk.public_key(), MSG, &long, &sig));
    }

    #[test]
    fn hedged_signatures_differ() {
        let sk = key(8, SlhParams::Shake256f);
        let a = sign(&sk, MSG, CTX).unwrap();
        let b = sign(&sk, MSG, CTX).unwrap();
        assert_ne!(a.ml_dsa, b.ml_dsa);
        assert_ne!(a.slh_dsa, b.slh_dsa);
        assert!(verify(sk.public_key(), MSG, CTX, &a) && verify(sk.public_key(), MSG, CTX, &b));
    }

    #[test]
    fn signature_encoding_is_strict() {
        let sk = key(9, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        let enc = sig.to_bytes();
        assert_eq!(enc.len(), HybridSignature::encoded_len(SlhParams::Shake256f));
        let dec = HybridSignature::from_bytes(&enc).unwrap();
        assert_eq!(dec, sig);
        assert!(verify(sk.public_key(), MSG, CTX, &dec));

        assert!(HybridSignature::from_bytes(&[]).is_err());
        assert!(HybridSignature::from_bytes(&enc[..1]).is_err());
        assert!(HybridSignature::from_bytes(&enc[..enc.len() - 1]).is_err());
        let mut long = enc.clone();
        long.push(0);
        assert!(HybridSignature::from_bytes(&long).is_err());
        let mut bad_version = enc.clone();
        bad_version[0] = 2;
        assert!(HybridSignature::from_bytes(&bad_version).is_err());
        let mut bad_params = enc.clone();
        bad_params[1] = 7;
        assert!(HybridSignature::from_bytes(&bad_params).is_err());
        // A 256f-length body labelled 256s is the wrong length for 256s.
        let mut wrong_label = enc.clone();
        wrong_label[1] = SlhParams::Shake256s.id();
        assert!(matches!(HybridSignature::from_bytes(&wrong_label), Err(Error::LengthMismatch { .. })));
    }

    #[test]
    fn erased_key_cannot_sign() {
        let mut sk = key(10, SlhParams::Shake256f);
        sk.zeroize();
        assert_eq!(sign(&sk, MSG, CTX).unwrap_err(), Error::KeyErased);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let sk = key(11, SlhParams::Shake256f);
        let sig = sign(&sk, MSG, CTX).unwrap();
        let d = format!("{sig:?}");
        assert!(d.contains("4627 bytes"));
        assert!(d.len() < 300);
    }
}
