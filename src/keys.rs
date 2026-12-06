//! Hybrid ML-DSA-87 + SLH-DSA key material derived from one 32-byte [`MasterSeed`].
//!
//! Derivation (all SHAKE256, domain-separated per DESIGN.md rule 5; `alg` is the algorithm name
//! as a length-prefixed field so different parameter sets never share key material):
//!
//! | output | tag | FIPS input |
//! |---|---|---|
//! | `xi` (32 B) | `qstate/v1/mldsa-xi` | `ML-DSA.KeyGen_internal(xi)` (FIPS 204 Alg. 6) |
//! | `SK.seed` (32 B) | `qstate/v1/slh-sk-seed` | `slh_keygen_internal` (FIPS 205 Alg. 18) |
//! | `SK.prf` (32 B) | `qstate/v1/slh-sk-prf` | same |
//! | `PK.seed` (32 B) | `qstate/v1/slh-pk-seed` | same |
//!
//! The signature algorithms themselves are the RustCrypto `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0
//! implementations; this module only derives seeds and wraps the key types.

use core::fmt;
use std::sync::OnceLock;

use ml_dsa::{MlDsa87, signature::Keypair};
use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use slh_dsa::{Shake256f, Shake256s};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::{sha3_256_ds, shake256_ds_secret32, to_hex};
use crate::{Error, Result};

/// Master seed length in bytes.
pub const SEED_LEN: usize = 32;
/// Encoded ML-DSA-87 verifying key length (FIPS 204 Table 2).
pub const ML_DSA_87_VK_LEN: usize = 2592;
/// Encoded ML-DSA-87 signature length (FIPS 204 Table 2).
pub const ML_DSA_87_SIG_LEN: usize = 4627;
/// Encoded SLH-DSA-SHAKE-256{s,f} verifying key length (2n, n = 32).
pub const SLH_256_VK_LEN: usize = 64;
/// SLH-DSA-SHAKE-256f signature length (FIPS 205 Table 2).
pub const SLH_SHAKE_256F_SIG_LEN: usize = 49856;
/// SLH-DSA-SHAKE-256s signature length (FIPS 205 Table 2).
pub const SLH_SHAKE_256S_SIG_LEN: usize = 29792;
/// Version byte of the [`HybridPublicKey`] encoding.
pub const PUBLIC_KEY_VERSION: u8 = 1;
/// Total length of an encoded [`HybridPublicKey`]: version ‖ param id ‖ ML-DSA vk ‖ SLH-DSA vk.
pub const PUBLIC_KEY_LEN: usize = 2 + ML_DSA_87_VK_LEN + SLH_256_VK_LEN;

const ML_DSA_NAME: &[u8] = b"ML-DSA-87";

/// SLH-DSA parameter set paired with ML-DSA-87. Both are NIST category 5.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SlhParams {
    /// SLH-DSA-SHAKE-256f: faster signing, 49 856-byte signatures (default).
    #[default]
    Shake256f,
    /// SLH-DSA-SHAKE-256s: smaller 29 792-byte signatures, much slower signing.
    Shake256s,
}

impl SlhParams {
    /// Wire identifier.
    pub const fn id(self) -> u8 {
        match self {
            SlhParams::Shake256f => 1,
            SlhParams::Shake256s => 2,
        }
    }

    /// Parse a wire identifier.
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(SlhParams::Shake256f),
            2 => Ok(SlhParams::Shake256s),
            _ => Err(Error::Encoding("unknown SLH-DSA parameter set id")),
        }
    }

    /// FIPS 205 name.
    pub const fn name(self) -> &'static str {
        match self {
            SlhParams::Shake256f => "SLH-DSA-SHAKE-256f",
            SlhParams::Shake256s => "SLH-DSA-SHAKE-256s",
        }
    }

    /// SLH-DSA signature length in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            SlhParams::Shake256f => SLH_SHAKE_256F_SIG_LEN,
            SlhParams::Shake256s => SLH_SHAKE_256S_SIG_LEN,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// MasterSeed
// ---------------------------------------------------------------------------------------------

/// 32 bytes of root key material from which a node's whole hybrid key is derived.
///
/// Heap-allocated so moving a `MasterSeed` moves a pointer, not the secret bytes (fewer stale
/// stack copies; erasure is still best effort, gap G3). Zeroized on drop, redacted `Debug`,
/// constant-time equality, no `Clone`.
pub struct MasterSeed(Box<[u8; SEED_LEN]>);

impl MasterSeed {
    /// Fresh seed from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        Self::from_rng(&mut SysRng)
    }

    /// Fresh seed from a caller-supplied cryptographically secure RNG.
    pub fn from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut b = Box::new([0u8; SEED_LEN]);
        rng.try_fill_bytes(b.as_mut_slice()).map_err(|_| Error::Rng)?;
        Ok(MasterSeed(b))
    }

    /// Take the bytes from `bytes` and zeroize the caller's buffer.
    pub fn from_bytes(bytes: &mut [u8; SEED_LEN]) -> Self {
        let mut b = Box::new([0u8; SEED_LEN]);
        b.copy_from_slice(bytes);
        bytes.zeroize();
        MasterSeed(b)
    }

    /// Copy a seed out of a slice (e.g. a Shamir reconstruction); the caller zeroizes the source.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SEED_LEN {
            return Err(Error::LengthMismatch { expected: SEED_LEN, found: bytes.len() });
        }
        let mut b = Box::new([0u8; SEED_LEN]);
        b.copy_from_slice(bytes);
        Ok(MasterSeed(b))
    }

    /// Borrow the raw seed (needed to Shamir-share it for Layer B custody). Key material.
    pub fn expose_secret(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Domain-separated 32-byte sub-key: SHAKE256(`qstate/v1/<purpose>` ‖ fields… ‖ seed).
    pub(crate) fn derive(&self, purpose: &str, fields: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let mut all: Vec<&[u8]> = Vec::with_capacity(fields.len() + 1);
        all.extend_from_slice(fields);
        all.push(self.0.as_slice());
        shake256_ds_secret32(purpose, &all)
    }
}

impl Zeroize for MasterSeed {
    fn zeroize(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl Drop for MasterSeed {
    fn drop(&mut self) {
        #[cfg(test)]
        let fp = test_hooks::fingerprint(&self.0);
        self.0.as_mut().zeroize();
        #[cfg(test)]
        test_hooks::record_drop(fp, self.0.iter().all(|b| *b == 0));
    }
}

impl ZeroizeOnDrop for MasterSeed {}

impl ConstantTimeEq for MasterSeed {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed(<redacted>)")
    }
}

/// Test-only observation of `MasterSeed` drops, used to show that evolving a key state really
/// erases the previous seed. It records a hash of the seed taken just before zeroization and
/// whether the buffer was all-zero afterwards; no raw secret bytes are copied and no `unsafe`
/// memory peeking is involved.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    thread_local! {
        static DROPS: RefCell<Vec<([u8; 32], bool)>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn fingerprint(seed: &[u8; 32]) -> [u8; 32] {
        crate::hash::sha3_256_ds("test/seed-drop", &[seed])
    }

    pub(crate) fn record_drop(fp: [u8; 32], zeroed: bool) {
        DROPS.with(|d| d.borrow_mut().push((fp, zeroed)));
    }

    /// Drain the drop events recorded on this thread.
    pub(crate) fn take_drops() -> Vec<([u8; 32], bool)> {
        DROPS.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }
}

// ---------------------------------------------------------------------------------------------
// SLH-DSA enum dispatch
// ---------------------------------------------------------------------------------------------

pub(crate) enum SlhSigningKey {
    F(slh_dsa::SigningKey<Shake256f>),
    S(slh_dsa::SigningKey<Shake256s>),
}

#[derive(Clone)]
pub(crate) enum SlhVerifyingKey {
    F(slh_dsa::VerifyingKey<Shake256f>),
    S(slh_dsa::VerifyingKey<Shake256s>),
}

impl SlhVerifyingKey {
    fn to_vec(&self) -> Vec<u8> {
        match self {
            SlhVerifyingKey::F(vk) => vk.to_bytes().to_vec(),
            SlhVerifyingKey::S(vk) => vk.to_bytes().to_vec(),
        }
    }

    fn decode(params: SlhParams, bytes: &[u8]) -> Result<Self> {
        let e = |_| Error::Encoding("bad SLH-DSA verifying key");
        Ok(match params {
            SlhParams::Shake256f => SlhVerifyingKey::F(slh_dsa::VerifyingKey::try_from(bytes).map_err(e)?),
            SlhParams::Shake256s => SlhVerifyingKey::S(slh_dsa::VerifyingKey::try_from(bytes).map_err(e)?),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// HybridPublicKey
// ---------------------------------------------------------------------------------------------

/// Public half of a hybrid key: ML-DSA-87 verifying key + SLH-DSA verifying key.
///
/// Holds the canonical encoding, the decoded SLH-DSA key and, once needed, the decoded ML-DSA-87
/// key. ML-DSA's decoded form caches the expanded public matrix (about 76.5 KB of heap), so it is
/// built lazily: [`HybridPublicKey::from_bytes`] only copies and checks the 2658 bytes, and the first
/// verification (or [`HybridPublicKey::expand`]) decodes and caches the ML-DSA key. Decoding
/// untrusted input (a transaction carrying a 255-member key set, say) therefore costs memory
/// proportional to its size, not 29 times more before any signature has been checked. Keys derived
/// from a secret key start expanded. Equality and hashing use the encoding.
#[derive(Clone)]
pub struct HybridPublicKey {
    params: SlhParams,
    ml: OnceLock<ml_dsa::VerifyingKey<MlDsa87>>,
    slh: SlhVerifyingKey,
    encoded: Box<[u8]>,
    fingerprint: [u8; 32],
}

impl HybridPublicKey {
    fn from_parts(params: SlhParams, ml: ml_dsa::VerifyingKey<MlDsa87>, slh: SlhVerifyingKey) -> Self {
        let mut encoded = Vec::with_capacity(PUBLIC_KEY_LEN);
        encoded.push(PUBLIC_KEY_VERSION);
        encoded.push(params.id());
        encoded.extend_from_slice(ml.encode().as_slice());
        encoded.extend_from_slice(&slh.to_vec());
        debug_assert_eq!(encoded.len(), PUBLIC_KEY_LEN);
        let fingerprint = sha3_256_ds("hybrid-pk-fingerprint", &[&encoded]);
        HybridPublicKey { params, ml: OnceLock::from(ml), slh, encoded: encoded.into_boxed_slice(), fingerprint }
    }

    /// Strictly decode `version ‖ param id ‖ ML-DSA-87 vk (2592) ‖ SLH-DSA vk (64)`.
    ///
    /// Cheap: the ML-DSA-87 half is decoded on first use (see the type docs). Deferring it changes
    /// no verdict: FIPS 204 `pkDecode` for ML-DSA-87 accepts every 2592-byte string (`rho` is any 32
    /// bytes and `t1` packs 2048 coefficients into exactly 10 bits each) and `pkEncode` inverts it,
    /// so there is nothing to reject (checked by `ml_dsa_pk_decode_is_a_bijection`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::LengthMismatch { expected: PUBLIC_KEY_LEN, found: bytes.len() });
        }
        if bytes[0] != PUBLIC_KEY_VERSION {
            return Err(Error::Encoding("unsupported public key version"));
        }
        let params = SlhParams::from_id(bytes[1])?;
        let slh_bytes = &bytes[2 + ML_DSA_87_VK_LEN..];
        let slh = SlhVerifyingKey::decode(params, slh_bytes)?;
        // Decode/encode round trip of the SLH-DSA half must be exact.
        if slh.to_vec().as_slice() != slh_bytes {
            return Err(Error::Encoding("non-canonical SLH-DSA verifying key encoding"));
        }
        let encoded: Box<[u8]> = bytes.into();
        let fingerprint = sha3_256_ds("hybrid-pk-fingerprint", &[&encoded]);
        Ok(HybridPublicKey { params, ml: OnceLock::new(), slh, encoded, fingerprint })
    }

    /// Decode the ML-DSA-87 half and cache its expanded matrix now (otherwise the first
    /// verification does it). Idempotent; about 76.5 KB of heap per key.
    pub fn expand(&self) {
        let _ = self.ml();
    }

    /// True once the ML-DSA-87 half has been decoded and expanded.
    pub fn is_expanded(&self) -> bool {
        self.ml.get().is_some()
    }

    /// Canonical encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    /// Canonical encoding as an owned vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encoded.to_vec()
    }

    /// SLH-DSA parameter set.
    pub fn params(&self) -> SlhParams {
        self.params
    }

    /// SHA3-256(`qstate/v1/hybrid-pk-fingerprint` ‖ encoding): a stable 32-byte key identifier.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The encoded ML-DSA-87 verifying key.
    pub fn ml_dsa_bytes(&self) -> &[u8] {
        &self.encoded[2..2 + ML_DSA_87_VK_LEN]
    }

    /// The encoded SLH-DSA verifying key.
    pub fn slh_dsa_bytes(&self) -> &[u8] {
        &self.encoded[2 + ML_DSA_87_VK_LEN..]
    }

    pub(crate) fn ml(&self) -> &ml_dsa::VerifyingKey<MlDsa87> {
        self.ml.get_or_init(|| {
            let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(self.ml_dsa_bytes())
                .expect("length fixed at construction");
            ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc)
        })
    }

    pub(crate) fn slh(&self) -> &SlhVerifyingKey {
        &self.slh
    }
}

impl PartialEq for HybridPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for HybridPublicKey {}

impl core::hash::Hash for HybridPublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.encoded.hash(state);
    }
}

impl fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPublicKey")
            .field("params", &self.params)
            .field("fingerprint", &to_hex(&self.fingerprint))
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// HybridSecretKey
// ---------------------------------------------------------------------------------------------

pub(crate) struct SecretInner {
    pub(crate) ml: ml_dsa::SigningKey<MlDsa87>,
    pub(crate) slh: SlhSigningKey,
}

/// Secret half of a hybrid key: ML-DSA-87 signing key + SLH-DSA signing key.
///
/// Both component types zeroize themselves on drop (`ml-dsa`/`slh-dsa` `zeroize` features).
/// [`Zeroize::zeroize`] erases the key immediately; afterwards signing returns
/// [`Error::KeyErased`]. No `Clone`; `Debug` is redacted.
pub struct HybridSecretKey {
    inner: Option<Box<SecretInner>>,
    public: HybridPublicKey,
}

impl HybridSecretKey {
    /// Derive the hybrid key pair from `seed` (see the module table for the derivation).
    pub fn from_seed(seed: &MasterSeed, params: SlhParams) -> Self {
        let alg = params.name().as_bytes();
        let xi_bytes = seed.derive("mldsa-xi", &[ML_DSA_NAME]);
        let sk_seed = seed.derive("slh-sk-seed", &[alg]);
        let sk_prf = seed.derive("slh-sk-prf", &[alg]);
        let pk_seed = seed.derive("slh-pk-seed", &[alg]);

        let mut xi = Zeroizing::new(ml_dsa::Seed::default());
        xi.copy_from_slice(xi_bytes.as_slice());
        let ml = ml_dsa::SigningKey::<MlDsa87>::from_seed(&xi);
        let ml_vk = ml.verifying_key();

        let (slh, slh_vk) = match params {
            SlhParams::Shake256f => {
                let k = slh_dsa::SigningKey::<Shake256f>::slh_keygen_internal(&sk_seed[..], &sk_prf[..], &pk_seed[..]);
                let vk = SlhVerifyingKey::F(k.as_ref().clone());
                (SlhSigningKey::F(k), vk)
            }
            SlhParams::Shake256s => {
                let k = slh_dsa::SigningKey::<Shake256s>::slh_keygen_internal(&sk_seed[..], &sk_prf[..], &pk_seed[..]);
                let vk = SlhVerifyingKey::S(k.as_ref().clone());
                (SlhSigningKey::S(k), vk)
            }
        };
        let public = HybridPublicKey::from_parts(params, ml_vk, slh_vk);
        HybridSecretKey { inner: Some(Box::new(SecretInner { ml, slh })), public }
    }

    /// Fresh key pair from a fresh OS-random seed (the seed is dropped and zeroized afterwards).
    pub fn generate(params: SlhParams) -> Result<Self> {
        Ok(Self::from_seed(&MasterSeed::generate()?, params))
    }

    /// The matching public key.
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    /// SLH-DSA parameter set.
    pub fn params(&self) -> SlhParams {
        self.public.params
    }

    /// True once [`Zeroize::zeroize`] has erased the key.
    pub fn is_erased(&self) -> bool {
        self.inner.is_none()
    }

    pub(crate) fn inner(&self) -> Result<&SecretInner> {
        self.inner.as_deref().ok_or(Error::KeyErased)
    }
}

impl Zeroize for HybridSecretKey {
    fn zeroize(&mut self) {
        // Dropping the components runs their zeroizing Drop impls.
        self.inner = None;
    }
}

impl ZeroizeOnDrop for HybridSecretKey {}

impl ConstantTimeEq for HybridSecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (&self.inner, &other.inner) {
            (Some(a), Some(b)) => {
                let ml = a.ml.as_seed().as_slice().ct_eq(b.ml.as_seed().as_slice());
                let slh = match (&a.slh, &b.slh) {
                    (SlhSigningKey::F(x), SlhSigningKey::F(y)) => {
                        let (x, y) = (Zeroizing::new(x.to_bytes()), Zeroizing::new(y.to_bytes()));
                        x.as_slice().ct_eq(y.as_slice())
                    }
                    (SlhSigningKey::S(x), SlhSigningKey::S(y)) => {
                        let (x, y) = (Zeroizing::new(x.to_bytes()), Zeroizing::new(y.to_bytes()));
                        x.as_slice().ct_eq(y.as_slice())
                    }
                    _ => Choice::from(0),
                };
                ml & slh
            }
            // Erasure status is public.
            (None, None) => Choice::from(1),
            _ => Choice::from(0),
        }
    }
}

impl fmt::Debug for HybridSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSecretKey")
            .field("params", &self.public.params)
            .field("public_fingerprint", &to_hex(&self.public.fingerprint))
            .field("erased", &self.inner.is_none())
            .field("secret", &format_args!("<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(b: u8) -> MasterSeed {
        MasterSeed::from_bytes(&mut [b; 32])
    }

    #[test]
    fn derivation_is_deterministic_and_seed_bound() {
        let a = HybridSecretKey::from_seed(&seed(1), SlhParams::Shake256f);
        let b = HybridSecretKey::from_seed(&seed(1), SlhParams::Shake256f);
        let c = HybridSecretKey::from_seed(&seed(2), SlhParams::Shake256f);
        assert_eq!(a.public_key(), b.public_key());
        assert!(bool::from(a.ct_eq(&b)));
        assert_ne!(a.public_key(), c.public_key());
        assert!(!bool::from(a.ct_eq(&c)));
        assert_ne!(a.public_key().fingerprint(), c.public_key().fingerprint());
    }

    #[test]
    fn parameter_sets_get_independent_slh_keys() {
        let f = HybridSecretKey::from_seed(&seed(3), SlhParams::Shake256f);
        let s = HybridSecretKey::from_seed(&seed(3), SlhParams::Shake256s);
        // ML-DSA part is shared (same seed, same algorithm); SLH part differs.
        assert_eq!(f.public_key().ml_dsa_bytes(), s.public_key().ml_dsa_bytes());
        assert_ne!(f.public_key().slh_dsa_bytes(), s.public_key().slh_dsa_bytes());
        assert_ne!(f.public_key().fingerprint(), s.public_key().fingerprint());
    }

    #[test]
    fn public_key_roundtrip_and_strict_decoding() {
        for params in [SlhParams::Shake256f, SlhParams::Shake256s] {
            let sk = HybridSecretKey::from_seed(&seed(4), params);
            let pk = sk.public_key();
            let bytes = pk.to_bytes();
            assert_eq!(bytes.len(), PUBLIC_KEY_LEN);
            let back = HybridPublicKey::from_bytes(&bytes).unwrap();
            assert_eq!(&back, pk);
            assert_eq!(back.fingerprint(), pk.fingerprint());

            assert!(HybridPublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            let mut long = bytes.clone();
            long.push(0);
            assert!(HybridPublicKey::from_bytes(&long).is_err());
            assert!(HybridPublicKey::from_bytes(&[]).is_err());
            let mut bad_version = bytes.clone();
            bad_version[0] = 9;
            assert!(HybridPublicKey::from_bytes(&bad_version).is_err());
            let mut bad_params = bytes.clone();
            bad_params[1] = 0;
            assert!(HybridPublicKey::from_bytes(&bad_params).is_err());
        }
    }

    /// Lazy ML-DSA decoding is only sound if `pkDecode` rejects nothing: every 2592-byte string
    /// decodes, and `pkEncode` gives the same bytes back.
    #[test]
    fn ml_dsa_pk_decode_is_a_bijection() {
        use rand::rngs::ChaCha20Rng;
        use rand_core::{Rng, SeedableRng};
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let mut patterns: Vec<[u8; ML_DSA_87_VK_LEN]> = vec![[0x00; ML_DSA_87_VK_LEN], [0xFF; ML_DSA_87_VK_LEN]];
        for _ in 0..30 {
            let mut b = [0u8; ML_DSA_87_VK_LEN];
            rng.fill_bytes(&mut b);
            patterns.push(b);
        }
        for raw in &patterns {
            let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(raw.as_slice()).unwrap();
            let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
            assert_eq!(vk.encode().as_slice(), raw.as_slice());
        }
    }

    #[test]
    fn decoded_public_key_expands_lazily() {
        let sk = HybridSecretKey::from_seed(&seed(5), SlhParams::Shake256f);
        assert!(sk.public_key().is_expanded(), "keys derived from a secret key start expanded");
        let pk = HybridPublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        assert!(!pk.is_expanded());
        assert_eq!(&pk, sk.public_key());
        // A key made of arbitrary ML-DSA bytes decodes (pkDecode rejects nothing) and still
        // re-encodes to its input once expanded.
        let mut bytes = sk.public_key().to_bytes();
        bytes[2..2 + ML_DSA_87_VK_LEN].fill(0xA5);
        let junk = HybridPublicKey::from_bytes(&bytes).unwrap();
        junk.expand();
        assert!(junk.is_expanded());
        assert_eq!(junk.ml().encode().as_slice(), &bytes[2..2 + ML_DSA_87_VK_LEN]);
        // Cloning an unexpanded key and expanding the clone leaves the original unexpanded.
        let c = pk.clone();
        c.expand();
        assert!(c.is_expanded() && !pk.is_expanded());
    }

    #[test]
    fn seed_handling() {
        let mut raw = [7u8; 32];
        let s = MasterSeed::from_bytes(&mut raw);
        assert_eq!(raw, [0u8; 32], "caller buffer zeroized");
        assert_eq!(s.expose_secret(), &[7u8; 32]);
        assert!(MasterSeed::from_slice(&[1u8; 31]).is_err());
        let t = MasterSeed::from_slice(&[7u8; 32]).unwrap();
        assert!(bool::from(s.ct_eq(&t)));
        let g1 = MasterSeed::generate().unwrap();
        let g2 = MasterSeed::generate().unwrap();
        assert!(!bool::from(g1.ct_eq(&g2)));
        assert_eq!(format!("{g1:?}"), "MasterSeed(<redacted>)");
    }

    #[test]
    fn seed_drop_zeroizes() {
        let s = seed(42);
        let fp = test_hooks::fingerprint(s.expose_secret());
        let _ = test_hooks::take_drops();
        drop(s);
        let drops = test_hooks::take_drops();
        assert!(drops.contains(&(fp, true)));
    }

    #[test]
    fn explicit_erasure_and_redacted_debug() {
        let mut sk = HybridSecretKey::from_seed(&seed(5), SlhParams::Shake256f);
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("redacted"));
        assert!(!sk.is_erased());
        sk.zeroize();
        assert!(sk.is_erased());
        assert!(matches!(sk.inner(), Err(Error::KeyErased)));
    }

    #[test]
    fn param_ids() {
        for p in [SlhParams::Shake256f, SlhParams::Shake256s] {
            assert_eq!(SlhParams::from_id(p.id()).unwrap(), p);
        }
        assert!(SlhParams::from_id(0).is_err());
        assert_eq!(SlhParams::default(), SlhParams::Shake256f);
    }
}
