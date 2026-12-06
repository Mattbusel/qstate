//! Byte-wise Shamir secret sharing over GF(2^8) (the construction used by SLIP-39), with
//! epoch-tagged shares for proactive refresh.
//!
//! Each byte of the secret is the constant term of an independent random polynomial of degree
//! `t - 1`; share `i` holds the evaluations at `x = i` (1..=255). Any `t` shares from the **same
//! epoch** interpolate the secret at `x = 0`; `t - 1` shares are information-theoretically
//! independent of it. That holds for the shares alone: once anything computed from another share is
//! published (e.g. `proactive`'s salted `ShareCommitment`), privacy becomes computational. An
//! unsalted hash of a share would even give an offline test of secret guesses from `t - 1` shares.
//!
//! [`reconstruct`] refuses mixed epochs, mixed thresholds, duplicate or zero indices, unequal
//! lengths and fewer than `t` shares. When more than `t` shares are supplied the extra ones are
//! checked (in constant time) against the interpolated polynomial, so a corrupted share is detected
//! rather than silently producing a wrong secret.

use core::borrow::Borrow;
use core::fmt;

use rand_core::TryCryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, Result, gf256};

/// Threshold parameters: any `t` of `n` shares reconstruct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    /// Threshold: shares needed to reconstruct (1..=n).
    pub t: u8,
    /// Total number of shares (t..=255).
    pub n: u8,
}

impl Params {
    /// Validated constructor (`1 <= t <= n`; `n <= 255` is implied by `u8`).
    pub fn new(t: u8, n: u8) -> Result<Self> {
        let p = Params { t, n };
        p.validate()?;
        Ok(p)
    }

    /// Check `1 <= t <= n`.
    pub fn validate(&self) -> Result<()> {
        if self.t == 0 || self.n == 0 || self.t > self.n {
            return Err(Error::InvalidParams { t: self.t as usize, n: self.n as usize });
        }
        Ok(())
    }
}

/// Length of the fixed header in [`Share::to_bytes`]: index, threshold, epoch, payload length.
pub const SHARE_HEADER_LEN: usize = 1 + 1 + 8 + 4;

/// One Shamir share: the evaluations of every byte-polynomial at `x = index`.
///
/// `Clone` is implemented on purpose: transport needs owned copies and the adversary simulator
/// models an attacker copying shares. Every copy zeroizes its own buffer on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    index: u8,
    threshold: u8,
    epoch: u64,
    data: Zeroizing<Vec<u8>>,
}

impl Share {
    /// Build a share from its parts. Takes ownership of `data` (no copy is made).
    ///
    /// Rejects index 0, threshold 0 and empty data. The epoch is a label only: nothing stops a
    /// caller from relabelling a share, which is exactly why the proactive tests show that a
    /// relabelled stale share still produces a wrong secret.
    pub fn new(index: u8, threshold: u8, epoch: u64, data: Vec<u8>) -> Result<Self> {
        let data = Zeroizing::new(data);
        if index == 0 {
            return Err(Error::ZeroShareIndex);
        }
        if threshold == 0 {
            return Err(Error::InvalidParams { t: 0, n: 0 });
        }
        if data.is_empty() {
            return Err(Error::EmptySecret);
        }
        Ok(Share { index, threshold, epoch, data })
    }

    /// x-coordinate of this share (1..=255).
    pub fn index(&self) -> u8 {
        self.index
    }

    /// Threshold the share was dealt with.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Epoch (refresh generation) this share belongs to.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Payload length in bytes (equals the secret length; public).
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Always false for a constructed share (empty payloads are rejected).
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Borrow the secret share payload. Treat as key material.
    pub fn expose_data(&self) -> &[u8] {
        &self.data
    }

    pub(crate) fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub(crate) fn set_epoch(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    /// Serialize: `index ‖ threshold ‖ epoch (u64 LE) ‖ len (u32 LE) ‖ data`, in a zeroizing buffer.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SHARE_HEADER_LEN + self.data.len()));
        out.push(self.index);
        out.push(self.threshold);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Strict inverse of [`Share::to_bytes`]: rejects truncated or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SHARE_HEADER_LEN {
            return Err(Error::Encoding("share shorter than header"));
        }
        let index = bytes[0];
        let threshold = bytes[1];
        let epoch = u64::from_le_bytes(bytes[2..10].try_into().expect("8 bytes"));
        let len = u32::from_le_bytes(bytes[10..14].try_into().expect("4 bytes")) as usize;
        let body = &bytes[SHARE_HEADER_LEN..];
        if body.len() != len {
            return Err(Error::LengthMismatch { expected: SHARE_HEADER_LEN + len, found: bytes.len() });
        }
        Share::new(index, threshold, epoch, body.to_vec())
    }
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Share")
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .field("epoch", &self.epoch)
            .field("data", &format_args!("<redacted {} bytes>", self.data.len()))
            .finish()
    }
}

impl ConstantTimeEq for Share {
    fn ct_eq(&self, other: &Self) -> Choice {
        // Lengths, indices, thresholds and epochs are public; only the payload comparison must be
        // constant-time. `[u8]::ct_eq` returns 0 for unequal lengths.
        self.index.ct_eq(&other.index)
            & self.threshold.ct_eq(&other.threshold)
            & self.epoch.ct_eq(&other.epoch)
            & self.data.as_slice().ct_eq(other.data.as_slice())
    }
}

/// Split `secret` into `params.n` shares at epoch 0.
pub fn split<R: TryCryptoRng + ?Sized>(secret: &[u8], params: &Params, rng: &mut R) -> Result<Vec<Share>> {
    split_at_epoch(secret, params, 0, rng)
}

/// Split `secret` into `params.n` shares tagged with `epoch`.
pub fn split_at_epoch<R: TryCryptoRng + ?Sized>(
    secret: &[u8],
    params: &Params,
    epoch: u64,
    rng: &mut R,
) -> Result<Vec<Share>> {
    params.validate()?;
    if secret.is_empty() {
        return Err(Error::EmptySecret);
    }
    let l = secret.len();
    let deg = (params.t - 1) as usize;
    // Coefficients 1..=deg, each a vector of l bytes. Coefficient 0 is the secret itself.
    let mut coeffs = Zeroizing::new(vec![0u8; deg * l]);
    rng.try_fill_bytes(&mut coeffs).map_err(|_| Error::Rng)?;
    let coeff = |k: usize| -> &[u8] { if k == 0 { secret } else { &coeffs[(k - 1) * l..k * l] } };

    let mut shares = Vec::with_capacity(params.n as usize);
    for x in 1..=params.n {
        let mut acc = Zeroizing::new(coeff(deg).to_vec());
        for k in (0..deg).rev() {
            gf256::horner_step(&mut acc, x, coeff(k));
        }
        shares.push(Share { index: x, threshold: params.t, epoch, data: acc });
    }
    Ok(shares)
}

/// Interpolate the byte-polynomials through `(xs[i], ys[i])` and evaluate at `at`.
///
/// Caller guarantees equal lengths; duplicate x-coordinates are reported as an error.
pub(crate) fn interpolate_raw(xs: &[u8], ys: &[&[u8]], at: u8) -> Result<Zeroizing<Vec<u8>>> {
    debug_assert_eq!(xs.len(), ys.len());
    let len = ys.first().map(|y| y.len()).unwrap_or(0);
    let lambdas = gf256::lagrange_coefficients(xs, at).ok_or_else(|| {
        // Find the duplicate for a precise error (indices are public).
        let mut seen = [false; 256];
        let dup = xs.iter().copied().find(|&x| core::mem::replace(&mut seen[x as usize], true));
        Error::DuplicateShareIndex(dup.unwrap_or(0))
    })?;
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (y, c) in ys.iter().zip(lambdas) {
        gf256::mul_scalar_add_assign(&mut out, y, c);
    }
    Ok(out)
}

/// Resolve a `Borrow<Share>` without type-inference ambiguity.
#[inline(always)]
fn sh<S: Borrow<Share>>(s: &S) -> &Share {
    s.borrow()
}

/// Structural checks shared by the checked and unchecked paths: nonempty, nonzero distinct indices,
/// equal payload lengths.
fn check_structure<S: Borrow<Share>>(shares: &[S]) -> Result<()> {
    let first = sh(shares.first().ok_or(Error::NotEnoughShares { need: 1, got: 0 })?);
    let mut seen = [false; 256];
    for s in shares {
        let s = sh(s);
        if s.index == 0 {
            return Err(Error::ZeroShareIndex);
        }
        if core::mem::replace(&mut seen[s.index as usize], true) {
            return Err(Error::DuplicateShareIndex(s.index));
        }
        if s.data.len() != first.data.len() {
            return Err(Error::LengthMismatch { expected: first.data.len(), found: s.data.len() });
        }
    }
    Ok(())
}

/// Reconstruct the secret from at least `t` shares of one epoch.
///
/// Rejects: no shares, fewer than `t`, mixed epochs, mixed thresholds, duplicate indices, index 0,
/// unequal lengths. Uses the first `t` shares for interpolation; any extra shares are verified to lie
/// on the same polynomials (constant-time compare), otherwise [`Error::InconsistentShares`].
pub fn reconstruct<S: Borrow<Share>>(shares: &[S]) -> Result<Zeroizing<Vec<u8>>> {
    check_structure(shares)?;
    let first = sh(&shares[0]);
    let t = first.threshold;
    for s in shares {
        let s = sh(s);
        if s.epoch != first.epoch {
            return Err(Error::EpochMismatch { expected: first.epoch, found: s.epoch });
        }
        if s.threshold != t {
            return Err(Error::ThresholdMismatch { expected: t, found: s.threshold });
        }
    }
    if shares.len() < t as usize {
        return Err(Error::NotEnoughShares { need: t as usize, got: shares.len() });
    }
    let basis = &shares[..t as usize];
    let xs: Vec<u8> = basis.iter().map(|s| sh(s).index).collect();
    let ys: Vec<&[u8]> = basis.iter().map(|s| sh(s).data.as_slice()).collect();
    let secret = interpolate_raw(&xs, &ys, 0)?;

    let mut consistent = Choice::from(1u8);
    for extra in &shares[t as usize..] {
        let extra = sh(extra);
        let expect = interpolate_raw(&xs, &ys, extra.index)?;
        consistent &= expect.as_slice().ct_eq(extra.data.as_slice());
    }
    if bool::from(consistent) { Ok(secret) } else { Err(Error::InconsistentShares) }
}

/// Interpolate at `x = 0` through **all** supplied shares, ignoring epoch tags and thresholds.
///
/// This is the adversary's view: it is what anyone holding raw share bytes can compute, so it is
/// not a security boundary. It exists for the mobile-adversary simulator and for tests that show
/// mixing shares from different epochs yields garbage. Only structural checks (nonempty, distinct
/// nonzero indices, equal lengths) are applied. Never use it to recover a real secret.
pub fn reconstruct_unchecked<S: Borrow<Share>>(shares: &[S]) -> Result<Zeroizing<Vec<u8>>> {
    check_structure(shares)?;
    let xs: Vec<u8> = shares.iter().map(|s| sh(s).index).collect();
    let ys: Vec<&[u8]> = shares.iter().map(|s| sh(s).data.as_slice()).collect();
    interpolate_raw(&xs, &ys, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn rng(seed: u64) -> StdRng {
        StdRng::seed_from_u64(seed)
    }

    #[test]
    fn params_validation() {
        assert!(Params::new(0, 3).is_err());
        assert!(Params::new(4, 3).is_err());
        assert!(Params::new(1, 0).is_err());
        assert!(Params::new(1, 1).is_ok());
        assert!(Params::new(255, 255).is_ok());
    }

    #[test]
    fn every_t_subset_reconstructs() {
        let secret = b"correct horse battery staple, 32".to_vec();
        let p = Params::new(3, 5).unwrap();
        let shares = split(&secret, &p, &mut rng(1)).unwrap();
        assert_eq!(shares.len(), 5);
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let subset = [&shares[a], &shares[b], &shares[c]];
                    let rec = reconstruct(&subset).unwrap();
                    assert_eq!(rec.as_slice(), secret.as_slice());
                }
            }
        }
        // All five (extra shares are consistency-checked).
        assert_eq!(reconstruct(&shares).unwrap().as_slice(), secret.as_slice());
    }

    #[test]
    fn threshold_one_and_full() {
        let secret = [9u8; 17];
        let p1 = Params::new(1, 4).unwrap();
        let s1 = split(&secret, &p1, &mut rng(2)).unwrap();
        assert_eq!(reconstruct(&s1[2..3]).unwrap().as_slice(), &secret);
        let pn = Params::new(255, 255).unwrap();
        let sn = split(&secret, &pn, &mut rng(3)).unwrap();
        assert_eq!(reconstruct(&sn).unwrap().as_slice(), &secret);
        assert!(matches!(reconstruct(&sn[..254]), Err(Error::NotEnoughShares { need: 255, got: 254 })));
    }

    #[test]
    fn rejects_too_few() {
        let p = Params::new(3, 5).unwrap();
        let shares = split(b"secret", &p, &mut rng(4)).unwrap();
        assert_eq!(reconstruct(&shares[..2]).unwrap_err(), Error::NotEnoughShares { need: 3, got: 2 });
        let empty: [Share; 0] = [];
        assert!(matches!(reconstruct(&empty), Err(Error::NotEnoughShares { .. })));
    }

    #[test]
    fn rejects_mixed_epochs() {
        let p = Params::new(2, 3).unwrap();
        let a = split_at_epoch(b"secret", &p, 7, &mut rng(5)).unwrap();
        let b = split_at_epoch(b"secret", &p, 8, &mut rng(6)).unwrap();
        let mixed = [&a[0], &b[1]];
        assert_eq!(reconstruct(&mixed).unwrap_err(), Error::EpochMismatch { expected: 7, found: 8 });
    }

    #[test]
    fn rejects_duplicate_and_zero_indices() {
        let p = Params::new(2, 3).unwrap();
        let s = split(b"secret", &p, &mut rng(7)).unwrap();
        let dup = [&s[0], &s[0]];
        assert_eq!(reconstruct(&dup).unwrap_err(), Error::DuplicateShareIndex(1));
        assert_eq!(Share::new(0, 2, 0, vec![1, 2]).unwrap_err(), Error::ZeroShareIndex);
        let mut bytes = s[0].to_bytes();
        bytes[0] = 0;
        assert_eq!(Share::from_bytes(&bytes).unwrap_err(), Error::ZeroShareIndex);
    }

    #[test]
    fn rejects_mixed_thresholds_and_lengths() {
        let a = split(b"secret", &Params::new(2, 3).unwrap(), &mut rng(8)).unwrap();
        let b = split(b"secret", &Params::new(3, 3).unwrap(), &mut rng(9)).unwrap();
        assert!(matches!(reconstruct(&[&a[0], &b[1], &b[2]]), Err(Error::ThresholdMismatch { .. })));
        let c = split(b"secret!", &Params::new(2, 3).unwrap(), &mut rng(10)).unwrap();
        assert!(matches!(reconstruct(&[&a[0], &c[1]]), Err(Error::LengthMismatch { .. })));
    }

    #[test]
    fn detects_corrupted_extra_share() {
        let p = Params::new(2, 4).unwrap();
        let mut s = split(b"0123456789abcdef", &p, &mut rng(11)).unwrap();
        s[3].data_mut()[5] ^= 1;
        assert_eq!(reconstruct(&s).unwrap_err(), Error::InconsistentShares);
        // The first t shares alone are still fine.
        assert_eq!(reconstruct(&s[..2]).unwrap().as_slice(), b"0123456789abcdef");
    }

    #[test]
    fn encoding_roundtrip_and_strictness() {
        let p = Params::new(2, 3).unwrap();
        let s = split_at_epoch(b"hello world", &p, 42, &mut rng(12)).unwrap();
        let enc = s[1].to_bytes();
        let dec = Share::from_bytes(&enc).unwrap();
        assert!(bool::from(dec.ct_eq(&s[1])));
        assert!(Share::from_bytes(&enc[..enc.len() - 1]).is_err());
        let mut long = enc.to_vec();
        long.push(0);
        assert!(Share::from_bytes(&long).is_err());
        assert!(Share::from_bytes(&enc[..5]).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let s = Share::new(1, 2, 3, vec![0xAB; 4]).unwrap();
        let d = format!("{s:?}");
        assert!(d.contains("redacted"));
        assert!(!d.contains("171")); // 0xAB
        assert!(!d.to_lowercase().contains("ab, "));
    }

    #[test]
    fn unchecked_ignores_epochs() {
        let p = Params::new(2, 2).unwrap();
        let s = split_at_epoch(b"xy", &p, 1, &mut rng(13)).unwrap();
        let relabeled = Share::new(2, 2, 99, s[1].expose_data().to_vec()).unwrap();
        assert!(reconstruct(&[&s[0], &relabeled]).is_err());
        assert_eq!(reconstruct_unchecked(&[&s[0], &relabeled]).unwrap().as_slice(), b"xy");
    }

    proptest! {
        #[test]
        fn prop_roundtrip(
            secret in proptest::collection::vec(any::<u8>(), 1..80),
            n in 1u8..=12,
            t_frac in 0.0f64..1.0,
            seed in any::<u64>(),
            pick in any::<u64>(),
        ) {
            let t = 1 + ((n as f64 - 1.0) * t_frac).round() as u8;
            let p = Params::new(t, n).unwrap();
            let shares = split(&secret, &p, &mut rng(seed)).unwrap();
            // Choose a pseudo-random t-subset.
            let mut idx: Vec<usize> = (0..n as usize).collect();
            let mut r = pick;
            for i in (1..idx.len()).rev() {
                r = r.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                idx.swap(i, (r >> 33) as usize % (i + 1));
            }
            let subset: Vec<&Share> = idx[..t as usize].iter().map(|&i| &shares[i]).collect();
            let rec = reconstruct(&subset).unwrap();
            prop_assert_eq!(rec.as_slice(), secret.as_slice());
        }
    }
}
