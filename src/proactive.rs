//! Proactive refresh of Shamir shares (Herzberg, Jarecki, Krawczyk, Yung, CRYPTO 1995).
//!
//! In every refresh round each node `i` deals a random polynomial `δ_i` of degree `t - 1` with
//! `δ_i(0) = 0` (a [`ZeroPolyDealing`]) and sends `δ_i(j)` to node `j`. Node `j` adds every
//! contribution it received to its share and bumps the epoch. The shared secret is unchanged
//! (`Σ δ_i(0) = 0`) but every share moves to a fresh, independent point of a new polynomial, so
//! shares from different epochs do not lie on a common polynomial and cannot be combined: mixing
//! them interpolates to `secret + λ·Δ(x)` for a uniformly random `Δ(x)` whenever at least one dealer
//! was honest.
//!
//! What this module does **not** provide (see DESIGN.md research gap G2): verifiability. HJKY
//! uses Feldman/Pedersen commitments, which rely on discrete-log hardness and are therefore not
//! post-quantum. Without them a malicious dealer can send inconsistent or non-zero-constant
//! contributions and corrupt (not reveal) the secret. [`hash_commitment`] only gives integrity of
//! stored shares against later tampering; it does not prove a dealing is well formed.
//!
//! Security also rests on erasure: `t` shares from one old epoch still reconstruct the secret.
//! Refresh helps only because nodes overwrite old shares in place ([`refresh_share_in_place`]) and
//! zeroize every contribution (DESIGN.md gap G3: erasure on general hardware is best effort).

use core::borrow::Borrow;
use core::fmt;

use rand::rngs::SysRng;
use rand_core::TryCryptoRng;
use rayon::prelude::*;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::{shake256_ds, to_hex};
use crate::shamir::{self, Params, Share};
use crate::{Error, Result, gf256};

/// One evaluation `δ_dealer(recipient)` of a zero-constant refresh polynomial.
///
/// `Clone` exists for transport (the distributed demo serializes and sends these); every copy
/// zeroizes its own buffer on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZeroShare {
    dealer: u8,
    recipient: u8,
    epoch: u64,
    data: Zeroizing<Vec<u8>>,
}

/// Fixed header length of [`ZeroShare::to_bytes`]: dealer, recipient, epoch, payload length.
pub const ZERO_SHARE_HEADER_LEN: usize = 1 + 1 + 8 + 4;

impl ZeroShare {
    /// Build from parts (takes ownership of `data`). Rejects zero dealer/recipient and empty data.
    pub fn new(dealer: u8, recipient: u8, epoch: u64, data: Vec<u8>) -> Result<Self> {
        let data = Zeroizing::new(data);
        if dealer == 0 || recipient == 0 {
            return Err(Error::ZeroShareIndex);
        }
        if data.is_empty() {
            return Err(Error::EmptySecret);
        }
        Ok(ZeroShare { dealer, recipient, epoch, data })
    }

    /// Index of the dealing node.
    pub fn dealer(&self) -> u8 {
        self.dealer
    }

    /// Index of the node this contribution is addressed to.
    pub fn recipient(&self) -> u8 {
        self.recipient
    }

    /// Epoch of the shares being refreshed (the result is `epoch + 1`).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Payload length.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Always false for a constructed contribution.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Borrow the secret payload.
    pub fn expose_data(&self) -> &[u8] {
        &self.data
    }

    /// Serialize: `dealer ‖ recipient ‖ epoch (u64 LE) ‖ len (u32 LE) ‖ data` (zeroizing buffer).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(ZERO_SHARE_HEADER_LEN + self.data.len()));
        out.push(self.dealer);
        out.push(self.recipient);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Strict inverse of [`ZeroShare::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < ZERO_SHARE_HEADER_LEN {
            return Err(Error::Encoding("zero share shorter than header"));
        }
        let epoch = u64::from_le_bytes(bytes[2..10].try_into().expect("8 bytes"));
        let len = u32::from_le_bytes(bytes[10..14].try_into().expect("4 bytes")) as usize;
        let body = &bytes[ZERO_SHARE_HEADER_LEN..];
        if body.len() != len {
            return Err(Error::LengthMismatch { expected: ZERO_SHARE_HEADER_LEN + len, found: bytes.len() });
        }
        ZeroShare::new(bytes[0], bytes[1], epoch, body.to_vec())
    }
}

impl fmt::Debug for ZeroShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroShare")
            .field("dealer", &self.dealer)
            .field("recipient", &self.recipient)
            .field("epoch", &self.epoch)
            .field("data", &format_args!("<redacted {} bytes>", self.data.len()))
            .finish()
    }
}

/// Node `dealer`'s refresh contribution for one round: a random polynomial with zero constant term,
/// evaluated at every recipient index `1..=n`.
///
/// The polynomial coefficients are zeroized as soon as the evaluations exist; only the evaluations
/// are kept (and they zeroize on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ZeroPolyDealing {
    dealer: u8,
    epoch: u64,
    threshold: u8,
    evals: Vec<ZeroShare>,
}

impl ZeroPolyDealing {
    /// Deal a fresh zero-constant polynomial of degree `t - 1` for shares of `secret_len` bytes.
    ///
    /// With `t = 1` the only such polynomial is identically zero, so refresh is a no-op: a 1-of-n
    /// sharing gives every node the secret itself and cannot be proactively protected.
    pub fn new<R: TryCryptoRng + ?Sized>(
        dealer: u8,
        epoch: u64,
        params: &Params,
        secret_len: usize,
        rng: &mut R,
    ) -> Result<Self> {
        params.validate()?;
        if dealer == 0 {
            return Err(Error::ZeroShareIndex);
        }
        if dealer > params.n {
            return Err(Error::InvalidParams { t: params.t as usize, n: params.n as usize });
        }
        if secret_len == 0 {
            return Err(Error::EmptySecret);
        }
        let l = secret_len;
        let deg = (params.t - 1) as usize;
        // Coefficients c_1..c_deg; c_0 = 0.
        let mut coeffs = Zeroizing::new(vec![0u8; deg * l]);
        rng.try_fill_bytes(&mut coeffs).map_err(|_| Error::Rng)?;

        let mut evals = Vec::with_capacity(params.n as usize);
        for x in 1..=params.n {
            let mut acc = Zeroizing::new(vec![0u8; l]);
            // Horner over c_deg..c_1, then one more multiply by x for the zero constant term.
            for k in (1..=deg).rev() {
                gf256::horner_step(&mut acc, x, &coeffs[(k - 1) * l..k * l]);
            }
            gf256::mul_scalar_assign(&mut acc, x);
            evals.push(ZeroShare { dealer, recipient: x, epoch, data: acc });
        }
        Ok(ZeroPolyDealing { dealer, epoch, threshold: params.t, evals })
    }

    /// Dealing node index.
    pub fn dealer(&self) -> u8 {
        self.dealer
    }

    /// Epoch of the shares this dealing refreshes.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The contribution for `recipient`, if it is in `1..=n`.
    pub fn share_for(&self, recipient: u8) -> Option<&ZeroShare> {
        self.evals.get((recipient as usize).checked_sub(1)?)
    }

    /// Consume the dealing, yielding the per-recipient contributions in index order (moves, no
    /// copies).
    pub fn into_shares(mut self) -> Vec<ZeroShare> {
        core::mem::take(&mut self.evals)
    }

    /// In-process sanity check that this dealing's polynomial has zero constant term and degree
    /// `< t` (all `n` evaluations lie on the polynomial interpolated from the first `t`).
    ///
    /// Only something holding *every* evaluation can run this, i.e. the dealer itself or the
    /// in-process [`Committee`]. Recipients in a real deployment cannot: that is gap G2.
    pub fn has_zero_constant(&self) -> bool {
        let t = self.threshold as usize;
        if self.evals.len() < t || self.evals.is_empty() {
            return false;
        }
        let xs: Vec<u8> = self.evals[..t].iter().map(|z| z.recipient).collect();
        let ys: Vec<&[u8]> = self.evals[..t].iter().map(|z| z.data.as_slice()).collect();
        let Ok(at0) = shamir::interpolate_raw(&xs, &ys, 0) else { return false };
        let zero = vec![0u8; at0.len()];
        let mut ok = at0.as_slice().ct_eq(zero.as_slice());
        for z in &self.evals[t..] {
            let Ok(v) = shamir::interpolate_raw(&xs, &ys, z.recipient) else { return false };
            ok &= v.as_slice().ct_eq(z.data.as_slice());
        }
        ok.into()
    }
}

impl fmt::Debug for ZeroPolyDealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroPolyDealing")
            .field("dealer", &self.dealer)
            .field("epoch", &self.epoch)
            .field("threshold", &self.threshold)
            .field("evals", &format_args!("<{} redacted contributions>", self.evals.len()))
            .finish()
    }
}

/// Check that `received` is a well-formed set of contributions for `share` without modifying it.
///
/// Requires at least `t` contributions (so at least one comes from an honest dealer when at most
/// `t - 1` nodes are corrupted), all addressed to `share.index()`, all for `share.epoch()`, of
/// matching length, from distinct nonzero dealers. All nodes must use the same dealer set or their
/// refreshed shares become inconsistent; agreeing on that set is the caller's protocol job.
pub fn validate_refresh<Z: Borrow<ZeroShare>>(share: &Share, received: &[Z]) -> Result<()> {
    let t = share.threshold() as usize;
    if received.len() < t {
        return Err(Error::NotEnoughShares { need: t, got: received.len() });
    }
    share.epoch().checked_add(1).ok_or(Error::EpochOverflow)?;
    let mut seen = [false; 256];
    for z in received {
        let z: &ZeroShare = z.borrow();
        if z.recipient != share.index() {
            return Err(Error::WrongRecipient { expected: share.index(), found: z.recipient });
        }
        if z.epoch != share.epoch() {
            return Err(Error::EpochMismatch { expected: share.epoch(), found: z.epoch });
        }
        if z.data.len() != share.len() {
            return Err(Error::LengthMismatch { expected: share.len(), found: z.data.len() });
        }
        if z.dealer == 0 {
            return Err(Error::ZeroShareIndex);
        }
        if core::mem::replace(&mut seen[z.dealer as usize], true) {
            return Err(Error::DuplicateDealer(z.dealer));
        }
    }
    Ok(())
}

/// Refresh `share` in place: validate, XOR in every contribution, bump the epoch.
///
/// On a validation error the share is left untouched. On success the old share value no longer
/// exists anywhere in the share's buffer (it was overwritten, not copied).
pub fn refresh_share_in_place<Z: Borrow<ZeroShare>>(share: &mut Share, received: &[Z]) -> Result<()> {
    validate_refresh(share, received)?;
    apply_refresh(share, received);
    Ok(())
}

fn apply_refresh<Z: Borrow<ZeroShare>>(share: &mut Share, received: &[Z]) {
    let next = share.epoch() + 1; // overflow excluded by validate_refresh
    for z in received {
        let z: &ZeroShare = z.borrow();
        gf256::add_assign(share.data_mut(), &z.data);
    }
    share.set_epoch(next);
}

/// Consume `old`, returning the refreshed share for epoch `old.epoch() + 1`.
///
/// If validation fails the old share is dropped (and therefore zeroized): this fails closed. Use
/// [`refresh_share_in_place`] to keep the share on error.
pub fn refresh_share<Z: Borrow<ZeroShare>>(old: Share, received: &[Z]) -> Result<Share> {
    let mut s = old;
    refresh_share_in_place(&mut s, received)?;
    Ok(s)
}

/// Length of a [`CommitmentSalt`] in bytes.
pub const COMMITMENT_SALT_LEN: usize = 32;

/// Secret random salt that makes a [`ShareCommitment`] hiding.
///
/// The holder of a share draws a fresh salt for every share epoch and keeps it next to the share;
/// it is never published. It is shown only to whoever is meant to check the commitment, together
/// with the share itself. Zeroized on drop, redacted `Debug`, no `Clone`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CommitmentSalt([u8; COMMITMENT_SALT_LEN]);

impl CommitmentSalt {
    /// Fresh salt from a cryptographically secure RNG.
    pub fn generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut s = CommitmentSalt([0u8; COMMITMENT_SALT_LEN]);
        rng.try_fill_bytes(&mut s.0).map_err(|_| Error::Rng)?;
        Ok(s)
    }

    /// Take the bytes from `bytes` and zeroize the caller's buffer (audits and tests).
    pub fn from_bytes(bytes: &mut [u8; COMMITMENT_SALT_LEN]) -> Self {
        let s = CommitmentSalt(*bytes);
        bytes.zeroize();
        s
    }

    /// Borrow the raw salt. Secret: anyone holding it and the published commitment can test guesses
    /// of the share.
    pub fn expose_secret(&self) -> &[u8; COMMITMENT_SALT_LEN] {
        &self.0
    }
}

impl fmt::Debug for CommitmentSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommitmentSalt(<redacted>)")
    }
}

/// Published per-epoch hash commitment to a share: SHAKE256 (domain-separated) over
/// `epoch ‖ index ‖ threshold ‖ salt ‖ data`, 32 bytes, where `salt` is the holder's secret
/// [`CommitmentSalt`].
///
/// Purpose: integrity (detects bit rot or tampering of a stored share). It is not a
/// verifiable-secret-sharing commitment (gap G2).
///
/// Hiding is computational and rests on the salt staying secret. An unsalted hash of the share
/// would not hide it: an adversary holding `t - 1` shares and the published commitment of one more
/// share could test any guess of the secret offline (interpolate through `(0, guess)` and its
/// shares, evaluate at the committed index, hash, compare), which breaks Shamir's
/// information-theoretic hiding and gives low-entropy or short secrets away at once (a 2-byte secret
/// falls to a 65,536-guess search). With a 256-bit salt per share and epoch that test needs the
/// salt, which the adversary only has for the shares it already holds. Commitments still make the
/// sharing's privacy computational (SHAKE256 as a PRF) rather than information-theoretic.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareCommitment(pub [u8; 32]);

impl ShareCommitment {
    /// Raw 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time check that `share` (with its holder's `salt`) matches this commitment.
    pub fn verify(&self, share: &Share, salt: &CommitmentSalt) -> bool {
        hash_commitment(share, salt).ct_eq(self).into()
    }
}

impl ConstantTimeEq for ShareCommitment {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl fmt::Debug for ShareCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareCommitment({})", to_hex(&self.0))
    }
}

/// Compute the [`ShareCommitment`] for `share` under its holder's secret `salt`.
pub fn hash_commitment(share: &Share, salt: &CommitmentSalt) -> ShareCommitment {
    let mut out = [0u8; 32];
    shake256_ds(
        "share-commitment",
        &[
            &share.epoch().to_le_bytes(),
            &[share.index()],
            &[share.threshold()],
            salt.expose_secret(),
            share.expose_data(),
        ],
        &mut out,
    );
    ShareCommitment(out)
}

/// In-process stand-in for `n` independently secured nodes holding shares `1..=n` of one secret.
///
/// In a deployment every node runs [`ZeroPolyDealing::new`] and [`refresh_share_in_place`] on its
/// own machine and only ever sees its own share and the contributions addressed to it. This type
/// exists for tests, benchmarks and the adversary simulator, and runs the `n` nodes' work in
/// parallel with rayon. It never reconstructs the secret except when [`Committee::reconstruct`] is
/// called explicitly.
///
/// Each node also keeps a secret [`CommitmentSalt`] for its current share (fresh every epoch, drawn
/// from that node's own randomness) and the committee publishes the salted [`ShareCommitment`]s.
pub struct Committee {
    params: Params,
    epoch: u64,
    shares: Vec<Share>,
    salts: Vec<CommitmentSalt>,
    commitments: Vec<ShareCommitment>,
}

impl Committee {
    /// Deal `secret` to `params.n` nodes at epoch 0 (shares and commitment salts from `rng`).
    pub fn deal<R: TryCryptoRng + ?Sized>(secret: &[u8], params: Params, rng: &mut R) -> Result<Self> {
        let shares = shamir::split(secret, &params, rng)?;
        Self::from_shares_with_rng(shares, rng)
    }

    /// Wrap existing shares. They must be shares `1..=n` (in that order) of one epoch, one threshold
    /// and one length. Commitment salts come from the OS CSPRNG.
    pub fn from_shares(shares: Vec<Share>) -> Result<Self> {
        Self::from_shares_with_rng(shares, &mut SysRng)
    }

    /// [`Committee::from_shares`] with commitment salts drawn from `rng`.
    pub fn from_shares_with_rng<R: TryCryptoRng + ?Sized>(shares: Vec<Share>, rng: &mut R) -> Result<Self> {
        let n = shares.len();
        let first = shares.first().ok_or(Error::NotEnoughShares { need: 1, got: 0 })?;
        if n > 255 {
            return Err(Error::InvalidParams { t: first.threshold() as usize, n });
        }
        let params = Params::new(first.threshold(), n as u8)?;
        let epoch = first.epoch();
        for (i, s) in shares.iter().enumerate() {
            if s.index() as usize != i + 1 {
                return Err(Error::Encoding("committee shares must have indices 1..=n in order"));
            }
            if s.epoch() != epoch {
                return Err(Error::EpochMismatch { expected: epoch, found: s.epoch() });
            }
            if s.threshold() != params.t {
                return Err(Error::ThresholdMismatch { expected: params.t, found: s.threshold() });
            }
            if s.len() != first.len() {
                return Err(Error::LengthMismatch { expected: first.len(), found: s.len() });
            }
        }
        let salts = (0..n).map(|_| CommitmentSalt::generate(rng)).collect::<Result<Vec<_>>>()?;
        let commitments = shares.par_iter().zip(salts.par_iter()).map(|(s, z)| hash_commitment(s, z)).collect();
        Ok(Committee { params, epoch, shares, salts, commitments })
    }

    /// Threshold parameters.
    pub fn params(&self) -> Params {
        self.params
    }

    /// Current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// All current shares (index `i + 1` at position `i`).
    pub fn shares(&self) -> &[Share] {
        &self.shares
    }

    /// The current share of node `index`.
    pub fn share(&self, index: u8) -> Option<&Share> {
        self.shares.get((index as usize).checked_sub(1)?)
    }

    /// Published commitments for the current epoch (position `i` commits to share `i + 1`).
    pub fn commitments(&self) -> &[ShareCommitment] {
        &self.commitments
    }

    /// Node `index`'s secret commitment salt for the current epoch (held with its share).
    pub fn salt(&self, index: u8) -> Option<&CommitmentSalt> {
        self.salts.get((index as usize).checked_sub(1)?)
    }

    /// Check every stored share against its published commitment.
    pub fn verify_integrity(&self) -> bool {
        let ok = self
            .shares
            .par_iter()
            .zip(self.salts.par_iter())
            .zip(self.commitments.par_iter())
            .map(|((s, z), c)| c.verify(s, z))
            .collect::<Vec<bool>>();
        ok.into_iter().fold(true, |a, b| a & b)
    }

    /// Run one full refresh round with every node drawing from the OS CSPRNG.
    ///
    /// Returns the new epoch. Atomic: if any dealing fails nothing is modified.
    pub fn refresh_round(&mut self) -> Result<u64> {
        self.refresh_round_with(|_, _| SysRng)
    }

    /// Run one full refresh round, with node `dealer`'s randomness for `epoch` taken from
    /// `rng_for(dealer, epoch)` (deterministic tests and reproducible benchmarks).
    ///
    /// Phases: (1) all `n` dealings in parallel (node `d` also draws the fresh commitment salt for its
    /// own next share from the same RNG, after its dealing), (2) route contributions to recipients
    /// (moves only), (3) validate every node's contribution set, (4) apply all in parallel and
    /// recompute commitments. Nothing is modified unless phases 1-3 succeed for every node.
    pub fn refresh_round_with<F, R>(&mut self, rng_for: F) -> Result<u64>
    where
        F: Fn(u8, u64) -> R + Sync,
        R: TryCryptoRng,
    {
        let params = self.params;
        let epoch = self.epoch;
        let next = epoch.checked_add(1).ok_or(Error::EpochOverflow)?;
        let len = self.shares[0].len();

        // (1) Every node deals in parallel and salts its next share.
        let (dealings, salts): (Vec<ZeroPolyDealing>, Vec<CommitmentSalt>) = (1..=params.n)
            .into_par_iter()
            .map(|dealer| {
                let mut rng = rng_for(dealer, epoch);
                let dealing = ZeroPolyDealing::new(dealer, epoch, &params, len, &mut rng)?;
                Ok((dealing, CommitmentSalt::generate(&mut rng)?))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();

        // (2) Route: inbox[j] collects every dealer's contribution to node j + 1.
        let n = params.n as usize;
        let mut inbox: Vec<Vec<ZeroShare>> = (0..n).map(|_| Vec::with_capacity(n)).collect();
        for d in dealings {
            for (j, z) in d.into_shares().into_iter().enumerate() {
                inbox[j].push(z);
            }
        }

        // (3) Validate everything before touching any share.
        self.shares.par_iter().zip(inbox.par_iter()).try_for_each(|(s, rx)| validate_refresh(s, rx))?;

        // (4) Apply and recommit; the previous epoch's salts drop (and zeroize) here.
        self.shares.par_iter_mut().zip(inbox.par_iter()).for_each(|(s, rx)| apply_refresh(s, rx));
        self.commitments = self.shares.par_iter().zip(salts.par_iter()).map(|(s, z)| hash_commitment(s, z)).collect();
        self.salts = salts;
        self.epoch = next;
        // `inbox` drops here; every ZeroShare zeroizes itself.
        Ok(next)
    }

    /// Reconstruct the secret from the current shares of the given node indices.
    ///
    /// This is Layer B recovery: it materializes the secret in this process. Callers zeroize the
    /// result by dropping it.
    pub fn reconstruct(&self, indices: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut picked = Vec::with_capacity(indices.len());
        for &i in indices {
            picked.push(self.share(i).ok_or(Error::UnknownShareIndex(i))?);
        }
        shamir::reconstruct(&picked)
    }
}

impl fmt::Debug for Committee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Committee")
            .field("params", &self.params)
            .field("epoch", &self.epoch)
            .field("shares", &format_args!("<{} redacted shares>", self.shares.len()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::{reconstruct, reconstruct_unchecked, split};
    use proptest::prelude::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn rng(seed: u64) -> StdRng {
        StdRng::seed_from_u64(seed)
    }

    fn seeded(base: u64) -> impl Fn(u8, u64) -> StdRng + Sync {
        move |dealer, epoch| {
            StdRng::seed_from_u64(base ^ ((dealer as u64) << 40) ^ epoch.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        }
    }

    const SECRET: &[u8; 32] = b"qstate proactive refresh secret!";

    #[test]
    fn dealings_have_zero_constant() {
        let p = Params::new(4, 7).unwrap();
        for d in 1..=7 {
            let dealing = ZeroPolyDealing::new(d, 0, &p, 32, &mut rng(d as u64)).unwrap();
            assert!(dealing.has_zero_constant());
        }
    }

    #[test]
    fn tampered_dealing_detected_in_process() {
        let p = Params::new(3, 5).unwrap();
        let mut dealing = ZeroPolyDealing::new(1, 0, &p, 8, &mut rng(9)).unwrap();
        dealing.evals[0].data[0] ^= 1;
        assert!(!dealing.has_zero_constant());
    }

    #[test]
    fn refreshed_shares_reconstruct_same_secret() {
        let p = Params::new(3, 5).unwrap();
        let mut c = Committee::deal(SECRET, p, &mut rng(1)).unwrap();
        let before: Vec<Share> = c.shares().to_vec();
        assert_eq!(c.refresh_round_with(seeded(2)).unwrap(), 1);
        assert_eq!(c.epoch(), 1);
        for s in c.shares() {
            assert_eq!(s.epoch(), 1);
        }
        // Every share changed.
        for (old, new) in before.iter().zip(c.shares()) {
            assert_ne!(old.expose_data(), new.expose_data());
        }
        for subset in [[1u8, 2, 3], [1, 4, 5], [2, 3, 5], [3, 4, 5]] {
            assert_eq!(c.reconstruct(&subset).unwrap().as_slice(), SECRET);
        }
        assert!(c.verify_integrity());
    }

    #[test]
    fn os_rng_refresh_round() {
        let p = Params::new(2, 3).unwrap();
        let mut c = Committee::deal(SECRET, p, &mut rng(3)).unwrap();
        c.refresh_round().unwrap();
        c.refresh_round().unwrap();
        assert_eq!(c.epoch(), 2);
        assert_eq!(c.reconstruct(&[1, 3]).unwrap().as_slice(), SECRET);
    }

    #[test]
    fn many_rounds_stay_consistent() {
        let p = Params::new(5, 9).unwrap();
        let mut c = Committee::deal(SECRET, p, &mut rng(4)).unwrap();
        for round in 1..=200u64 {
            assert_eq!(c.refresh_round_with(seeded(5)).unwrap(), round);
        }
        assert_eq!(c.reconstruct(&[9, 7, 5, 3, 1]).unwrap().as_slice(), SECRET);
        // All nine shares are mutually consistent (extra shares are checked by reconstruct).
        let all: Vec<u8> = (1..=9).collect();
        assert_eq!(c.reconstruct(&all).unwrap().as_slice(), SECRET);
        assert!(c.verify_integrity());
    }

    /// The core proactive property: shares captured in different epochs do not combine.
    #[test]
    fn cross_epoch_mixes_yield_wrong_secret() {
        let p = Params::new(3, 5).unwrap();
        let mut c = Committee::deal(SECRET, p, &mut rng(6)).unwrap();
        let old: Vec<Share> = c.shares().to_vec(); // adversary snapshot, epoch 0
        c.refresh_round_with(seeded(7)).unwrap();
        let new: Vec<Share> = c.shares().to_vec(); // epoch 1

        // The checked API refuses the mix outright.
        let mix = [&old[0], &old[1], &new[2]];
        assert_eq!(reconstruct(&mix).unwrap_err(), Error::EpochMismatch { expected: 0, found: 1 });

        // Bypassing the tag (raw interpolation) gives garbage for every old/new split of every
        // index triple: t-1 old + 1 new and 1 old + t-1 new.
        let mut tried = 0;
        for a in 0..5 {
            for b in a + 1..5 {
                for cc in b + 1..5 {
                    let idx = [a, b, cc];
                    for mask in 1u8..7 {
                        // bit k set -> take share idx[k] from the new epoch
                        let picked: Vec<&Share> =
                            (0..3).map(|k| if mask >> k & 1 == 1 { &new[idx[k]] } else { &old[idx[k]] }).collect();
                        let got = reconstruct_unchecked(&picked).unwrap();
                        assert_ne!(got.as_slice(), SECRET, "mix {idx:?} mask {mask:#05b}");
                        tried += 1;
                    }
                }
            }
        }
        assert_eq!(tried, 10 * 6);

        // Forcing the same epoch tag on stale data passes the tag check but still yields a wrong
        // secret: the protection is mathematical, not the label.
        let forged: Vec<Share> = old[..2]
            .iter()
            .map(|s| Share::new(s.index(), s.threshold(), 1, s.expose_data().to_vec()).unwrap())
            .collect();
        let rec = reconstruct(&[&forged[0], &forged[1], &new[2]]).unwrap();
        assert_ne!(rec.as_slice(), SECRET);

        // Sanity / threat-model reminder: t shares from the SAME old epoch still work. Refresh
        // protects only if old shares are actually erased.
        assert_eq!(reconstruct(&old[..3]).unwrap().as_slice(), SECRET);
        assert_eq!(reconstruct(&new[2..5]).unwrap().as_slice(), SECRET);
    }

    #[test]
    fn mixes_across_many_epochs_never_recover() {
        // One share from each of t different epochs.
        let p = Params::new(4, 6).unwrap();
        let mut c = Committee::deal(SECRET, p, &mut rng(8)).unwrap();
        let mut snaps = Vec::new();
        for e in 0..4 {
            snaps.push(c.share(e + 1).unwrap().clone());
            c.refresh_round_with(seeded(9)).unwrap();
        }
        let got = reconstruct_unchecked(&snaps).unwrap();
        assert_ne!(got.as_slice(), SECRET);
    }

    #[test]
    fn refresh_share_validation() {
        let p = Params::new(2, 3).unwrap();
        let shares = split(SECRET, &p, &mut rng(10)).unwrap();
        let d1 = ZeroPolyDealing::new(1, 0, &p, 32, &mut rng(11)).unwrap();
        let d2 = ZeroPolyDealing::new(2, 0, &p, 32, &mut rng(12)).unwrap();
        let d_other_epoch = ZeroPolyDealing::new(3, 5, &p, 32, &mut rng(13)).unwrap();
        let d_short = ZeroPolyDealing::new(3, 0, &p, 31, &mut rng(14)).unwrap();

        let s = &shares[0];
        let ok = [d1.share_for(1).unwrap(), d2.share_for(1).unwrap()];
        assert!(validate_refresh(s, &ok).is_ok());
        assert_eq!(
            validate_refresh(s, &[d1.share_for(1).unwrap()]).unwrap_err(),
            Error::NotEnoughShares { need: 2, got: 1 }
        );
        assert_eq!(
            validate_refresh(s, &[d1.share_for(2).unwrap(), d2.share_for(1).unwrap()]).unwrap_err(),
            Error::WrongRecipient { expected: 1, found: 2 }
        );
        assert_eq!(
            validate_refresh(s, &[d1.share_for(1).unwrap(), d1.share_for(1).unwrap()]).unwrap_err(),
            Error::DuplicateDealer(1)
        );
        assert_eq!(
            validate_refresh(s, &[d1.share_for(1).unwrap(), d_other_epoch.share_for(1).unwrap()]).unwrap_err(),
            Error::EpochMismatch { expected: 0, found: 5 }
        );
        assert!(matches!(
            validate_refresh(s, &[d1.share_for(1).unwrap(), d_short.share_for(1).unwrap()]),
            Err(Error::LengthMismatch { .. })
        ));

        // In-place refresh leaves the share untouched on error.
        let mut s0 = shares[0].clone();
        assert!(refresh_share_in_place(&mut s0, &[d1.share_for(2).unwrap()]).is_err());
        assert!(bool::from(s0.ct_eq(&shares[0])));

        // By-value refresh: epoch bumps.
        let r = refresh_share(shares[0].clone(), &ok).unwrap();
        assert_eq!(r.epoch(), 1);
    }

    #[test]
    fn manual_distributed_round_matches_committee_semantics() {
        // Each node refreshes on its own with only its inbox, as the distributed demo will.
        let p = Params::new(3, 4).unwrap();
        let shares = split(SECRET, &p, &mut rng(15)).unwrap();
        let dealings: Vec<ZeroPolyDealing> =
            (1..=4).map(|d| ZeroPolyDealing::new(d, 0, &p, 32, &mut rng(100 + d as u64)).unwrap()).collect();
        let refreshed: Vec<Share> = shares
            .into_iter()
            .map(|s| {
                let inbox: Vec<ZeroShare> = dealings
                    .iter()
                    .map(|d| ZeroShare::from_bytes(&d.share_for(s.index()).unwrap().to_bytes()).unwrap())
                    .collect();
                refresh_share(s, &inbox).unwrap()
            })
            .collect();
        assert_eq!(reconstruct(&refreshed[1..4]).unwrap().as_slice(), SECRET);
    }

    #[test]
    fn commitments_detect_tampering() {
        let p = Params::new(2, 3).unwrap();
        let mut c = Committee::deal(SECRET, p, &mut rng(16)).unwrap();
        let commit = c.commitments()[0];
        let salt = c.salt(1).unwrap();
        assert!(commit.verify(c.share(1).unwrap(), salt));
        let mut bad = c.share(1).unwrap().clone();
        bad.data_mut()[0] ^= 0x80;
        assert!(!commit.verify(&bad, salt));
        // A share relabelled to another epoch does not match either.
        let relabeled = Share::new(1, 2, 1, c.share(1).unwrap().expose_data().to_vec()).unwrap();
        assert!(!commit.verify(&relabeled, salt));
        // The right share under another node's salt does not match.
        assert!(!commit.verify(c.share(1).unwrap(), c.salt(2).unwrap()));
        // Every refresh draws fresh salts; integrity still checks out.
        let old_salt = *c.salt(1).unwrap().expose_secret();
        c.refresh_round_with(seeded(17)).unwrap();
        assert_ne!(c.salt(1).unwrap().expose_secret(), &old_salt);
        assert!(c.verify_integrity());
        assert!(format!("{:?}", c.salt(1).unwrap()).contains("redacted"));
    }

    /// Regression for the review finding "share commitments are not hiding": with the old unsalted
    /// commitment, one captured share plus the published commitment of a second share revealed a
    /// 2-byte secret by a 65,536-guess search. With salted commitments the same search finds nothing.
    #[test]
    fn commitments_do_not_give_an_offline_test_of_the_secret() {
        let secret = [0xC3u8, 0x5A];
        let p = Params::new(2, 3).unwrap();
        let mut c = Committee::deal(&secret, p, &mut rng(20)).unwrap();
        c.refresh_round_with(seeded(21)).unwrap();
        // Adversary view: node 1's share and salt (node 1 is corrupted) and every published commitment.
        let s1 = c.share(1).unwrap().clone();
        let salt1 = c.salt(1).unwrap();
        let target = c.commitments()[1]; // commits to share 2
        let unsalted = |s: &Share| {
            let mut out = [0u8; 32];
            shake256_ds(
                "share-commitment",
                &[&s.epoch().to_le_bytes(), &[s.index()], &[s.threshold()], s.expose_data()],
                &mut out,
            );
            out
        };
        let real2 = c.share(2).unwrap();
        let (mut salted_hits, mut unsalted_hits) = (Vec::new(), Vec::new());
        for g in 0..=u16::MAX {
            let guess = g.to_le_bytes();
            // The line through (0, guess) and (1, share 1), evaluated at x = 2.
            let y2 = shamir::interpolate_raw(&[0, 1], &[&guess, s1.expose_data()], 2).unwrap();
            let cand = Share::new(2, 2, s1.epoch(), y2.to_vec()).unwrap();
            if target.verify(&cand, salt1) || hash_commitment(&cand, &CommitmentSalt([0; 32])) == target {
                salted_hits.push(guess);
            }
            // Positive control: the same search against the old unsalted formula finds the secret.
            if unsalted(&cand) == unsalted(real2) {
                unsalted_hits.push(guess);
            }
        }
        assert!(salted_hits.is_empty(), "salted commitment leaked {salted_hits:?}");
        assert_eq!(unsalted_hits, vec![secret]);
        // The holder can still check its own share.
        assert!(target.verify(real2, c.salt(2).unwrap()));
    }

    #[test]
    fn committee_rejects_bad_inputs() {
        let p = Params::new(2, 3).unwrap();
        let mut shares = split(SECRET, &p, &mut rng(17)).unwrap();
        shares.swap(0, 1);
        assert!(Committee::from_shares(shares).is_err());
        let empty: Vec<Share> = Vec::new();
        assert!(Committee::from_shares(empty).is_err());
        let c = Committee::deal(SECRET, p, &mut rng(19)).unwrap();
        assert_eq!(c.reconstruct(&[1, 9]).unwrap_err(), Error::UnknownShareIndex(9));
        assert_eq!(c.reconstruct(&[0, 1]).unwrap_err(), Error::UnknownShareIndex(0));
    }

    #[test]
    fn zero_share_encoding_strict() {
        let p = Params::new(2, 2).unwrap();
        let d = ZeroPolyDealing::new(1, 3, &p, 5, &mut rng(18)).unwrap();
        let enc = d.share_for(2).unwrap().to_bytes();
        let z = ZeroShare::from_bytes(&enc).unwrap();
        assert_eq!((z.dealer(), z.recipient(), z.epoch(), z.len()), (1, 2, 3, 5));
        assert!(ZeroShare::from_bytes(&enc[..enc.len() - 1]).is_err());
        let mut long = enc.to_vec();
        long.push(1);
        assert!(ZeroShare::from_bytes(&long).is_err());
        assert!(format!("{z:?}").contains("redacted"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn prop_refresh_preserves_secret(
            secret in proptest::collection::vec(any::<u8>(), 1..64),
            n in 2u8..=10,
            t_off in 0u8..10,
            rounds in 1usize..8,
            seed in any::<u64>(),
        ) {
            let t = 2 + t_off % (n - 1); // 2..=n
            let p = Params::new(t, n).unwrap();
            let mut c = Committee::deal(&secret, p, &mut rng(seed)).unwrap();
            for _ in 0..rounds {
                c.refresh_round_with(seeded(seed)).unwrap();
            }
            let idx: Vec<u8> = (1..=n).rev().take(t as usize).collect();
            let rec = c.reconstruct(&idx).unwrap();
            prop_assert_eq!(rec.as_slice(), secret.as_slice());
        }
    }
}
