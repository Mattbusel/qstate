//! Data-parallel batch APIs on rayon's work-stealing pool.
//!
//! Signing and verification (any [`crate::SignatureSuite`]) are independent per item, so batches
//! scale across cores with no shared mutable state: every worker uses its own RNG handle (the OS
//! CSPRNG by default) and reads keys through shared references. Results come back in input order.
//!
//! [`with_threads`] runs a closure in a dedicated pool of a chosen size, so benchmarks can measure
//! multicore scaling (1, 2, 4, ... threads) on the same code path.
//!
//! Signing and verification are CPU-bound; there is no I/O here. Nothing in this module is
//! secret-dependent beyond the calls into [`crate::hybrid`].

use rand::SeedableRng;
use rand::rngs::StdRng;
use rayon::prelude::*;

use crate::hybrid::{self, HybridSignature};
use crate::keys::{HybridPublicKey, HybridSecretKey};
use crate::policy::{Authorization, KeySet, ThresholdApproval};
use crate::{Error, Result};

/// One verification job: public key, message, FIPS context string, signature.
pub type VerifyJob<'a> = (&'a HybridPublicKey, &'a [u8], &'a [u8], &'a HybridSignature);

/// One signing job: secret key, message, FIPS context string.
pub type SignJob<'a> = (&'a HybridSecretKey, &'a [u8], &'a [u8]);

/// One threshold-verification job: key set, message, FIPS context string, authorizations.
pub type ThresholdJob<'a> = (&'a KeySet, &'a [u8], &'a [u8], &'a [Authorization]);

/// Verify every job in parallel; `out[i]` is the hybrid verdict for `jobs[i]`.
pub fn batch_verify(jobs: &[VerifyJob<'_>]) -> Vec<bool> {
    jobs.par_iter().map(|(pk, msg, ctx, sig)| hybrid::verify(pk, msg, ctx, sig)).collect()
}

/// True iff every job verifies. Evaluates every job (no early exit), so its cost does not depend on
/// where an invalid signature sits in the batch.
pub fn batch_verify_all(jobs: &[VerifyJob<'_>]) -> bool {
    batch_verify(jobs).iter().fold(true, |acc, ok| acc & ok)
}

/// Sign every message with one key in parallel (hedged, OS randomness per signature).
pub fn batch_sign(sk: &HybridSecretKey, msgs: &[&[u8]], ctx: &[u8]) -> Result<Vec<HybridSignature>> {
    msgs.par_iter().map(|m| hybrid::sign(sk, m, ctx)).collect()
}

/// [`batch_sign`] with reproducible hedging randomness: message `i` uses a `StdRng` seeded from
/// `(seed, i)`. The output is deterministic for a given seed, which makes benchmark runs
/// repeatable. This is for benchmarks and tests: the randomness only hedges (FIPS 204/205 also
/// define deterministic signing), but production callers should use [`batch_sign`].
pub fn batch_sign_seeded(sk: &HybridSecretKey, msgs: &[&[u8]], ctx: &[u8], seed: u64) -> Result<Vec<HybridSignature>> {
    msgs.par_iter().enumerate().map(|(i, m)| hybrid::sign_with_rng(sk, m, ctx, &mut job_rng(seed, i))).collect()
}

fn job_rng(seed: u64, i: usize) -> StdRng {
    // Distinct, well-spread 64-bit seeds per job index.
    StdRng::seed_from_u64(seed ^ (i as u64).wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// Sign many (key, message, context) jobs in parallel (hedged, OS randomness).
pub fn batch_sign_many(jobs: &[SignJob<'_>]) -> Result<Vec<HybridSignature>> {
    jobs.par_iter().map(|(sk, msg, ctx)| hybrid::sign(sk, msg, ctx)).collect()
}

/// Co-located members produce their authorizations for `msg` in parallel.
///
/// In a real deployment each member signs on its own machine; this helper is for demos,
/// benchmarks and single-host committees. Each entry is `(signer_index, secret key)`.
pub fn sign_threshold(
    keyset: &KeySet,
    signers: &[(u8, &HybridSecretKey)],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<Authorization>> {
    signers.par_iter().map(|(i, sk)| keyset.authorize(*i, sk, msg, ctx)).collect()
}

/// Threshold verification with the member signatures checked in parallel.
///
/// Same semantics and errors as [`crate::policy::verify_threshold`]: the structural checks
/// (distinct, in-range signers, at least `t`) run first, then all signatures are verified in
/// parallel, and every supplied authorization must be valid.
pub fn verify_threshold(keyset: &KeySet, msg: &[u8], ctx: &[u8], auths: &[Authorization]) -> Result<ThresholdApproval> {
    keyset.precheck(auths)?;
    let results: Vec<bool> = auths.par_iter().map(|a| keyset.verify_authorization(msg, ctx, a)).collect();
    keyset.tally(auths, &results)
}

/// Run many threshold verifications in parallel (e.g. every transaction of a block); member
/// signatures inside each job are also verified in parallel (rayon nests the work).
pub fn batch_verify_threshold(jobs: &[ThresholdJob<'_>]) -> Vec<Result<ThresholdApproval>> {
    jobs.par_iter().map(|(ks, msg, ctx, auths)| verify_threshold(ks, msg, ctx, auths)).collect()
}

/// Run `f` inside a dedicated rayon pool with `threads` worker threads; every rayon call made
/// by `f` (including the batch functions above) uses that pool. `threads = 0` means rayon's
/// default (one per logical CPU, or `RAYON_NUM_THREADS`).
pub fn with_threads<T, F>(threads: usize, f: F) -> Result<T>
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|i| format!("qstate-worker-{i}"))
        .build()
        .map_err(|e| Error::ThreadPool(e.to_string()))?;
    Ok(pool.install(f))
}

/// Number of threads in the pool the caller is currently running in (the global pool outside
/// [`with_threads`]).
pub fn current_threads() -> usize {
    rayon::current_num_threads()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{MasterSeed, SlhParams};
    use crate::policy;

    const CTX: &[u8] = b"qstate-parallel-test";

    fn key(b: u8) -> HybridSecretKey {
        HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), SlhParams::Shake256f)
    }

    #[test]
    fn batch_sign_and_verify_match_sequential() {
        let sk = key(1);
        let msgs: Vec<Vec<u8>> = (0..12u32).map(|i| format!("message {i}").into_bytes()).collect();
        let refs: Vec<&[u8]> = msgs.iter().map(|m| m.as_slice()).collect();
        let sigs = batch_sign(&sk, &refs, CTX).unwrap();
        assert_eq!(sigs.len(), refs.len());
        let pk = sk.public_key();
        let jobs: Vec<VerifyJob<'_>> = refs.iter().zip(&sigs).map(|(m, s)| (pk, *m, CTX, s)).collect();
        assert!(batch_verify_all(&jobs));
        // Results stay in input order: swap the signatures of messages 3 and 7, and exactly those
        // two jobs fail.
        let swapped_sigs: Vec<VerifyJob<'_>> = (0..refs.len())
            .map(|i| {
                (
                    pk,
                    refs[i],
                    CTX,
                    &sigs[if i == 3 {
                        7
                    } else if i == 7 {
                        3
                    } else {
                        i
                    }],
                )
            })
            .collect();
        let r = batch_verify(&swapped_sigs);
        let seq: Vec<bool> = swapped_sigs.iter().map(|(p, m, c, s)| hybrid::verify(p, m, c, s)).collect();
        assert_eq!(r, seq);
        assert_eq!(r.iter().filter(|ok| !**ok).count(), 2);
        assert!(!r[3] && !r[7]);
        assert!(!batch_verify_all(&swapped_sigs));
        assert!(batch_verify(&[]).is_empty() && batch_verify_all(&[]));
    }

    #[test]
    fn seeded_batch_is_reproducible() {
        let sk = key(2);
        let refs: Vec<&[u8]> = vec![b"a", b"b", b"c"];
        let a = batch_sign_seeded(&sk, &refs, CTX, 42).unwrap();
        let b = batch_sign_seeded(&sk, &refs, CTX, 42).unwrap();
        let c = batch_sign_seeded(&sk, &refs, CTX, 43).unwrap();
        assert_eq!(a, b);
        assert_ne!(a[0], c[0]);
        for (m, s) in refs.iter().zip(&a) {
            assert!(hybrid::verify(sk.public_key(), m, CTX, s));
        }
    }

    #[test]
    fn batch_sign_many_keys() {
        let keys: Vec<HybridSecretKey> = (10..14).map(key).collect();
        let jobs: Vec<SignJob<'_>> = keys.iter().map(|k| (k, b"same message".as_slice(), CTX)).collect();
        let sigs = batch_sign_many(&jobs).unwrap();
        for (k, s) in keys.iter().zip(&sigs) {
            assert!(k.public_key().verify(b"same message", CTX, s));
        }
        assert!(!keys[0].public_key().verify(b"same message", CTX, &sigs[1]));
    }

    #[test]
    fn parallel_threshold_matches_sequential() {
        let keys: Vec<HybridSecretKey> = (20..25).map(key).collect();
        let ks = KeySet::new(3, 3, keys.iter().map(|k| k.public_key().clone()).collect()).unwrap();
        let signers: Vec<(u8, &HybridSecretKey)> = [0u8, 2, 3, 4].iter().map(|&i| (i, &keys[i as usize])).collect();
        let auths = sign_threshold(&ks, &signers, b"m", CTX).unwrap();

        let cases: Vec<Vec<Authorization>> = vec![
            auths.clone(),                                              // 4 valid
            auths[..3].to_vec(),                                        // exactly t
            auths[..2].to_vec(),                                        // t - 1
            vec![auths[0].clone(), auths[1].clone(), auths[0].clone()], // duplicate
            {
                let mut bad = auths[..3].to_vec();
                bad[2].sig.ml_dsa[10] ^= 1; // one invalid
                bad
            },
        ];
        for (i, case) in cases.iter().enumerate() {
            let par = verify_threshold(&ks, b"m", CTX, case);
            let seq = policy::verify_threshold(&ks, b"m", CTX, case);
            assert_eq!(par, seq, "case {i}");
        }
        assert!(verify_threshold(&ks, b"m", CTX, &cases[0]).is_ok());
        assert!(verify_threshold(&ks, b"m", CTX, &cases[2]).is_err());

        let jobs: Vec<ThresholdJob<'_>> = cases.iter().map(|c| (&ks, b"m".as_slice(), CTX, c.as_slice())).collect();
        let batch = batch_verify_threshold(&jobs);
        let oks: Vec<bool> = batch.iter().map(|r| r.is_ok()).collect();
        assert_eq!(oks, vec![true, true, false, false, false]);
    }

    #[test]
    fn with_threads_controls_pool_size() {
        assert_eq!(with_threads(1, current_threads).unwrap(), 1);
        assert_eq!(with_threads(3, current_threads).unwrap(), 3);
        let sk = key(30);
        let refs: Vec<&[u8]> = vec![b"p", b"q"];
        let sigs = with_threads(2, || batch_sign(&sk, &refs, CTX)).unwrap().unwrap();
        assert!(sigs.iter().zip(&refs).all(|(s, m)| sk.public_key().verify(m, CTX, s)));
        assert!(current_threads() >= 1);
    }

    #[test]
    fn batch_apis_work_for_single_algorithm_suites() {
        use crate::suite::{MlDsaLevel, SignatureSuite};
        let suite = SignatureSuite::MlDsaOnly(MlDsaLevel::MlDsa65);
        let keys: Vec<HybridSecretKey> =
            (40..43).map(|b| HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [b; 32]), suite)).collect();
        let refs: Vec<&[u8]> = vec![b"x", b"y"];
        let sigs = batch_sign_seeded(&keys[0], &refs, CTX, 7).unwrap();
        assert_eq!(sigs, batch_sign_seeded(&keys[0], &refs, CTX, 7).unwrap());
        let jobs: Vec<VerifyJob<'_>> =
            refs.iter().zip(&sigs).map(|(m, s)| (keys[0].public_key(), *m, CTX, s)).collect();
        assert!(batch_verify_all(&jobs));
        let ks = KeySet::new(0, 2, keys.iter().map(|k| k.public_key().clone()).collect()).unwrap();
        let signers: Vec<(u8, &HybridSecretKey)> = vec![(0, &keys[0]), (2, &keys[2])];
        let auths = sign_threshold(&ks, &signers, b"m", CTX).unwrap();
        assert_eq!(verify_threshold(&ks, b"m", CTX, &auths), policy::verify_threshold(&ks, b"m", CTX, &auths));
        assert!(verify_threshold(&ks, b"m", CTX, &auths).is_ok());
    }
}
