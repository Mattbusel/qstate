//! Signature primitives: ML-DSA-87 alone, SLH-DSA-SHAKE-256f and -256s alone (RustCrypto
//! `ml-dsa` 0.1.2 / `slh-dsa` 0.2.0 called directly), and qstate's hybrid (both, AND-verified).
//!
//! Single-threaded: every routine runs on the bench thread. Message = 64 bytes (a chain sighash),
//! FIPS context = 12 bytes. Hedging randomness comes from a seeded ChaCha20 stream (its cost is
//! part of signing, as in production). Keygen timings include dropping (zeroizing) the key.
//! `public_key_decode` is the lazy decode (copy, SLH-DSA key, fingerprint); `public_key_decode_and_expand`
//! adds ML-DSA's expansion of the public matrix, which the first verification under a freshly decoded
//! key pays (before the lazy-decoding change, `public_key_decode` measured this).
//!
//! `cargo bench --bench primitives`

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, SamplingMode, criterion_group, criterion_main};
use ml_dsa::MlDsa87;
use ml_dsa::signature::Keypair;
use qstate::hybrid::{self, HybridSignature};
use qstate::keys::{HybridPublicKey, HybridSecretKey, MasterSeed, SlhParams};
use rand::rngs::ChaCha20Rng;
use rand_core::SeedableRng;
use slh_dsa::{ParameterSet, Shake256f, Shake256s};

const MSG: &[u8; 64] = &[0x5a; 64];
const CTX: &[u8] = b"qstate/bench";

fn ml_dsa_87(c: &mut Criterion) {
    let mut g = c.benchmark_group("ml_dsa_87");
    g.measurement_time(Duration::from_secs(4)).warm_up_time(Duration::from_secs(1));
    let mut xi = ml_dsa::Seed::default();
    xi.copy_from_slice(&[7u8; 32]);
    g.bench_function("keygen", |b| b.iter(|| ml_dsa::SigningKey::<MlDsa87>::from_seed(black_box(&xi))));

    let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&xi);
    let vk = sk.verifying_key();
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    g.bench_function("sign", |b| {
        b.iter(|| sk.expanded_key().sign_randomized(black_box(MSG), CTX, &mut rng).expect("sign"))
    });
    let sig = sk.expanded_key().sign_randomized(MSG, CTX, &mut rng).expect("sign");
    g.bench_function("verify", |b| b.iter(|| assert!(vk.verify_with_context(black_box(MSG), CTX, &sig))));
    g.finish();
}

/// SLH-DSA keygen/sign/verify for one parameter set. `slow` = (sample size, measurement seconds)
/// for keygen and signing, which are far too slow for criterion's default 100 samples.
fn slh<P: ParameterSet>(c: &mut Criterion, name: &str, slow: (usize, u64)) {
    let mut g = c.benchmark_group(name);
    g.warm_up_time(Duration::from_secs(1));
    let (sk_seed, sk_prf, pk_seed) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let opt_rand = [4u8; 32];

    g.sample_size(slow.0).sampling_mode(SamplingMode::Flat).measurement_time(Duration::from_secs(slow.1));
    g.bench_function("keygen", |b| {
        b.iter(|| slh_dsa::SigningKey::<P>::slh_keygen_internal(black_box(&sk_seed), &sk_prf, &pk_seed))
    });
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    let vk: slh_dsa::VerifyingKey<P> = sk.as_ref().clone();
    g.bench_function("sign", |b| {
        b.iter(|| sk.try_sign_with_context(black_box(MSG), CTX, Some(&opt_rand)).expect("sign"))
    });
    let sig = sk.try_sign_with_context(MSG, CTX, Some(&opt_rand)).expect("sign");

    g.sample_size(50).sampling_mode(SamplingMode::Auto).measurement_time(Duration::from_secs(4));
    g.bench_function("verify", |b| b.iter(|| assert!(vk.try_verify_with_context(black_box(MSG), CTX, &sig).is_ok())));
    g.finish();
}

fn slh_256f(c: &mut Criterion) {
    slh::<Shake256f>(c, "slh_dsa_shake_256f", (20, 8));
}

fn slh_256s(c: &mut Criterion) {
    slh::<Shake256s>(c, "slh_dsa_shake_256s", (10, 20));
}

fn hybrid_bench(c: &mut Criterion, params: SlhParams, name: &str, slow: (usize, u64)) {
    let mut g = c.benchmark_group(name);
    g.warm_up_time(Duration::from_secs(1));
    let seed = MasterSeed::from_bytes(&mut [9u8; 32]);

    g.sample_size(slow.0).sampling_mode(SamplingMode::Flat).measurement_time(Duration::from_secs(slow.1));
    g.bench_function("keygen", |b| b.iter(|| HybridSecretKey::from_seed(black_box(&seed), params)));
    let sk = HybridSecretKey::from_seed(&seed, params);
    let pk = sk.public_key().clone();
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    g.bench_function("sign", |b| b.iter(|| hybrid::sign_with_rng(&sk, black_box(MSG), CTX, &mut rng).expect("sign")));
    let sig = hybrid::sign_with_rng(&sk, MSG, CTX, &mut rng).expect("sign");

    g.sample_size(50).sampling_mode(SamplingMode::Auto).measurement_time(Duration::from_secs(4));
    g.bench_function("verify", |b| b.iter(|| assert!(hybrid::verify(&pk, black_box(MSG), CTX, &sig))));
    let pk_bytes = pk.to_bytes();
    let sig_bytes = sig.to_bytes();
    g.bench_function("public_key_decode", |b| {
        b.iter(|| HybridPublicKey::from_bytes(black_box(&pk_bytes)).expect("pk"))
    });
    g.bench_function("public_key_decode_and_expand", |b| {
        b.iter(|| {
            let pk = HybridPublicKey::from_bytes(black_box(&pk_bytes)).expect("pk");
            pk.expand();
            pk
        })
    });
    g.bench_function("signature_decode", |b| {
        b.iter(|| HybridSignature::from_bytes(black_box(&sig_bytes)).expect("sig"))
    });
    g.finish();
}

fn hybrid_256f(c: &mut Criterion) {
    hybrid_bench(c, SlhParams::Shake256f, "hybrid_mldsa87_slh256f", (20, 8));
}

fn hybrid_256s(c: &mut Criterion) {
    hybrid_bench(c, SlhParams::Shake256s, "hybrid_mldsa87_slh256s", (10, 20));
}

criterion_group! {
    name = benches;
    config = Criterion::default().without_plots();
    targets = ml_dsa_87, slh_256f, slh_256s, hybrid_256f, hybrid_256s
}
criterion_main!(benches);
