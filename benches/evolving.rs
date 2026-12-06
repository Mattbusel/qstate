//! Static-key baseline versus the evolving design, on the same algorithms.
//!
//! * `static_*`: one long-lived hybrid key; per-signature cost only (sign, verify).
//! * `evolving_*`: what a node pays per epoch on top of that: the ratchet seed step, deriving the
//!   next hybrid key (keygen) and erasing the old state (`NodeKeyState::evolve`), or
//!   `prepare_evolve` when the old key must still sign the rotation. Per-epoch custody work (seed
//!   re-share, refresh rounds) is in the `sharing` bench.
//! * `threshold_3of5_*`: the policy layer: 3 authorizations produced (in parallel) and verified
//!   (sequentially and in parallel), which is what any t-of-n transaction costs, evolving or not.
//!
//! Single-threaded unless the name says `parallel`. `cargo bench --bench evolving`

use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, Criterion, SamplingMode, criterion_group, criterion_main};
use qstate::hash::shake256_ds_secret32;
use qstate::hybrid;
use qstate::keys::{HybridSecretKey, MasterSeed, SlhParams};
use qstate::parallel;
use qstate::policy::{self, KeySet};
use qstate::ratchet::NodeKeyState;
use rand::rngs::ChaCha20Rng;
use rand_core::SeedableRng;

const MSG: &[u8; 64] = &[0x5a; 64];
const CTX: &[u8] = b"qstate/bench";
const FRESH: &[u8; 32] = &[0xEE; 32];

fn node(params: SlhParams, tag: u8) -> NodeKeyState {
    NodeKeyState::new(MasterSeed::from_bytes(&mut [tag; 32]), 0, params)
}

fn static_vs_evolving(c: &mut Criterion, params: SlhParams, name: &str, slow: (usize, u64)) {
    let mut g = c.benchmark_group(name);
    g.warm_up_time(Duration::from_secs(1));

    // Static baseline: the same hybrid key for every signature.
    let sk = HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [3u8; 32]), params);
    let pk = sk.public_key().clone();
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let sig = hybrid::sign_with_rng(&sk, MSG, CTX, &mut rng).expect("sign");

    g.sample_size(slow.0).sampling_mode(SamplingMode::Flat).measurement_time(Duration::from_secs(slow.1));
    g.bench_function("static/sign", |b| {
        b.iter(|| hybrid::sign_with_rng(&sk, black_box(MSG), CTX, &mut rng).expect("sign"))
    });
    g.bench_function("evolving/evolve", |b| {
        b.iter_batched(|| node(params, 7), |st| st.evolve(black_box(FRESH)).expect("evolve"), BatchSize::PerIteration)
    });
    let st = node(params, 8);
    g.bench_function("evolving/prepare_evolve", |b| b.iter(|| st.prepare_evolve(black_box(FRESH)).expect("prepare")));

    g.sample_size(50).sampling_mode(SamplingMode::Auto).measurement_time(Duration::from_secs(3));
    g.bench_function("static/verify", |b| b.iter(|| assert!(hybrid::verify(&pk, black_box(MSG), CTX, &sig))));
    // The seed half of one ratchet step: the same call `ratchet::ratchet_seed` makes
    // (SHAKE256 over tag, seed, fresh entropy, epoch).
    let seed = [0x11u8; 32];
    g.bench_function("evolving/ratchet_seed_step", |b| {
        b.iter(|| shake256_ds_secret32("ratchet", &[black_box(&seed), FRESH, &7u64.to_le_bytes()]))
    });
    g.finish();
}

fn evolving_256f(c: &mut Criterion) {
    static_vs_evolving(c, SlhParams::Shake256f, "static_vs_evolving_256f", (20, 8));
}

fn evolving_256s(c: &mut Criterion) {
    static_vs_evolving(c, SlhParams::Shake256s, "static_vs_evolving_256s", (10, 20));
}

fn threshold(c: &mut Criterion) {
    let params = SlhParams::Shake256f;
    let nodes: Vec<NodeKeyState> = (0..5).map(|i| node(params, 40 + i)).collect();
    let ks = KeySet::new(0, 3, nodes.iter().map(|n| n.public_key().clone()).collect()).expect("keyset");
    let signers: Vec<(u8, &HybridSecretKey)> =
        [0u8, 2, 4].iter().map(|&i| (i, nodes[i as usize].secret_key())).collect();
    let auths = parallel::sign_threshold(&ks, &signers, MSG, CTX).expect("auths");

    let mut g = c.benchmark_group("threshold_3of5_256f");
    g.warm_up_time(Duration::from_secs(1));
    g.sample_size(20).sampling_mode(SamplingMode::Flat).measurement_time(Duration::from_secs(8));
    g.bench_function("sign_3_parallel", |b| {
        b.iter(|| parallel::sign_threshold(&ks, &signers, black_box(MSG), CTX).expect("sign"))
    });
    g.sample_size(50).sampling_mode(SamplingMode::Auto).measurement_time(Duration::from_secs(4));
    g.bench_function("verify_sequential", |b| {
        b.iter(|| policy::verify_threshold(&ks, black_box(MSG), CTX, &auths).expect("verify"))
    });
    g.bench_function("verify_parallel", |b| {
        b.iter(|| parallel::verify_threshold(&ks, black_box(MSG), CTX, &auths).expect("verify"))
    });
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().without_plots();
    targets = evolving_256f, evolving_256s, threshold
}
criterion_main!(benches);
