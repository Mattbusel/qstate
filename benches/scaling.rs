//! Multicore scaling of batch hybrid verification (ML-DSA-87 + SLH-DSA-SHAKE-256f).
//!
//! A batch of 96 signatures (4 keys x 24 messages; 96 divides evenly by every thread count tested)
//! is verified with `parallel::batch_verify_all` inside dedicated rayon pools of 1, 2, 4, 8, 12, 16
//! and 24 threads, plus a plain sequential loop without rayon as the baseline. Throughput is
//! reported in signatures per second. The bench machine has 24 logical CPUs; results above the
//! physical core count measure SMT, and a shared desktop adds noise.
//!
//! `cargo bench --bench scaling`

use std::hint::black_box;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, SamplingMode, Throughput, criterion_group, criterion_main};
use qstate::hybrid::{self, HybridSignature};
use qstate::keys::{HybridPublicKey, HybridSecretKey, MasterSeed, SlhParams};
use qstate::parallel::{self, VerifyJob};

const BATCH: usize = 96;
const KEYS: usize = 4;
const THREADS: [usize; 7] = [1, 2, 4, 8, 12, 16, 24];
const CTX: &[u8] = b"qstate/bench";

fn batch_verify_scaling(c: &mut Criterion) {
    let sks: Vec<HybridSecretKey> = (0..KEYS as u8)
        .map(|i| HybridSecretKey::from_seed(&MasterSeed::from_bytes(&mut [0x30 + i; 32]), SlhParams::Shake256f))
        .collect();
    let pks: Vec<HybridPublicKey> = sks.iter().map(|k| k.public_key().clone()).collect();
    let msgs: Vec<Vec<u8>> = (0..BATCH).map(|i| format!("transaction sighash #{i:04}").into_bytes()).collect();
    let per_key = BATCH / KEYS;
    let mut sigs: Vec<HybridSignature> = Vec::with_capacity(BATCH);
    for (k, sk) in sks.iter().enumerate() {
        let chunk: Vec<&[u8]> = msgs[k * per_key..(k + 1) * per_key].iter().map(|m| m.as_slice()).collect();
        sigs.extend(parallel::batch_sign_seeded(sk, &chunk, CTX, 1000 + k as u64).expect("sign"));
    }
    let jobs: Vec<VerifyJob<'_>> =
        (0..BATCH).map(|i| (&pks[i / per_key], msgs[i].as_slice(), CTX, &sigs[i])).collect();
    assert!(parallel::batch_verify_all(&jobs));

    let mut g = c.benchmark_group("batch_verify_96_hybrid_256f");
    g.throughput(Throughput::Elements(BATCH as u64));
    g.sample_size(10).sampling_mode(SamplingMode::Flat);
    g.warm_up_time(Duration::from_secs(1)).measurement_time(Duration::from_secs(5));
    g.bench_function("sequential_no_rayon", |b| {
        b.iter(|| assert!(jobs.iter().all(|(pk, m, ctx, s)| hybrid::verify(pk, black_box(m), ctx, s))))
    });
    for threads in THREADS {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("pool");
        g.bench_function(BenchmarkId::new("threads", threads), |b| {
            b.iter(|| assert!(pool.install(|| parallel::batch_verify_all(black_box(&jobs)))))
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().without_plots();
    targets = batch_verify_scaling
}
criterion_main!(benches);
