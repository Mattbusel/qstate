//! Layer B custody: Shamir split/reconstruct and proactive refresh (HJKY) latency.
//!
//! * `shamir_32B/{split,reconstruct}/t-of-n`: a 32-byte master seed (what custody shares).
//!   Reconstruct uses exactly `t` shares.
//! * `shamir_4KiB_3of5`: byte throughput of the GF(2^8) kernels on a larger secret.
//! * `refresh_round_32B/{global_pool,1_thread}/n` with `t = floor(n/2) + 1`: one full in-process
//!   refresh round (`Committee::refresh_round`: all `n` dealings, routing, validation, apply,
//!   commitments). `global_pool` = rayon's default pool, `1_thread` = a one-thread pool. No network:
//!   this is the compute part of the round only.
//! * `refresh_node_local/{deal,apply}/n`: what ONE node computes per round in a distributed
//!   deployment: deal its zero-constant polynomial (n evaluations) and apply the n contributions it
//!   received to its share.
//!
//! `cargo bench --bench sharing`

use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use qstate::proactive::{Committee, ZeroPolyDealing, ZeroShare, refresh_share_in_place};
use qstate::shamir::{self, Params, Share};
use rand::rngs::ChaCha20Rng;
use rand_core::SeedableRng;

const SIZES: [u8; 5] = [3, 5, 7, 10, 16];

fn params(n: u8) -> Params {
    Params::new(n / 2 + 1, n).expect("params")
}

fn shamir_bench(c: &mut Criterion) {
    let secret = [0x42u8; 32];
    let mut rng = ChaCha20Rng::from_seed([1; 32]);
    let mut g = c.benchmark_group("shamir_32B");
    g.measurement_time(Duration::from_secs(2)).warm_up_time(Duration::from_millis(500));
    for n in SIZES {
        let p = params(n);
        let id = format!("{}-of-{}", p.t, p.n);
        g.bench_with_input(BenchmarkId::new("split", &id), &p, |b, p| {
            b.iter(|| shamir::split(black_box(&secret), p, &mut rng).expect("split"))
        });
        let shares = shamir::split(&secret, &p, &mut rng).expect("split");
        let basis: Vec<&Share> = shares.iter().take(p.t as usize).collect();
        g.bench_with_input(BenchmarkId::new("reconstruct", &id), &basis, |b, basis| {
            b.iter(|| shamir::reconstruct(black_box(basis)).expect("reconstruct"))
        });
    }
    g.finish();

    let big = vec![0x42u8; 4096];
    let p = Params::new(3, 5).expect("params");
    let mut g = c.benchmark_group("shamir_4KiB_3of5");
    g.measurement_time(Duration::from_secs(2)).warm_up_time(Duration::from_millis(500));
    g.throughput(Throughput::Bytes(big.len() as u64));
    g.bench_function("split", |b| b.iter(|| shamir::split(black_box(&big), &p, &mut rng).expect("split")));
    let shares = shamir::split(&big, &p, &mut rng).expect("split");
    g.bench_function("reconstruct", |b| b.iter(|| shamir::reconstruct(black_box(&shares[..3])).expect("reconstruct")));
    g.finish();
}

fn refresh_round(c: &mut Criterion) {
    let one = rayon::ThreadPoolBuilder::new().num_threads(1).build().expect("pool");
    let mut g = c.benchmark_group("refresh_round_32B");
    g.measurement_time(Duration::from_secs(2)).warm_up_time(Duration::from_millis(500));
    for n in SIZES {
        let p = params(n);
        let mut committee = Committee::deal(&[0x42u8; 32], p, &mut ChaCha20Rng::from_seed([2; 32])).expect("deal");
        g.bench_function(BenchmarkId::new("global_pool", n), |b| {
            b.iter(|| committee.refresh_round().expect("refresh"))
        });
        g.bench_function(BenchmarkId::new("1_thread", n), |b| {
            b.iter(|| one.install(|| committee.refresh_round().expect("refresh")))
        });
        // Sanity: still the same secret after thousands of rounds.
        let idx: Vec<u8> = (1..=p.t).collect();
        assert_eq!(committee.reconstruct(&idx).expect("reconstruct").as_slice(), &[0x42u8; 32]);
    }
    g.finish();
}

fn refresh_node_local(c: &mut Criterion) {
    let mut rng = ChaCha20Rng::from_seed([3; 32]);
    let mut g = c.benchmark_group("refresh_node_local");
    g.measurement_time(Duration::from_secs(2)).warm_up_time(Duration::from_millis(500));
    for n in SIZES {
        let p = params(n);
        g.bench_function(BenchmarkId::new("deal", n), |b| {
            b.iter(|| ZeroPolyDealing::new(1, 0, black_box(&p), 32, &mut rng).expect("deal"))
        });
        // Node 1's share and the n contributions addressed to it.
        let share = shamir::split(&[0x42u8; 32], &p, &mut rng).expect("split").remove(0);
        let inbox: Vec<ZeroShare> = (1..=n)
            .map(|d| ZeroPolyDealing::new(d, 0, &p, 32, &mut rng).expect("deal").share_for(1).expect("eval").clone())
            .collect();
        g.bench_function(BenchmarkId::new("apply", n), |b| {
            b.iter_batched_ref(
                || share.clone(),
                |s| refresh_share_in_place(s, black_box(&inbox)).expect("apply"),
                BatchSize::SmallInput,
            )
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().without_plots();
    targets = shamir_bench, refresh_round, refresh_node_local
}
criterion_main!(benches);
