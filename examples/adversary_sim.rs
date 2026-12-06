//! Mobile-adversary simulation sweeps: how much of a moving attacker's loot stays usable when the
//! distributed state keeps evolving, compared with the same system holding static state.
//!
//! ```text
//! cargo run --release --example adversary_sim              # 16 runs per cell, 40 epochs
//! cargo run --release --example adversary_sim -- 64 100    # runs per cell, epochs
//! ```
//!
//! Every number printed comes from the runs this program performs (seeded, so it is reproducible).
//! It uses 4 worker threads so it does not take over a shared machine.

use std::time::Instant;

use qstate::sim::{
    self, KeyModel, RatchetMode, SimConfig, Strategy, SweepRow, SweepSpec, format_table, run, run_with_baseline,
};
use qstate::{Result, SlhParams};

const BASE_SEED: u64 = 2026;

fn print_sweep(title: &str, spec: &SweepSpec) -> Result<Vec<SweepRow>> {
    let start = Instant::now();
    let rows = sim::sweep(spec)?;
    println!("== {title} ==");
    println!(
        "ratchet={} epochs={} runs/cell={} base seed={:?} erasure-failure depth={}",
        spec.ratchet.label(),
        spec.epochs,
        spec.runs_per_cell,
        spec.base_seed,
        spec.retained_stale_epochs
    );
    print!("{}", format_table(&rows));
    println!("({} cells in {:.2?})\n", rows.len(), start.elapsed());
    Ok(rows)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let runs: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(16);
    let epochs: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(40);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .map_err(|e| qstate::Error::ThreadPool(e.to_string()))?;
    pool.install(|| body(runs, epochs))
}

fn body(runs: u64, epochs: u64) -> Result<()> {
    let total = Instant::now();
    println!("qstate mobile-adversary simulator (research harness; see src/sim.rs for the model)");
    println!("Columns: rec = runs where the custody secret was reconstructed / runs; rec@ = mean epoch of");
    println!("recovery; sign = runs with >= 1 epoch holding t current node keys; win = mean such epochs per");
    println!("run (usable compromise window); run = longest consecutive window in any run; mixes/hits =");
    println!("distinct cross-epoch share mixes tried by the adversary and how many gave the real secret;");
    println!("exh = runs that tried every mix (the rest tried a random sample of distinct mixes, as many as");
    println!("the cap allows; a trailing ! would mean a sample stopped at its attempt cap short of that).\n");

    let base = SweepSpec {
        ns: vec![5],
        ts: vec![3],
        ks: vec![1, 2, 3],
        refresh_periods: vec![1, 2, 4],
        strategies: vec![Strategy::Random, Strategy::SlidingWindow { stride: 1 }, Strategy::AdaptiveGreedy],
        ratchet: RatchetMode::FreshEntropy,
        epochs,
        runs_per_cell: runs,
        base_seed: Some(BASE_SEED),
        max_reconstructions: 20_000,
        retained_stale_epochs: 0,
    };
    print_sweep("A. 3-of-5, refresh + fresh-entropy ratchet vs static", &base)?;

    let wider = SweepSpec {
        ns: vec![7],
        ts: vec![4],
        ks: vec![2, 3],
        refresh_periods: vec![1, 2, 3],
        strategies: vec![Strategy::Random, Strategy::AdaptiveGreedy],
        ..base.clone()
    };
    print_sweep("B. 4-of-7", &wider)?;

    let deterministic = SweepSpec {
        ks: vec![1, 2],
        refresh_periods: vec![1],
        strategies: vec![Strategy::Random, Strategy::AdaptiveGreedy],
        ratchet: RatchetMode::Deterministic,
        ..base.clone()
    };
    print_sweep("C. 3-of-5, deterministic ratchet (forward security only, no healing)", &deterministic)?;

    for depth in [1, 2] {
        let leaky = SweepSpec {
            ks: vec![1, 2],
            refresh_periods: vec![1],
            strategies: vec![Strategy::SlidingWindow { stride: 0 }, Strategy::AdaptiveGreedy],
            retained_stale_epochs: depth,
            ..base.clone()
        };
        print_sweep(&format!("D{depth}. 3-of-5, erasure fails: nodes keep {depth} stale share epoch(s)"), &leaky)?;
    }

    // One run with real ML-DSA-87 + SLH-DSA-SHAKE-256f node keys: the adversary proves its signing
    // capability by actually signing with the stolen keys.
    let start = Instant::now();
    let full = SimConfig::new(4, 2, 2, 3)
        .with_key_model(KeyModel::FullHybrid { params: SlhParams::Shake256f, prove_with_signatures: true })
        .with_seed(BASE_SEED);
    let r = run(&full)?;
    println!("== E. Real hybrid keys ({}) ==", full.label());
    println!(
        "signing-capable epochs: {:?}; signature proof: {:?} ({:.2?})",
        r.epochs_with_signing_capability,
        r.signature_proof,
        start.elapsed()
    );
    let below_t = SimConfig::new(4, 2, 1, 6)
        .with_key_model(KeyModel::FullHybrid { params: SlhParams::Shake256f, prove_with_signatures: true })
        .with_strategy(Strategy::AdaptiveGreedy)
        .with_seed(BASE_SEED);
    let cmp = run_with_baseline(&below_t)?;
    println!(
        "{}: evolving keys held/epoch {:?}, capable epochs {:?}; static baseline keys held/epoch {:?}, capable epochs {:?}\n",
        below_t.label(),
        cmp.evolving.keys_held_per_epoch,
        cmp.evolving.epochs_with_signing_capability,
        cmp.baseline.keys_held_per_epoch,
        cmp.baseline.epochs_with_signing_capability
    );

    println!("total wall time {:.2?} on 4 threads (informational, not a benchmark)", total.elapsed());
    Ok(())
}
