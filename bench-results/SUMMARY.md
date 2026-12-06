# Benchmark summary (recorded 2026-12-05)

Every number below was printed by a command listed under "Reproduce" and is backed by a file in this folder.
The median tables in sections 1-4 are `medians_2026-12-05.txt`, which `medians.py` generates from
`criterion-2026-12-05/`: a copy of criterion's own analysis files (`new/{estimates,benchmark,sample}.json` per
benchmark) taken with `medians.py --snapshot`, because criterion's target directory is overwritten by the next
`cargo bench`. The 95% interval is criterion's bootstrap interval for the median. The raw console logs (`*.txt`)
print a different estimator (criterion's slope for linear sampling, its mean for flat sampling) with that
estimator's interval, so they do not match the medians digit for digit; both come from the same samples. Nothing
was edited by hand.

Provenance of the tables: the original runs (2026-12-05 23:03-23:14, logs `primitives.txt`, `evolving.txt`,
`sharing.txt`, `scaling.txt`), except rows re-run after the review fixes:
- every `*/verify` row of section 1 and the `public_key_decode` rows (plus the new `public_key_decode_and_expand`)
  were re-run at 23:58-23:59 after public keys became lazily decoded (log `primitives_rerun_verify_decode.txt`).
  The original verify entries had already been overwritten in criterion's directory by a reviewer's
  verification run, so they could not be kept; the original run's verify figures survive only as the console
  estimates in `primitives.txt`. `medians_2026-12-05_pre_rerun.txt` is the table as it stood just before the
  re-runs (original medians for every other row, including the replaced decode and refresh rows);
- `refresh_round_32B/*` (section 3) was re-run at 23:59-00:00 after share commitments became salted (log
  `sharing_rerun_refresh_round.txt`).
The examples' logs (`memory_profile`, `distributed_demo`, `adversary_sim`) were re-recorded at 23:56-23:58 for
the same fixes.

**The machine is a shared desktop that was in normal use during the runs. Treat every timing as indicative.**
The clearest evidence of noise: the same operation, an SLH-DSA-SHAKE-256f hybrid signature with a fixed key (its
work does not depend on key or message), has a median of 95.41 ms in the `primitives` run and 120.27 ms
(`static/sign`) in the `evolving` run a few minutes later. Similarly, in the original `primitives` run the console
estimate for SLH-DSA-SHAKE-256f verify alone (3.18 ms) came out above the hybrid verify (2.61 ms) that contains it;
the re-run at 23:58 gives medians of 2.25 ms and 2.57 ms, in the expected order. Differences under about 25%
between separate runs of the slow (tens of milliseconds and up) benchmarks are not meaningful here.

## Machine

| item | value | source |
|---|---|---|
| CPU | 13th Gen Intel Core i7-13700KF, 16 cores / 24 logical CPUs, MaxClockSpeed 3400 MHz | `Get-CimInstance Win32_Processor` |
| core types | 8 performance cores (2 threads each) + 8 efficiency cores | Intel's specification for this model, not measured |
| RAM | 31.9 GiB visible (2 x 16 GiB modules, 5600 MT/s configured) | `Win32_ComputerSystem`, `Win32_PhysicalMemory` |
| OS | Microsoft Windows 11 Pro 10.0.26200 | `Win32_OperatingSystem` |
| compiler | rustc 1.100.0 (0ef1bc386 2026-11-09), LLVM 23.1.5, x86_64-pc-windows-msvc | `rustc -Vv` |
| build | default `bench` profile (opt-level 3, no LTO, no `target-cpu`), no RUSTFLAGS, `CARGO_BUILD_JOBS=4` | Cargo.toml, environment |
| crates | ml-dsa 0.1.2, slh-dsa 0.2.0, sha3 0.12, shake 0.1, rayon 1.12, criterion 0.8.2 | Cargo.lock |

## Reproduce

```sh
export CARGO_BUILD_JOBS=4          # PowerShell: $env:CARGO_BUILD_JOBS = 4
cargo bench --bench primitives > bench-results/primitives.txt 2>&1   # 3m27.6s wall on this machine
cargo bench --bench evolving   > bench-results/evolving.txt   2>&1   # 2m26.1s
cargo bench --bench sharing    > bench-results/sharing.txt    2>&1   # 1m25.5s
cargo bench --bench scaling    > bench-results/scaling.txt    2>&1   # 0m56.6s
# re-runs after the review fixes (see Provenance above)
cargo bench --bench primitives -- "verify|public_key_decode" > bench-results/primitives_rerun_verify_decode.txt 2>&1  # 0m55.7s
cargo bench --bench sharing -- refresh_round_32B > bench-results/sharing_rerun_refresh_round.txt 2>&1             # 0m30.7s
# snapshot criterion's JSON into the repo and print the medians table (criterion dir = <cargo target dir>/criterion;
# here C:/Users/Matthew/.cargo/cargo-target/criterion). Later: regenerate from the snapshot instead of <criterion dir>.
GROUPS="ml_dsa_87 slh_dsa_shake_256f slh_dsa_shake_256s hybrid_mldsa87_slh256f hybrid_mldsa87_slh256s \
    static_vs_evolving_256f static_vs_evolving_256s threshold_3of5_256f shamir_32B shamir_4KiB_3of5 refresh_round_32B \
    refresh_node_local batch_verify_96_hybrid_256f"
python bench-results/medians.py --snapshot bench-results/criterion-2026-12-05 <criterion dir> $GROUPS
python bench-results/medians.py bench-results/criterion-2026-12-05 $GROUPS   # -> medians_2026-12-05.txt (table part)
cargo run --release --example memory_profile     # -> memory_profile_2026-12-05.txt
cargo run --release --example distributed_demo   # -> distributed_demo_2026-12-05.txt
cargo run --release --example adversary_sim      # -> adversary_sim_2026-12-05.txt (sim agent)
cargo test --release                             # unit + property tests
```

Benchmark wall time in total: 8m15.8s (sum of the four `real` lines in the raw logs), plus an earlier
`cargo bench --no-run` build of 7.5 s.

## 1. Signature primitives (`benches/primitives.rs`, single thread)

64-byte message, 12-byte FIPS context, hedged signing with a seeded ChaCha20 stream. Keygen includes dropping
(zeroizing) the key. Public keys are decoded lazily since the review fixes: `public_key_decode` copies and checks the
2658 bytes, decodes the SLH-DSA key and hashes the fingerprint; `public_key_decode_and_expand` adds ML-DSA's
expansion of the public matrix, which the first verification under a freshly decoded key pays (the original
run's `public_key_decode` included it: median 123.84 µs for 256f in `medians_2026-12-05_pre_rerun.txt`, console
estimate 128.91 µs in `primitives.txt`).

| benchmark | median | 95% CI of median | samples |
|---|---|---|---|
| `ml_dsa_87/keygen` | 297.07 µs | 296.04 µs .. 302.20 µs | 100 |
| `ml_dsa_87/sign` | 1.15 ms | 1.10 ms .. 1.23 ms | 100 |
| `ml_dsa_87/verify` | 138.59 µs | 138.14 µs .. 138.86 µs | 100 |
| `slh_dsa_shake_256f/keygen` | 4.70 ms | 4.57 ms .. 4.85 ms | 20 |
| `slh_dsa_shake_256f/sign` | 93.18 ms | 90.40 ms .. 97.41 ms | 20 |
| `slh_dsa_shake_256f/verify` | 2.25 ms | 2.22 ms .. 2.26 ms | 50 |
| `slh_dsa_shake_256s/keygen` | 74.83 ms | 70.16 ms .. 79.89 ms | 10 |
| `slh_dsa_shake_256s/sign` | 880.35 ms | 858.35 ms .. 895.29 ms | 10 |
| `slh_dsa_shake_256s/verify` | 1.16 ms | 1.15 ms .. 1.19 ms | 50 |
| `hybrid_mldsa87_slh256f/keygen` | 4.85 ms | 4.70 ms .. 5.03 ms | 20 |
| `hybrid_mldsa87_slh256f/public_key_decode` | 4.61 µs | 4.55 µs .. 4.65 µs | 50 |
| `hybrid_mldsa87_slh256f/public_key_decode_and_expand` | 120.40 µs | 119.48 µs .. 121.77 µs | 50 |
| `hybrid_mldsa87_slh256f/sign` | 95.41 ms | 91.60 ms .. 97.67 ms | 20 |
| `hybrid_mldsa87_slh256f/signature_decode` | 1.12 µs | 1.11 µs .. 1.12 µs | 50 |
| `hybrid_mldsa87_slh256f/verify` | 2.57 ms | 2.56 ms .. 2.58 ms | 50 |
| `hybrid_mldsa87_slh256s/keygen` | 68.25 ms | 68.07 ms .. 68.53 ms | 10 |
| `hybrid_mldsa87_slh256s/public_key_decode` | 4.50 µs | 4.47 µs .. 4.55 µs | 50 |
| `hybrid_mldsa87_slh256s/public_key_decode_and_expand` | 120.08 µs | 118.55 µs .. 121.40 µs | 50 |
| `hybrid_mldsa87_slh256s/sign` | 828.33 ms | 796.76 ms .. 896.83 ms | 10 |
| `hybrid_mldsa87_slh256s/signature_decode` | 760.2 ns | 742.4 ns .. 781.5 ns | 50 |
| `hybrid_mldsa87_slh256s/verify` | 1.30 ms | 1.29 ms .. 1.32 ms | 50 |

Reading: the hybrid costs the sum of its parts. Signing is dominated by SLH-DSA (93.18 ms of the 95.41 ms for
256f; ML-DSA-87 alone signs in 1.15 ms). Keygen is dominated by SLH-DSA too (4.70 of 4.85 ms for 256f, 74.83 ms
for 256s versus 297 µs for ML-DSA-87). Lazy decoding moves about 116 µs per key (120.40 - 4.61 µs for 256f) from
decode time to the first verification, which only matters for keys that are decoded and never used, e.g. keys
inside a hostile transaction (section 5).

## 2. Static key versus evolving key (`benches/evolving.rs`)

`static/*` uses one long-lived hybrid key. `evolving/evolve` is one full ratchet step as a node runs it
(`NodeKeyState::evolve`: SHAKE256 seed step, derive the next hybrid key, erase the old seed and key);
`prepare_evolve` keeps the old key alive for signing the rotation. `ratchet_seed_step` is the seed hash alone.
`threshold_3of5_256f` is the policy layer: 3 authorizations produced in parallel, then verified.

| benchmark | median | 95% CI of median | samples |
|---|---|---|---|
| `static_vs_evolving_256f/evolving/evolve` | 4.77 ms | 4.74 ms .. 4.83 ms | 20 |
| `static_vs_evolving_256f/evolving/prepare_evolve` | 4.65 ms | 4.57 ms .. 5.02 ms | 20 |
| `static_vs_evolving_256f/evolving/ratchet_seed_step` | 260.1 ns | 252.6 ns .. 263.5 ns | 50 |
| `static_vs_evolving_256f/static/sign` | 120.27 ms | 117.33 ms .. 124.52 ms | 20 |
| `static_vs_evolving_256f/static/verify` | 2.58 ms | 2.48 ms .. 2.70 ms | 50 |
| `static_vs_evolving_256s/evolving/evolve` | 80.63 ms | 76.05 ms .. 93.17 ms | 10 |
| `static_vs_evolving_256s/evolving/prepare_evolve` | 93.23 ms | 89.19 ms .. 96.52 ms | 10 |
| `static_vs_evolving_256s/evolving/ratchet_seed_step` | 261.3 ns | 252.1 ns .. 275.3 ns | 50 |
| `static_vs_evolving_256s/static/sign` | 893.01 ms | 861.75 ms .. 962.16 ms | 10 |
| `static_vs_evolving_256s/static/verify` | 1.35 ms | 1.30 ms .. 1.44 ms | 50 |
| `threshold_3of5_256f/sign_3_parallel` | 114.41 ms | 106.98 ms .. 123.53 ms | 20 |
| `threshold_3of5_256f/verify_parallel` | 3.34 ms | 3.11 ms .. 3.59 ms | 50 |
| `threshold_3of5_256f/verify_sequential` | 8.36 ms | 8.17 ms .. 9.28 ms | 50 |

Derived from the medians above (arithmetic only):
- One evolution costs about one hybrid keygen (4.77 ms versus 4.85 ms for 256f). The seed step itself is 260 ns.
- Relative to a signature from the same run: 4.77 / 120.27 = 4.0% of one 256f signature; 80.63 / 893.01 = 9.0% of
  one 256s signature. A node that signs `k` times per key epoch pays this once per epoch.
- Verification cost is the same for static and evolving keys (same algorithms). What evolving adds on the
  verifier side is the key-set rotation transaction once per key epoch: for 3-of-5 with 256f it is 176,888 bytes
  (see section 5), costs one parallel signing round to produce (`sign_3_parallel`, 114.41 ms) and one threshold
  verification to check (8.36 ms sequential, 3.34 ms parallel).
- A static single-key signed transfer is 54,602 bytes; a 3-of-5 one is 163,582 bytes (section 5). The threshold
  layer, not the evolution, triples the size: this is research gap G1 (no compact threshold ML-DSA/SLH-DSA).

## 3. Custody: Shamir and proactive refresh (`benches/sharing.rs`)

32-byte secrets (a master seed) unless stated. `t = floor(n/2) + 1`. `refresh_round_32B` is the in-process
`Committee::refresh_round` (all n dealings, routing, validation, apply, commitments) on rayon's default 24-thread
pool or on a 1-thread pool. `refresh_node_local` is what one node computes per round in a distributed setting.
No network time is included anywhere.

| benchmark | median | 95% CI of median | samples |
|---|---|---|---|
| `shamir_32B/reconstruct/2-of-3` | 288.8 ns | 273.2 ns .. 326.5 ns | 100 |
| `shamir_32B/reconstruct/3-of-5` | 334.5 ns | 317.5 ns .. 357.7 ns | 100 |
| `shamir_32B/reconstruct/4-of-7` | 556.1 ns | 545.8 ns .. 557.4 ns | 100 |
| `shamir_32B/reconstruct/6-of-10` | 574.4 ns | 558.2 ns .. 601.9 ns | 100 |
| `shamir_32B/reconstruct/9-of-16` | 923.2 ns | 908.1 ns .. 950.4 ns | 100 |
| `shamir_32B/split/2-of-3` | 169.0 ns | 168.1 ns .. 169.5 ns | 100 |
| `shamir_32B/split/3-of-5` | 305.4 ns | 291.6 ns .. 334.5 ns | 100 |
| `shamir_32B/split/4-of-7` | 668.7 ns | 591.5 ns .. 697.9 ns | 100 |
| `shamir_32B/split/6-of-10` | 667.7 ns | 660.9 ns .. 674.9 ns | 100 |
| `shamir_32B/split/9-of-16` | 1.32 µs | 1.27 µs .. 1.49 µs | 100 |
| `shamir_4KiB_3of5/reconstruct` | 2.12 µs (1,838.8 MiB/s) | 2.08 µs .. 2.19 µs | 100 |
| `shamir_4KiB_3of5/split` | 11.41 µs (342.2 MiB/s) | 10.89 µs .. 12.23 µs | 100 |
| `refresh_round_32B/1_thread/3` | 7.72 µs | 7.65 µs .. 7.88 µs | 100 |
| `refresh_round_32B/1_thread/5` | 10.44 µs | 10.30 µs .. 10.52 µs | 100 |
| `refresh_round_32B/1_thread/7` | 14.47 µs | 14.19 µs .. 14.71 µs | 100 |
| `refresh_round_32B/1_thread/10` | 22.51 µs | 22.28 µs .. 23.14 µs | 100 |
| `refresh_round_32B/1_thread/16` | 46.15 µs | 44.99 µs .. 47.92 µs | 100 |
| `refresh_round_32B/global_pool/3` | 80.82 µs | 80.38 µs .. 81.14 µs | 100 |
| `refresh_round_32B/global_pool/5` | 122.47 µs | 120.18 µs .. 124.10 µs | 100 |
| `refresh_round_32B/global_pool/7` | 92.94 µs | 91.92 µs .. 93.90 µs | 100 |
| `refresh_round_32B/global_pool/10` | 98.82 µs | 95.83 µs .. 101.53 µs | 100 |
| `refresh_round_32B/global_pool/16` | 98.31 µs | 97.74 µs .. 99.57 µs | 100 |
| `refresh_node_local/apply/3` | 8.3 ns | 8.2 ns .. 8.6 ns | 100 |
| `refresh_node_local/apply/5` | 12.4 ns | 12.1 ns .. 13.3 ns | 100 |
| `refresh_node_local/apply/7` | 16.0 ns | 15.7 ns .. 17.2 ns | 100 |
| `refresh_node_local/apply/10` | 22.3 ns | 21.8 ns .. 23.0 ns | 100 |
| `refresh_node_local/apply/16` | 39.0 ns | 38.5 ns .. 39.8 ns | 100 |
| `refresh_node_local/deal/3` | 206.0 ns | 204.8 ns .. 207.9 ns | 100 |
| `refresh_node_local/deal/5` | 517.0 ns | 510.2 ns .. 531.3 ns | 100 |
| `refresh_node_local/deal/7` | 486.2 ns | 481.4 ns .. 492.4 ns | 100 |
| `refresh_node_local/deal/10` | 787.5 ns | 780.7 ns .. 799.6 ns | 100 |
| `refresh_node_local/deal/16` | 1.47 µs | 1.46 µs .. 1.50 µs | 100 |

Reading:
- Per node and per shared secret, a refresh round is about 1.5 µs of compute at n = 16 (`deal` 1.47 µs + `apply`
  39 ns). Refresh is cheap; its real cost in a deployment is one network round.
- For these sizes, rayon makes the in-process round slower: 80.82-122.47 µs on the 24-thread pool versus
  7.72-46.15 µs on one thread. The work per round is microseconds, so thread wake-up dominates. `Committee` is a
  test and simulation helper, but a sequential path for small n would be strictly faster.
- The `refresh_round_32B` rows were re-run after share commitments became salted (each node now draws a 32-byte
  salt from the OS CSPRNG per round, and each commitment absorbs 40 more bytes, which takes it past one SHAKE256
  block). One-thread medians moved from 3.08 / 8.97 / 11.84 / 19.00 / 40.61 µs (original run, n = 3 / 5 / 7 / 10 /
  16; table `medians_2026-12-05_pre_rerun.txt`, printed from criterion's files just before the re-runs) to
  7.72 / 10.44 / 14.47 / 22.51 / 46.15 µs. The difference is the salts plus run-to-run noise; it was not separated
  further. `refresh_node_local/*` (what one node computes) does not include commitments and was not re-run.

## 4. Multicore scaling of batch verification (`benches/scaling.rs`)

96 hybrid (ML-DSA-87 + SLH-DSA-SHAKE-256f) signatures, 4 keys x 24 distinct messages, verified with
`parallel::batch_verify_all` in a dedicated rayon pool of each size. `sequential_no_rayon` is a plain loop.

| benchmark | median | 95% CI of median | samples |
|---|---|---|---|
| `batch_verify_96_hybrid_256f/sequential_no_rayon` | 250.63 ms (383.0 elem/s) | 244.55 ms .. 257.51 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/1` | 247.75 ms (387.5 elem/s) | 245.02 ms .. 258.40 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/2` | 125.30 ms (766.1 elem/s) | 123.21 ms .. 133.19 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/4` | 67.36 ms (1,425.2 elem/s) | 65.41 ms .. 71.40 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/8` | 41.10 ms (2,336.0 elem/s) | 40.40 ms .. 42.58 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/12` | 30.29 ms (3,169.5 elem/s) | 29.46 ms .. 30.71 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/16` | 25.19 ms (3,810.3 elem/s) | 24.75 ms .. 25.69 ms | 10 |
| `batch_verify_96_hybrid_256f/threads/24` | 20.76 ms (4,624.4 elem/s) | 19.98 ms .. 21.20 ms | 10 |

| threads | median (ms) | signatures/s | speedup vs 1 thread | parallel efficiency |
|---|---|---|---|---|
| 1 | 247.75 | 387 | 1.00x | 100% |
| 2 | 125.30 | 766 | 1.98x | 99% |
| 4 | 67.36 | 1,425 | 3.68x | 92% |
| 8 | 41.10 | 2,336 | 6.03x | 75% |
| 12 | 30.29 | 3,169 | 8.18x | 68% |
| 16 | 25.19 | 3,811 | 9.84x | 61% |
| 24 | 20.76 | 4,624 | 11.93x | 50% |

Reading: 250.63 ms / 96 = 2.61 ms per hybrid verification on one thread (no measurable rayon overhead at one
thread: 247.75 versus 250.63 ms). Scaling is close to linear up to 4 threads and flattens after 8: this CPU has 8
performance cores, the remaining threads are SMT siblings and efficiency cores. 24 threads give 11.9x.

## 5. Sizes and memory (`examples/memory_profile.rs`, log `memory_profile_2026-12-05.txt`)

Exact encoded sizes (bytes, measured from real objects): ML-DSA-87 verifying key 2592, signature 4627; SLH-DSA
verifying key 64, signature 49,856 (256f) / 29,792 (256s); hybrid public key 2658; hybrid signature 54,485 (256f) /
34,421 (256s); master seed 32; Shamir share of a seed 46; refresh contribution 46; rotation statement 82; 3-of-5
key set 13,301; 5-member key set transition 13,342; authorization 54,486; transfer transaction body 106; signed
transfer 3-of-5 163,582; signed rotation 3-of-5 176,888; signed transfer with one key 54,602.

Heap, from a counting global allocator (retained = still held afterwards, peak = highest live heap during the
operation, both relative to the start). Stack use is not measured.
- A hybrid secret key retains 255,242 bytes of heap (both parameter sets: the ML-DSA-87 expanded key dominates).
- A decoded hybrid public key retains 2,658 bytes until its first verification, which adds 73,856 bytes (ML-DSA
  caches the expanded public matrix): 76,514 in total. A 3-of-5 key set built from expanded keys holds 383,450
  bytes. A ledger pays the expanded size per member key it actually verifies with.
- Hostile input (review finding): a 677,918-byte signed rotation transaction carrying 255 random member keys, no
  authorizations and an unknown account now decodes into 722,846 retained bytes (peak 1,418,087); the ledger
  rejects it with no allocation. Expanding all 255 keys, which eager decoding used to do inside `from_bytes`,
  takes another 18,833,280 bytes.
- Peak during hybrid signing: 88,575 bytes (256f), 49,087 (256s), including the returned signature. Verification:
  9,311 bytes. Ratchet evolve: 255,274 bytes peak, 0 retained (the old state is freed).
- Custody is small: a refresh round for n = 16 peaks at 30,208 bytes; Shamir split of a seed for 9-of-16 retains
  1,152 bytes.

## 6. Distributed demo (`examples/distributed_demo.rs`, log `distributed_demo_2026-12-05.txt`)

Single-run `Instant` readings, 5 node threads, 3-of-5, SLH-DSA-SHAKE-256f, in-process channels (no network
latency). In the recorded run: keygen 4.7-5.4 ms per node; a refresh round (5 nodes x 5 shared seeds) took a
median of 101.1 µs end to end over 14 rounds (min 46.1 µs, max 183.7 µs; the median of an even count is the
mean of the two middle values, here 100.1 and 102.1 µs); a 3-of-5 authorization round took 87.8-91.7 ms until 3
valid signatures had arrived; the two rotations took 114.5 ms and 128.5 ms end to end; recovering the crashed node
took 4.7 ms (4.5 ms of it reconstruct + keygen on the node). These vary between runs. (The first recording of the
demo printed the upper middle value as its median, 120.7 µs where the true median of its 14 rounds was 113.0 µs;
that run's log has been replaced by this one.)

Step 7 shows the insider checks added after review: frames injected as a compromised node 1, asking nodes 2 and 4
for their custody shares of node 5's seed or asking node 2 to sign, are refused (control messages come only from
the coordinator), and the coordinator itself cannot have a custody share sent to anyone but its owner.

The demo also records a design finding (steps 6 and 11 of the log): an adversary that reads one node per custody
refresh epoch never obtains a seed from custody shares, but it does collect three signing keys of the same key
epoch, and `Ledger::validate` accepts a theft signed with them until the next key-set rotation. The signing
(Layer A) compromise window is the key-rotation period, not the custody refresh period.

## 7. Fuzzing

cargo-fuzz is not installed on this machine, so the four `fuzz/` targets were built by hand with the nightly
toolchain (rustc 1.102.0-nightly 2026-11-16) and cargo-fuzz's coverage flags plus AddressSanitizer and debug
assertions (exact command in the `fuzz/Cargo.toml` header), seeded with a few structurally valid encodings, and
run for 60 s each, one at a time. Log: `fuzz_2026-12-05.txt`.

| target | executions in 60 s | exec/s | coverage (cov / ft) | new corpus units | crashes |
|---|---|---|---|---|---|
| `hybrid_signature_decode` | 999 | 16 | 1488 / 1770 | 42 | 0 |
| `public_key_decode` | 45,656 | 748 | 686 / 1143 | 44 | 0 |
| `transaction_decode` | 74,407 | 1,219 | 990 / 1763 | 218 | 0 |
| `share_decode` | 2,733,295 | 44,808 | 422 / 703 | 114 | 0 |

No panics, assertion failures (including the canonical re-encoding checks) or ASan reports. These are
one-minute runs: a smoke test, not a fuzzing campaign. `hybrid_signature_decode` is slow (16 exec/s) because every
correctly sized input runs both PQ verifiers under ASan. The same decoders are also covered on stable by the
arbitrary-, exact-length-body and mutated-byte properties in `tests/properties.rs`. These runs predate the review
fixes (lazy public key decoding in particular makes `public_key_decode` and `transaction_decode` cheaper per
input) and were not repeated.

## 8. Records added 2026-12-06 (documentation pass)

Same machine and toolchain. These files back numbers cited in `README.md` and `docs/`:

| file | what | result |
|---|---|---|
| `adversary_sim_2026-12-06_repro.txt` | `cargo run --release --example adversary_sim`, re-run as a reproduction check | all 53 table and section-E data lines identical to `adversary_sim_2026-12-05.txt` (compared with `diff` after stripping wall times) |
| `blockchain_auth_2026-12-06.txt` | `cargo run --release --example blockchain_auth` | every expected acceptance and rejection observed (the example asserts them), exit status 0 |
| `tests_2026-12-06.txt` | `cargo test --release`, plus `cargo test --release --example distributed_demo` noted in the header | 129 unit + 15 property + 1 doctest = 145 passed, 0 failed; demo checks 5 passed |
| `gf256_asm_2026-12-06.txt` | `cargo rustc --release --lib -- --emit asm -C codegen-units=1`, instruction counts per GF(2^8) kernel | SSE2 vectorized (`pcmpgtb`/`paddb`/`pand`/`pxor`); LLVM branches on bits of the public scalar operand, never on the secret vector operand |
