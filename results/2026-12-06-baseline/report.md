# qstate evaluation: security, performance, lab network and tradeoff

> **Experimental research software. Not audited. Not production-certified.**
>
> Adversary results in this report are a **simulated operational attack (classical simulation; no quantum cryptanalysis performed)**.
>
> qstate uses the FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) algorithms, whose security rests on their stated assumptions. This evaluation simulates operational attacks (stolen, leaked, replayed or forged state) on a classical computer; it performs no cryptanalysis, quantum or classical, and does not test or prove quantum resistance.

Run `2026-12-06-baseline`: 5 PASS, 0 FAIL, 6 BOUNDARY. PASS = the property the design claims for these parameters held in every recorded sample; FAIL = a claimed property was violated or could not be established; BOUNDARY = the parameters reach a documented security boundary or stated limitation, and the check shows where it is (expected, not a bug).

## Checks

| check | status | summary |
|---|---|---|
| `primitive-conformance` | **PASS** | 864 ACVP cases passed, 0 failed, 0 skipped (pre-hash); suite mldsa87+slh-shake-256f covered: true |
| `adaptive-adversary` | **BOUNDARY** | custody PASS (0/16 runs recovered), signing BOUNDARY (16/16 runs could sign, mean 32.0 epochs), liveness PASS, integrity PASS |
| `threshold-compromise` | **BOUNDARY** | boundary at k = t = 3: k = 2 compromised nodes give nothing, k >= 3 give the custody secret, signing and an accepted theft transaction |
| `compromise-window` | **BOUNDARY** | custody secret recovered at 4000, 8000, 0 ms, not at 250, 500, 1000, 2000 ms; signing possible at every interval (250, 500, 1000, 2000, 4000, 8000, 0 ms) (0 = never refresh; keys rotate every 10 refreshes) |
| `share-combination` | **PASS** | 0 of 960 historical+current share mixes reconstructed the secret; checked API rejected every mix; negative control caught a relabel-only refresh |
| `memory-exposure` | **BOUNDARY** | a memory read yields the current epoch's seed, share and salt (what the simulator models); erasure of past buffers is not observable from safe Rust (limitation, not a pass) |
| `malicious-dealer` | **BOUNDARY** | a malicious dealer corrupts the shared secret: the shift attack passes every consistency check, the inconsistent attack is detectable only with more than t shares and without attribution (gap G2) |
| `replay` | **PASS** | 12/12 replay, reorder, expiry and stale-epoch steps behaved as specified |
| `equivocating-signer` | **PASS** | an equivocating minority cannot authorize a conflicting transaction; t colluders can, but each nonce applies once (9/9 steps as expected) |
| `junk-authorization` | **PASS** | every junk, out-of-range, duplicate or misattributed authorization was rejected and the honest variant still applied (9/9 steps as expected) |
| `node-failures` | **BOUNDARY** | liveness boundary at 3 crashed nodes (n - t + 1): up to 2 crashes tolerated for signing, seed recovery and refresh; everything resumed after the outage |

## Measured sections

Run `2026-12-06-baseline`. Timings were measured once, on the machine described under Run metadata, which may have been in use by other programs; treat them as indicative and compare medians, not single samples. CPU time and resident set size are process-wide (every worker thread, the in-process lab network, the HTTP stack and the sampler thread count); the RSS peak is the largest value seen by a sampler thread, so shorter spikes can be missed. Heap figures, when present, come from a counting allocator whose atomic counters add a small cost to every allocation. Percentiles are nearest-rank order statistics of the recorded samples.

| section | status | time | summary |
|---|---|---|---|
| `sign-verify` | measured | 57.1 s | Sign / verify latency for 7 suite(s) (100 measured iterations each); configured suite mldsa87+slh-shake-256f. |
| `authorization` | measured | 21.1 s | Static single-key vs qstate 3-of-5 transaction authorization through the real ledger, suite mldsa87+slh-shake-256f. |
| `scaling` | measured | 23.8 s | Batch signing and verification throughput of mldsa87+slh-shake-256f on 4 pool size(s): [1, 2, 4, 8] threads. |
| `refresh` | measured | 5.7 s | Library custody refresh rounds for committees 2-of-3, 3-of-5, 6-of-9, 11-of-17, 20-of-33. |
| `network-e2e` | measured | 27.3 s | Lab network 3-of-5 (mldsa87+slh-shake-256f): 200 of 200 transactions authorized end to end. |
| `network-refresh` | measured | 7.1 s | Lab refresh rounds for committees 2-of-3, 3-of-5, 6-of-9, 11-of-17, 20-of-33; 3 rotation(s) at 3-of-5. |
| `tradeoff` | measured | 0.2 s | Compromise window vs overhead for 7 refresh intervals (16 simulator runs each) at 3-of-5. |

## Section details

### Sign and verify latency: static key vs evolving key (`sign-verify`)

Sign / verify latency for 7 suite(s) (100 measured iterations each); configured suite mldsa87+slh-shake-256f.

Findings (computed from the tables):

- mldsa87+slh-shake-256f (NIST category 5): sign p50 87.64 ms with a static key vs 87.34 ms with an evolving key (1.00x); verify p50 2.401 ms vs 2.387 ms (0.99x). Same algorithm and parameters, so differences come from key handling and machine noise.
- Evolving keys add work outside signing: key evolution p50 4.471 ms per node per rotation, and every verifier decodes and expands each new public key once per key epoch (p50 0.142 ms). Public key 2658 bytes, signature 54485 bytes.
- Compared 7 suites (suite_comparison). Each suite's NIST category is from FIPS 204/205; a hybrid reports the lower of its halves.

`sign_verify_summary` (derived from sign_verify_samples):

| suite | nist_category | key_mode | op | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | ops_per_s_one_thread |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mldsa87+slh-shake-256f | 5 | static | sign | 100 | 90.6388 | 87.639 | 124.2777 | 128.3545 | 132.9604 | 84.1242 | 11.0328 |
| mldsa87+slh-shake-256f | 5 | static | verify | 100 | 2.4925 | 2.401 | 2.7413 | 4.3295 | 4.3423 | 2.2613 | 401.2022 |
| mldsa87+slh-shake-256f | 5 | evolving | evolve | 100 | 4.7695 | 4.4712 | 7.1202 | 8.1212 | 8.2791 | 4.3755 | 209.665 |
| mldsa87+slh-shake-256f | 5 | evolving | sign | 100 | 88.9691 | 87.3355 | 95.7935 | 119.05 | 121.3745 | 84.8284 | 11.2399 |
| mldsa87+slh-shake-256f | 5 | evolving | pk_decode_expand | 100 | 0.1455 | 0.1421 | 0.2302 | 0.2516 | 0.2661 | 0.1236 | 6874.7 |
| mldsa87+slh-shake-256f | 5 | evolving | verify | 100 | 2.4867 | 2.3874 | 2.5787 | 4.3582 | 4.6665 | 2.2826 | 402.1428 |
| mldsa44 | 2 | static | sign | 100 | 0.4778 | 0.3725 | 1.2806 | 1.5826 | 2.1079 | 0.1637 | 2093.0 |
| mldsa44 | 2 | static | verify | 100 | 0.0685 | 0.067 | 0.0753 | 0.0832 | 0.1069 | 0.0652 | 14606.0 |
| mldsa44 | 2 | evolving | evolve | 100 | 0.1277 | 0.1228 | 0.1469 | 0.2191 | 0.2486 | 0.1179 | 7832.2 |
| mldsa44 | 2 | evolving | sign | 100 | 0.4891 | 0.3776 | 1.1982 | 1.4065 | 1.5461 | 0.1628 | 2044.6 |
| mldsa44 | 2 | evolving | pk_decode_expand | 100 | 0.0423 | 0.0406 | 0.0454 | 0.0784 | 0.1125 | 0.0397 | 23615.0 |
| mldsa44 | 2 | evolving | verify | 100 | 0.068 | 0.0671 | 0.0737 | 0.0788 | 0.0804 | 0.0653 | 14698.7 |
| mldsa65 | 3 | static | sign | 100 | 0.982 | 0.7726 | 2.8665 | 3.0612 | 4.5371 | 0.2374 | 1018.3 |
| mldsa65 | 3 | static | verify | 100 | 0.1069 | 0.101 | 0.15 | 0.1825 | 0.1837 | 0.0981 | 9357.3 |
| mldsa65 | 3 | evolving | evolve | 100 | 0.2165 | 0.2053 | 0.2684 | 0.4057 | 0.4324 | 0.1949 | 4618.5 |
| mldsa65 | 3 | evolving | sign | 100 | 0.8698 | 0.5728 | 2.1923 | 3.2184 | 3.2285 | 0.2377 | 1149.7 |
| mldsa65 | 3 | evolving | pk_decode_expand | 100 | 0.075 | 0.0695 | 0.1136 | 0.1426 | 0.1434 | 0.0672 | 13341.0 |
| mldsa65 | 3 | evolving | verify | 100 | 0.106 | 0.1014 | 0.136 | 0.1828 | 0.224 | 0.0981 | 9430.1 |
| mldsa87 | 5 | static | sign | 100 | 1.0732 | 0.7856 | 2.9141 | 5.5338 | 5.697 | 0.3362 | 931.8353 |
| mldsa87 | 5 | static | verify | 100 | 0.1604 | 0.1523 | 0.202 | 0.3069 | 0.3173 | 0.1484 | 6235.8 |
| mldsa87 | 5 | evolving | evolve | 100 | 0.3199 | 0.3045 | 0.3674 | 0.6144 | 0.6216 | 0.291 | 3126.3 |
| mldsa87 | 5 | evolving | sign | 100 | 1.1169 | 0.8068 | 2.6522 | 3.6861 | 5.2038 | 0.3363 | 895.3321 |
| mldsa87 | 5 | evolving | pk_decode_expand | 100 | 0.1227 | 0.1154 | 0.1617 | 0.2491 | 0.302 | 0.1125 | 8147.8 |
| mldsa87 | 5 | evolving | verify | 100 | 0.161 | 0.153 | 0.2114 | 0.3013 | 0.3072 | 0.1485 | 6210.4 |
| slh-shake-128f | 1 | static | sign | 100 | 26.6502 | 25.501 | 31.2564 | 45.3834 | 45.4262 | 24.8241 | 37.5232 |
| slh-shake-128f | 1 | static | verify | 100 | 1.6139 | 1.5071 | 2.6649 | 2.7378 | 2.843 | 1.4284 | 619.6132 |
| slh-shake-128f | 1 | evolving | evolve | 100 | 1.184 | 1.0733 | 1.9428 | 1.9867 | 1.9999 | 1.0568 | 844.6039 |
| slh-shake-128f | 1 | evolving | sign | 100 | 26.7826 | 25.6617 | 32.8769 | 45.1758 | 45.3636 | 24.8346 | 37.3377 |
| slh-shake-128f | 1 | evolving | pk_decode_expand | 100 | 0.0021 | 0.0021 | 0.0027 | 0.0039 | 0.0041 | 0.0015 | 465766.2 |
| slh-shake-128f | 1 | evolving | verify | 100 | 1.5831 | 1.5055 | 2.038 | 2.7062 | 2.7268 | 1.4194 | 631.6565 |
| slh-shake-256f | 5 | static | sign | 100 | 97.2887 | 88.0351 | 134.8863 | 154.4294 | 155.5618 | 84.1962 | 10.2787 |
| slh-shake-256f | 5 | static | verify | 100 | 2.644 | 2.2738 | 4.1159 | 4.3314 | 4.6635 | 2.1499 | 378.2184 |
| slh-shake-256f | 5 | evolving | evolve | 100 | 4.7822 | 4.1834 | 7.5372 | 7.6129 | 8.0263 | 4.059 | 209.1069 |
| slh-shake-256f | 5 | evolving | sign | 100 | 98.4048 | 87.307 | 143.7736 | 150.0216 | 150.6927 | 83.6976 | 10.1621 |
| slh-shake-256f | 5 | evolving | pk_decode_expand | 100 | 0.0027 | 0.0024 | 0.0037 | 0.0041 | 0.0045 | 0.0019 | 373831.8 |
| slh-shake-256f | 5 | evolving | verify | 100 | 2.6085 | 2.2692 | 4.0352 | 4.0984 | 5.0637 | 2.1168 | 383.3647 |
| mldsa65+slh-shake-128f | 1 | static | sign | 100 | 27.7814 | 26.4842 | 32.751 | 45.3438 | 47.7009 | 25.3208 | 35.9953 |
| mldsa65+slh-shake-128f | 1 | static | verify | 100 | 1.7029 | 1.6245 | 2.3663 | 2.9627 | 2.98 | 1.5102 | 587.2429 |
| mldsa65+slh-shake-128f | 1 | evolving | evolve | 100 | 1.3904 | 1.2938 | 2.3524 | 2.4239 | 2.4813 | 1.2672 | 719.2196 |
| mldsa65+slh-shake-128f | 1 | evolving | sign | 100 | 27.9566 | 26.6628 | 33.9491 | 46.8245 | 52.3058 | 25.2001 | 35.7697 |
| mldsa65+slh-shake-128f | 1 | evolving | pk_decode_expand | 100 | 0.0821 | 0.076 | 0.1394 | 0.1433 | 0.2326 | 0.0732 | 12176.1 |
| mldsa65+slh-shake-128f | 1 | evolving | verify | 100 | 1.7517 | 1.6299 | 2.8118 | 2.9898 | 3.2013 | 1.5008 | 570.8897 |

`suite_comparison` (derived from sign_verify_samples):

| suite | nist_category | public_key_bytes | signature_bytes | sign_p50_ms | verify_p50_ms | evolve_p50_ms | pk_decode_expand_p50_ms | evolving_sign_p50_ms | evolving_verify_p50_ms | sign_ops_per_s_one_thread | verify_ops_per_s_one_thread |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mldsa87+slh-shake-256f | 5 | 2658 | 54485 | 87.639 | 2.401 | 4.4712 | 0.1421 | 87.3355 | 2.3874 | 11.0328 | 401.2022 |
| mldsa44 | 2 | 1314 | 2422 | 0.3725 | 0.067 | 0.1228 | 0.0406 | 0.3776 | 0.0671 | 2093.0 | 14606.0 |
| mldsa65 | 3 | 1954 | 3311 | 0.7726 | 0.101 | 0.2053 | 0.0695 | 0.5728 | 0.1014 | 1018.3 | 9357.3 |
| mldsa87 | 5 | 2594 | 4629 | 0.7856 | 0.1523 | 0.3045 | 0.1154 | 0.8068 | 0.153 | 931.8353 | 6235.8 |
| slh-shake-128f | 1 | 34 | 17090 | 25.501 | 1.5071 | 1.0733 | 0.0021 | 25.6617 | 1.5055 | 37.5232 | 619.6132 |
| slh-shake-256f | 5 | 66 | 49858 | 88.0351 | 2.2738 | 4.1834 | 0.0024 | 87.307 | 2.2692 | 10.2787 | 378.2184 |
| mldsa65+slh-shake-128f | 1 | 1986 | 20399 | 26.4842 | 1.6245 | 1.2938 | 0.076 | 26.6628 | 1.6299 | 35.9953 | 587.2429 |

Method:

- 100 measured iterations per suite after 10 unrecorded warm-up iterations, one thread, timed with std::time::Instant around each call; 64-byte messages (the size of a transaction sighash) under the FIPS context string qstate/v1/chain-tx; hedging randomness from a ChaCha20 stream seeded by adversary.seed.
- static: one key pair for every iteration, the verifier's public key already decoded and expanded. evolving: NodeKeyState::evolve before every signature (ratchet + derivation of the new key pair, the worst case of one signature per key epoch), then sign with the new key; the verifier decodes the new public key from its encoding and expands it (pk_decode_expand) before verifying.
- Throughput columns are 1000 / mean latency (one thread, sequential); multicore throughput is in the scaling section.

Resources while this section ran: wall 57.1 s, process CPU 56.2 s (0.98 cores busy, 4.1% of the machine), RSS peak 16.7 MiB (sampled every 20 ms), heap allocated 220.1 MiB (live peak 1.8 MiB sampled; process peak so far 25.9 MiB).

Not covered:

- Single-thread latencies on a possibly shared machine; the SLH-DSA halves dominate hybrid signing. Compare medians, not single samples, and re-run on an idle machine before drawing conclusions.
- No side-channel or constant-time measurement (gap G4).

Raw tables: `sign_verify_samples`. Took 57.1 s.

### Transaction authorization: static single key vs qstate t-of-n (`authorization`)

Static single-key vs qstate 3-of-5 transaction authorization through the real ledger, suite mldsa87+slh-shake-256f.

Findings (computed from the tables):

- Per transaction (mldsa87+slh-shake-256f): static single key total p50 88.76 ms (53.5 KiB signed), qstate 3-of-5 total p50 93.49 ms (160.0 KiB signed): 1.05x the latency and 2.99x the bytes. CPU work per transaction is 3 signatures and 3 verifications instead of 1.

`authorization_summary` (derived from authorization_samples):

| scheme | n | t | op | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | tx_per_s_sequential | signed_tx_bytes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| static-single-key | 1 | 1 | sign | 100 | 89.6096 | 86.2736 | 108.4916 | 118.1876 | 124.5257 | 83.4635 | - | 54822 |
| static-single-key | 1 | 1 | ledger_apply | 100 | 2.5684 | 2.3972 | 4.192 | 4.321 | 4.3476 | 2.2629 | - | 54822 |
| static-single-key | 1 | 1 | total | 100 | 92.178 | 88.7593 | 112.7572 | 122.5086 | 126.8562 | 85.8839 | 10.8486 | 54822 |
| qstate-threshold | 5 | 3 | sign | 100 | 97.1152 | 90.9431 | 131.1292 | 144.589 | 149.9688 | 84.852 | - | 163802 |
| qstate-threshold | 5 | 3 | ledger_apply | 100 | 2.8488 | 2.4887 | 4.4394 | 4.5806 | 5.22 | 2.3704 | - | 163802 |
| qstate-threshold | 5 | 3 | total | 100 | 99.964 | 93.4918 | 133.6099 | 147.6046 | 154.4163 | 87.2809 | 10.0036 | 163802 |

Method:

- 100 transactions per scheme after 10 warm-up transactions; each is a Data transaction with a 256-byte synthetic payload, authorized over its sighash (FIPS context qstate/v1/chain-tx) and applied with Ledger::apply. Suite mldsa87+slh-shake-256f for both schemes.
- sign = wall time for all authorizations of one transaction, produced in parallel on the 4-thread worker pool (co-located members); ledger_apply = Ledger::apply (ledger rules + parallel verification of every authorization). Bytes = SignedTransaction::encoded_len.

Resources while this section ran: wall 21.1 s, process CPU 41.3 s (1.96 cores busy, 8.2% of the machine), RSS peak 18.7 MiB (sampled every 20 ms), heap allocated 55.2 MiB (live peak 3.5 MiB sampled; process peak so far 25.9 MiB).

Not covered:

- Members sign in one process on a shared pool; in a deployment they sign on separate machines in parallel and the network round trip is added (see network-e2e). Key evolution and refresh costs are not per transaction; they are in sign-verify (evolve), network-refresh and tradeoff.

Raw tables: `authorization_samples`. Took 21.1 s.

### Multicore scaling of signing and verification (`scaling`)

Batch signing and verification throughput of mldsa87+slh-shake-256f on 4 pool size(s): [1, 2, 4, 8] threads.

Findings (computed from the tables):

- sign: 11.2 ops/s on 1 thread(s); best median speedup 5.58x at 8 threads (efficiency 70%).
- verify: 405.1 ops/s on 1 thread(s); best median speedup 5.71x at 8 threads (efficiency 71%).

`scaling_summary` (derived from scaling_samples):

| op | suite | threads | reps | batch | median_ops_per_s | speedup | efficiency | baseline_threads | wall_p50_ms | wall_max_ms | cores_busy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sign | mldsa87+slh-shake-256f | 1 | 3 | 32 | 11.2228 | 1 | 1 | 1 | 2851.3 | 2855.4 | 0.9867 |
| sign | mldsa87+slh-shake-256f | 2 | 3 | 32 | 21.9144 | 1.9527 | 0.9763 | 1 | 1460.2 | 1488.7 | 1.9716 |
| sign | mldsa87+slh-shake-256f | 4 | 3 | 32 | 42.4992 | 3.7869 | 0.9467 | 1 | 752.9555 | 785.8067 | 3.8964 |
| sign | mldsa87+slh-shake-256f | 8 | 3 | 32 | 62.6196 | 5.5797 | 0.6975 | 1 | 511.0219 | 511.749 | 7.457 |
| verify | mldsa87+slh-shake-256f | 1 | 3 | 32 | 405.0648 | 1 | 1 | 1 | 78.9997 | 79.0316 | - |
| verify | mldsa87+slh-shake-256f | 2 | 3 | 32 | 821.037 | 2.0269 | 1.0135 | 1 | 38.9751 | 40.0886 | - |
| verify | mldsa87+slh-shake-256f | 4 | 3 | 32 | 1600.2 | 3.9504 | 0.9876 | 1 | 19.998 | 20.1138 | - |
| verify | mldsa87+slh-shake-256f | 8 | 3 | 32 | 2314.3 | 5.7134 | 0.7142 | 1 | 13.8271 | 15.6032 | - |

Method:

- Suite mldsa87+slh-shake-256f; for each thread count a dedicated rayon pool (ThreadPoolBuilder::num_threads) runs parallel::batch_sign_seeded over 32 distinct 64-byte messages and parallel::batch_verify over the 32 resulting signatures; 3 measured batches per thread count after one unrecorded warm-up batch. ops_per_s = batch / wall time of the batch. The machine has 24 logical CPUs.
- cores_busy = process CPU time / wall time over all measured batches of one (operation, thread count): it shows how many cores the pool actually kept busy (process-wide). Left empty when those batches took less than 1000 ms in total, because the OS accounts CPU time at timer granularity.

Resources while this section ran: wall 23.8 s, process CPU 54.5 s (2.29 cores busy, 9.5% of the machine), RSS peak 25.2 MiB (sampled every 20 ms), heap allocated 64.1 MiB (live peak 5.1 MiB sampled; process peak so far 25.9 MiB).

Not covered:

- Speedup depends on the core mix (performance vs efficiency cores), turbo behaviour and whatever else runs on the machine; small batches on many threads also measure pool overhead.

Raw tables: `scaling_samples`. Took 23.8 s.

### Custody refresh round vs committee size (library) (`refresh`)

Library custody refresh rounds for committees 2-of-3, 3-of-5, 6-of-9, 11-of-17, 20-of-33.

Findings (computed from the tables):

- n = 3, t = 2: refresh round p50 0.026 ms (p99 0.035 ms) over 100 timed rounds; 0.084 ms of process CPU per round (untimed loop of 47407 rounds).
- n = 5, t = 3: refresh round p50 0.056 ms (p99 0.158 ms) over 100 timed rounds; 0.244 ms of process CPU per round (untimed loop of 15921 rounds).
- n = 9, t = 6: refresh round p50 0.209 ms (p99 0.380 ms) over 100 timed rounds; 0.846 ms of process CPU per round (untimed loop of 4672 rounds).
- n = 17, t = 11: refresh round p50 0.944 ms (p99 1.394 ms) over 100 timed rounds; 3.352 ms of process CPU per round (untimed loop of 951 rounds).
- n = 33, t = 20: refresh round p50 4.919 ms (p99 6.420 ms) over 100 timed rounds; 17.189 ms of process CPU per round (untimed loop of 190 rounds).

`refresh_summary` (derived from refresh_samples, refresh_runs):

| n | t | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | cpu_ms_per_round | cores_busy |
|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 2 | 100 | 0.026 | 0.0256 | 0.0295 | 0.0352 | 0.0405 | 0.0223 | 0.0837 | 3.969 |
| 5 | 3 | 100 | 0.06 | 0.056 | 0.0699 | 0.1576 | 0.1588 | 0.0517 | 0.2444 | 3.8909 |
| 9 | 6 | 100 | 0.2167 | 0.2086 | 0.2874 | 0.3798 | 0.5585 | 0.1864 | 0.8461 | 3.9525 |
| 17 | 11 | 100 | 1.0277 | 0.9442 | 1.3186 | 1.3938 | 1.4606 | 0.8907 | 3.3523 | 3.1876 |
| 33 | 20 | 100 | 5.0831 | 4.9186 | 6.1164 | 6.4205 | 7.2232 | 4.6499 | 17.1895 | 3.2501 |

Method:

- For each committee size n (threshold t): n Committees (one 32-byte secret each, as every node's seed is shared) dealt with Committee::deal; 10 unrecorded rounds, then 100 timed rounds, each = Committee::refresh_round on all n sharings (wall time per round). CPU per round = process CPU time of a separate untimed loop of whole rounds spanning bench.cpu_window_ms = 1000 ms, divided by its rounds. Worker pool: 4 threads.

Resources while this section ran: wall 5.7 s, process CPU 20.5 s (3.59 cores busy, 14.9% of the machine), RSS peak 20.1 MiB (sampled every 20 ms), heap allocated 3.65 GiB (live peak 1.8 MiB sampled; process peak so far 25.9 MiB).

Not covered:

- Compute only: no serialization, network or commitment publication (see network-refresh). Process CPU time has the OS timer's granularity; with few or very short rounds the per-round CPU figure is coarse.
- Committee::refresh_round parallelizes inside each round on the worker pool; for rounds of microseconds the pool's idle threads spin between rounds, so CPU per round (and cores_busy) can exceed the round's wall time several times over. That spin is real process CPU, but it is pool overhead, not refresh arithmetic (compare DESIGN.md Finding 3).
- Refresh is not verifiable secret sharing (gap G2): honest dealers are assumed.

Raw tables: `refresh_samples`, `refresh_runs`. Took 5.7 s.

### Lab network: end-to-end transaction authorization (`network-e2e`)

Lab network 3-of-5 (mldsa87+slh-shake-256f): 200 of 200 transactions authorized end to end.

Findings (computed from the tables):

- 200 of 200 transactions authorized (0 rejected, 0 failed) in 27.2 s: 7.36 authorized/s; end-to-end authorization latency p50 128.7 ms, p95 184.4 ms, p99 229.6 ms, max 244.5 ms.
- 322.8 KiB on the wire per transaction (signing requests and authorizations, JSON bodies); 27 refresh rounds and 2 rotations ran during the workload and are included in the latency samples they delayed.

`network_e2e_latency_summary` (derived from network_e2e_samples):

| phase | series | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms |
|---|---|---|---|---|---|---|---|---|
| e2e | auth_verify | 606 | 2.8413 | 2.442 | 4.374 | 4.551 | 5.422 | 2.267 |
| e2e | custody_deal | 3 | 1.2743 | 0.904 | 2.111 | 2.111 | 2.111 | 0.808 |
| e2e | keygen | 5 | 6.019 | 6.134 | 7.727 | 7.727 | 7.727 | 4.914 |
| e2e | ledger_apply | 200 | 3.0122 | 2.602 | 4.44 | 4.559 | 4.576 | 2.397 |
| e2e | node_sign | 606 | 99.0743 | 93.766 | 131.066 | 146.418 | 150.227 | 82.814 |
| e2e | refresh_node_compute | 27 | 0.0383 | 0.039 | 0.045 | 0.069 | 0.069 | 0.023 |
| e2e | refresh_round | 27 | 3.1408 | 1.759 | 17.448 | 18.328 | 18.328 | 1.208 |
| e2e | rotation | 2 | 208.874 | 189.377 | 228.371 | 228.371 | 228.371 | 189.377 |
| e2e | tx_latency | 200 | 133.6772 | 128.651 | 184.428 | 229.602 | 244.509 | 96.826 |

`network_e2e_summary` (derived from network_e2e_runs, network_e2e_traffic, network_e2e_samples):

| n | t | submitted | authorized | rejected | failed | wall_s | authorized_per_s | tx_latency_p50_ms | tx_latency_p95_ms | tx_latency_p99_ms | tx_latency_max_ms | tx_bytes_total | bytes_per_tx_node_counters | cpu_ms_per_authorized_tx | cores_busy | refreshes_during_run | rotations_during_run |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 5 | 3 | 200 | 200 | 0 | 0 | 27.1781 | 7.3589 | 128.651 | 184.428 | 229.602 | 244.509 | 66108452 | 330542.3 | 515.7 | 3.795 | 27 | 2 |

Method:

- Lab network 3-of-5, suite mldsa87+slh-shake-256f, refresh every 1000 ms, rotation every 10 refreshes, injected latency mean 0 ms +- 0 ms jitter, loss 0; workload: 200 synthetic data transactions of 256 bytes, submitted one after another as fast as they are authorized through the lab's workload runner (the same code as POST /api/v1/workload/start).
- tx_latency = submission to ledger verdict on the coordinator (signing requests to the nodes, their authorizations back, verification of each, Ledger::apply). Throughput = authorized transactions / wall time of the whole workload.
- Signing fan-out: all (the lab default: every alive node is asked to sign; the first t valid authorizations are used). node_sign and auth_verify samples cover the authorizations the coordinator received before it had t valid ones; with fan-out `all` the remaining nodes still sign, so CPU per transaction includes up to n signatures while bytes count the delivered messages.

Resources while this section ran: wall 27.3 s, process CPU 103.4 s (3.79 cores busy, 15.8% of the machine), RSS peak 48.8 MiB (sampled every 20 ms), heap allocated 851.3 MiB (live peak 22.3 MiB sampled; process peak so far 25.9 MiB).

Not covered:

- Lab network: every node runs in this process and talks plaintext, unauthenticated HTTP over localhost (gap G5 and the lab simplifications in DESIGN.md); latency, jitter and loss are injected by the lab client, not measured on a real network. CPU time and RSS are this whole process (coordinator, every node, the HTTP stack, the sampler thread).
- Bytes are JSON request and response bodies at the serialization layer, including resends of dropped attempts; HTTP headers, TCP/IP overhead and TLS (none in the lab) are not counted. A binary encoding would be smaller.

Raw tables: `network_e2e_samples`, `network_e2e_traffic`, `network_e2e_runs`. Took 27.3 s.

### Lab network: refresh rounds vs committee size, and key-set rotations (`network-refresh`)

Lab refresh rounds for committees 2-of-3, 3-of-5, 6-of-9, 11-of-17, 20-of-33; 3 rotation(s) at 3-of-5.

Findings (computed from the tables):

- n = 3, t = 2: refresh round p50 0.382 ms (p99 0.638 ms) over 2421 rounds, 4.2 KiB and 15 messages per round, 1.28 ms process CPU per round.
- n = 5, t = 3: refresh round p50 0.729 ms (p99 1.078 ms) over 1299 rounds, 16.8 KiB and 35 messages per round, 2.31 ms process CPU per round.
- n = 9, t = 6: refresh round p50 2.136 ms (p99 3.110 ms) over 452 rounds, 90.9 KiB and 99 messages per round, 6.74 ms process CPU per round.
- n = 17, t = 11: refresh round p50 8.516 ms (p99 13.42 ms) over 113 rounds, 594.5 KiB and 323 messages per round, 28.76 ms process CPU per round.
- n = 33, t = 20: refresh round p50 42.56 ms (p99 60.18 ms) over 23 rounds, 4.19 MiB and 1155 messages per round, 148.13 ms process CPU per round.
- Key-set rotation at n = 5, t = 3 (6 rotations): p50 182.7 ms (max 202.9 ms), 614.5 KiB per rotation including the custody re-deal, 453.2 ms process CPU per rotation.

`network_rotation_summary` (derived from network_refresh_samples, network_refresh_traffic, network_refresh_runs):

| n | t | rotations | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | bytes_per_rotation | cpu_ms_per_rotation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 5 | 3 | 6 | 6 | 186.8315 | 182.721 | 202.905 | 202.905 | 202.905 | 181.86 | 629265.5 | 453.1667 |

`network_refresh_latency_summary` (derived from network_refresh_samples):

| phase | series | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms |
|---|---|---|---|---|---|---|---|---|
| refresh-n3 | refresh_node_compute | 2421 | 0.0132 | 0.013 | 0.016 | 0.022 | 0.124 | 0.009 |
| refresh-n3 | refresh_round | 2421 | 0.4076 | 0.382 | 0.555 | 0.638 | 4.585 | 0.293 |
| refresh-n5 | refresh_node_compute | 1299 | 0.0391 | 0.038 | 0.046 | 0.095 | 0.202 | 0.021 |
| refresh-n5 | refresh_round | 1299 | 0.7634 | 0.729 | 0.921 | 1.078 | 9.589 | 0.615 |
| rotation-n5 | rotation | 6 | 186.8315 | 182.721 | 202.905 | 202.905 | 202.905 | 181.86 |
| refresh-n9 | refresh_node_compute | 452 | 0.1171 | 0.115 | 0.145 | 0.178 | 0.284 | 0.079 |
| refresh-n9 | refresh_round | 452 | 2.1996 | 2.136 | 2.4 | 3.11 | 11.707 | 1.89 |
| refresh-n17 | refresh_node_compute | 113 | 0.4265 | 0.421 | 0.469 | 0.574 | 1.106 | 0.32 |
| refresh-n17 | refresh_round | 113 | 8.8626 | 8.516 | 11.131 | 13.422 | 19.298 | 7.854 |
| refresh-n33 | refresh_node_compute | 23 | 1.462 | 1.437 | 1.585 | 2.106 | 2.106 | 1.292 |
| refresh-n33 | refresh_round | 23 | 43.4164 | 42.563 | 47.786 | 60.178 | 60.178 | 38.065 |

`network_refresh_summary` (derived from network_refresh_samples, network_refresh_traffic, network_refresh_runs):

| n | t | rounds | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | bytes_per_round | messages_per_round | cpu_ms_per_round |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 2 | 2421 | 2421 | 0.4076 | 0.382 | 0.555 | 0.638 | 4.585 | 0.293 | 4301.7 | 15 | 1.2842 |
| 5 | 3 | 1299 | 1299 | 0.7634 | 0.729 | 0.921 | 1.078 | 9.589 | 0.615 | 17209.3 | 35 | 2.3095 |
| 9 | 6 | 452 | 452 | 2.1996 | 2.136 | 2.4 | 3.11 | 11.707 | 1.89 | 93036.9 | 99 | 6.7412 |
| 17 | 11 | 113 | 113 | 8.8626 | 8.516 | 11.131 | 13.422 | 19.298 | 7.854 | 608726.9 | 323 | 28.7611 |
| 33 | 20 | 23 | 23 | 43.4164 | 42.563 | 47.786 | 60.178 | 60.178 | 38.065 | 4396126.8 | 1155.0 | 148.1304 |

Method:

- For each committee size: a lab network (suite mldsa87+slh-shake-256f, refresh timer off, automatic rotation off, injected latency mean 0 ms +- 0 ms, loss 0) runs at least 20 manual refresh rounds (deal, validate on every dealer, commit; node to node contributions). At n = 5 it then runs at least 3 manual key-set rotations (prepare on every node, rotation transaction signed by t current keys and applied to the ledger, commit, custody re-deal). Both loops continue until they span bench.cpu_window_ms = 1000 ms (rotations at most 10x the minimum), so the process CPU time per operation is above the OS accounting granularity. The lab signs rotation transactions with its default fan-out (every alive node is asked to sign; the first t valid authorizations are used), so CPU per rotation includes up to n signatures plus n key generations.
- refresh_round = one round as the coordinator sees it; refresh_node_compute = slowest node's compute within a round. Bytes per round = refresh-category traffic over the rounds / rounds; bytes per rotation = rotation + custody (re-deal) traffic / rotations. CPU per operation = process CPU time over the loop / operations.

Resources while this section ran: wall 7.1 s, process CPU 21.0 s (2.94 cores busy, 12.2% of the machine), RSS peak 152.1 MiB (sampled every 20 ms), heap allocated 6.97 GiB (live peak 117.9 MiB sampled; process peak so far 121.6 MiB).

Not covered:

- Lab network: every node runs in this process and talks plaintext, unauthenticated HTTP over localhost (gap G5 and the lab simplifications in DESIGN.md); latency, jitter and loss are injected by the lab client, not measured on a real network. CPU time and RSS are this whole process (coordinator, every node, the HTTP stack, the sampler thread).
- Bytes are JSON request and response bodies at the serialization layer, including resends of dropped attempts; HTTP headers, TCP/IP overhead and TLS (none in the lab) are not counted. A binary encoding would be smaller.

Raw tables: `network_refresh_samples`, `network_refresh_traffic`, `network_refresh_runs`. Took 7.1 s.

### Security-performance tradeoff vs refresh interval (`tradeoff`)

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

Compromise window vs overhead for 7 refresh intervals (16 simulator runs each) at 3-of-5.

Findings (computed from the tables):

- Refresh every 250 ms: custody secret recovered in 0/16 runs; signing capability in 16/16 runs, mean 4000 ms (10.0% of the time). Configured overhead 14400.0 refreshes and 1440.00 rotations per hour = 685.816 CPU-s and 1100.50 MiB per hour.
- Refresh every 500 ms: custody secret recovered in 0/16 runs; signing capability in 16/16 runs, mean 24000 ms (60.0% of the time). Configured overhead 7200.0 refreshes and 720.00 rotations per hour = 342.908 CPU-s and 550.25 MiB per hour.
- Refresh every 1000 ms: custody secret recovered in 0/16 runs; signing capability in 16/16 runs, mean 32000 ms (80.0% of the time). Configured overhead 3600.0 refreshes and 360.00 rotations per hour = 171.454 CPU-s and 275.12 MiB per hour.
- Refresh every 2000 ms: custody secret recovered in 0/16 runs; signing capability in 16/16 runs, mean 36000 ms (90.0% of the time). Configured overhead 1800.0 refreshes and 180.00 rotations per hour = 85.727 CPU-s and 137.56 MiB per hour.
- Refresh every 4000 ms: custody secret recovered in 16/16 runs (mean at 2000 ms); signing capability in 16/16 runs, mean 38000 ms (95.0% of the time; censored at the 40000 ms horizon: no rotation inside the run). Configured overhead 900.0 refreshes and 90.00 rotations per hour = 42.864 CPU-s and 68.78 MiB per hour.
- Refresh every 8000 ms: custody secret recovered in 16/16 runs (mean at 2000 ms); signing capability in 16/16 runs, mean 38000 ms (95.0% of the time; censored at the 40000 ms horizon: no rotation inside the run). Configured overhead 450.0 refreshes and 45.00 rotations per hour = 21.432 CPU-s and 34.39 MiB per hour.
- Refresh never: custody secret recovered in 16/16 runs (mean at 2000 ms); signing capability in 16/16 runs, mean 38000 ms (95.0% of the time; censored at the 40000 ms horizon: no rotation inside the run). Configured overhead 0.0 refreshes and 0.00 rotations per hour = 0.000 CPU-s and 0 B per hour.

`tradeoff_unit_costs` (derived from network_refresh_runs, network_refresh_traffic, refresh_runs):

| source | n | t | quantity | value | unit |
|---|---|---|---|---|---|
| lab network | 5 | 3 | cpu_per_refresh_round | 2.3095 | ms |
| lab network | 5 | 3 | bytes_per_refresh_round | 17209.3 | bytes |
| lab network | 5 | 3 | cpu_per_rotation | 453.1667 | ms |
| lab network | 5 | 3 | bytes_per_rotation | 629265.5 | bytes |
| library | 5 | 3 | cpu_per_refresh_round | 0.2444 | ms |

`tradeoff` (derived from tradeoff_runs, tradeoff_unit_costs):

| refresh_interval_ms | runs | custody_recovered_runs | mean_recovery_time_ms | signing_runs | mean_signing_time_ms | max_longest_signing_ms | signing_time_fraction | refreshes_per_hour | rotations_per_hour | rotation_period_ms | signing_window_censored | refresh_cpu_s_per_hour | refresh_cpu_s_per_hour_library | refresh_bytes_per_hour | rotation_cpu_s_per_hour | rotation_bytes_per_hour | total_cpu_s_per_hour | total_bytes_per_hour | custody_claim | signing_claim |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 250 | 16 | 0 | - | 16 | 4000.0 | 500 | 0.1 | 14400.0 | 1440.0 | 2500 | false | 33.2564 | 3.5193 | 247813513.2 | 652.56 | 906142320.0 | 685.8164 | 1153955833.2 | guaranteed | not guaranteed |
| 500 | 16 | 0 | - | 16 | 24000.0 | 3000 | 0.6 | 7200.0 | 720 | 5000 | false | 16.6282 | 1.7596 | 123906756.6 | 326.28 | 453071160.0 | 342.9082 | 576977916.6 | guaranteed | not guaranteed |
| 1000 | 16 | 0 | - | 16 | 32000.0 | 8000 | 0.8 | 3600.0 | 360 | 10000 | false | 8.3141 | 0.8798 | 61953378.3 | 163.14 | 226535580.0 | 171.4541 | 288488958.3 | guaranteed | not guaranteed |
| 2000 | 16 | 0 | - | 16 | 36000.0 | 18000 | 0.9 | 1800.0 | 180 | 20000 | false | 4.157 | 0.4399 | 30976689.1 | 81.57 | 113267790.0 | 85.727 | 144244479.1 | guaranteed | not guaranteed |
| 4000 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 900 | 90 | 40000 | true | 2.0785 | 0.22 | 15488344.6 | 40.785 | 56633895.0 | 42.8635 | 72122239.6 | not guaranteed | not guaranteed |
| 8000 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 450 | 45 | 80000 | true | 1.0393 | 0.11 | 7744172.3 | 20.3925 | 28316947.5 | 21.4318 | 36061119.8 | not guaranteed | not guaranteed |
| 0 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 0 | 0 | - | true | 0 | 0 | 0 | 0 | 0 | 0 | 0 | not guaranteed | not guaranteed |

Method:

- Simulator: 16 runs per interval (seeds 1..), adversary adaptive-greedy taking 1 node(s) every 1000 ms with capabilities [read-shares, read-seed], 40000 ms simulated per run, tick 250 ms; key-set rotation every 10 refreshes; ratchet FreshEntropy. Compromise window = simulated time during which the adversary held t current signing keys; custody falls when it holds t shares of one epoch.
- Costs measured in this run at n = 5, t = 3 on the lab network: 2.309 ms process CPU and 16.8 KiB per refresh round; 453.2 ms process CPU and 614.5 KiB per key-set rotation (including the custody re-deal). Per hour = configured cadence of the interval (3.6e6 / interval refreshes, rotations = refreshes / rotation_every_refreshes) x cost per operation; refreshes the simulator skipped for lack of live nodes are not subtracted (simulated counts are in tradeoff_runs). Rows whose rotation period is at least the simulated horizon are flagged signing_window_censored: their signing times end with the run, not at a rotation. Totals are left empty when a rotation cost is needed but was not measured. The library column uses the compute-only CPU per round of the refresh section (no serialization or HTTP).

Resources while this section ran: wall 0.2 s, process CPU 0.73 s (no CPU ratio: phase shorter than 1000 ms, below the OS accounting granularity), RSS peak 36.8 MiB (sampled every 20 ms), heap allocated 116.1 MiB (live peak 4.0 MiB sampled; process peak so far 121.6 MiB).

Not covered:

- The compromise window is a simulated operational attack on the simulator's model (perfect erasure unless retained_stale_epochs, no network timing, passive adversary unless malicious-dealer); it is not a measurement of a deployment and performs no cryptanalysis.
- Hourly costs scale per-operation costs measured once in this run on this machine; they ignore idle overhead, contention with transactions, and differences between the lab (one process, localhost HTTP) and separate machines.
- Custody refresh shortens the custody window only; the signing window follows the key-set rotation period (network.rotation_every_refreshes), as DESIGN.md Finding 1 states.

Raw tables: `tradeoff_runs`. Took 0.2 s.


## Run metadata

| field | value |
|---|---|
| run id | 2026-12-06-baseline |
| tool | qstate-eval 0.1.0 |
| started (UTC) | 2026-12-06T10:21:16.080Z |
| finished (UTC) | 2026-12-06T10:23:56.534Z |
| duration | 160.5 s |
| command | qstate-eval all --config scenarios/baseline.toml --set bench.compare_suites=mldsa44,mldsa65,mldsa87,slh-shake-128f,slh-shake-256f,mldsa65+slh-shake-128f --out results --run-id 2026-12-06-baseline |
| scenario file | scenarios/baseline.toml |
| environment overrides | none |
| command-line overrides | bench.compare_suites=mldsa44,mldsa65,mldsa87,slh-shake-128f,slh-shake-256f,mldsa65+slh-shake-128f, report.out_dir=results |
| git commit | c4895b3a84e5e5c3391718a86ea3e48657704d28 |
| build | release (opt-level 3), target x86_64-pc-windows-msvc |
| rustc | rustc 1.100.0 (0ef1bc386 2026-11-09) |
| OS | Windows 11 Pro (kernel 26200) |
| CPU | 13th Gen Intel(R) Core(TM) i7-13700KF (x86_64) |
| cores | 24 logical, 16 physical |
| memory | 32621 MiB |
| worker threads used | 4 |
| memory limit | no memory limit configured; no cgroup memory limit was found for this process |
| heap accounting | cap 0.1.2 (stats) counting allocator over the system allocator |

Crate versions (from Cargo.lock at build time):

| crate | version |
|---|---|
| axum | 0.8.9 |
| cap | 0.1.2 |
| hyper | 1.13.0 |
| ml-dsa | 0.1.2 |
| qstate | 0.1.0 |
| qstate-eval | 0.1.0 |
| qstate-node | 0.1.0 |
| rand | 0.10.4 |
| rand_core | 0.10.1 |
| rayon | 1.12.0 |
| reqwest | 0.13.5 |
| serde_json | 1.0.154 |
| sha3 | 0.12.0 |
| shake | 0.1.0 |
| slh-dsa | 0.2.0 |
| subtle | 2.6.1 |
| sysinfo | 0.40.5 |
| tokio | 1.54.1 |
| toml | 1.2.3+spec-1.1.0 |
| zeroize | 1.9.2 |

Effective configuration (also `config.toml` in this directory):

```toml
[network]
nodes = 5
threshold = 3
suite = "mldsa87+slh-shake-256f"
refresh_interval_ms = 1000
rotation_every_refreshes = 10
worker_threads = 4
memory_limit_mb = 0
ratchet = "fresh-entropy"
sign_fanout = "all"

[network.latency]
mean_ms = 0.0
jitter_ms = 0.0
loss = 0.0
max_attempts = 8
retry_timeout_ms = 50

[workload]
tx_count = 200
rate_per_s = 0
payload_bytes = 256
file = ""

[adversary]
strategy = "adaptive-greedy"
nodes_per_epoch = 1
compromise_every_epochs = 1
capabilities = ["read-shares", "read-seed"]
epochs = 40
runs = 16
seed = 1
targets = []
window_stride = 0
retained_stale_epochs = 0
max_reconstructions = 20000
refresh_sweep_ms = []

[bench]
iterations = 100
warmup = 10
threads = [1, 2, 4, 8]
compare_suites = ["mldsa44", "mldsa65", "mldsa87", "slh-shake-128f", "slh-shake-256f", "mldsa65+slh-shake-128f"]
refresh_nodes = []
scaling_batch = 32
scaling_reps = 3
network_rounds = 20
rotations = 3
cpu_window_ms = 1000

[report]
formats = ["json", "csv", "md", "html"]
out_dir = "results"
```

## Reproduce

- From a checkout of the commit above: `cargo run --release -p qstate-eval -- all --config scenarios/baseline.toml --set bench.compare_suites=mldsa44,mldsa65,mldsa87,slh-shake-128f,slh-shake-256f,mldsa65+slh-shake-128f --out results --run-id 2026-12-06-baseline`.
- With the exact effective configuration of this run: `cargo run --release -p qstate-eval -- all --config results/2026-12-06-baseline/config.toml` (security checks: add the same `--only` list if the command above has one).
- Simulator and security results are seeded (adversary.seed) and repeat exactly; timings depend on the machine and its load.

## Check details

### NIST ACVP conformance of ML-DSA and SLH-DSA (`primitive-conformance`): **PASS**

864 ACVP cases passed, 0 failed, 0 skipped (pre-hash); suite mldsa87+slh-shake-256f covered: true

Evidence:

- ML-DSA-keyGen-FIPS204: 75 cases, 75 passed, 0 failed, 0 skipped.
- ML-DSA-sigGen-FIPS204: 270 cases, 270 passed, 0 failed, 0 skipped.
- ML-DSA-sigVer-FIPS204: 135 cases, 135 passed, 0 failed, 0 skipped.
- SLH-DSA-keyGen-FIPS205: 120 cases, 120 passed, 0 failed, 0 skipped.
- SLH-DSA-sigGen-FIPS205: 96 cases, 96 passed, 0 failed, 0 skipped.
- SLH-DSA-sigVer-FIPS205: 168 cases, 168 passed, 0 failed, 0 skipped.
- 462 of the 864 passing cases went through calls qstate itself makes (keygen from seed, external/pure signing with caller randomness, external/pure verification); the rest exercise the crates' internal and external-mu interfaces.
- Configured suite mldsa87+slh-shake-256f: keyGen, sigGen and sigVer of its parameter set(s) passed on the qstate code path.
- Vectors: the vendored subset in tests/vectors, ACVP-Server commit c719d09ba78c58c8a2083f0967c23fafb2e088bc (MANIFEST.md).

| metric | value |
|---|---|
| `ML-DSA-keyGen-FIPS204.failed` | 0 |
| `ML-DSA-keyGen-FIPS204.passed` | 75 |
| `ML-DSA-sigGen-FIPS204.failed` | 0 |
| `ML-DSA-sigGen-FIPS204.passed` | 270 |
| `ML-DSA-sigVer-FIPS204.failed` | 0 |
| `ML-DSA-sigVer-FIPS204.passed` | 135 |
| `SLH-DSA-keyGen-FIPS205.failed` | 0 |
| `SLH-DSA-keyGen-FIPS205.passed` | 120 |
| `SLH-DSA-sigGen-FIPS205.failed` | 0 |
| `SLH-DSA-sigGen-FIPS205.passed` | 96 |
| `SLH-DSA-sigVer-FIPS205.failed` | 0 |
| `SLH-DSA-sigVer-FIPS205.passed` | 168 |
| `cases_failed` | 0 |
| `cases_passed` | 864 |
| `cases_skipped` | 0 |
| `qstate_path_cases_passed` | 462 |

Not covered:

- ACVP vectors check functional agreement with NIST's reference outputs for these cases. This is not a CMVP / FIPS 140 validation and says nothing about side channels, memory hygiene or randomness quality.
- Pre-hash variants (HashML-DSA, HashSLH-DSA) are not implemented by ml-dsa 0.1.2 / slh-dsa 0.2.0 and are not used by qstate; such groups are reported as skipped when present.
- The vendored vectors are a filtered subset (tests/vectors/MANIFEST.md); scripts/fetch-vectors.(sh|ps1) downloads and verifies the full files and QSTATE_ACVP_DIR / --vectors runs them.

Raw tables: `acvp_groups`. Took 14030 ms.

### Adaptive mobile adversary over time (`adaptive-adversary`): **BOUNDARY**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

custody PASS (0/16 runs recovered), signing BOUNDARY (16/16 runs could sign, mean 32.0 epochs), liveness PASS, integrity PASS

Evidence:

- Scenario: n=5 t=3 k=1 p=1 greedy fresh-entropy E=40 rot=10 caps=read-shares+read-seed custody=seeds (16 runs, seeds 1..16).
- Custody confidentiality: PASS (guaranteed: one share epoch lasts 1 epoch(s); the adversary reaches at most min(reach 5, k 1 x 1 action(s)) = 1 distinct shares of one share epoch < t = 3). Observed: 0/16 runs recovered the custody secret (mean recovery epoch -); static baseline 16/16 (mean epoch 2.0).
- Signing: BOUNDARY (not guaranteed: keys rotate with fresh entropy every 10 epoch(s); the adversary reaches at most min(reach 5, k 1 x 10 action(s)) = 5 keys of one key epoch >= t = 3). Observed: 16/16 runs had signing capability, mean 32.0 signing-capable epochs of 40, longest stretch 8 epochs; static baseline 16/16 runs, mean 38.0, longest 38.
- Liveness: PASS (guaranteed: the adversary cannot crash nodes). Observed: 0/16 runs had epochs with fewer than t live nodes.
- Custody integrity: PASS (guaranteed: dealers are honest (the design's assumption)). Observed: 0/16 runs ended with a corrupted sharing (0 with corruption the all-shares consistency check detected, 0 undetected).
- Cross-epoch share mixes tried by the adversary in the evolving runs: 81920 (0 reconstructed the secret).
- Strategy random: 0/16 runs recovered the secret, 16/16 could sign (mean 26.8 signing epochs, longest 8).
- Strategy fixed[1..k]: 0/16 runs recovered the secret, 0/16 could sign (mean 0.0 signing epochs, longest 0).
- Strategy sliding/k: 0/16 runs recovered the secret, 16/16 could sign (mean 32.0 signing epochs, longest 8).
- Strategy greedy: 0/16 runs recovered the secret, 16/16 could sign (mean 32.0 signing epochs, longest 8).
- Strategy targeted[1..t]: 0/16 runs recovered the secret, 16/16 could sign (mean 32.0 signing epochs, longest 8).

| metric | value |
|---|---|
| `evolving.cross_epoch_mixes_hit` | 0 |
| `evolving.cross_epoch_mixes_tried` | 81920 |
| `evolving.max_longest_signing_run` | 8 |
| `evolving.mean_signing_epochs` | 32 |
| `evolving.recovered_runs` | 0 |
| `evolving.signing_runs` | 16 |
| `runs` | 16 |
| `static.mean_recovered_at_epoch` | 2 |
| `static.mean_signing_epochs` | 38 |
| `static.recovered_runs` | 16 |
| `static.signing_runs` | 16 |
| `strategy.fixed[1..k].recovered_runs` | 0 |
| `strategy.fixed[1..k].signing_runs` | 0 |
| `strategy.greedy.recovered_runs` | 0 |
| `strategy.greedy.signing_runs` | 16 |
| `strategy.random.recovered_runs` | 0 |
| `strategy.random.signing_runs` | 16 |
| `strategy.sliding/k.recovered_runs` | 0 |
| `strategy.sliding/k.signing_runs` | 16 |
| `strategy.targeted[1..t].recovered_runs` | 0 |
| `strategy.targeted[1..t].signing_runs` | 16 |

Not covered:

- Seed-only key model: capability is decided by comparing seeds; the threshold-compromise check signs with real keys.
- Network timing and asynchrony are not modeled (gap G5); one epoch = one refresh interval.
- A non-empty signing window is a lower bound on damage: a signed key-set rotation would make a takeover permanent.

Raw tables: `adaptive_runs`, `strategy_runs`. Took 168 ms.

### Simultaneous threshold compromise (k = t-1, t, t+1) (`threshold-compromise`): **BOUNDARY**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

boundary at k = t = 3: k = 2 compromised nodes give nothing, k >= 3 give the custody secret, signing and an accepted theft transaction

Evidence:

- k = 2: simulator: custody secret not recovered, signing capability no, 0/0 probe signatures verified under the victims' real public keys; ledger fixture: theft transaction signed with 2 key(s) re-derived from copied seeds of the k compromised members rejected.
- k = 3: simulator: custody secret recovered, signing capability yes, 3/3 probe signatures verified under the victims' real public keys; ledger fixture: theft transaction signed with 3 key(s) re-derived from copied seeds of the k compromised members ACCEPTED by the ledger.
- k = 4: simulator: custody secret recovered, signing capability yes, 3/3 probe signatures verified under the victims' real public keys; ledger fixture: theft transaction signed with 3 key(s) re-derived from copied seeds of the k compromised members ACCEPTED by the ledger.
- Suite mldsa87+slh-shake-256f (NIST category 5).

| metric | value |
|---|---|
| `boundary_k` | 3 |
| `n` | 5 |
| `t` | 3 |

Not covered:

- Simultaneous compromise of t nodes is total by design: t-of-n policy authorization cannot survive t stolen keys (no threshold scheme can).
- Probe and theft signatures are real FIPS 204/205 signatures made with keys derived from copied seeds; no signature was forged without a key.
- The simulator run and the ledger fixture use separate key material: the simulator proves capability against its own nodes (probe signatures), the fixture shows what the ledger does with k keys re-derived from the members' copied seeds. The theft row is the policy consequence of k stolen keys (accepted exactly when k >= t), not an independent attack path.

Raw tables: `threshold_compromise`. Took 592 ms.

### Compromise window vs refresh frequency (`compromise-window`): **BOUNDARY**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

custody secret recovered at 4000, 8000, 0 ms, not at 250, 500, 1000, 2000 ms; signing possible at every interval (250, 500, 1000, 2000, 4000, 8000, 0 ms) (0 = never refresh; keys rotate every 10 refreshes)

Evidence:

- Refresh 250 ms: 0/16 runs recovered the custody secret (mean at - ms); 16/16 could sign, mean 4000 ms of signing capability per run (longest stretch 500 ms, 10.0% of the time); configured cadence 14400.0 refreshes and 1440.0 key rotations per hour. BOUNDARY
- Refresh 500 ms: 0/16 runs recovered the custody secret (mean at - ms); 16/16 could sign, mean 24000 ms of signing capability per run (longest stretch 3000 ms, 60.0% of the time); configured cadence 7200.0 refreshes and 720.0 key rotations per hour. BOUNDARY
- Refresh 1000 ms: 0/16 runs recovered the custody secret (mean at - ms); 16/16 could sign, mean 32000 ms of signing capability per run (longest stretch 8000 ms, 80.0% of the time); configured cadence 3600.0 refreshes and 360.0 key rotations per hour. BOUNDARY
- Refresh 2000 ms: 0/16 runs recovered the custody secret (mean at - ms); 16/16 could sign, mean 36000 ms of signing capability per run (longest stretch 18000 ms, 90.0% of the time); configured cadence 1800.0 refreshes and 180.0 key rotations per hour. BOUNDARY
- Refresh 4000 ms: 16/16 runs recovered the custody secret (mean at 2000 ms); 16/16 could sign, mean 38000 ms of signing capability per run (longest stretch 38000 ms, 95.0% of the time; censored: no key rotation within the 40000 ms run, so signing times are cut off by the run's end); configured cadence 900.0 refreshes and 90.0 key rotations per hour. BOUNDARY
- Refresh 8000 ms: 16/16 runs recovered the custody secret (mean at 2000 ms); 16/16 could sign, mean 38000 ms of signing capability per run (longest stretch 38000 ms, 95.0% of the time; censored: no key rotation within the 40000 ms run, so signing times are cut off by the run's end); configured cadence 450.0 refreshes and 45.0 key rotations per hour. BOUNDARY
- Refresh never (static): 16/16 runs recovered the custody secret (mean at 2000 ms); 16/16 could sign, mean 38000 ms of signing capability per run (longest stretch 38000 ms, 95.0% of the time; censored: no key rotation within the 40000 ms run, so signing times are cut off by the run's end); configured cadence 0.0 refreshes and 0.0 key rotations per hour. BOUNDARY
- Adversary speed held fixed: 1 node(s) every 1000 ms; 16 runs of 40000 ms simulated time (160 ticks of 250 ms) per interval, seeds 1..16.
- Keys rotate every 10 completed refreshes (as configured): the signing window follows the rotation period, not the refresh period (DESIGN.md Finding 1).

| metric | value |
|---|---|
| `custody_recovered_intervals_ms` | [4000,8000,0] |
| `custody_safe_intervals_ms` | [250,500,1000,2000] |
| `signing_possible_intervals_ms` | [250,500,1000,2000,4000,8000,0] |
| `signing_safe_intervals_ms` | [] |
| `simulated_ms_per_run` | 40000 |
| `tick_ms` | 250 |

Not covered:

- Refresh overhead in CPU time and bytes per hour is measured by the performance harness (qstate-eval bench), not by this simulation.
- Time is discretized into ticks; the adversary acts at tick boundaries and refreshes happen at the end of a tick.

Raw tables: `window_runs`, `window_sweep`. Took 218 ms.

### Combining historical and current shares (`share-combination`): **PASS**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

0 of 960 historical+current share mixes reconstructed the secret; checked API rejected every mix; negative control caught a relabel-only refresh

Evidence:

- 16 independent 3-of-5 sharings, each refreshed once with the real HJKY round.
- Positive control: t shares of one epoch reconstruct the secret in 16/16 trials (both epochs).
- Checked API: t - 1 historical shares + 1 current share rejected with EpochMismatch in 16/16 trials.
- Raw interpolation of the same mix (epoch tags ignored) gave the secret in 0/16 trials.
- Historical shares relabelled to the current epoch: checked reconstruct accepted them and gave the secret in 0/16 trials; adding one more current share was rejected with InconsistentShares in 16/16 trials.
- Every cross-epoch mix (t distinct indices, shares from both epochs): 960 tried, 0 gave the secret.
- Negative control (a refresh that only relabels epochs, no new polynomial): the mix recovered the secret in 16/16 trials, so the test can see a broken refresh.

| metric | value |
|---|---|
| `cross_epoch_mixes_hit` | 0 |
| `cross_epoch_mixes_tried` | 960 |
| `negative_control_hits` | 16 |
| `trials` | 16 |

Not covered:

- Holds with honest dealers; see malicious-dealer for what a dishonest dealer does to the sharing.
- With perfect erasure; see memory-exposure and the adaptive-adversary capability memory-snapshot for stale copies.
- Tests the library's refresh mechanism (one real HJKY round per trial) at the scenario's n and t; whether a deployment refreshes at all is the scenario's network.refresh_interval_ms.

Raw tables: `share_combination_trials`. Took 1 ms.

### Memory exposure of a node's live state (`memory-exposure`): **BOUNDARY**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

a memory read yields the current epoch's seed, share and salt (what the simulator models); erasure of past buffers is not observable from safe Rust (limitation, not a pass)

Evidence:

- Node with a mldsa87+slh-shake-256f key state evolved 3 times (fresh entropy) and its 3-of-5 custody share refreshed 3 times; snapshot of 2784 bytes in 5 regions (key-state seed, custody share (encoded), commitment salt, public key, epochs).
- Present now: the current epoch's seed, custody share and salt were found in the snapshot (0 of 3 missing). A memory read during an epoch yields that epoch's key and share; that is the capability the simulator models.
- Past-epoch values in the current structures: 0 of 9 (seeds, shares and salts of epochs 0..2). The scanned regions ARE the current values read through the public API, so 0 is expected by construction: this does not show that the old buffers were zeroized (see limitations).
- Negative control: with a retained copy of the previous seed added to the node's structures, the scan found it.
- Simulated erasure failure (1 stale share epoch(s) kept, sliding window of k = 2 < t = 3): with memory-snapshot 16/16 runs recovered the custody secret, without it 0/16.

| metric | value |
|---|---|
| `control_found_retained_seed` | true |
| `current_items_missing` | 0 |
| `past_epoch_items_found` | 0 |
| `sim.recovered_runs_with_snapshot` | 16 |
| `sim.recovered_runs_without_snapshot` | 0 |

Not covered:

- Covers only the node's own structures reachable from safe Rust (seed, share, salt, public key, epochs). It cannot see: swap or page files, freed heap the allocator has not reused, copies made by dependencies, CPU caches and registers, core dumps.
- Not covered and known to leak: ml-dsa 0.1.2 does not zeroize per-signature intermediates (y, rho''); a later read of that residue can expose the ML-DSA half of an already erased key (DESIGN.md G3). slh-dsa 0.2.0 residue was not examined.
- The signing keys' expanded forms (inside ml-dsa / slh-dsa types) are not reachable through the public API, so they are not in the snapshot; they zeroize on drop through the crates' zeroize features.
- Erasure of past buffers is not testable from safe Rust here: the old key state is consumed by evolve() and old shares are overwritten in place, so a zeroization bug would leave the result unchanged. What is tested elsewhere: the library's unit test observes MasterSeed drops during evolve() and checks the bytes were zeroed (src/keys.rs test hooks); allocator remnants are out of scope (DESIGN.md G3).

Raw tables: `memory_snapshot_scan`, `memory_snapshot_sim`. Took 389 ms.

### Malicious refresh dealer (`malicious-dealer`): **BOUNDARY**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

a malicious dealer corrupts the shared secret: the shift attack passes every consistency check, the inconsistent attack is detectable only with more than t shares and without attribution (gap G2)

Evidence:

- shift-secret: after one round, 0/10 t-subsets of the shares reconstruct the real secret (the shared value moved); consistency check over all 5 shares: passed; every holder's new commitment verifies: true. The corruption is invisible to anything that looks only at the shares.
- inconsistent: one error sent to node 2; 4/10 t-subsets still give the real secret (those without node 2); consistency check over all 5 shares: detected (InconsistentShares); commitments verify: true. With exactly t shares nothing can be detected, and InconsistentShares does not say whether the dealer or a holder cheated.
- Pooling every evaluation of one dealing would expose a nonzero constant (shift-secret) or an off-polynomial value (inconsistent), but published evaluations let anyone holding a node's old share compute its new one, defeating the refresh. HJKY avoids this with verifiable secret sharing (Feldman/Pedersen commitments), which rests on discrete logarithms and is not post-quantum: research gap G2.
- Scenario runs with shift-secret: 624 malicious dealings over 16 runs; 16 runs ended with a corrupted sharing (0 detected by the all-shares check, 16 undetected).
- Scenario runs with inconsistent: 624 malicious dealings over 16 runs; 16 runs ended with a corrupted sharing (16 detected by the all-shares check, 0 undetected).

| metric | value |
|---|---|
| `inconsistent.corrupted_runs` | 16 |
| `inconsistent.detected_runs` | 16 |
| `inconsistent.undetected_runs` | 0 |
| `shift-secret.corrupted_runs` | 16 |
| `shift-secret.detected_runs` | 0 |
| `shift-secret.undetected_runs` | 16 |

Not covered:

- The all-shares consistency check is simulator ground truth: in a deployment it needs more than t shares in one place, which reconstructs the secret there.
- Integrity under malicious dealing is not claimed by qstate (honest-dealer assumption, gap G2); this check measures the damage, it does not mitigate it.

Raw tables: `malicious_dealer_demo`, `malicious_dealer_runs`. Took 75 ms.

### Replay attacks on the ledger (`replay`): **PASS**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

12/12 replay, reorder, expiry and stale-epoch steps behaved as specified

Evidence:

- honest transfer (nonce 0): expected applied, observed applied
- same-chain replay of the applied transaction: expected BadNonce, observed BadNonce
- cross-chain replay on a chain with the same accounts (chain 2): expected WrongChain, observed WrongChain
- reordered: nonce 2 before nonce 1: expected BadNonce, observed BadNonce
- nonce 1 (fills the gap): expected applied, observed applied
- nonce 2 after the gap is filled: expected applied, observed applied
- expired transaction (valid through the previous height): expected Expired, observed Expired
- key-set rotation epoch 0 -> 1 signed by t current members: expected applied, observed applied
- stale epoch: new transaction under the retired key set (epoch 0): expected EpochMismatch, observed EpochMismatch
- retired keys signing for the new epoch: expected Unauthorized(Policy), observed Unauthorized(Policy)
- positive control: new keys, new epoch: expected applied, observed applied
- replay of a pre-rotation transaction after the rotation (epoch checked before nonce): expected EpochMismatch, observed EpochMismatch
- Account: 3-of-5 key set of suite mldsa87+slh-shake-256f; chain id 1 (cross-chain ledger: chain id 2).

| metric | value |
|---|---|
| `steps` | 12 |
| `steps_as_expected` | 12 |

Not covered:

- Ledger rules only (chain id, expiry, key-set epoch, strict sequential nonces). Mempool and network-level replay handling (deduplicate by wtxid) is the integrator's job.

Raw tables: `replay_steps`. Took 940 ms.

### Equivocating signer (`equivocating-signer`): **PASS**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

an equivocating minority cannot authorize a conflicting transaction; t colluders can, but each nonce applies once (9/9 steps as expected)

Evidence:

- member 0 signs two conflicting transfers for nonce 0 (both signatures individually valid): expected true, observed true
- conflicting transfer B with only the equivocator's signature: expected Unauthorized(ThresholdNotMet), observed Unauthorized(ThresholdNotMet)
- transfer A with t signatures: expected applied, observed applied
- transfer B after A: expected BadNonce, observed BadNonce
- t colluding members: conflicting A' valid before ordering: expected valid, observed valid
- t colluding members: conflicting B' valid before ordering: expected valid, observed valid
- apply B' first: expected applied, observed applied
- apply A' second (double spend attempt): expected BadNonce, observed BadNonce
- payee balance after both pairs (1 + 998, nothing applied twice): expected 999, observed 999
- Two valid conflicting authorizations from one member are evidence of equivocation that anyone can check, but qstate has no slashing or evidence handling: the 3-of-5 policy only guarantees that fewer than t equivocators cannot authorize anything and that a nonce is used once.

| metric | value |
|---|---|
| `steps` | 9 |

Not covered:

- Which of two fully authorized conflicting transactions wins is decided by ordering (the ledger applies the first), not by the protocol.

Raw tables: `equivocation_steps`. Took 396 ms.

### Junk authorizations (`junk-authorization`): **PASS**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

every junk, out-of-range, duplicate or misattributed authorization was rejected and the honest variant still applied (9/9 steps as expected)

Evidence:

- valid transaction plus one junk authorization (real member key, wrong message): expected Unauthorized(Policy), observed Unauthorized(Policy)
- junk variant keeps the txid: expected true, observed true
- junk variant gets a different wtxid: expected true, observed true
- honest variant still applies after the junk variant was rejected: expected applied, observed applied
- t authorizations, all over the wrong message: expected Unauthorized(Policy), observed Unauthorized(Policy)
- signer index outside the key set: expected Unauthorized(Policy), observed Unauthorized(Policy)
- the same member's authorization counted twice: expected Unauthorized(Policy), observed Unauthorized(Policy)
- a member's signature presented under another member's index: expected Unauthorized(Policy), observed Unauthorized(Policy)
- positive control: the honest authorizations: expected applied, observed applied
- Verification is strict: any failing authorization rejects the transaction, so anyone relaying it can turn a valid transaction into a rejected one with the same txid. Relays and mempools must deduplicate by wtxid (DESIGN.md, policy notes).

| metric | value |
|---|---|
| `steps` | 9 |

Raw tables: `junk_steps`. Took 568 ms.

### Node failures, liveness and recovery (`node-failures`): **BOUNDARY**

_simulated operational attack (classical simulation; no quantum cryptanalysis performed)_

liveness boundary at 3 crashed nodes (n - t + 1): up to 2 crashes tolerated for signing, seed recovery and refresh; everything resumed after the outage

Evidence:

- 3-of-5: with up to 2 crashed nodes the live nodes signed, recovered the crashed node's seed (the derived public key matched the key set) and could run a refresh; from 3 crashed nodes on, each of the three failed as specified (rows in node_failures).
- After the outage, with all nodes back, a 3-signature transaction: applied.
- Simulated crash only, k = 2 per epoch: mean 0.0 of 40 epochs without liveness, mean 0.0 refreshes skipped, custody secret recovered in 0/16 runs.
- Simulated crash only, k = 3 per epoch: mean 40.0 of 40 epochs without liveness, mean 39.0 refreshes skipped, custody secret recovered in 0/16 runs.

| metric | value |
|---|---|
| `liveness_boundary_crashed` | 3 |
| `max_crashed_with_liveness` | 2 |

Not covered:

- Crashes are modeled as nodes being unavailable; no network partitions, Byzantine timing or message loss (latency settings are used by the networked node, gap G5).
- Seed recovery reconstructs the seed transiently in this process (Layer B by design); it is compared through the derived public key only.
- Recovering a node's custody share (as opposed to its seed) is done by re-dealing in the demo; HJKY share recovery is not implemented.

Raw tables: `node_failures`, `crash_sim_runs`. Took 592 ms.

## Tables

Every number above is computed from these tables: raw samples as recorded, and summary tables derived from them (marked). Up to 60 rows per table are shown here; `csv/<table>.csv`, `json/<table>.json` and `results.json` hold every row.

### `acvp_groups`

One NIST ACVP test group run through ml-dsa 0.1.2 / slh-dsa 0.2.0; qstate_path = the call qstate itself makes. (114 rows; raw samples)

| set | tg_id | parameter_set | mode | api | qstate_path | cases | passed | failed | skipped | skip_reason | failed_tc_ids |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-keyGen-FIPS204 | 1 | ML-DSA-44 | keyGen (from seed) | ml_dsa::SigningKey::from_seed + pkEncode/skEncode | true | 25 | 25 | 0 | 0 | - |  |
| ML-DSA-keyGen-FIPS204 | 2 | ML-DSA-65 | keyGen (from seed) | ml_dsa::SigningKey::from_seed + pkEncode/skEncode | true | 25 | 25 | 0 | 0 | - |  |
| ML-DSA-keyGen-FIPS204 | 3 | ML-DSA-87 | keyGen (from seed) | ml_dsa::SigningKey::from_seed + pkEncode/skEncode | true | 25 | 25 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 1 | ML-DSA-44 | external/pure/deterministic | ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd) | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 3 | ML-DSA-65 | external/pure/deterministic | ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd) | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 5 | ML-DSA-87 | external/pure/deterministic | ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd) | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 7 | ML-DSA-44 | internal/external-mu/deterministic | ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized} | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 8 | ML-DSA-44 | internal/deterministic | ml_dsa::ExpandedSigningKey::sign_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 9 | ML-DSA-65 | internal/external-mu/deterministic | ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized} | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 10 | ML-DSA-65 | internal/deterministic | ml_dsa::ExpandedSigningKey::sign_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 11 | ML-DSA-87 | internal/external-mu/deterministic | ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized} | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 12 | ML-DSA-87 | internal/deterministic | ml_dsa::ExpandedSigningKey::sign_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 13 | ML-DSA-44 | external/pure/hedged | ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd) | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 15 | ML-DSA-65 | external/pure/hedged | ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd) | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 17 | ML-DSA-87 | external/pure/hedged | ml_dsa::ExpandedSigningKey::sign_randomized(M, ctx, rnd) | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 19 | ML-DSA-44 | internal/external-mu/hedged | ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized} | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 20 | ML-DSA-44 | internal/hedged | ml_dsa::ExpandedSigningKey::sign_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 21 | ML-DSA-65 | internal/external-mu/hedged | ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized} | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 22 | ML-DSA-65 | internal/hedged | ml_dsa::ExpandedSigningKey::sign_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 23 | ML-DSA-87 | internal/external-mu/hedged | ml_dsa::ExpandedSigningKey::sign_mu_{deterministic,randomized} | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigGen-FIPS204 | 24 | ML-DSA-87 | internal/hedged | ml_dsa::ExpandedSigningKey::sign_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 1 | ML-DSA-44 | external/pure | ml_dsa::VerifyingKey::verify_with_context | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 3 | ML-DSA-65 | external/pure | ml_dsa::VerifyingKey::verify_with_context | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 5 | ML-DSA-87 | external/pure | ml_dsa::VerifyingKey::verify_with_context | true | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 7 | ML-DSA-44 | internal/external-mu | ml_dsa::VerifyingKey::verify_mu | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 8 | ML-DSA-44 | internal | ml_dsa::VerifyingKey::verify_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 9 | ML-DSA-65 | internal/external-mu | ml_dsa::VerifyingKey::verify_mu | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 10 | ML-DSA-65 | internal | ml_dsa::VerifyingKey::verify_internal | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 11 | ML-DSA-87 | internal/external-mu | ml_dsa::VerifyingKey::verify_mu | false | 15 | 15 | 0 | 0 | - |  |
| ML-DSA-sigVer-FIPS204 | 12 | ML-DSA-87 | internal | ml_dsa::VerifyingKey::verify_internal | false | 15 | 15 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 1 | SLH-DSA-SHA2-128s | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 2 | SLH-DSA-SHAKE-128s | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 3 | SLH-DSA-SHA2-128f | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 4 | SLH-DSA-SHAKE-128f | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 5 | SLH-DSA-SHA2-192s | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 6 | SLH-DSA-SHAKE-192s | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 7 | SLH-DSA-SHA2-192f | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 8 | SLH-DSA-SHAKE-192f | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 9 | SLH-DSA-SHA2-256s | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 10 | SLH-DSA-SHAKE-256s | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 11 | SLH-DSA-SHA2-256f | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-keyGen-FIPS205 | 12 | SLH-DSA-SHAKE-256f | keyGen (from seed) | slh_dsa::SigningKey::slh_keygen_internal | true | 10 | 10 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 1 | SLH-DSA-SHA2-128f | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 3 | SLH-DSA-SHA2-192f | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 5 | SLH-DSA-SHA2-256f | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 7 | SLH-DSA-SHAKE-128f | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 9 | SLH-DSA-SHAKE-192f | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 11 | SLH-DSA-SHAKE-256f | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 13 | SLH-DSA-SHA2-128f | internal/deterministic | slh_dsa::SigningKey::slh_sign_internal | false | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 14 | SLH-DSA-SHA2-192f | internal/deterministic | slh_dsa::SigningKey::slh_sign_internal | false | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 15 | SLH-DSA-SHA2-256f | internal/deterministic | slh_dsa::SigningKey::slh_sign_internal | false | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 16 | SLH-DSA-SHAKE-128f | internal/deterministic | slh_dsa::SigningKey::slh_sign_internal | false | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 17 | SLH-DSA-SHAKE-192f | internal/deterministic | slh_dsa::SigningKey::slh_sign_internal | false | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 18 | SLH-DSA-SHAKE-256f | internal/deterministic | slh_dsa::SigningKey::slh_sign_internal | false | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 19 | SLH-DSA-SHA2-128s | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 21 | SLH-DSA-SHA2-192s | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 23 | SLH-DSA-SHA2-256s | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 25 | SLH-DSA-SHAKE-128s | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 27 | SLH-DSA-SHAKE-192s | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |
| SLH-DSA-sigGen-FIPS205 | 29 | SLH-DSA-SHAKE-256s | external/pure/deterministic | slh_dsa::SigningKey::try_sign_with_context(M, ctx, Some(opt_rand)) | true | 2 | 2 | 0 | 0 | - |  |

(54 more rows in `csv/acvp_groups.csv`)

### `adaptive_runs`

One simulator run of the configured scenario (variant evolving) and of its static baseline (no refresh, static keys, same randomness). (32 rows; raw samples)

| run | seed | variant | strategy | secret_recovered | recovered_at_epoch | signing_epochs | longest_signing_run | first_signing_epoch | max_shares_one_share_epoch | distinct_nodes_corrupted | shares_captured | cross_epoch_mixes_tried | cross_epoch_mixes_hit | epochs_without_liveness | refreshes_completed | refreshes_skipped | key_evolutions | malicious_dealings | corrupted_from_share_epoch | corrupted_detected_epochs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 1 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 0 | 1 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 1 | 2 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 1 | 2 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 2 | 3 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 2 | 3 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 3 | 4 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 3 | 4 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 4 | 5 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 4 | 5 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 5 | 6 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 5 | 6 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 6 | 7 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 6 | 7 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 7 | 8 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 7 | 8 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 8 | 9 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 8 | 9 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 9 | 10 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 9 | 10 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 10 | 11 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 10 | 11 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 11 | 12 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 11 | 12 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 12 | 13 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 12 | 13 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 13 | 14 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 13 | 14 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 14 | 15 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 14 | 15 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |
| 15 | 16 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 15 | 16 | static-baseline | greedy | true | 2 | 38 | 38 | 2 | 5 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 0 |

### `strategy_runs`

The configured scenario re-run with each adversary strategy (evolving system only). (80 rows; raw samples)

| run | seed | variant | strategy | secret_recovered | recovered_at_epoch | signing_epochs | longest_signing_run | first_signing_epoch | max_shares_one_share_epoch | distinct_nodes_corrupted | shares_captured | cross_epoch_mixes_tried | cross_epoch_mixes_hit | epochs_without_liveness | refreshes_completed | refreshes_skipped | key_evolutions | malicious_dealings | corrupted_from_share_epoch | corrupted_detected_epochs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 1 | evolving | random | false | - | 30 | 8 | 4 | 1 | 5 | 40 | 4700 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 1 | 2 | evolving | random | false | - | 27 | 8 | 3 | 1 | 5 | 40 | 4834 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 2 | 3 | evolving | random | false | - | 23 | 6 | 4 | 1 | 5 | 40 | 4106 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 3 | 4 | evolving | random | false | - | 24 | 7 | 7 | 1 | 5 | 40 | 4880 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 4 | 5 | evolving | random | false | - | 24 | 8 | 6 | 1 | 5 | 40 | 4586 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 5 | 6 | evolving | random | false | - | 26 | 8 | 3 | 1 | 5 | 40 | 4874 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 6 | 7 | evolving | random | false | - | 25 | 8 | 2 | 1 | 5 | 40 | 4130 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 7 | 8 | evolving | random | false | - | 28 | 8 | 2 | 1 | 5 | 40 | 4792 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 8 | 9 | evolving | random | false | - | 28 | 8 | 3 | 1 | 5 | 40 | 3938 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 9 | 10 | evolving | random | false | - | 23 | 7 | 3 | 1 | 5 | 40 | 4908 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 10 | 11 | evolving | random | false | - | 25 | 8 | 2 | 1 | 5 | 40 | 4750 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 11 | 12 | evolving | random | false | - | 30 | 8 | 3 | 1 | 5 | 40 | 4934 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 12 | 13 | evolving | random | false | - | 28 | 7 | 3 | 1 | 5 | 40 | 4954 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 13 | 14 | evolving | random | false | - | 29 | 8 | 2 | 1 | 5 | 40 | 4720 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 14 | 15 | evolving | random | false | - | 27 | 7 | 3 | 1 | 5 | 40 | 4750 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 15 | 16 | evolving | random | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 4486 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 0 | 1 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 1 | 2 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 2 | 3 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 3 | 4 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 4 | 5 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 5 | 6 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 6 | 7 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 7 | 8 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 8 | 9 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 9 | 10 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 10 | 11 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 11 | 12 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 12 | 13 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 13 | 14 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 14 | 15 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 15 | 16 | evolving | fixed[1..k] | false | - | 0 | 0 | - | 1 | 1 | 40 | 0 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 0 | 1 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 1 | 2 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 2 | 3 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 3 | 4 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 4 | 5 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 5 | 6 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 6 | 7 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 7 | 8 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 8 | 9 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 9 | 10 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 10 | 11 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 11 | 12 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 12 | 13 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 13 | 14 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 14 | 15 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 15 | 16 | evolving | sliding/k | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 0 | 1 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 1 | 2 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 2 | 3 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 3 | 4 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 4 | 5 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 5 | 6 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 6 | 7 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 7 | 8 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 8 | 9 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 9 | 10 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 10 | 11 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |
| 11 | 12 | evolving | greedy | false | - | 32 | 8 | 2 | 1 | 5 | 40 | 5120 | 0 | 0 | 39 | 0 | 3 | 0 | - | 0 |

(20 more rows in `csv/strategy_runs.csv`)

### `threshold_compromise`

k nodes compromised simultaneously in one epoch: simulator outcome with real keys of the configured suite, and a theft transaction on a ledger fixture signed with keys re-derived from the seeds a read-seed adversary copies from the fixture's k compromised members (at most t used). (3 rows; raw samples)

| k | t | n | secret_recovered | can_sign | probe_signatures_attempted | probe_signatures_verified | theft_tx_signatures | theft_tx_accepted | theft_tx_rejection |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 3 | 5 | false | false | 0 | 0 | 2 | false | not authorized: threshold not met: need 3, got 2 |
| 3 | 3 | 5 | true | true | 3 | 3 | 3 | true | - |
| 4 | 3 | 5 | true | true | 3 | 3 | 3 | true | - |

### `window_runs`

One simulator run per refresh interval at fixed adversary speed; times = epochs x tick. (112 rows; raw samples)

| refresh_interval_ms | refresh_period_ticks | tick_ms | run | seed | secret_recovered | recovered_at_epoch | recovery_time_ms | signing_epochs | signing_time_ms | longest_signing_ms | refreshes_completed | refreshes_skipped | key_evolutions |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 250 | 1 | 250 | 0 | 1 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 1 | 2 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 2 | 3 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 3 | 4 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 4 | 5 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 5 | 6 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 6 | 7 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 7 | 8 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 8 | 9 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 9 | 10 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 10 | 11 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 11 | 12 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 12 | 13 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 13 | 14 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 14 | 15 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 250 | 15 | 16 | false | - | - | 16 | 4000 | 500 | 159 | 0 | 15 |
| 500 | 2 | 250 | 0 | 1 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 1 | 2 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 2 | 3 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 3 | 4 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 4 | 5 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 5 | 6 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 6 | 7 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 7 | 8 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 8 | 9 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 9 | 10 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 10 | 11 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 11 | 12 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 12 | 13 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 13 | 14 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 14 | 15 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 250 | 15 | 16 | false | - | - | 96 | 24000 | 3000 | 79 | 0 | 7 |
| 1000 | 4 | 250 | 0 | 1 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 1 | 2 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 2 | 3 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 3 | 4 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 4 | 5 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 5 | 6 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 6 | 7 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 7 | 8 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 8 | 9 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 9 | 10 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 10 | 11 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 11 | 12 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 12 | 13 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 13 | 14 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 14 | 15 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 250 | 15 | 16 | false | - | - | 128 | 32000 | 8000 | 39 | 0 | 3 |
| 2000 | 8 | 250 | 0 | 1 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 1 | 2 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 2 | 3 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 3 | 4 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 4 | 5 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 5 | 6 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 6 | 7 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 7 | 8 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 8 | 9 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 9 | 10 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 10 | 11 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 250 | 11 | 12 | false | - | - | 144 | 36000 | 18000 | 19 | 0 | 1 |

(52 more rows in `csv/window_runs.csv`)

### `window_sweep`

Per refresh interval, derived from window_runs: compromise window in time; refresh and key-rotation rates are the configured cadence (window_runs has the simulated counts); signing_window_censored marks rows with no rotation inside the simulated horizon. (7 rows; raw samples)

| refresh_interval_ms | runs | recovered_runs | mean_recovery_time_ms | signing_runs | mean_signing_time_ms | max_longest_signing_ms | signing_time_fraction | refreshes_per_hour | key_evolutions_per_hour | rotation_period_ms | signing_window_censored | custody_claim | signing_claim |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 250 | 16 | 0 | - | 16 | 4000.0 | 500 | 0.1 | 14400.0 | 1440.0 | 2500 | false | guaranteed | not guaranteed |
| 500 | 16 | 0 | - | 16 | 24000.0 | 3000 | 0.6 | 7200.0 | 720 | 5000 | false | guaranteed | not guaranteed |
| 1000 | 16 | 0 | - | 16 | 32000.0 | 8000 | 0.8 | 3600.0 | 360 | 10000 | false | guaranteed | not guaranteed |
| 2000 | 16 | 0 | - | 16 | 36000.0 | 18000 | 0.9 | 1800.0 | 180 | 20000 | false | guaranteed | not guaranteed |
| 4000 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 900 | 90 | 40000 | true | not guaranteed | not guaranteed |
| 8000 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 450 | 45 | 80000 | true | not guaranteed | not guaranteed |
| 0 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 0 | 0 | - | true | not guaranteed | not guaranteed |

### `share_combination_trials`

One fresh t-of-n sharing of a random 32-byte secret refreshed once (epoch 0 -> 1); historical (epoch 0) and current (epoch 1) shares combined every way. (16 rows; raw samples)

| trial | same_epoch_controls_ok | checked_mix_rejected_with | raw_mix_gives_secret | relabelled_mix_gives_secret | relabelled_plus_extra_rejected_with | cross_epoch_mixes_tried | cross_epoch_mixes_hit | exhaustive | relabel_only_control_hit |
|---|---|---|---|---|---|---|---|---|---|
| 0 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 1 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 2 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 3 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 4 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 5 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 6 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 7 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 8 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 9 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 10 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 11 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 12 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 13 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 14 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |
| 15 | true | EpochMismatch | false | false | InconsistentShares | 60 | 0 | true | true |

### `memory_snapshot_scan`

Secret state of one node per epoch (identified by a hash recorded before erasure) searched for in a snapshot of the node's live structures taken in the last epoch (every window of the item's length, compared by SHA3-256). (12 rows; raw samples)

| epoch | item | bytes | is_current_epoch | found_in_snapshot | found_in_control_snapshot |
|---|---|---|---|---|---|
| 0 | seed | 32 | false | false | false |
| 0 | custody share | 32 | false | false | false |
| 0 | commitment salt | 32 | false | false | false |
| 1 | seed | 32 | false | false | false |
| 1 | custody share | 32 | false | false | false |
| 1 | commitment salt | 32 | false | false | false |
| 2 | seed | 32 | false | false | true |
| 2 | custody share | 32 | false | false | false |
| 2 | commitment salt | 32 | false | false | false |
| 3 | seed | 32 | true | true | true |
| 3 | custody share | 32 | true | true | true |
| 3 | commitment salt | 32 | true | true | true |

### `memory_snapshot_sim`

Simulated erasure failure (nodes keep stale shares) against a sliding-window adversary, with and without the memory-snapshot capability. (32 rows; raw samples)

| capabilities | k | retained_stale_epochs | run | seed | secret_recovered | recovered_at_epoch |
|---|---|---|---|---|---|---|
| read-shares+read-seed+memory-snapshot | 2 | 1 | 0 | 1 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 1 | 2 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 2 | 3 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 3 | 4 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 4 | 5 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 5 | 6 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 6 | 7 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 7 | 8 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 8 | 9 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 9 | 10 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 10 | 11 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 11 | 12 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 12 | 13 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 13 | 14 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 14 | 15 | true | 1 |
| read-shares+read-seed+memory-snapshot | 2 | 1 | 15 | 16 | true | 1 |
| read-shares+read-seed | 2 | 1 | 0 | 1 | false | - |
| read-shares+read-seed | 2 | 1 | 1 | 2 | false | - |
| read-shares+read-seed | 2 | 1 | 2 | 3 | false | - |
| read-shares+read-seed | 2 | 1 | 3 | 4 | false | - |
| read-shares+read-seed | 2 | 1 | 4 | 5 | false | - |
| read-shares+read-seed | 2 | 1 | 5 | 6 | false | - |
| read-shares+read-seed | 2 | 1 | 6 | 7 | false | - |
| read-shares+read-seed | 2 | 1 | 7 | 8 | false | - |
| read-shares+read-seed | 2 | 1 | 8 | 9 | false | - |
| read-shares+read-seed | 2 | 1 | 9 | 10 | false | - |
| read-shares+read-seed | 2 | 1 | 10 | 11 | false | - |
| read-shares+read-seed | 2 | 1 | 11 | 12 | false | - |
| read-shares+read-seed | 2 | 1 | 12 | 13 | false | - |
| read-shares+read-seed | 2 | 1 | 13 | 14 | false | - |
| read-shares+read-seed | 2 | 1 | 14 | 15 | false | - |
| read-shares+read-seed | 2 | 1 | 15 | 16 | false | - |

### `malicious_dealer_demo`

One real refresh round in which node 1 deals maliciously, on a fresh t-of-n sharing of a random secret. (2 rows; raw samples)

| attack | n | t | t_subsets | t_subsets_giving_secret | all_n_consistency_check | commitments_verify | pooled_dealing_constant_is_zero | pooled_dealing_consistent | victim |
|---|---|---|---|---|---|---|---|---|---|
| shift-secret | 5 | 3 | 10 | 0 | passed | true | false | true | 2 |
| inconsistent | 5 | 3 | 10 | 4 | detected (InconsistentShares) | true | false | false | 2 |

### `malicious_dealer_runs`

The configured scenario with the malicious-dealer capability added (adversary also keeps its configured capabilities). (32 rows; raw samples)

| attack | run | seed | malicious_dealings | corrupted_from_share_epoch | detected_share_epochs | undetected_share_epochs | secret_recovered |
|---|---|---|---|---|---|---|---|
| shift-secret | 0 | 1 | 39 | 1 | 0 | 39 | false |
| shift-secret | 1 | 2 | 39 | 1 | 0 | 39 | false |
| shift-secret | 2 | 3 | 39 | 1 | 0 | 39 | false |
| shift-secret | 3 | 4 | 39 | 1 | 0 | 39 | false |
| shift-secret | 4 | 5 | 39 | 1 | 0 | 39 | false |
| shift-secret | 5 | 6 | 39 | 1 | 0 | 39 | false |
| shift-secret | 6 | 7 | 39 | 1 | 0 | 39 | false |
| shift-secret | 7 | 8 | 39 | 1 | 0 | 39 | false |
| shift-secret | 8 | 9 | 39 | 1 | 0 | 39 | false |
| shift-secret | 9 | 10 | 39 | 1 | 0 | 39 | false |
| shift-secret | 10 | 11 | 39 | 1 | 0 | 39 | false |
| shift-secret | 11 | 12 | 39 | 1 | 0 | 39 | false |
| shift-secret | 12 | 13 | 39 | 1 | 0 | 39 | false |
| shift-secret | 13 | 14 | 39 | 1 | 0 | 39 | false |
| shift-secret | 14 | 15 | 39 | 1 | 0 | 39 | false |
| shift-secret | 15 | 16 | 39 | 1 | 0 | 39 | false |
| inconsistent | 0 | 1 | 39 | 1 | 39 | 0 | false |
| inconsistent | 1 | 2 | 39 | 1 | 39 | 0 | false |
| inconsistent | 2 | 3 | 39 | 1 | 39 | 0 | false |
| inconsistent | 3 | 4 | 39 | 1 | 39 | 0 | false |
| inconsistent | 4 | 5 | 39 | 1 | 39 | 0 | false |
| inconsistent | 5 | 6 | 39 | 1 | 39 | 0 | false |
| inconsistent | 6 | 7 | 39 | 1 | 39 | 0 | false |
| inconsistent | 7 | 8 | 39 | 1 | 39 | 0 | false |
| inconsistent | 8 | 9 | 39 | 1 | 39 | 0 | false |
| inconsistent | 9 | 10 | 39 | 1 | 39 | 0 | false |
| inconsistent | 10 | 11 | 39 | 1 | 39 | 0 | false |
| inconsistent | 11 | 12 | 39 | 1 | 39 | 0 | false |
| inconsistent | 12 | 13 | 39 | 1 | 39 | 0 | false |
| inconsistent | 13 | 14 | 39 | 1 | 39 | 0 | false |
| inconsistent | 14 | 15 | 39 | 1 | 39 | 0 | false |
| inconsistent | 15 | 16 | 39 | 1 | 39 | 0 | false |

### `replay_steps`

Replay attempts against the ledger state machine, in order, with real signatures. (12 rows; raw samples)

| step | attack | expected | observed | as_expected |
|---|---|---|---|---|
| 1 | honest transfer (nonce 0) | applied | applied | true |
| 2 | same-chain replay of the applied transaction | BadNonce | BadNonce | true |
| 3 | cross-chain replay on a chain with the same accounts (chain 2) | WrongChain | WrongChain | true |
| 4 | reordered: nonce 2 before nonce 1 | BadNonce | BadNonce | true |
| 5 | nonce 1 (fills the gap) | applied | applied | true |
| 6 | nonce 2 after the gap is filled | applied | applied | true |
| 7 | expired transaction (valid through the previous height) | Expired | Expired | true |
| 8 | key-set rotation epoch 0 -> 1 signed by t current members | applied | applied | true |
| 9 | stale epoch: new transaction under the retired key set (epoch 0) | EpochMismatch | EpochMismatch | true |
| 10 | retired keys signing for the new epoch | Unauthorized(Policy) | Unauthorized(Policy) | true |
| 11 | positive control: new keys, new epoch | applied | applied | true |
| 12 | replay of a pre-rotation transaction after the rotation (epoch checked before nonce) | EpochMismatch | EpochMismatch | true |

### `equivocation_steps`

Conflicting transactions for the same nonce, signed by an equivocating member and by colluding members. (9 rows; raw samples)

| step | attack | expected | observed | as_expected |
|---|---|---|---|---|
| 1 | member 0 signs two conflicting transfers for nonce 0 (both signatures individually valid) | true | true | true |
| 2 | conflicting transfer B with only the equivocator's signature | Unauthorized(ThresholdNotMet) | Unauthorized(ThresholdNotMet) | true |
| 3 | transfer A with t signatures | applied | applied | true |
| 4 | transfer B after A | BadNonce | BadNonce | true |
| 5 | t colluding members: conflicting A' valid before ordering | valid | valid | true |
| 6 | t colluding members: conflicting B' valid before ordering | valid | valid | true |
| 7 | apply B' first | applied | applied | true |
| 8 | apply A' second (double spend attempt) | BadNonce | BadNonce | true |
| 9 | payee balance after both pairs (1 + 998, nothing applied twice) | 999 | 999 | true |

### `junk_steps`

Malformed or wrong authorizations attached to a transaction. (9 rows; raw samples)

| step | attack | expected | observed | as_expected |
|---|---|---|---|---|
| 1 | valid transaction plus one junk authorization (real member key, wrong message) | Unauthorized(Policy) | Unauthorized(Policy) | true |
| 2 | junk variant keeps the txid | true | true | true |
| 3 | junk variant gets a different wtxid | true | true | true |
| 4 | honest variant still applies after the junk variant was rejected | applied | applied | true |
| 5 | t authorizations, all over the wrong message | Unauthorized(Policy) | Unauthorized(Policy) | true |
| 6 | signer index outside the key set | Unauthorized(Policy) | Unauthorized(Policy) | true |
| 7 | the same member's authorization counted twice | Unauthorized(Policy) | Unauthorized(Policy) | true |
| 8 | a member's signature presented under another member's index | Unauthorized(Policy) | Unauthorized(Policy) | true |
| 9 | positive control: the honest authorizations | applied | applied | true |

### `node_failures`

c of n nodes crashed at once (the last c): can the live nodes sign, recover the crashed node's seed from custody shares, and run a refresh? (6 rows; raw samples)

| crashed | live | signing | signing_expected | seed_recovery | seed_recovery_expected | refresh | refresh_expected |
|---|---|---|---|---|---|---|---|
| 0 | 5 | applied | applied | n/a (nothing crashed) | n/a (nothing crashed) | ok | ok |
| 1 | 4 | applied | applied | recovered (key matches) | recovered (key matches) | ok | ok |
| 2 | 3 | applied | applied | recovered (key matches) | recovered (key matches) | ok | ok |
| 3 | 2 | Unauthorized(ThresholdNotMet) | Unauthorized(ThresholdNotMet) | NotEnoughShares | NotEnoughShares | NotEnoughShares | NotEnoughShares |
| 4 | 1 | Unauthorized(ThresholdNotMet) | Unauthorized(ThresholdNotMet) | NotEnoughShares | NotEnoughShares | NotEnoughShares | NotEnoughShares |
| 5 | 0 | no live signer | no live signer | no live custodian | no live custodian | no live node | no live node |

### `crash_sim_runs`

Simulated adversary with the crash capability (and, in the last variant, also reading state). (32 rows; raw samples)

| variant | k | run | seed | epochs_without_liveness | refreshes_completed | refreshes_skipped | secret_recovered |
|---|---|---|---|---|---|---|---|
| crash only | 2 | 0 | 1 | 0 | 39 | 0 | false |
| crash only | 2 | 1 | 2 | 0 | 39 | 0 | false |
| crash only | 2 | 2 | 3 | 0 | 39 | 0 | false |
| crash only | 2 | 3 | 4 | 0 | 39 | 0 | false |
| crash only | 2 | 4 | 5 | 0 | 39 | 0 | false |
| crash only | 2 | 5 | 6 | 0 | 39 | 0 | false |
| crash only | 2 | 6 | 7 | 0 | 39 | 0 | false |
| crash only | 2 | 7 | 8 | 0 | 39 | 0 | false |
| crash only | 2 | 8 | 9 | 0 | 39 | 0 | false |
| crash only | 2 | 9 | 10 | 0 | 39 | 0 | false |
| crash only | 2 | 10 | 11 | 0 | 39 | 0 | false |
| crash only | 2 | 11 | 12 | 0 | 39 | 0 | false |
| crash only | 2 | 12 | 13 | 0 | 39 | 0 | false |
| crash only | 2 | 13 | 14 | 0 | 39 | 0 | false |
| crash only | 2 | 14 | 15 | 0 | 39 | 0 | false |
| crash only | 2 | 15 | 16 | 0 | 39 | 0 | false |
| crash only | 3 | 0 | 1 | 40 | 0 | 39 | false |
| crash only | 3 | 1 | 2 | 40 | 0 | 39 | false |
| crash only | 3 | 2 | 3 | 40 | 0 | 39 | false |
| crash only | 3 | 3 | 4 | 40 | 0 | 39 | false |
| crash only | 3 | 4 | 5 | 40 | 0 | 39 | false |
| crash only | 3 | 5 | 6 | 40 | 0 | 39 | false |
| crash only | 3 | 6 | 7 | 40 | 0 | 39 | false |
| crash only | 3 | 7 | 8 | 40 | 0 | 39 | false |
| crash only | 3 | 8 | 9 | 40 | 0 | 39 | false |
| crash only | 3 | 9 | 10 | 40 | 0 | 39 | false |
| crash only | 3 | 10 | 11 | 40 | 0 | 39 | false |
| crash only | 3 | 11 | 12 | 40 | 0 | 39 | false |
| crash only | 3 | 12 | 13 | 40 | 0 | 39 | false |
| crash only | 3 | 13 | 14 | 40 | 0 | 39 | false |
| crash only | 3 | 14 | 15 | 40 | 0 | 39 | false |
| crash only | 3 | 15 | 16 | 40 | 0 | 39 | false |

### `sign_verify_samples`

One row per measured operation: suite, key mode (static | evolving), operation, iteration, latency in nanoseconds. (4200 rows; raw samples)

| suite | key_mode | op | iteration | latency_ns |
|---|---|---|---|---|
| mldsa87+slh-shake-256f | static | sign | 0 | 88107900 |
| mldsa87+slh-shake-256f | static | verify | 0 | 2399300 |
| mldsa87+slh-shake-256f | evolving | evolve | 0 | 4431300 |
| mldsa87+slh-shake-256f | evolving | sign | 0 | 90093400 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 0 | 144300 |
| mldsa87+slh-shake-256f | evolving | verify | 0 | 2435400 |
| mldsa87+slh-shake-256f | static | sign | 1 | 85619300 |
| mldsa87+slh-shake-256f | static | verify | 1 | 2364400 |
| mldsa87+slh-shake-256f | evolving | evolve | 1 | 4953100 |
| mldsa87+slh-shake-256f | evolving | sign | 1 | 89653800 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 1 | 127700 |
| mldsa87+slh-shake-256f | evolving | verify | 1 | 2353400 |
| mldsa87+slh-shake-256f | static | sign | 2 | 90871600 |
| mldsa87+slh-shake-256f | static | verify | 2 | 2514400 |
| mldsa87+slh-shake-256f | evolving | evolve | 2 | 4408300 |
| mldsa87+slh-shake-256f | evolving | sign | 2 | 87958700 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 2 | 148600 |
| mldsa87+slh-shake-256f | evolving | verify | 2 | 2577800 |
| mldsa87+slh-shake-256f | static | sign | 3 | 87692200 |
| mldsa87+slh-shake-256f | static | verify | 3 | 2346500 |
| mldsa87+slh-shake-256f | evolving | evolve | 3 | 4410600 |
| mldsa87+slh-shake-256f | evolving | sign | 3 | 87811800 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 3 | 234800 |
| mldsa87+slh-shake-256f | evolving | verify | 3 | 4666500 |
| mldsa87+slh-shake-256f | static | sign | 4 | 87639000 |
| mldsa87+slh-shake-256f | static | verify | 4 | 2446300 |
| mldsa87+slh-shake-256f | evolving | evolve | 4 | 4397600 |
| mldsa87+slh-shake-256f | evolving | sign | 4 | 88232400 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 4 | 145300 |
| mldsa87+slh-shake-256f | evolving | verify | 4 | 2326400 |
| mldsa87+slh-shake-256f | static | sign | 5 | 85326700 |
| mldsa87+slh-shake-256f | static | verify | 5 | 2555900 |
| mldsa87+slh-shake-256f | evolving | evolve | 5 | 4411100 |
| mldsa87+slh-shake-256f | evolving | sign | 5 | 85006000 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 5 | 133200 |
| mldsa87+slh-shake-256f | evolving | verify | 5 | 2452600 |
| mldsa87+slh-shake-256f | static | sign | 6 | 84759700 |
| mldsa87+slh-shake-256f | static | verify | 6 | 2322700 |
| mldsa87+slh-shake-256f | evolving | evolve | 6 | 4434600 |
| mldsa87+slh-shake-256f | evolving | sign | 6 | 86419400 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 6 | 129800 |
| mldsa87+slh-shake-256f | evolving | verify | 6 | 2576000 |
| mldsa87+slh-shake-256f | static | sign | 7 | 86995800 |
| mldsa87+slh-shake-256f | static | verify | 7 | 2393000 |
| mldsa87+slh-shake-256f | evolving | evolve | 7 | 4547300 |
| mldsa87+slh-shake-256f | evolving | sign | 7 | 85583300 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 7 | 126400 |
| mldsa87+slh-shake-256f | evolving | verify | 7 | 2382100 |
| mldsa87+slh-shake-256f | static | sign | 8 | 87760900 |
| mldsa87+slh-shake-256f | static | verify | 8 | 2298000 |
| mldsa87+slh-shake-256f | evolving | evolve | 8 | 4516500 |
| mldsa87+slh-shake-256f | evolving | sign | 8 | 84828400 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 8 | 144100 |
| mldsa87+slh-shake-256f | evolving | verify | 8 | 2321800 |
| mldsa87+slh-shake-256f | static | sign | 9 | 86287900 |
| mldsa87+slh-shake-256f | static | verify | 9 | 2498400 |
| mldsa87+slh-shake-256f | evolving | evolve | 9 | 4479500 |
| mldsa87+slh-shake-256f | evolving | sign | 9 | 89450400 |
| mldsa87+slh-shake-256f | evolving | pk_decode_expand | 9 | 142700 |
| mldsa87+slh-shake-256f | evolving | verify | 9 | 2406900 |

(4140 more rows in `csv/sign_verify_samples.csv`)

### `sign_verify_summary`

Per suite, key mode and operation: latency order statistics (nearest rank) of the raw samples, in ms. (42 rows; summary, derived from sign_verify_samples)

| suite | nist_category | key_mode | op | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | ops_per_s_one_thread |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mldsa87+slh-shake-256f | 5 | static | sign | 100 | 90.6388 | 87.639 | 124.2777 | 128.3545 | 132.9604 | 84.1242 | 11.0328 |
| mldsa87+slh-shake-256f | 5 | static | verify | 100 | 2.4925 | 2.401 | 2.7413 | 4.3295 | 4.3423 | 2.2613 | 401.2022 |
| mldsa87+slh-shake-256f | 5 | evolving | evolve | 100 | 4.7695 | 4.4712 | 7.1202 | 8.1212 | 8.2791 | 4.3755 | 209.665 |
| mldsa87+slh-shake-256f | 5 | evolving | sign | 100 | 88.9691 | 87.3355 | 95.7935 | 119.05 | 121.3745 | 84.8284 | 11.2399 |
| mldsa87+slh-shake-256f | 5 | evolving | pk_decode_expand | 100 | 0.1455 | 0.1421 | 0.2302 | 0.2516 | 0.2661 | 0.1236 | 6874.7 |
| mldsa87+slh-shake-256f | 5 | evolving | verify | 100 | 2.4867 | 2.3874 | 2.5787 | 4.3582 | 4.6665 | 2.2826 | 402.1428 |
| mldsa44 | 2 | static | sign | 100 | 0.4778 | 0.3725 | 1.2806 | 1.5826 | 2.1079 | 0.1637 | 2093.0 |
| mldsa44 | 2 | static | verify | 100 | 0.0685 | 0.067 | 0.0753 | 0.0832 | 0.1069 | 0.0652 | 14606.0 |
| mldsa44 | 2 | evolving | evolve | 100 | 0.1277 | 0.1228 | 0.1469 | 0.2191 | 0.2486 | 0.1179 | 7832.2 |
| mldsa44 | 2 | evolving | sign | 100 | 0.4891 | 0.3776 | 1.1982 | 1.4065 | 1.5461 | 0.1628 | 2044.6 |
| mldsa44 | 2 | evolving | pk_decode_expand | 100 | 0.0423 | 0.0406 | 0.0454 | 0.0784 | 0.1125 | 0.0397 | 23615.0 |
| mldsa44 | 2 | evolving | verify | 100 | 0.068 | 0.0671 | 0.0737 | 0.0788 | 0.0804 | 0.0653 | 14698.7 |
| mldsa65 | 3 | static | sign | 100 | 0.982 | 0.7726 | 2.8665 | 3.0612 | 4.5371 | 0.2374 | 1018.3 |
| mldsa65 | 3 | static | verify | 100 | 0.1069 | 0.101 | 0.15 | 0.1825 | 0.1837 | 0.0981 | 9357.3 |
| mldsa65 | 3 | evolving | evolve | 100 | 0.2165 | 0.2053 | 0.2684 | 0.4057 | 0.4324 | 0.1949 | 4618.5 |
| mldsa65 | 3 | evolving | sign | 100 | 0.8698 | 0.5728 | 2.1923 | 3.2184 | 3.2285 | 0.2377 | 1149.7 |
| mldsa65 | 3 | evolving | pk_decode_expand | 100 | 0.075 | 0.0695 | 0.1136 | 0.1426 | 0.1434 | 0.0672 | 13341.0 |
| mldsa65 | 3 | evolving | verify | 100 | 0.106 | 0.1014 | 0.136 | 0.1828 | 0.224 | 0.0981 | 9430.1 |
| mldsa87 | 5 | static | sign | 100 | 1.0732 | 0.7856 | 2.9141 | 5.5338 | 5.697 | 0.3362 | 931.8353 |
| mldsa87 | 5 | static | verify | 100 | 0.1604 | 0.1523 | 0.202 | 0.3069 | 0.3173 | 0.1484 | 6235.8 |
| mldsa87 | 5 | evolving | evolve | 100 | 0.3199 | 0.3045 | 0.3674 | 0.6144 | 0.6216 | 0.291 | 3126.3 |
| mldsa87 | 5 | evolving | sign | 100 | 1.1169 | 0.8068 | 2.6522 | 3.6861 | 5.2038 | 0.3363 | 895.3321 |
| mldsa87 | 5 | evolving | pk_decode_expand | 100 | 0.1227 | 0.1154 | 0.1617 | 0.2491 | 0.302 | 0.1125 | 8147.8 |
| mldsa87 | 5 | evolving | verify | 100 | 0.161 | 0.153 | 0.2114 | 0.3013 | 0.3072 | 0.1485 | 6210.4 |
| slh-shake-128f | 1 | static | sign | 100 | 26.6502 | 25.501 | 31.2564 | 45.3834 | 45.4262 | 24.8241 | 37.5232 |
| slh-shake-128f | 1 | static | verify | 100 | 1.6139 | 1.5071 | 2.6649 | 2.7378 | 2.843 | 1.4284 | 619.6132 |
| slh-shake-128f | 1 | evolving | evolve | 100 | 1.184 | 1.0733 | 1.9428 | 1.9867 | 1.9999 | 1.0568 | 844.6039 |
| slh-shake-128f | 1 | evolving | sign | 100 | 26.7826 | 25.6617 | 32.8769 | 45.1758 | 45.3636 | 24.8346 | 37.3377 |
| slh-shake-128f | 1 | evolving | pk_decode_expand | 100 | 0.0021 | 0.0021 | 0.0027 | 0.0039 | 0.0041 | 0.0015 | 465766.2 |
| slh-shake-128f | 1 | evolving | verify | 100 | 1.5831 | 1.5055 | 2.038 | 2.7062 | 2.7268 | 1.4194 | 631.6565 |
| slh-shake-256f | 5 | static | sign | 100 | 97.2887 | 88.0351 | 134.8863 | 154.4294 | 155.5618 | 84.1962 | 10.2787 |
| slh-shake-256f | 5 | static | verify | 100 | 2.644 | 2.2738 | 4.1159 | 4.3314 | 4.6635 | 2.1499 | 378.2184 |
| slh-shake-256f | 5 | evolving | evolve | 100 | 4.7822 | 4.1834 | 7.5372 | 7.6129 | 8.0263 | 4.059 | 209.1069 |
| slh-shake-256f | 5 | evolving | sign | 100 | 98.4048 | 87.307 | 143.7736 | 150.0216 | 150.6927 | 83.6976 | 10.1621 |
| slh-shake-256f | 5 | evolving | pk_decode_expand | 100 | 0.0027 | 0.0024 | 0.0037 | 0.0041 | 0.0045 | 0.0019 | 373831.8 |
| slh-shake-256f | 5 | evolving | verify | 100 | 2.6085 | 2.2692 | 4.0352 | 4.0984 | 5.0637 | 2.1168 | 383.3647 |
| mldsa65+slh-shake-128f | 1 | static | sign | 100 | 27.7814 | 26.4842 | 32.751 | 45.3438 | 47.7009 | 25.3208 | 35.9953 |
| mldsa65+slh-shake-128f | 1 | static | verify | 100 | 1.7029 | 1.6245 | 2.3663 | 2.9627 | 2.98 | 1.5102 | 587.2429 |
| mldsa65+slh-shake-128f | 1 | evolving | evolve | 100 | 1.3904 | 1.2938 | 2.3524 | 2.4239 | 2.4813 | 1.2672 | 719.2196 |
| mldsa65+slh-shake-128f | 1 | evolving | sign | 100 | 27.9566 | 26.6628 | 33.9491 | 46.8245 | 52.3058 | 25.2001 | 35.7697 |
| mldsa65+slh-shake-128f | 1 | evolving | pk_decode_expand | 100 | 0.0821 | 0.076 | 0.1394 | 0.1433 | 0.2326 | 0.0732 | 12176.1 |
| mldsa65+slh-shake-128f | 1 | evolving | verify | 100 | 1.7517 | 1.6299 | 2.8118 | 2.9898 | 3.2013 | 1.5008 | 570.8897 |

### `suite_comparison`

Per suite: encoded sizes of the objects produced in the run and median latencies (ms) from sign_verify_samples. (7 rows; summary, derived from sign_verify_samples)

| suite | nist_category | public_key_bytes | signature_bytes | sign_p50_ms | verify_p50_ms | evolve_p50_ms | pk_decode_expand_p50_ms | evolving_sign_p50_ms | evolving_verify_p50_ms | sign_ops_per_s_one_thread | verify_ops_per_s_one_thread |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mldsa87+slh-shake-256f | 5 | 2658 | 54485 | 87.639 | 2.401 | 4.4712 | 0.1421 | 87.3355 | 2.3874 | 11.0328 | 401.2022 |
| mldsa44 | 2 | 1314 | 2422 | 0.3725 | 0.067 | 0.1228 | 0.0406 | 0.3776 | 0.0671 | 2093.0 | 14606.0 |
| mldsa65 | 3 | 1954 | 3311 | 0.7726 | 0.101 | 0.2053 | 0.0695 | 0.5728 | 0.1014 | 1018.3 | 9357.3 |
| mldsa87 | 5 | 2594 | 4629 | 0.7856 | 0.1523 | 0.3045 | 0.1154 | 0.8068 | 0.153 | 931.8353 | 6235.8 |
| slh-shake-128f | 1 | 34 | 17090 | 25.501 | 1.5071 | 1.0733 | 0.0021 | 25.6617 | 1.5055 | 37.5232 | 619.6132 |
| slh-shake-256f | 5 | 66 | 49858 | 88.0351 | 2.2738 | 4.1834 | 0.0024 | 87.307 | 2.2692 | 10.2787 | 378.2184 |
| mldsa65+slh-shake-128f | 1 | 1986 | 20399 | 26.4842 | 1.6245 | 1.2938 | 0.076 | 26.6628 | 1.6299 | 35.9953 | 587.2429 |

### `authorization_samples`

One row per measured transaction: scheme, n, t, iteration, sign / ledger_apply / total time in ns, signed transaction bytes. (200 rows; raw samples)

| scheme | n | t | iteration | sign_ns | ledger_apply_ns | total_ns | signed_tx_bytes |
|---|---|---|---|---|---|---|---|
| static-single-key | 1 | 1 | 0 | 86258100 | 2500300 | 88758400 | 54822 |
| static-single-key | 1 | 1 | 1 | 85867900 | 2386900 | 88254800 | 54822 |
| static-single-key | 1 | 1 | 2 | 91930200 | 2569700 | 94499900 | 54822 |
| static-single-key | 1 | 1 | 3 | 91578700 | 2557200 | 94135900 | 54822 |
| static-single-key | 1 | 1 | 4 | 91230900 | 2393100 | 93624000 | 54822 |
| static-single-key | 1 | 1 | 5 | 85686400 | 2379600 | 88066000 | 54822 |
| static-single-key | 1 | 1 | 6 | 86102500 | 2379500 | 88482000 | 54822 |
| static-single-key | 1 | 1 | 7 | 90462800 | 2452300 | 92915100 | 54822 |
| static-single-key | 1 | 1 | 8 | 118187600 | 4321000 | 122508600 | 54822 |
| static-single-key | 1 | 1 | 9 | 93465500 | 2392700 | 95858200 | 54822 |
| static-single-key | 1 | 1 | 10 | 95698200 | 2727100 | 98425300 | 54822 |
| static-single-key | 1 | 1 | 11 | 85748700 | 2427400 | 88176100 | 54822 |
| static-single-key | 1 | 1 | 12 | 87471500 | 2316700 | 89788200 | 54822 |
| static-single-key | 1 | 1 | 13 | 85341900 | 2440300 | 87782200 | 54822 |
| static-single-key | 1 | 1 | 14 | 87901800 | 3617000 | 91518800 | 54822 |
| static-single-key | 1 | 1 | 15 | 87805600 | 2391200 | 90196800 | 54822 |
| static-single-key | 1 | 1 | 16 | 93746400 | 2293800 | 96040200 | 54822 |
| static-single-key | 1 | 1 | 17 | 87186100 | 2423700 | 89609800 | 54822 |
| static-single-key | 1 | 1 | 18 | 85063800 | 2318000 | 87381800 | 54822 |
| static-single-key | 1 | 1 | 19 | 84518800 | 2460900 | 86979700 | 54822 |
| static-single-key | 1 | 1 | 20 | 90095900 | 3311500 | 93407400 | 54822 |
| static-single-key | 1 | 1 | 21 | 88756700 | 2384700 | 91141400 | 54822 |
| static-single-key | 1 | 1 | 22 | 92335800 | 2368700 | 94704500 | 54822 |
| static-single-key | 1 | 1 | 23 | 84178700 | 2512100 | 86690800 | 54822 |
| static-single-key | 1 | 1 | 24 | 86089400 | 2465300 | 88554700 | 54822 |
| static-single-key | 1 | 1 | 25 | 88385600 | 2417300 | 90802900 | 54822 |
| static-single-key | 1 | 1 | 26 | 85506700 | 2316000 | 87822700 | 54822 |
| static-single-key | 1 | 1 | 27 | 97936300 | 4347600 | 102283900 | 54822 |
| static-single-key | 1 | 1 | 28 | 86588700 | 2278100 | 88866800 | 54822 |
| static-single-key | 1 | 1 | 29 | 88042000 | 2393300 | 90435300 | 54822 |
| static-single-key | 1 | 1 | 30 | 85105000 | 2434700 | 87539700 | 54822 |
| static-single-key | 1 | 1 | 31 | 87391600 | 2340000 | 89731600 | 54822 |
| static-single-key | 1 | 1 | 32 | 85856500 | 2489500 | 88346000 | 54822 |
| static-single-key | 1 | 1 | 33 | 108491600 | 4265600 | 112757200 | 54822 |
| static-single-key | 1 | 1 | 34 | 107594100 | 2406700 | 110000800 | 54822 |
| static-single-key | 1 | 1 | 35 | 86825900 | 2397300 | 89223200 | 54822 |
| static-single-key | 1 | 1 | 36 | 85897800 | 2380800 | 88278600 | 54822 |
| static-single-key | 1 | 1 | 37 | 85563600 | 3148100 | 88711700 | 54822 |
| static-single-key | 1 | 1 | 38 | 85763800 | 2427200 | 88191000 | 54822 |
| static-single-key | 1 | 1 | 39 | 90160700 | 2556200 | 92716900 | 54822 |
| static-single-key | 1 | 1 | 40 | 93548600 | 2352600 | 95901200 | 54822 |
| static-single-key | 1 | 1 | 41 | 87928200 | 2342200 | 90270400 | 54822 |
| static-single-key | 1 | 1 | 42 | 92846300 | 2336800 | 95183100 | 54822 |
| static-single-key | 1 | 1 | 43 | 84758000 | 2315200 | 87073200 | 54822 |
| static-single-key | 1 | 1 | 44 | 88483500 | 2395600 | 90879100 | 54822 |
| static-single-key | 1 | 1 | 45 | 103165900 | 4274900 | 107440800 | 54822 |
| static-single-key | 1 | 1 | 46 | 111654600 | 2372800 | 114027400 | 54822 |
| static-single-key | 1 | 1 | 47 | 89595600 | 2356900 | 91952500 | 54822 |
| static-single-key | 1 | 1 | 48 | 91993500 | 2451800 | 94445300 | 54822 |
| static-single-key | 1 | 1 | 49 | 83808300 | 2483100 | 86291400 | 54822 |
| static-single-key | 1 | 1 | 50 | 117508200 | 4192000 | 121700200 | 54822 |
| static-single-key | 1 | 1 | 51 | 94959500 | 2369900 | 97329400 | 54822 |
| static-single-key | 1 | 1 | 52 | 92236700 | 2838500 | 95075200 | 54822 |
| static-single-key | 1 | 1 | 53 | 90049900 | 4206200 | 94256100 | 54822 |
| static-single-key | 1 | 1 | 54 | 92216400 | 2374600 | 94591000 | 54822 |
| static-single-key | 1 | 1 | 55 | 86852100 | 2691100 | 89543200 | 54822 |
| static-single-key | 1 | 1 | 56 | 98482600 | 2437000 | 100919600 | 54822 |
| static-single-key | 1 | 1 | 57 | 124525700 | 2330500 | 126856200 | 54822 |
| static-single-key | 1 | 1 | 58 | 84686400 | 2360700 | 87047100 | 54822 |
| static-single-key | 1 | 1 | 59 | 89466600 | 2340800 | 91807400 | 54822 |

(140 more rows in `csv/authorization_samples.csv`)

### `authorization_summary`

Per scheme and operation: latency order statistics (ms) of authorization_samples; tx_per_s_sequential = 1000 / mean total. (6 rows; summary, derived from authorization_samples)

| scheme | n | t | op | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | tx_per_s_sequential | signed_tx_bytes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| static-single-key | 1 | 1 | sign | 100 | 89.6096 | 86.2736 | 108.4916 | 118.1876 | 124.5257 | 83.4635 | - | 54822 |
| static-single-key | 1 | 1 | ledger_apply | 100 | 2.5684 | 2.3972 | 4.192 | 4.321 | 4.3476 | 2.2629 | - | 54822 |
| static-single-key | 1 | 1 | total | 100 | 92.178 | 88.7593 | 112.7572 | 122.5086 | 126.8562 | 85.8839 | 10.8486 | 54822 |
| qstate-threshold | 5 | 3 | sign | 100 | 97.1152 | 90.9431 | 131.1292 | 144.589 | 149.9688 | 84.852 | - | 163802 |
| qstate-threshold | 5 | 3 | ledger_apply | 100 | 2.8488 | 2.4887 | 4.4394 | 4.5806 | 5.22 | 2.3704 | - | 163802 |
| qstate-threshold | 5 | 3 | total | 100 | 99.964 | 93.4918 | 133.6099 | 147.6046 | 154.4163 | 87.2809 | 10.0036 | 163802 |

### `scaling_samples`

One row per measured batch: operation, suite, pool threads, repetition, batch size, wall ns, operations per second. (24 rows; raw samples)

| op | suite | threads | rep | batch | wall_ns | ops_per_s |
|---|---|---|---|---|---|---|
| sign | mldsa87+slh-shake-256f | 1 | 0 | 32 | 2855432000 | 11.2067 |
| sign | mldsa87+slh-shake-256f | 1 | 1 | 32 | 2851340600 | 11.2228 |
| sign | mldsa87+slh-shake-256f | 1 | 2 | 32 | 2813318300 | 11.3745 |
| verify | mldsa87+slh-shake-256f | 1 | 0 | 32 | 77495900 | 412.9251 |
| verify | mldsa87+slh-shake-256f | 1 | 1 | 32 | 79031600 | 404.9013 |
| verify | mldsa87+slh-shake-256f | 1 | 2 | 32 | 78999700 | 405.0648 |
| sign | mldsa87+slh-shake-256f | 2 | 0 | 32 | 1460225600 | 21.9144 |
| sign | mldsa87+slh-shake-256f | 2 | 1 | 32 | 1488676100 | 21.4956 |
| sign | mldsa87+slh-shake-256f | 2 | 2 | 32 | 1448996100 | 22.0843 |
| verify | mldsa87+slh-shake-256f | 2 | 0 | 32 | 40088600 | 798.2319 |
| verify | mldsa87+slh-shake-256f | 2 | 1 | 32 | 38975100 | 821.037 |
| verify | mldsa87+slh-shake-256f | 2 | 2 | 32 | 38225500 | 837.1375 |
| sign | mldsa87+slh-shake-256f | 4 | 0 | 32 | 785806700 | 40.7225 |
| sign | mldsa87+slh-shake-256f | 4 | 1 | 32 | 752955500 | 42.4992 |
| sign | mldsa87+slh-shake-256f | 4 | 2 | 32 | 743101600 | 43.0628 |
| verify | mldsa87+slh-shake-256f | 4 | 0 | 32 | 20113800 | 1590.9 |
| verify | mldsa87+slh-shake-256f | 4 | 1 | 32 | 19363500 | 1652.6 |
| verify | mldsa87+slh-shake-256f | 4 | 2 | 32 | 19998000 | 1600.2 |
| sign | mldsa87+slh-shake-256f | 8 | 0 | 32 | 511749000 | 62.5307 |
| sign | mldsa87+slh-shake-256f | 8 | 1 | 32 | 511021900 | 62.6196 |
| sign | mldsa87+slh-shake-256f | 8 | 2 | 32 | 502637100 | 63.6642 |
| verify | mldsa87+slh-shake-256f | 8 | 0 | 32 | 13346100 | 2397.7 |
| verify | mldsa87+slh-shake-256f | 8 | 1 | 32 | 15603200 | 2050.9 |
| verify | mldsa87+slh-shake-256f | 8 | 2 | 32 | 13827100 | 2314.3 |

### `scaling_summary`

Per operation and thread count, from scaling_samples: median throughput, speedup and parallel efficiency relative to the smallest thread count, batch wall-time order statistics (ms), and cores kept busy. (8 rows; summary, derived from scaling_samples)

| op | suite | threads | reps | batch | median_ops_per_s | speedup | efficiency | baseline_threads | wall_p50_ms | wall_max_ms | cores_busy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sign | mldsa87+slh-shake-256f | 1 | 3 | 32 | 11.2228 | 1 | 1 | 1 | 2851.3 | 2855.4 | 0.9867 |
| sign | mldsa87+slh-shake-256f | 2 | 3 | 32 | 21.9144 | 1.9527 | 0.9763 | 1 | 1460.2 | 1488.7 | 1.9716 |
| sign | mldsa87+slh-shake-256f | 4 | 3 | 32 | 42.4992 | 3.7869 | 0.9467 | 1 | 752.9555 | 785.8067 | 3.8964 |
| sign | mldsa87+slh-shake-256f | 8 | 3 | 32 | 62.6196 | 5.5797 | 0.6975 | 1 | 511.0219 | 511.749 | 7.457 |
| verify | mldsa87+slh-shake-256f | 1 | 3 | 32 | 405.0648 | 1 | 1 | 1 | 78.9997 | 79.0316 | - |
| verify | mldsa87+slh-shake-256f | 2 | 3 | 32 | 821.037 | 2.0269 | 1.0135 | 1 | 38.9751 | 40.0886 | - |
| verify | mldsa87+slh-shake-256f | 4 | 3 | 32 | 1600.2 | 3.9504 | 0.9876 | 1 | 19.998 | 20.1138 | - |
| verify | mldsa87+slh-shake-256f | 8 | 3 | 32 | 2314.3 | 5.7134 | 0.7142 | 1 | 13.8271 | 15.6032 | - |

### `refresh_samples`

One row per measured library refresh round: n, t, iteration, wall time in ns (all n sharings refreshed). (500 rows; raw samples)

| n | t | iteration | round_ns |
|---|---|---|---|
| 3 | 2 | 0 | 23100 |
| 3 | 2 | 1 | 29700 |
| 3 | 2 | 2 | 25600 |
| 3 | 2 | 3 | 26300 |
| 3 | 2 | 4 | 26300 |
| 3 | 2 | 5 | 27500 |
| 3 | 2 | 6 | 26000 |
| 3 | 2 | 7 | 27300 |
| 3 | 2 | 8 | 28100 |
| 3 | 2 | 9 | 35200 |
| 3 | 2 | 10 | 25900 |
| 3 | 2 | 11 | 27800 |
| 3 | 2 | 12 | 27100 |
| 3 | 2 | 13 | 25200 |
| 3 | 2 | 14 | 28400 |
| 3 | 2 | 15 | 29500 |
| 3 | 2 | 16 | 25100 |
| 3 | 2 | 17 | 23800 |
| 3 | 2 | 18 | 25400 |
| 3 | 2 | 19 | 24300 |
| 3 | 2 | 20 | 25000 |
| 3 | 2 | 21 | 24200 |
| 3 | 2 | 22 | 24200 |
| 3 | 2 | 23 | 25700 |
| 3 | 2 | 24 | 24700 |
| 3 | 2 | 25 | 22700 |
| 3 | 2 | 26 | 25400 |
| 3 | 2 | 27 | 23300 |
| 3 | 2 | 28 | 25400 |
| 3 | 2 | 29 | 23600 |
| 3 | 2 | 30 | 25100 |
| 3 | 2 | 31 | 24800 |
| 3 | 2 | 32 | 25700 |
| 3 | 2 | 33 | 26300 |
| 3 | 2 | 34 | 23500 |
| 3 | 2 | 35 | 24500 |
| 3 | 2 | 36 | 24400 |
| 3 | 2 | 37 | 23600 |
| 3 | 2 | 38 | 25100 |
| 3 | 2 | 39 | 23800 |
| 3 | 2 | 40 | 24000 |
| 3 | 2 | 41 | 24700 |
| 3 | 2 | 42 | 24000 |
| 3 | 2 | 43 | 24400 |
| 3 | 2 | 44 | 22900 |
| 3 | 2 | 45 | 23300 |
| 3 | 2 | 46 | 23600 |
| 3 | 2 | 47 | 23700 |
| 3 | 2 | 48 | 25600 |
| 3 | 2 | 49 | 22300 |
| 3 | 2 | 50 | 22800 |
| 3 | 2 | 51 | 23500 |
| 3 | 2 | 52 | 28200 |
| 3 | 2 | 53 | 26300 |
| 3 | 2 | 54 | 24900 |
| 3 | 2 | 55 | 24000 |
| 3 | 2 | 56 | 25500 |
| 3 | 2 | 57 | 24300 |
| 3 | 2 | 58 | 25800 |
| 3 | 2 | 59 | 40500 |

(440 more rows in `csv/refresh_samples.csv`)

### `refresh_runs`

One row per committee size: timed rounds (in refresh_samples), then a separate untimed loop of whole rounds for CPU time: its rounds, wall time and process CPU time (ms). (5 rows; raw samples)

| n | t | timed_rounds | cpu_loop_rounds | cpu_loop_wall_ms | cpu_loop_cpu_ms |
|---|---|---|---|---|---|
| 3 | 2 | 100 | 47407 | 1000.0 | 3969.0 |
| 5 | 3 | 100 | 15921 | 1000.0 | 3891.0 |
| 9 | 6 | 100 | 4672 | 1000.1 | 3953.0 |
| 17 | 11 | 100 | 951 | 1000.1 | 3188.0 |
| 33 | 20 | 100 | 190 | 1004.9 | 3266.0 |

### `refresh_summary`

Per committee size: round latency order statistics (ms) from refresh_samples; CPU per round and cores busy from the untimed loop in refresh_runs. (5 rows; summary, derived from refresh_samples, refresh_runs)

| n | t | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | cpu_ms_per_round | cores_busy |
|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 2 | 100 | 0.026 | 0.0256 | 0.0295 | 0.0352 | 0.0405 | 0.0223 | 0.0837 | 3.969 |
| 5 | 3 | 100 | 0.06 | 0.056 | 0.0699 | 0.1576 | 0.1588 | 0.0517 | 0.2444 | 3.8909 |
| 9 | 6 | 100 | 0.2167 | 0.2086 | 0.2874 | 0.3798 | 0.5585 | 0.1864 | 0.8461 | 3.9525 |
| 17 | 11 | 100 | 1.0277 | 0.9442 | 1.3186 | 1.3938 | 1.4606 | 0.8907 | 3.3523 | 3.1876 |
| 33 | 20 | 100 | 5.0831 | 4.9186 | 6.1164 | 6.4205 | 7.2232 | 4.6499 | 17.1895 | 3.2501 |

### `network_e2e_samples`

Raw coordinator samples per phase: series name (tx_latency, node_sign, auth_verify, ledger_apply, refresh_round, refresh_node_compute, rotation, custody_deal, keygen, ...), index, value in microseconds. (1676 rows; raw samples)

| phase | series | index | value_us |
|---|---|---|---|
| e2e | auth_verify | 0 | 3231 |
| e2e | auth_verify | 1 | 2508 |
| e2e | auth_verify | 2 | 2565 |
| e2e | auth_verify | 3 | 2802 |
| e2e | auth_verify | 4 | 2381 |
| e2e | auth_verify | 5 | 2342 |
| e2e | auth_verify | 6 | 2378 |
| e2e | auth_verify | 7 | 2342 |
| e2e | auth_verify | 8 | 2359 |
| e2e | auth_verify | 9 | 2336 |
| e2e | auth_verify | 10 | 2328 |
| e2e | auth_verify | 11 | 2267 |
| e2e | auth_verify | 12 | 2319 |
| e2e | auth_verify | 13 | 2457 |
| e2e | auth_verify | 14 | 2366 |
| e2e | auth_verify | 15 | 4511 |
| e2e | auth_verify | 16 | 2385 |
| e2e | auth_verify | 17 | 2443 |
| e2e | auth_verify | 18 | 2375 |
| e2e | auth_verify | 19 | 2320 |
| e2e | auth_verify | 20 | 2434 |
| e2e | auth_verify | 21 | 2774 |
| e2e | auth_verify | 22 | 2353 |
| e2e | auth_verify | 23 | 2461 |
| e2e | auth_verify | 24 | 2508 |
| e2e | auth_verify | 25 | 2297 |
| e2e | auth_verify | 26 | 2364 |
| e2e | auth_verify | 27 | 2366 |
| e2e | auth_verify | 28 | 2337 |
| e2e | auth_verify | 29 | 2422 |
| e2e | auth_verify | 30 | 2671 |
| e2e | auth_verify | 31 | 2433 |
| e2e | auth_verify | 32 | 2358 |
| e2e | auth_verify | 33 | 3033 |
| e2e | auth_verify | 34 | 2392 |
| e2e | auth_verify | 35 | 2556 |
| e2e | auth_verify | 36 | 2391 |
| e2e | auth_verify | 37 | 2337 |
| e2e | auth_verify | 38 | 2407 |
| e2e | auth_verify | 39 | 2302 |
| e2e | auth_verify | 40 | 2351 |
| e2e | auth_verify | 41 | 2490 |
| e2e | auth_verify | 42 | 2556 |
| e2e | auth_verify | 43 | 2351 |
| e2e | auth_verify | 44 | 2344 |
| e2e | auth_verify | 45 | 2317 |
| e2e | auth_verify | 46 | 2431 |
| e2e | auth_verify | 47 | 2297 |
| e2e | auth_verify | 48 | 2371 |
| e2e | auth_verify | 49 | 2450 |
| e2e | auth_verify | 50 | 2382 |
| e2e | auth_verify | 51 | 2404 |
| e2e | auth_verify | 52 | 2467 |
| e2e | auth_verify | 53 | 4244 |
| e2e | auth_verify | 54 | 2432 |
| e2e | auth_verify | 55 | 2406 |
| e2e | auth_verify | 56 | 2443 |
| e2e | auth_verify | 57 | 2404 |
| e2e | auth_verify | 58 | 2374 |
| e2e | auth_verify | 59 | 2437 |

(1616 more rows in `csv/network_e2e_samples.csv`)

### `network_e2e_traffic`

Per phase and message kind: messages, JSON body bytes on the wire (request, response; headers excluded), send attempts, simulated drops and failures (deltas over the phase). (16 rows; raw samples)

| phase | kind | category | messages | request_bytes | response_bytes | attempts | dropped | failed |
|---|---|---|---|---|---|---|---|---|
| e2e | announce | setup | 5 | 134015 | 55 | 5 | 0 | 0 |
| e2e | custody-deal | custody | 15 | 1075 | 165 | 15 | 0 | 0 |
| e2e | custody-finalize | custody | 15 | 1075 | 7544 | 15 | 0 | 0 |
| e2e | custody-share | custody | 60 | 8220 | 660 | 60 | 0 | 0 |
| e2e | health | control | 25 | 0 | 2265 | 25 | 0 | 0 |
| e2e | refresh-commit | refresh | 135 | 10435 | 67961 | 135 | 0 | 0 |
| e2e | refresh-contrib | refresh | 540 | 353520 | 5940 | 540 | 0 | 0 |
| e2e | refresh-deal | refresh | 135 | 10435 | 2289 | 135 | 0 | 0 |
| e2e | refresh-validate | refresh | 135 | 10435 | 1485 | 135 | 0 | 0 |
| e2e | register | control | 25 | 950 | 1125 | 25 | 0 | 0 |
| e2e | rotate-commit | rotation | 10 | 266480 | 1069 | 10 | 0 | 0 |
| e2e | rotate-prepare | rotation | 10 | 340 | 55300 | 10 | 0 | 0 |
| e2e | rotate-sign | rotation | 6 | 268755 | 654049 | 10 | 0 | 0 |
| e2e | setup | setup | 5 | 970 | 26750 | 5 | 0 | 0 |
| e2e | sign | tx | 600 | 703465 | 65404987 | 1000 | 0 | 0 |
| e2e | stats | control | 5 | 0 | 3418 | 5 | 0 | 0 |

### `network_e2e_runs`

One row per measured lab phase: shape and injected network conditions, lab setup time, measured wall and process CPU time (ms), operations run, transaction outcomes, refreshes and rotations during the phase, and the byte figures the lab coordinator reports from its own counters. (1 rows; raw samples)

| phase | n | t | suite | latency_mean_ms | latency_jitter_ms | loss | refresh_interval_ms | rotation_every_refreshes | setup_wall_ms | wall_ms | cpu_ms | operations | authorized | rejected | failed | refreshes | rotations | rotations_deferred | node_bytes_per_tx | node_bytes_per_refresh | node_bytes_per_rotation_excl_tx |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| e2e | 5 | 3 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 1000 | 10 | 23.7513 | 27178.1 | 103140.0 | 200 | 200 | 0 | 0 | 27 | 2 | 0 | 330542.3 | 17129.6 | 622996.5 |

### `network_e2e_latency_summary`

Per phase and series: order statistics (nearest rank, ms) of network_e2e_samples. (9 rows; summary, derived from network_e2e_samples)

| phase | series | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms |
|---|---|---|---|---|---|---|---|---|
| e2e | auth_verify | 606 | 2.8413 | 2.442 | 4.374 | 4.551 | 5.422 | 2.267 |
| e2e | custody_deal | 3 | 1.2743 | 0.904 | 2.111 | 2.111 | 2.111 | 0.808 |
| e2e | keygen | 5 | 6.019 | 6.134 | 7.727 | 7.727 | 7.727 | 4.914 |
| e2e | ledger_apply | 200 | 3.0122 | 2.602 | 4.44 | 4.559 | 4.576 | 2.397 |
| e2e | node_sign | 606 | 99.0743 | 93.766 | 131.066 | 146.418 | 150.227 | 82.814 |
| e2e | refresh_node_compute | 27 | 0.0383 | 0.039 | 0.045 | 0.069 | 0.069 | 0.023 |
| e2e | refresh_round | 27 | 3.1408 | 1.759 | 17.448 | 18.328 | 18.328 | 1.208 |
| e2e | rotation | 2 | 208.874 | 189.377 | 228.371 | 228.371 | 228.371 | 189.377 |
| e2e | tx_latency | 200 | 133.6772 | 128.651 | 184.428 | 229.602 | 244.509 | 96.826 |

### `network_e2e_summary`

From network_e2e_runs, network_e2e_traffic and network_e2e_samples: workload outcome, throughput, tail latency, bytes per transaction, and process CPU over the whole workload (refreshes and rotations that ran meanwhile included) per authorized transaction. (1 rows; summary, derived from network_e2e_runs, network_e2e_traffic, network_e2e_samples)

| n | t | submitted | authorized | rejected | failed | wall_s | authorized_per_s | tx_latency_p50_ms | tx_latency_p95_ms | tx_latency_p99_ms | tx_latency_max_ms | tx_bytes_total | bytes_per_tx_node_counters | cpu_ms_per_authorized_tx | cores_busy | refreshes_during_run | rotations_during_run |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 5 | 3 | 200 | 200 | 0 | 0 | 27.1781 | 7.3589 | 128.651 | 184.428 | 229.602 | 244.509 | 66108452 | 330542.3 | 515.7 | 3.795 | 27 | 2 |

### `network_rotation_summary`

Key-set rotations at the configured committee size: latency order statistics (ms), bytes (rotation + custody re-deal) and process CPU per rotation. (1 rows; summary, derived from network_refresh_samples, network_refresh_traffic, network_refresh_runs)

| n | t | rotations | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | bytes_per_rotation | cpu_ms_per_rotation |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 5 | 3 | 6 | 6 | 186.8315 | 182.721 | 202.905 | 202.905 | 202.905 | 181.86 | 629265.5 | 453.1667 |

### `network_refresh_samples`

Raw coordinator samples per phase: series name (tx_latency, node_sign, auth_verify, ledger_apply, refresh_round, refresh_node_compute, rotation, custody_deal, keygen, ...), index, value in microseconds. (8622 rows; raw samples)

| phase | series | index | value_us |
|---|---|---|---|
| refresh-n3 | refresh_node_compute | 0 | 19 |
| refresh-n3 | refresh_node_compute | 1 | 13 |
| refresh-n3 | refresh_node_compute | 2 | 12 |
| refresh-n3 | refresh_node_compute | 3 | 15 |
| refresh-n3 | refresh_node_compute | 4 | 12 |
| refresh-n3 | refresh_node_compute | 5 | 11 |
| refresh-n3 | refresh_node_compute | 6 | 12 |
| refresh-n3 | refresh_node_compute | 7 | 13 |
| refresh-n3 | refresh_node_compute | 8 | 11 |
| refresh-n3 | refresh_node_compute | 9 | 14 |
| refresh-n3 | refresh_node_compute | 10 | 14 |
| refresh-n3 | refresh_node_compute | 11 | 14 |
| refresh-n3 | refresh_node_compute | 12 | 15 |
| refresh-n3 | refresh_node_compute | 13 | 11 |
| refresh-n3 | refresh_node_compute | 14 | 13 |
| refresh-n3 | refresh_node_compute | 15 | 12 |
| refresh-n3 | refresh_node_compute | 16 | 12 |
| refresh-n3 | refresh_node_compute | 17 | 11 |
| refresh-n3 | refresh_node_compute | 18 | 14 |
| refresh-n3 | refresh_node_compute | 19 | 11 |
| refresh-n3 | refresh_node_compute | 20 | 13 |
| refresh-n3 | refresh_node_compute | 21 | 12 |
| refresh-n3 | refresh_node_compute | 22 | 14 |
| refresh-n3 | refresh_node_compute | 23 | 13 |
| refresh-n3 | refresh_node_compute | 24 | 13 |
| refresh-n3 | refresh_node_compute | 25 | 12 |
| refresh-n3 | refresh_node_compute | 26 | 14 |
| refresh-n3 | refresh_node_compute | 27 | 13 |
| refresh-n3 | refresh_node_compute | 28 | 10 |
| refresh-n3 | refresh_node_compute | 29 | 14 |
| refresh-n3 | refresh_node_compute | 30 | 13 |
| refresh-n3 | refresh_node_compute | 31 | 11 |
| refresh-n3 | refresh_node_compute | 32 | 14 |
| refresh-n3 | refresh_node_compute | 33 | 13 |
| refresh-n3 | refresh_node_compute | 34 | 14 |
| refresh-n3 | refresh_node_compute | 35 | 12 |
| refresh-n3 | refresh_node_compute | 36 | 25 |
| refresh-n3 | refresh_node_compute | 37 | 15 |
| refresh-n3 | refresh_node_compute | 38 | 12 |
| refresh-n3 | refresh_node_compute | 39 | 14 |
| refresh-n3 | refresh_node_compute | 40 | 11 |
| refresh-n3 | refresh_node_compute | 41 | 13 |
| refresh-n3 | refresh_node_compute | 42 | 11 |
| refresh-n3 | refresh_node_compute | 43 | 13 |
| refresh-n3 | refresh_node_compute | 44 | 14 |
| refresh-n3 | refresh_node_compute | 45 | 11 |
| refresh-n3 | refresh_node_compute | 46 | 17 |
| refresh-n3 | refresh_node_compute | 47 | 12 |
| refresh-n3 | refresh_node_compute | 48 | 13 |
| refresh-n3 | refresh_node_compute | 49 | 13 |
| refresh-n3 | refresh_node_compute | 50 | 12 |
| refresh-n3 | refresh_node_compute | 51 | 12 |
| refresh-n3 | refresh_node_compute | 52 | 13 |
| refresh-n3 | refresh_node_compute | 53 | 43 |
| refresh-n3 | refresh_node_compute | 54 | 12 |
| refresh-n3 | refresh_node_compute | 55 | 13 |
| refresh-n3 | refresh_node_compute | 56 | 11 |
| refresh-n3 | refresh_node_compute | 57 | 11 |
| refresh-n3 | refresh_node_compute | 58 | 10 |
| refresh-n3 | refresh_node_compute | 59 | 17 |

(8562 more rows in `csv/network_refresh_samples.csv`)

### `network_refresh_traffic`

Per phase and message kind: messages, JSON body bytes on the wire (request, response; headers excluded), send attempts, simulated drops and failures (deltas over the phase). (32 rows; raw samples)

| phase | kind | category | messages | request_bytes | response_bytes | attempts | dropped | failed |
|---|---|---|---|---|---|---|---|---|
| refresh-n3 | refresh-commit | refresh | 7263 | 559863 | 2328173 | 7263 | 0 | 0 |
| refresh-n3 | refresh-contrib | refresh | 14526 | 6050700 | 159786 | 14526 | 0 | 0 |
| refresh-n3 | refresh-deal | refresh | 7263 | 559863 | 116301 | 7263 | 0 | 0 |
| refresh-n3 | refresh-validate | refresh | 7263 | 559863 | 79893 | 7263 | 0 | 0 |
| refresh-n3 | stats | control | 3 | 0 | 1718 | 3 | 0 | 0 |
| refresh-n5 | refresh-commit | refresh | 6495 | 521505 | 3277173 | 6495 | 0 | 0 |
| refresh-n5 | refresh-contrib | refresh | 25980 | 17046720 | 285780 | 25980 | 0 | 0 |
| refresh-n5 | refresh-deal | refresh | 6495 | 521505 | 109211 | 6495 | 0 | 0 |
| refresh-n5 | refresh-validate | refresh | 6495 | 521505 | 71445 | 6495 | 0 | 0 |
| refresh-n5 | stats | control | 5 | 0 | 2855 | 5 | 0 | 0 |
| rotation-n5 | custody-deal | custody | 30 | 2220 | 330 | 30 | 0 | 0 |
| rotation-n5 | custody-finalize | custody | 30 | 2220 | 15150 | 30 | 0 | 0 |
| rotation-n5 | custody-share | custody | 120 | 16440 | 1320 | 120 | 0 | 0 |
| rotation-n5 | rotate-commit | rotation | 30 | 799440 | 3188 | 30 | 0 | 0 |
| rotation-n5 | rotate-prepare | rotation | 30 | 1020 | 165900 | 30 | 0 | 0 |
| rotation-n5 | rotate-sign | rotation | 18 | 806220 | 1962145 | 30 | 0 | 0 |
| rotation-n5 | stats | control | 5 | 0 | 2875 | 5 | 0 | 0 |
| refresh-n9 | refresh-commit | refresh | 4068 | 356022 | 3550396 | 4068 | 0 | 0 |
| refresh-n9 | refresh-contrib | refresh | 32544 | 36962208 | 357984 | 32544 | 0 | 0 |
| refresh-n9 | refresh-deal | refresh | 4068 | 356022 | 69291 | 4068 | 0 | 0 |
| refresh-n9 | refresh-validate | refresh | 4068 | 356022 | 44748 | 4068 | 0 | 0 |
| refresh-n9 | stats | control | 9 | 0 | 5152 | 9 | 0 | 0 |
| refresh-n17 | refresh-commit | refresh | 1921 | 211446 | 3104470 | 1921 | 0 | 0 |
| refresh-n17 | refresh-contrib | refresh | 30736 | 64653632 | 338096 | 30736 | 0 | 0 |
| refresh-n17 | refresh-deal | refresh | 1921 | 211446 | 34475 | 1921 | 0 | 0 |
| refresh-n17 | refresh-validate | refresh | 1921 | 211446 | 21131 | 1921 | 0 | 0 |
| refresh-n17 | stats | control | 17 | 0 | 9795 | 17 | 0 | 0 |
| refresh-n33 | refresh-commit | refresh | 759 | 119295 | 2356391 | 759 | 0 | 0 |
| refresh-n33 | refresh-contrib | refresh | 24288 | 98107392 | 267168 | 24288 | 0 | 0 |
| refresh-n33 | refresh-deal | refresh | 759 | 119295 | 13731 | 759 | 0 | 0 |
| refresh-n33 | refresh-validate | refresh | 759 | 119295 | 8349 | 759 | 0 | 0 |
| refresh-n33 | stats | control | 33 | 0 | 18979 | 33 | 0 | 0 |

### `network_refresh_runs`

One row per measured lab phase: shape and injected network conditions, lab setup time, measured wall and process CPU time (ms), operations run, transaction outcomes, refreshes and rotations during the phase, and the byte figures the lab coordinator reports from its own counters. (6 rows; raw samples)

| phase | n | t | suite | latency_mean_ms | latency_jitter_ms | loss | refresh_interval_ms | rotation_every_refreshes | setup_wall_ms | wall_ms | cpu_ms | operations | authorized | rejected | failed | refreshes | rotations | rotations_deferred | node_bytes_per_tx | node_bytes_per_refresh | node_bytes_per_rotation_excl_tx |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| refresh-n3 | 3 | 2 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 0 | 0 | 13.1157 | 1000.2 | 3109.0 | 2421 | 0 | 0 | 0 | 2421 | 0 | 0 | - | 4301.7 | - |
| refresh-n5 | 5 | 3 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 0 | 0 | 32.0237 | 1000.8 | 3000.0 | 1299 | 0 | 0 | 0 | 1299 | 0 | 0 | - | 17209.3 | - |
| rotation-n5 | 5 | 3 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 0 | 0 | 0 | 1121.3 | 2719.0 | 6 | 0 | 0 | 0 | 1299 | 6 | 0 | - | 17209.3 | 622985.5 |
| refresh-n9 | 9 | 6 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 0 | 0 | 44.3203 | 1000.6 | 3047.0 | 452 | 0 | 0 | 0 | 452 | 0 | 0 | - | 93036.9 | - |
| refresh-n17 | 17 | 11 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 0 | 0 | 63.1837 | 1006.4 | 3250.0 | 113 | 0 | 0 | 0 | 113 | 0 | 0 | - | 608726.9 | - |
| refresh-n33 | 33 | 20 | mldsa87+slh-shake-256f | 0 | 0 | 0 | 0 | 0 | 134.9751 | 1001.3 | 3407.0 | 23 | 0 | 0 | 0 | 23 | 0 | 0 | - | 4396126.8 | - |

### `network_refresh_latency_summary`

Per phase and series: order statistics (nearest rank, ms) of network_refresh_samples. (11 rows; summary, derived from network_refresh_samples)

| phase | series | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms |
|---|---|---|---|---|---|---|---|---|
| refresh-n3 | refresh_node_compute | 2421 | 0.0132 | 0.013 | 0.016 | 0.022 | 0.124 | 0.009 |
| refresh-n3 | refresh_round | 2421 | 0.4076 | 0.382 | 0.555 | 0.638 | 4.585 | 0.293 |
| refresh-n5 | refresh_node_compute | 1299 | 0.0391 | 0.038 | 0.046 | 0.095 | 0.202 | 0.021 |
| refresh-n5 | refresh_round | 1299 | 0.7634 | 0.729 | 0.921 | 1.078 | 9.589 | 0.615 |
| rotation-n5 | rotation | 6 | 186.8315 | 182.721 | 202.905 | 202.905 | 202.905 | 181.86 |
| refresh-n9 | refresh_node_compute | 452 | 0.1171 | 0.115 | 0.145 | 0.178 | 0.284 | 0.079 |
| refresh-n9 | refresh_round | 452 | 2.1996 | 2.136 | 2.4 | 3.11 | 11.707 | 1.89 |
| refresh-n17 | refresh_node_compute | 113 | 0.4265 | 0.421 | 0.469 | 0.574 | 1.106 | 0.32 |
| refresh-n17 | refresh_round | 113 | 8.8626 | 8.516 | 11.131 | 13.422 | 19.298 | 7.854 |
| refresh-n33 | refresh_node_compute | 23 | 1.462 | 1.437 | 1.585 | 2.106 | 2.106 | 1.292 |
| refresh-n33 | refresh_round | 23 | 43.4164 | 42.563 | 47.786 | 60.178 | 60.178 | 38.065 |

### `network_refresh_summary`

Per committee size: refresh round latency order statistics (ms), bytes and messages per round, process CPU per round. (5 rows; summary, derived from network_refresh_samples, network_refresh_traffic, network_refresh_runs)

| n | t | rounds | count | mean_ms | p50_ms | p95_ms | p99_ms | max_ms | min_ms | bytes_per_round | messages_per_round | cpu_ms_per_round |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 2 | 2421 | 2421 | 0.4076 | 0.382 | 0.555 | 0.638 | 4.585 | 0.293 | 4301.7 | 15 | 1.2842 |
| 5 | 3 | 1299 | 1299 | 0.7634 | 0.729 | 0.921 | 1.078 | 9.589 | 0.615 | 17209.3 | 35 | 2.3095 |
| 9 | 6 | 452 | 452 | 2.1996 | 2.136 | 2.4 | 3.11 | 11.707 | 1.89 | 93036.9 | 99 | 6.7412 |
| 17 | 11 | 113 | 113 | 8.8626 | 8.516 | 11.131 | 13.422 | 19.298 | 7.854 | 608726.9 | 323 | 28.7611 |
| 33 | 20 | 23 | 23 | 43.4164 | 42.563 | 47.786 | 60.178 | 60.178 | 38.065 | 4396126.8 | 1155.0 | 148.1304 |

### `tradeoff_runs`

One simulator run per refresh interval (fixed adversary speed): custody recovery and signing capability in time. (112 rows; raw samples)

| refresh_interval_ms | run | seed | secret_recovered | recovery_time_ms | signing_time_ms | longest_signing_ms | refreshes_completed | refreshes_skipped | key_evolutions |
|---|---|---|---|---|---|---|---|---|---|
| 250 | 0 | 1 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 1 | 2 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 2 | 3 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 3 | 4 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 4 | 5 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 5 | 6 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 6 | 7 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 7 | 8 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 8 | 9 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 9 | 10 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 10 | 11 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 11 | 12 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 12 | 13 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 13 | 14 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 14 | 15 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 250 | 15 | 16 | false | - | 4000 | 500 | 159 | 0 | 15 |
| 500 | 0 | 1 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 1 | 2 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 2 | 3 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 3 | 4 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 4 | 5 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 5 | 6 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 6 | 7 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 7 | 8 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 8 | 9 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 9 | 10 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 10 | 11 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 11 | 12 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 12 | 13 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 13 | 14 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 14 | 15 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 500 | 15 | 16 | false | - | 24000 | 3000 | 79 | 0 | 7 |
| 1000 | 0 | 1 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 1 | 2 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 2 | 3 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 3 | 4 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 4 | 5 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 5 | 6 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 6 | 7 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 7 | 8 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 8 | 9 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 9 | 10 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 10 | 11 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 11 | 12 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 12 | 13 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 13 | 14 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 14 | 15 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 1000 | 15 | 16 | false | - | 32000 | 8000 | 39 | 0 | 3 |
| 2000 | 0 | 1 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 1 | 2 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 2 | 3 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 3 | 4 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 4 | 5 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 5 | 6 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 6 | 7 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 7 | 8 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 8 | 9 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 9 | 10 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 10 | 11 | false | - | 36000 | 18000 | 19 | 0 | 1 |
| 2000 | 11 | 12 | false | - | 36000 | 18000 | 19 | 0 | 1 |

(52 more rows in `csv/tradeoff_runs.csv`)

### `tradeoff_unit_costs`

Per-operation costs used by the tradeoff, as measured in this run (network-refresh and refresh sections). (5 rows; summary, derived from network_refresh_runs, network_refresh_traffic, refresh_runs)

| source | n | t | quantity | value | unit |
|---|---|---|---|---|---|
| lab network | 5 | 3 | cpu_per_refresh_round | 2.3095 | ms |
| lab network | 5 | 3 | bytes_per_refresh_round | 17209.3 | bytes |
| lab network | 5 | 3 | cpu_per_rotation | 453.1667 | ms |
| lab network | 5 | 3 | bytes_per_rotation | 629265.5 | bytes |
| library | 5 | 3 | cpu_per_refresh_round | 0.2444 | ms |

### `tradeoff`

Per refresh interval: compromise window from tradeoff_runs (time units) next to the hourly overhead = configured refresh and rotation cadence of the interval x tradeoff_unit_costs; signing_window_censored marks rows whose rotation period reaches the simulated horizon. Claims from the security model (guaranteed = the adversary's budget stays below t in the window). (7 rows; summary, derived from tradeoff_runs, tradeoff_unit_costs)

| refresh_interval_ms | runs | custody_recovered_runs | mean_recovery_time_ms | signing_runs | mean_signing_time_ms | max_longest_signing_ms | signing_time_fraction | refreshes_per_hour | rotations_per_hour | rotation_period_ms | signing_window_censored | refresh_cpu_s_per_hour | refresh_cpu_s_per_hour_library | refresh_bytes_per_hour | rotation_cpu_s_per_hour | rotation_bytes_per_hour | total_cpu_s_per_hour | total_bytes_per_hour | custody_claim | signing_claim |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 250 | 16 | 0 | - | 16 | 4000.0 | 500 | 0.1 | 14400.0 | 1440.0 | 2500 | false | 33.2564 | 3.5193 | 247813513.2 | 652.56 | 906142320.0 | 685.8164 | 1153955833.2 | guaranteed | not guaranteed |
| 500 | 16 | 0 | - | 16 | 24000.0 | 3000 | 0.6 | 7200.0 | 720 | 5000 | false | 16.6282 | 1.7596 | 123906756.6 | 326.28 | 453071160.0 | 342.9082 | 576977916.6 | guaranteed | not guaranteed |
| 1000 | 16 | 0 | - | 16 | 32000.0 | 8000 | 0.8 | 3600.0 | 360 | 10000 | false | 8.3141 | 0.8798 | 61953378.3 | 163.14 | 226535580.0 | 171.4541 | 288488958.3 | guaranteed | not guaranteed |
| 2000 | 16 | 0 | - | 16 | 36000.0 | 18000 | 0.9 | 1800.0 | 180 | 20000 | false | 4.157 | 0.4399 | 30976689.1 | 81.57 | 113267790.0 | 85.727 | 144244479.1 | guaranteed | not guaranteed |
| 4000 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 900 | 90 | 40000 | true | 2.0785 | 0.22 | 15488344.6 | 40.785 | 56633895.0 | 42.8635 | 72122239.6 | not guaranteed | not guaranteed |
| 8000 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 450 | 45 | 80000 | true | 1.0393 | 0.11 | 7744172.3 | 20.3925 | 28316947.5 | 21.4318 | 36061119.8 | not guaranteed | not guaranteed |
| 0 | 16 | 16 | 2000.0 | 16 | 38000.0 | 38000 | 0.95 | 0 | 0 | - | true | 0 | 0 | 0 | 0 | 0 | 0 | 0 | not guaranteed | not guaranteed |

---

Experimental research software. Not audited. Not production-certified.
