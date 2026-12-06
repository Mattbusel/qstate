# qstate press kit

Short version: qstate is an experimental, open-source Rust library for post-quantum signing authority that evolves
over time. It requires two NIST-standard signatures on everything (ML-DSA-87 and SLH-DSA), spreads authority over
`t`-of-`n` keys that rotate with fresh entropy, and keeps key seeds in proactively refreshed secret-sharing custody.
Every published number can be reproduced with one script.

- Press release: [PRESS_RELEASE.md](PRESS_RELEASE.md)
- Repository: https://github.com/Mattbusel/qstate (MIT)
- Crate: https://crates.io/crates/qstate (0.1.0, December 6, 2026)
- Paper: [docs/PAPER.md](../PAPER.md), "Evolving distributed secret state for post-quantum hybrid authorization: an
  engineering study". Not peer reviewed.
- Results: [results/2026-12-06-baseline](../../results/2026-12-06-baseline/report.md) (generated from clean commit
  `c4895b3`) and [bench-results/SUMMARY.md](../../bench-results/SUMMARY.md)
- Threat model: [docs/THREAT_MODEL.md](../THREAT_MODEL.md). Architecture: [docs/ARCHITECTURE.md](../ARCHITECTURE.md).

## The story in three lines

1. Quantum computers threaten the elliptic-curve signatures that guard crypto custody. NIST standardized post-quantum
   replacements in 2024 (FIPS 204, FIPS 205).
2. On November 30, 2026, CIRG Statement 1 encouraged "hybrids that combine schemes based on different mathematical
   foundations". qstate's default pairs a lattice scheme (ML-DSA-87) with a hash-based one (SLH-DSA-SHAKE-256f).
3. qstate's measurements show that refreshing custody shares does not shorten the window in which stolen keys can sign.
   Only key rotation does.

## Verified results

Intel i7-13700KF, Windows 11, rustc 1.100.0, shared desktop in use (timings vary up to about 26% between runs). Suite
ML-DSA-87 + SLH-DSA-SHAKE-256f, 3-of-5. Every row links to the file that holds the raw output.

| measurement | result | source |
|---|---|---|
| NIST ACVP test vectors | 864 cases passed, 0 failed | [baseline report](../../results/2026-12-06-baseline/report.md) |
| security checks | 5 PASS, 0 FAIL, 6 BOUNDARY | same |
| simulated adversary, 1 node per epoch, 16 runs x 40 epochs, rotation every 10 refreshes | custody secret recovered 0/16; could sign 16/16 (mean 32.0 of 40 epochs) | same, `adaptive-adversary` |
| same, rotation at every refresh / static keys | 0/16 recover or sign / 16/16 both | [adversary_sim_2026-12-05.txt](../../bench-results/adversary_sim_2026-12-05.txt) |
| compromise boundary, 3-of-5 | 2 compromised nodes give nothing; 3 give the seed, signing and an accepted theft transaction | baseline report, `threshold-compromise` |
| hybrid sign / verify, single thread (medians) | 95.41 ms / 2.57 ms | [SUMMARY.md](../../bench-results/SUMMARY.md) |
| hybrid signature / 3-of-5 signed transfer | 54,485 / 163,582 bytes | same |
| multicore scaling, 1 to 8 threads | sign 5.58x, verify 5.71x | baseline report, `scaling` |
| lab network, 200 transactions over localhost HTTP | 200/200 authorized; p50 128.7 ms, p95 184.4 ms, p99 229.6 ms | baseline report, `network-e2e` |
| key-set rotation transaction, 3-of-5 | 176,888 bytes | [README findings](../../README.md#findings) |

Adversary results are a simulated operational attack (classical simulation; no quantum cryptanalysis performed).

## Research findings

1. Custody refresh does not shorten the signing window. That window is the key-rotation period, and each rotation is an
   on-chain transaction.
2. Custody shares are shares of the signing seeds: `t` shares from one custody epoch give every current key until the
   next rotation.
3. A deterministic ratchet (no fresh entropy) gives forward security but leaves the signing window as large as a static
   key.

## Architecture

```text
Layer A, signing (nothing is ever reconstructed)
  each node: evolving seed -> hybrid key (ML-DSA-87 + SLH-DSA)
  ratchet:   seed(e+1) = SHAKE256(seed(e), fresh entropy, e); old seed erased
  policy:    t valid hybrid signatures from distinct members approve a transaction or a rotation
  ledger:    accounts with key set, nonce and balance; replay-protected

Layer B, custody (reconstructs only to recover a node)
  every node's seed is Shamir-shared t-of-n to all n nodes
  every refresh round moves all shares to a new custody epoch (HJKY zero-sharing)
  recovery: t current-epoch shares -> seed on the recovering node only

Around it: lab network (coordinator + nodes, REST API, CLI, dashboard, Docker), evaluation harness,
mobile-adversary simulator, Bitcoin / Ethereum / Solana / custody adapters (application-level)
```

## Screenshots

Taken from a local 3-of-5 lab (`qstate-node lab --nodes 5 --threshold 3`) after 100 transactions and one simulated
compromise. Free to use with credit to Tensorust LLC.

![Dashboard overview](img/dashboard-overview.png)

![Simulated adversary panel](img/dashboard-adversary.png)

![Transactions, throughput and latency](img/dashboard-transactions.png)

## Test it yourself

```sh
cargo add qstate                                                  # use the library
git clone https://github.com/Mattbusel/qstate && cd qstate
bash scripts/reproduce.sh --quick                                 # reproduce the published numbers (minutes)
docker compose -f deploy/docker-compose.yml up --build            # coordinator + 5 nodes; dashboard http://127.0.0.1:8080/
cargo build --release -p qstate-node -p qstate-eval -p qstate-cli
target/release/qstate-eval all --config scenarios/baseline.toml --out eval-out   # your own report
```

Step by step, every setting: [docs/EVALUATION_GUIDE.md](../EVALUATION_GUIDE.md). Reproducibility:
[docs/REPRODUCIBILITY.md](../REPRODUCIBILITY.md).

## Limits (please quote these with the results)

- Research software. Not audited. Not production-certified. Do not protect anything of value with it.
- No claim of quantum-proof security. qstate inherits the assumptions of FIPS 204 and FIPS 205 and adds no new primitive
  or proof.
- No threshold signature: `t`-of-`n` is `t` separate signatures, because no standardized threshold ML-DSA or SLH-DSA
  exists.
- Refresh in 0.1.0 is not verifiable; custody assumes honest-but-curious dealers.
- The chain adapters gate each chain's existing classical signer. On-chain security stays classical.
- The RustCrypto `ml-dsa` and `slh-dsa` crates it uses state that they have not been independently audited.

## Founder

Matthew Busel is the founder and sole engineer of Tensorust LLC, New York. He writes Rust systems software.

- 143 pull requests merged into outside open-source repositories
  ([GitHub search](https://github.com/pulls?q=is%3Apr+author%3AMattbusel+is%3Amerged+-user%3AMattbusel), December 6,
  2026; includes registry and list entries).
- AWS cryptography: [aws/aws-lc#3780](https://github.com/aws/aws-lc/pull/3780) and
  [aws/aws-lc-rs#1292](https://github.com/aws/aws-lc-rs/pull/1292), merged. `aws-lc-sys` did not build for QNX 8.0,
  which blocked rustls, hyper-rustls and reqwest there, and aarch64 QNX failed to link.
- RustCrypto: [RustCrypto/signatures#1520](https://github.com/RustCrypto/signatures/pull/1520) (open). The `slh-dsa`
  signing key printed its secret seeds through `Debug`; found while building qstate.
- Other merged work: [Cloudflare foundations#316](https://github.com/cloudflare/foundations/pull/316),
  [PX4-Autopilot#29852](https://github.com/PX4/PX4-Autopilot/pull/29852),
  [rust-mavlink#576](https://github.com/mavlink/rust-mavlink/pull/576),
  [OWASP CycloneDX cyclonedx-rust-cargo#898](https://github.com/CycloneDX/cyclonedx-rust-cargo/pull/898).
- GitHub: https://github.com/Mattbusel. Crates: https://crates.io/users/Mattbusel.

## Media contact

Matthew Busel, Tensorust LLC. mattbusel@tensorust.com. (914) 312-5691. https://tensorust.com
