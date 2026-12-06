# Tensorust releases qstate, an open-source Rust library for evolving post-quantum signing authority

**Tuckahoe, N.Y., December 6, 2026.** Tensorust LLC today released qstate, an experimental open-source Rust library
for post-quantum signing in custody and blockchain systems. Version 0.1.0 is on crates.io under the MIT license. The
code, research paper, benchmarks and test commands are public, so anyone can check every number on their own machine.

On November 30, 2026, the Cryptography Incident Review Group (CIRG) published Statement 1 on new module-lattice
results. It said: "We also encourage hybrids that combine schemes based on different mathematical foundations."
qstate does that by default. Every signature carries two NIST-standard signatures, ML-DSA-87 (lattice, FIPS 204) and
SLH-DSA-SHAKE-256f (hash-based, FIPS 205), and both must verify.

## What qstate does

- Signs with a hybrid of ML-DSA and SLH-DSA. Both halves are required.
- Authorizes with `t`-of-`n` independent keys that evolve with fresh entropy at each rotation.
- Keeps each node's key seed in proactively refreshed Shamir custody (Herzberg, Jarecki, Krawczyk, Yung).
- Runs a lab network: coordinator and nodes over HTTP, REST API, CLI, live dashboard, one-command Docker.
- Ships an evaluation harness that writes reports only from what it measured on the machine it ran on.
- Includes application-level adapters for Bitcoin, Ethereum, Solana and custody workflows.

## What the tests show

Measured on an Intel i7-13700KF desktop, suite ML-DSA-87 + SLH-DSA-SHAKE-256f, 3-of-5:

- 864 of 864 NIST ACVP test-vector cases passed.
- 11 security checks: 5 pass, 0 fail, 6 mark a documented boundary.
- Simulated adversary breaking into one node per epoch, 16 runs of 40 epochs: the custody secret was recovered in
  0 of 16 runs. The adversary could still sign in 16 of 16 runs (mean 32.0 of 40 epochs) when keys rotate every
  10 refreshes. With rotation at every refresh it got nothing in 16 of 16. Against static keys it got both in 16 of 16.
- Hybrid signature: 54,485 bytes. Sign 95.41 ms, verify 2.57 ms (single thread, medians).
- Lab network, 200 transactions: 200 of 200 authorized, p50 latency 128.7 ms.
- Multicore: signing scales 5.58x and verification 5.71x from 1 to 8 threads.

All adversary results are a simulated operational attack (classical simulation; no quantum cryptanalysis performed).

## The finding

Refreshing custody shares does not shorten the window in which stolen keys can sign. Only key rotation does, and on a
blockchain each rotation is a transaction (176,888 bytes for 3-of-5). A deterministic ratchet without fresh entropy
leaves the window as large as a static key.

"Refreshing custody shares feels like it shrinks the window for a thief. In our measurements it does not. The rotation
period does," said Matthew Busel, founder of Tensorust. "Everything is public. Run one script and check it yourself."

## What qstate is not

qstate is research software. It has not been audited and is not production-certified. It makes no claim of being
quantum-proof. It adds no new primitive and no new security proof. The blockchain adapters gate each chain's existing
classical signer, so on-chain security stays classical; native on-chain post-quantum verification needs a consensus
change. There is no standardized threshold ML-DSA or SLH-DSA yet, so `t`-of-`n` means `t` separate signatures.

## Try it

```sh
cargo add qstate
git clone https://github.com/Mattbusel/qstate && cd qstate
bash scripts/reproduce.sh --quick                                # reproduce the published numbers in minutes
docker compose -f deploy/docker-compose.yml up --build           # coordinator + 5 nodes, dashboard on :8080
```

## Links

- Repository: https://github.com/Mattbusel/qstate
- Crate: https://crates.io/crates/qstate
- Paper: https://github.com/Mattbusel/qstate/blob/main/docs/PAPER.md
- Results: https://github.com/Mattbusel/qstate/blob/main/results/2026-12-06-baseline/report.md
- Benchmarks: https://github.com/Mattbusel/qstate/blob/main/bench-results/SUMMARY.md
- Press kit: https://github.com/Mattbusel/qstate/blob/main/docs/press/PRESS_KIT.md

## About Tensorust LLC

Tensorust LLC is a New York software company founded in 2026 by Matthew Busel. It builds Rust systems software and
data products. https://tensorust.com

## Media contact

Matthew Busel, Tensorust LLC. mattbusel@tensorust.com. (914) 312-5691.
