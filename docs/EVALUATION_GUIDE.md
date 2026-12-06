# Evaluating qstate yourself

Experimental research software. Not audited. Not production-certified. Every adversary result is a simulated
operational attack (classical simulation; no quantum cryptanalysis performed).

This guide takes an external engineer from a clean checkout to a decision: launch the lab network, set every parameter
to your own requirements, run adversarial simulations and benchmarks, read and download the reports, and plug in your
own workloads and chains. Every number you get is measured on your machine by the run you started; nothing is copied
from this repository's published results.

Contents: [1 Prerequisites](#1-prerequisites) · [2 Launch](#2-launch) · [3 Configure](#3-configure) ·
[4 Drive the live lab](#4-drive-the-live-lab) · [5 Adversarial simulations](#5-adversarial-simulations) ·
[6 Benchmarks](#6-benchmarks) · [7 Reports](#7-read-and-download-reports) ·
[8 Your own workloads and chains](#8-your-own-workloads-and-chains) · [9 Decide](#9-decide) ·
[10 Reference tables](#10-reference-tables)

## 1. Prerequisites

- Rust stable (the library's minimum is in `Cargo.toml`, `rust-version`; the workspace was built with rustc 1.100.0).
- For the Docker lab: Docker with Compose v2 and BuildKit (the image builds the workspace inside `rust:*-bookworm`).
- For `qstate-adapters` (and `cargo test --workspace`): a C compiler, because the `bitcoin` crate builds libsecp256k1.
  The lab, the CLI and `qstate-eval` do not need one.
- Always build with `--release`: SLH-DSA signing is about 100x slower in debug builds.

```sh
git clone https://github.com/Mattbusel/qstate && cd qstate
cargo build --release -p qstate-node -p qstate-eval -p qstate-cli   # binaries in target/release/
```

`qstate-node` (lab network and REST API), `qstate-eval` (security suite, benchmarks, reports) and `qstate` (CLI) are
the three binaries. Put `target/release` on your `PATH` or call them by path.

## 2. Launch

**Docker** (one coordinator container plus `QSTATE_NODES` node containers):

```sh
cp deploy/.env.example deploy/.env          # optional; every value has a default (table in section 10.3)
docker compose -f deploy/docker-compose.yml up --build
```

**Without Docker** (coordinator plus `n` node servers in one process, talking real localhost HTTP through the same
client code as Docker):

```sh
target/release/qstate-node lab --nodes 5 --threshold 3
```

Either way: dashboard at `http://127.0.0.1:8080/` (open it yourself; nothing opens a browser), REST API under
`http://127.0.0.1:8080/api/v1`, OpenAPI 3.1 spec at `/api/v1/openapi.yaml` (also
[`docs/api/openapi.yaml`](api/openapi.yaml)). Check it is up:

```sh
qstate health          # {"mode":"lab" or "distributed","ok":true,"phase":{"phase":"ready"}, ...}
qstate status          # n, t, suite, epochs, alive nodes, can_sign, can_refresh, key set fingerprint
```

Security of the lab itself: every listener binds to `127.0.0.1` outside Docker; in Docker only port 8080 is published,
on `127.0.0.1` unless `QSTATE_BIND` says otherwise. The REST API has no authentication, and the internal API (port 9000)
is plaintext and unauthenticated: anyone who can reach it can act as the coordinator. Run the lab only on a machine and
network you control ([`THREAT_MODEL.md`](THREAT_MODEL.md) section 5).

## 3. Configure

There are two configurable systems, with separate settings:

- **The live lab** (`qstate-node`): a running network you drive by hand, by workload or from the dashboard. Settings
  are given at launch (flags, `QSTATE_*` environment variables, `--config file.json`, `deploy/.env`) and changed while
  it runs (`PUT /api/v1/config`, `qstate config set`, the dashboard's Parameters panel). Structural settings (`n`, `t`,
  suite, chain id, initial balance) change only with a network reset, which generates new keys.
- **The evaluation harness** (`qstate-eval`): reproducible runs that write reports. Settings come from a scenario file
  (TOML, or JSON for `*.json`), then `QSTATE_<SECTION>_<FIELD>` environment variables, then `--set key=value` (last
  wins). Runs started from the dashboard or `POST /api/v1/{sim,bench}/run` start from the live lab's shape.

The complete field lists, generated from the configuration structs, are in [section 10](#10-reference-tables). The
parameters an evaluation usually needs:

| requirement | live lab (`qstate config set` key, or reset) | `qstate-eval` scenario key |
|---|---|---|
| number of nodes | reset: `qstate reset --nodes 7` (Docker: start enough containers first, `--scale node=7`) | `network.nodes` |
| authorization threshold | reset: `--threshold 4` | `network.threshold` |
| secret-share refresh frequency | `network.refresh_interval_ms` (0 = manual) | `network.refresh_interval_ms` (one simulator epoch) |
| key-set rotation period | `network.rotation_every_refreshes` (0 = manual) | `network.rotation_every_refreshes` |
| post-quantum signature algorithm | reset: `--suite <id>` (`qstate suites`: 51 ids with NIST categories) | `network.suite`; extra suites to compare: `bench.compare_suites` |
| CPU cores | `--worker-threads` at launch; Docker: `COORDINATOR_CPUS`, `NODE_CPUS` | `network.worker_threads`; scaling: `bench.threads` |
| memory | Docker: `COORDINATOR_MEM_LIMIT_MB`, `NODE_MEM_LIMIT_MB` (enforced by `mem_limit`) | `network.memory_limit_mb` (recorded, not enforced) |
| transaction volume | `qstate workload run --count N --rate R --payload data --payload-bytes B` | `workload.tx_count`, `workload.rate_per_s`, `workload.payload_bytes`, `workload.file` |
| network latency, jitter, loss | `latency.mean_ms`, `latency.jitter_ms`, `latency.loss`, `latency.max_attempts`, `latency.retry_timeout_ms` | `network.latency.*` (same fields) |
| node compromise scenario | `qstate compromise <id>`, `qstate crash <id>`, `adversary.strategy` (`random`, `sliding-window`, `fixed` + `adversary.fixed_nodes`) | `adversary.strategy` (`random`, `fixed`, `sliding-window`, `adaptive-greedy`, `targeted`), `adversary.targets`, `adversary.window_stride` |
| adversarial capabilities | `adversary.capabilities` (`read-shares`, `read-seed`, `memory-snapshot`) | `adversary.capabilities` (also `malicious-dealer`, `malicious-dealer-inconsistent`, `crash`), `adversary.retained_stale_epochs` |
| compromise frequency | `adversary.auto_every_refreshes`, `adversary.nodes_per_compromise` | `adversary.compromise_every_epochs`, `adversary.nodes_per_epoch` |
| run length, repetitions, seed | (live) | `adversary.epochs`, `adversary.runs`, `adversary.seed` |

Examples:

```sh
qstate reset --nodes 7 --threshold 4 --suite mldsa65+slh-sha2-192s
qstate config set network.refresh_interval_ms=250 network.rotation_every_refreshes=4
qstate config set latency.mean_ms=40 latency.jitter_ms=10 latency.loss=0.02
qstate config set adversary.auto_every_refreshes=2 adversary.strategy=sliding-window adversary.nodes_per_compromise=1

qstate-eval config --defaults > my.toml                 # the documented default scenario; edit it
qstate-eval config --config my.toml --set network.nodes=9 --set network.threshold=6   # print the effective config
qstate-eval config --keys                               # every key with its environment variable
```

Validation is strict: unknown keys are errors, every bound is checked before a run starts, and all problems are
reported together. A `PUT /api/v1/config` that touches a structural field answers 409 and changes nothing.

Ready-made scenarios in [`scenarios/`](../scenarios/):

| file | what it sets up |
|---|---|
| `baseline.toml` | 3-of-5, ML-DSA-87 + SLH-DSA-SHAKE-256f, refresh every 1 s, rotation every 10 refreshes, adaptive adversary reading one node's shares and seed per refresh interval |
| `high-refresh.toml` | refresh every 250 ms and rotation at every refresh, same attacker speed (one node per second) |
| `latency-wan.toml` | 4-of-7, refresh every 5 s, rotation every 12 refreshes, 80 +/- 20 ms latency, 1% loss |
| `malicious-dealer.toml` | the node the adversary holds at a refresh deals a shifted refresh polynomial |
| `static-baseline.toml` | the conventional comparison point: no refresh, no rotation, no ratchet |
| `threshold-boundary.toml` | the adversary corrupts `t` = 3 nodes at once every epoch |

## 4. Drive the live lab

```sh
qstate tx submit --amount 5                    # one synthetic transfer, t-of-n authorized and applied to the ledger
qstate tx submit --data-bytes 1024             # or --data-hex 00ff...
qstate tx submit --replay 1                    # resubmit stored signed transaction 1: expect "rejected"
qstate workload run --count 1000 --rate 50 --payload data --payload-bytes 512 --wait
qstate refresh && qstate rotate                # one custody refresh round / one key-set rotation now
qstate crash 3                                 # wipe node 3's memory
qstate recover 3                               # rebuild its seed from t helpers' custody shares
qstate compromise 2 --capabilities read-shares,read-seed,memory-snapshot
qstate adversary                               # what the simulated adversary holds, its signing windows
qstate epochs                                  # key and custody epochs with history
qstate ledger                                  # ledger height, accounts, nonces
qstate metrics                                 # p50/p95/p99 per series, bytes per tx/refresh/rotation, CPU, RSS
qstate metrics --samples                       # the raw samples behind them
qstate events tail --replay 50                 # server-sent events (tx, refresh, rotation, compromise, ...)
```

Every command is a thin client over one REST call (`--api URL` or `QSTATE_API` selects the lab). With `curl`, send
`Content-Type: application/json` on state-changing requests (`text/plain` and form types are refused with 415):

```sh
curl -X POST -H 'Content-Type: application/json' -d '{"amount":5}' http://127.0.0.1:8080/api/v1/transactions
curl -X PUT  -H 'Content-Type: application/json' -d '{"latency":{"mean_ms":20}}' http://127.0.0.1:8080/api/v1/config
curl -N http://127.0.0.1:8080/api/v1/events?replay=20
```

**Two adversaries.** The live lab's adversary compromises running nodes: strategies `random`, `sliding-window`,
`fixed`; capabilities `read-shares`, `read-seed`, `memory-snapshot`. In lab mode (one process) it copies node memory
in-process and proves what it can do: it reconstructs seeds from same-epoch shares, compares derived keys with the
real public keys, tries cross-epoch mixes, and runs a forged theft through `Ledger::validate` (never applied). In
Docker mode nodes report public metadata only and capabilities are inferred by the same rules (`evidence:
metadata-inference`). Adaptive strategies, malicious dealers, crash schedules and erasure failures exist only in
`qstate-eval` (section 5).

## 5. Adversarial simulations

```sh
qstate-eval checks                                                   # the 11 checks
qstate-eval security --config scenarios/baseline.toml --out eval-out
qstate-eval security --config my.toml --only adaptive-adversary,compromise-window --out eval-out
qstate sim --remote --wait --config my.toml                          # the same on the running lab (POST /api/v1/sim/run)
```

Each check reports **PASS** (a property the design claims for these parameters held in every recorded sample),
**FAIL** (a claimed property was violated or could not be established) or **BOUNDARY** (the parameters reach a
documented security boundary or stated limitation, and the check shows where; expected, not a bug). Which claim
applies is computed from your parameters: an adversary reaching fewer than `t` nodes within the window that matters
(custody epoch, key epoch, or forever for static keys) is inside the guarantee; anything else is outside it.

| check | what it does |
|---|---|
| `primitive-conformance` | NIST ACVP vectors (keyGen, sigGen, sigVer) for every ML-DSA and SLH-DSA parameter set exposed, through the calls qstate makes (vendored subset; `--vectors DIR` or `QSTATE_ACVP_DIR` for the complete files from `scripts/fetch-vectors.sh`) |
| `adaptive-adversary` | mobile adversary over `adversary.epochs` x `adversary.runs` with your strategy, `k`, frequency and capabilities against real shares, real refresh rounds and the real ratchet; custody, signing, liveness and integrity reported separately; every strategy also runs as a comparison table |
| `threshold-compromise` | `k = t-1, t, t+1` nodes compromised at once, with real keys of your suite; at and above `t` it proves the consequence (secret recovered, signatures verify, a theft transaction passes `Ledger::validate`) |
| `compromise-window` | the compromise window (custody and signing, in ms) across a sweep of refresh intervals (`adversary.refresh_sweep_ms`, or derived from yours) |
| `share-combination` | every mix of historical and current shares, through the checked API and raw interpolation; a relabel-only refresh is the negative control |
| `memory-exposure` | what a snapshot of a node's live structures yields; erasure of past buffers is not observable from safe Rust, so this reports BOUNDARY, never PASS |
| `malicious-dealer` | a refresh dealer that shifts the secret (`malicious-dealer`) or deals inconsistent shares (`malicious-dealer-inconsistent`): what corrupts, what a consistency check with more than `t` shares detects (gap G2) |
| `replay` | same-chain, cross-chain, stale-epoch, expired and reordered transactions against the ledger |
| `equivocating-signer` | members signing conflicting transactions |
| `junk-authorization` | junk, out-of-range, duplicate and misattributed authorizations |
| `node-failures` | 0 to `n` crashed nodes: signing, seed recovery and refresh below and from `n - t + 1` crashes (the liveness boundary), signing after the outage, and a simulated adversary that crashes nodes, with and without also reading state |

Useful experiments (each is one `--set`):

- Where is the boundary for my committee? `--set network.nodes=9 --set network.threshold=5 --only threshold-compromise`.
- How fast must refresh be against my attacker? `--set adversary.compromise_every_epochs=2 --set
  adversary.refresh_sweep_ms=100,250,500,1000,2000,5000 --only compromise-window`.
- What does slow rotation cost in signing exposure? Vary `network.rotation_every_refreshes` (1, 5, 10, 60) and compare
  the signing column of `adaptive-adversary`.
- What if erasure fails? `--set adversary.retained_stale_epochs=1 --set
  adversary.capabilities=read-shares,read-seed,memory-snapshot`.
- What if the ratchet has no fresh entropy? `--set network.ratchet=deterministic`.

What these simulations are not: they run the attacks an operator worries about (stolen, leaked, replayed or forged
state) on a classical computer against the real objects. They perform no cryptanalysis of ML-DSA or SLH-DSA, quantum or
classical, and say nothing about quantum resistance beyond "uses FIPS 204/205 algorithms whose security rests on their
stated assumptions". The simulator does not model network timing; the adversary is passive during refresh unless a
malicious-dealer capability is set; erasure is perfect unless `retained_stale_epochs` is set.

## 6. Benchmarks

```sh
qstate-eval bench    --config my.toml --out eval-out   # sign/verify, authorization, scaling, refresh (library)
qstate-eval network  --config my.toml --out eval-out   # an in-process lab network: e2e latency, bytes, refresh vs n, rotation
qstate-eval tradeoff --config my.toml --out eval-out   # compromise window vs refresh overhead per hour
qstate-eval all      --config my.toml --out eval-out   # security + everything above, one report
qstate bench --remote --kind network --wait            # on the running lab (POST /api/v1/bench/run)
```

| section (`qstate-eval sections`) | measures |
|---|---|
| `sign-verify` | sign and verify latency with a static key vs an evolving key of the same suite (equivalent assumptions), plus key evolution and public-key decoding; `bench.compare_suites` adds other suites |
| `authorization` | one transaction through the real ledger: a static single key vs `t`-of-`n`, latency and signed bytes |
| `scaling` | batch signing and verification throughput in dedicated pools of `bench.threads` threads |
| `refresh` | library custody refresh rounds for committees `bench.refresh_nodes` (compute only) |
| `network-e2e` | `workload.tx_count` transactions through a lab network: end-to-end latency, bytes on the wire per transaction (JSON bodies), throughput, refreshes and rotations during the load |
| `network-refresh` | lab refresh rounds per committee size and `bench.rotations` key-set rotations: latency, bytes, messages, CPU |
| `tradeoff` | for each refresh interval: custody and signing exposure from the simulator next to the measured refresh and rotation cost (CPU-seconds and bytes per hour) |

Every latency table gives count, mean, p50, p95, p99, max and min (nearest-rank over the recorded samples); raw samples
are exported. CPU is process CPU time over wall time; memory is sampled RSS plus a counting allocator's heap figures.
Things to know when reading them:

- Process CPU time is accounted at OS timer granularity (about 15.6 ms on Windows), so CPU ratios are omitted for phases
  under 1 s and per-operation loops run at least `bench.cpu_window_ms`.
- Injected latency is a timer sleep, which the OS rounds up; reports with latency configured include a timer check.
- `network.sign_fanout = all` (default) asks every alive node and keeps the first `t` valid authorizations, so lab CPU
  per transaction includes up to `n` signatures; set `threshold` to measure the `t`-only cost.
- The in-process lab is one process on one machine (localhost HTTP): it measures protocol cost and serialization, not
  a WAN. Use the Docker lab with `NODE_CPUS` / `NODE_MEM_LIMIT_MB` for per-node resource caps.
- Close other work on the machine, or compare medians across several runs; reports record the machine but cannot see
  its load.

## 7. Read and download reports

Each run writes `<out_dir>/<run id>/` (an existing directory is never overwritten without `--force`):

| file | contents |
|---|---|
| `report.html` | self-contained report (inline CSS, no scripts, no external assets) |
| `report.md` | the same in Markdown |
| `results.json` | everything: metadata (machine, git commit and dirty flag, crate versions, rustc, exact configuration and where each setting came from, command, UTC timestamps, disclaimer, honesty label), checks, sections, every table |
| `config.toml` | the effective configuration; re-run with `qstate-eval <kind> --config <dir>/config.toml` |
| `csv/<table>.csv`, `json/<table>.json` | every raw sample table and every summary derived from it; `#` metadata lines first in CSV, including the honesty label on simulated-attack tables |

Every report starts with the disclaimer and the honesty label, then the check and section summaries, the findings
computed from the tables, the method and what is not covered, run metadata and the reproduce command.

Runs started on the lab (dashboard, `qstate sim --remote`, `qstate bench --remote`, `POST /api/v1/{sim,bench}/run`)
run as a `qstate-eval` child process, one at a time, held to an API budget, killed after `QSTATE_EVAL_MAX_SECONDS`
(default 3600):

```sh
qstate reports                                             # runs and jobs
qstate reports get <id>.html --out report.html             # also .md, .json, .toml, .csv (index) or .csv --table <name>
qstate reports cancel <id>
curl -o report.html http://127.0.0.1:8080/api/v1/reports/<id>.html
```

Reports never contain secret material: seeds, shares, salts and signing keys are never serialized to any output, and
tests search every output file for every secret a run created.

## 8. Your own workloads and chains

**Lab format** (live lab upload and `workload.file`): JSON Lines, one item per line, `#` comments allowed, at most
100,000 lines, payloads at most 64 KiB:

```json
{"type":"transfer","amount":5}
{"type":"data","bytes":256}
{"type":"data","hex":"00ff10"}
```

```sh
qstate workload upload my.jsonl && qstate workload run --uploaded --wait     # on the live lab
qstate-eval network --config my.toml --set workload.file=my.jsonl --out eval-out
```

The qstate-ledger subset of the adapters' schema (lines with `id`, `expect`, `note`) is also accepted. Sample:
[`workloads/lab-transfers.jsonl`](../workloads/lab-transfers.jsonl).

**Adapter format** (Bitcoin, Ethereum, Solana, custody, and qstate's own ledger including rotations, signer
selection, tampering and replays): JSON Lines described by [`workloads/schema.json`](../workloads/schema.json) (JSON
Schema 2020-12). Each line may carry `expect` (`authorized` / `rejected`) and `expect_digest` (the chain-native digest
the adapter must compute), so a workload is also a conformance test:

```sh
cargo run --release -p qstate-adapters --example load_workload -- my.jsonl \
    --nodes 7 --threshold 4 --suite mldsa65 --seed 1 --threads 4 \
    --policy my-custody-policy.json --json out.json --csv out.csv
cargo run --release -p qstate-adapters --example load_workload -- my.jsonl --validate-only
```

Samples: `payments-small.jsonl`, `custody-mixed.jsonl`, `bitcoin-psbt-like.jsonl`, `ethereum-eip712.jsonl`,
`solana-messages.jsonl` in [`workloads/`](../workloads/). Everything in a workload is public: never put real keys or
customer data in one.

**Integration levels.** Every adapter is `application-level`: qstate authorizes the chain-native digest off chain and a
policy gate releases it to the chain's existing classical signer (ECDSA / Schnorr, ECDSA, Ed25519), which is not
post-quantum. Native on-chain ML-DSA / SLH-DSA verification is `requires-consensus-change`; each adapter lists those
capabilities in its `CAPABILITIES` table as not implemented. Details and the facts behind each chain:
[`ADAPTERS.md`](ADAPTERS.md).

**A custom chain.** Implement `qstate_adapters::ChainAdapter` (chain name, integration level, item types, `validate`,
`evaluate`), register it with `Registry::register`, and evaluate with `qstate_adapters::eval::evaluate_with`; lines
with `"chain": "<your name>"` then go to your adapter. The full walk-through is in [`ADAPTERS.md`](ADAPTERS.md#plugging-in-a-custom-chain),
the runnable version in `crates/qstate-adapters/examples/custom_chain.rs`
(`cargo run --release -p qstate-adapters --example custom_chain`). Set the integration level honestly: if your adapter
relies on anything on chain verifying a post-quantum signature, it is `requires-consensus-change`.

**The library directly.** `cargo run --release --example threshold_authorization` (also `evolving_custody`,
`ledger_integration`, `sign_verify_suites`, `blockchain_auth`, `distributed_demo`, `adversary_sim`, `memory_profile`).

## 9. Decide

Questions the runs answer, and where to look:

1. **Do the primitives behave as specified?** `primitive-conformance` (NIST ACVP). Pre-hash modes are not supported by
   the underlying crates and are reported as skipped.
2. **What does my attacker get, and for how long?** `adaptive-adversary` and `compromise-window`. Read custody and
   signing separately: custody refresh shortens the custody window only; the signing window follows the key-rotation
   period, and `t` custody shares of one epoch give every current signing key until the next rotation.
3. **Where are the hard limits?** `threshold-compromise` (at `k = t` everything falls, by definition of a threshold)
   and `node-failures` (liveness is lost at `n - t + 1` crashes).
4. **What does the security cost?** `sign-verify` and `authorization` (evolving key and `t`-of-`n` vs a static single
   key), `network-e2e` (latency and bytes per transaction), `network-refresh` (refresh and rotation cost vs `n`),
   `tradeoff` (exposure vs CPU-seconds and bytes per hour as refresh gets more frequent).
5. **Does it fit my chain?** The adapters' integration levels, signature sizes against your transaction limits, and
   your own workload's `expect` / `expect_digest` results.

Before relying on any result, check it against what this software does not provide ([`THREAT_MODEL.md`](THREAT_MODEL.md)
sections 3 and 5): no audit, no compact threshold signature (G1), no verifiable refresh against malicious dealers (G2),
best-effort erasure with known dependency residue (G3), no machine-level side-channel guarantees (G4), synchronous
refresh with a trusted coordinator over an unauthenticated lab transport (G5), and no quantum cryptanalysis of
anything.

To check this repository's own published numbers instead of producing your own: `bash scripts/reproduce.sh --quick`
([`REPRODUCIBILITY.md`](REPRODUCIBILITY.md)).

## 10. Reference tables

The tables below were generated from the source: field names and descriptions from the configuration structs' doc
comments (`crates/qstate-eval/src/config.rs`, `crates/qstate-node/src/config.rs`), defaults from `qstate-eval config`
and from `GET /api/v1/config` of a freshly started default lab, environment variables from `qstate-eval config --keys`
and from `qstate-node`'s flag definitions, and the Docker variables from `deploy/.env.example` and
`deploy/docker-compose.yml`. If they ever disagree with the binaries, the binaries win: `qstate-eval config --keys`,
`qstate-node lab --help`, `qstate config get`.

### 10.1 `qstate-eval` scenario

Precedence: defaults < `--config` file < `QSTATE_<SECTION>_<FIELD>` environment < `--set key=value`. Lists take
`a,b,c` or a JSON array. One simulator epoch is one `network.refresh_interval_ms` (1000 ms for time conversions when
refresh is off). Capability names: `read-shares`, `read-seed`, `memory-snapshot`, `malicious-dealer`,
`malicious-dealer-inconsistent`, `crash`. Runs started through the REST API are additionally limited
(`bench.iterations` <= 100,000, `adversary.epochs` x `adversary.runs` <= 10^7, `workload.tx_count` <= 100,000, and
others listed by `qstate-eval --help`); `report.*` and `workload.file` cannot be set through the API.

**`[network]`**

| key | default | environment override | meaning (from the struct's doc comment) |
|---|---|---|---|
| `network.nodes` | `5` | `QSTATE_NETWORK_NODES` | Number of nodes `n` (1..=255). Default 5. |
| `network.threshold` | `3` | `QSTATE_NETWORK_THRESHOLD` | Threshold `t` (1..=n) for custody and signing. Default 3. |
| `network.suite` | `"mldsa87+slh-shake-256f"` | `QSTATE_NETWORK_SUITE` | Signature suite of node keys. Default `mldsa87+slh-shake-256f`. |
| `network.refresh_interval_ms` | `1000` | `QSTATE_NETWORK_REFRESH_INTERVAL_MS` | Custody refresh period in ms (= one simulator epoch); 0 = never refresh. Default 1000. |
| `network.rotation_every_refreshes` | `10` | `QSTATE_NETWORK_ROTATION_EVERY_REFRESHES` | Signing-key rotation every this many refreshes; 0 = never. Default 10. |
| `network.worker_threads` | `4` | `QSTATE_NETWORK_WORKER_THREADS` | Worker threads (rayon); 0 = all logical CPUs. Default 4. |
| `network.memory_limit_mb` | `0` | `QSTATE_NETWORK_MEMORY_LIMIT_MB` | Memory limit in MiB, enforced only in Docker (recorded otherwise); 0 = none. Default 0. |
| `network.ratchet` | `"fresh-entropy"` | `QSTATE_NETWORK_RATCHET` | Key evolution mode at each rotation. Default `fresh-entropy`. |
| `network.sign_fanout` | `"all"` | `QSTATE_NETWORK_SIGN_FANOUT` | Lab network signing fan-out: every alive node or exactly `t`. Default `all`. |

**`[network.latency]`**

| key | default | environment override | meaning (from the struct's doc comment) |
|---|---|---|---|
| `network.latency.mean_ms` | `0.0` | `QSTATE_NETWORK_LATENCY_MEAN_MS` | Mean one-way latency in ms (fractions allowed). Default 0. |
| `network.latency.jitter_ms` | `0.0` | `QSTATE_NETWORK_LATENCY_JITTER_MS` | Uniform jitter in ms (+/-, fractions allowed). Default 0. |
| `network.latency.loss` | `0.0` | `QSTATE_NETWORK_LATENCY_LOSS` | Message drop probability in `[0, 0.9]`; drops are retried and counted. Default 0.0. |
| `network.latency.max_attempts` | `8` | `QSTATE_NETWORK_LATENCY_MAX_ATTEMPTS` | Attempts per message before it fails (1..=100). Default 8. |
| `network.latency.retry_timeout_ms` | `50` | `QSTATE_NETWORK_LATENCY_RETRY_TIMEOUT_MS` | Simulated wait before a dropped message is resent, ms (<= 60000). Default 50. |

**`[workload]`**

| key | default | environment override | meaning (from the struct's doc comment) |
|---|---|---|---|
| `workload.tx_count` | `200` | `QSTATE_WORKLOAD_TX_COUNT` | Synthetic transactions. Default 200. |
| `workload.rate_per_s` | `0` | `QSTATE_WORKLOAD_RATE_PER_S` | Submission rate per second; 0 = as fast as possible. Default 0. |
| `workload.payload_bytes` | `256` | `QSTATE_WORKLOAD_PAYLOAD_BYTES` | Payload size in bytes (at most 65,536). Default 256. |
| `workload.file` | `""` | `QSTATE_WORKLOAD_FILE` | Optional JSONL workload file; empty = synthetic. Default "". |

**`[adversary]`**

| key | default | environment override | meaning (from the struct's doc comment) |
|---|---|---|---|
| `adversary.strategy` | `"adaptive-greedy"` | `QSTATE_ADVERSARY_STRATEGY` | Strategy. Default `adaptive-greedy`. |
| `adversary.nodes_per_epoch` | `1` | `QSTATE_ADVERSARY_NODES_PER_EPOCH` | Nodes corrupted per action `k` (0..=n). Default 1. |
| `adversary.compromise_every_epochs` | `1` | `QSTATE_ADVERSARY_COMPROMISE_EVERY_EPOCHS` | The adversary acts every this many epochs (>= 1). Default 1. |
| `adversary.capabilities` | `["read-shares", "read-seed"]` | `QSTATE_ADVERSARY_CAPABILITIES` | Capability names (see [`Capabilities::NAMES`]). Default `["read-shares", "read-seed"]`. |
| `adversary.epochs` | `40` | `QSTATE_ADVERSARY_EPOCHS` | Epochs per run (1..=1,000,000). Default 40. |
| `adversary.runs` | `16` | `QSTATE_ADVERSARY_RUNS` | Runs (1..=100,000). Default 16. |
| `adversary.seed` | `1` | `QSTATE_ADVERSARY_SEED` | Seed of run 0 (run `r` uses `seed + r`). Default 1. |
| `adversary.targets` | `[]` | `QSTATE_ADVERSARY_TARGETS` | Target list for `fixed` (exactly `k` nodes, or empty = `1..=k`) and `targeted` (priority list, empty = `1..=t`). Default `[]`. |
| `adversary.window_stride` | `0` | `QSTATE_ADVERSARY_WINDOW_STRIDE` | Sliding-window advance per epoch (0 = `k`). Default 0. |
| `adversary.retained_stale_epochs` | `0` | `QSTATE_ADVERSARY_RETAINED_STALE_EPOCHS` | Erasure-failure model: stale share epochs each node keeps (readable with `memory-snapshot`). Default 0. |
| `adversary.max_reconstructions` | `20000` | `QSTATE_ADVERSARY_MAX_RECONSTRUCTIONS` | Cap on reconstruction attempts per run and category. Default 20,000. |
| `adversary.refresh_sweep_ms` | `[]` | `QSTATE_ADVERSARY_REFRESH_SWEEP_MS` | Refresh intervals (ms) for the compromise-window sweep; empty = derived from `refresh_interval_ms`. Default `[]`. |

**`[bench]`**

| key | default | environment override | meaning (from the struct's doc comment) |
|---|---|---|---|
| `bench.iterations` | `100` | `QSTATE_BENCH_ITERATIONS` | Measured iterations per latency measurement (and refresh rounds per committee size in the library refresh benchmark). Default 100. |
| `bench.warmup` | `10` | `QSTATE_BENCH_WARMUP` | Unrecorded warm-up iterations before each measurement. Default 10. |
| `bench.threads` | `[1, 2, 4, 8]` | `QSTATE_BENCH_THREADS` | Thread counts for the scaling runs (one dedicated rayon pool each). Default `[1, 2, 4, 8]`. |
| `bench.compare_suites` | `[]` | `QSTATE_BENCH_COMPARE_SUITES` | Extra suites for the sign / verify comparison (the configured suite is always measured). Default `[]`. |
| `bench.refresh_nodes` | `[]` | `QSTATE_BENCH_REFRESH_NODES` | Committee sizes for refresh vs `n`; empty = 3, 5, 9, 17, 33 and `network.nodes`. Default `[]`. |
| `bench.scaling_batch` | `32` | `QSTATE_BENCH_SCALING_BATCH` | Signatures (and verifications) per scaling batch. Default 32. |
| `bench.scaling_reps` | `3` | `QSTATE_BENCH_SCALING_REPS` | Measured batches per thread count. Default 3. |
| `bench.network_rounds` | `20` | `QSTATE_BENCH_NETWORK_ROUNDS` | Refresh rounds per committee size in the lab network. Default 20. |
| `bench.rotations` | `3` | `QSTATE_BENCH_ROTATIONS` | Key-set rotations in the lab network (configured `n` only). Default 3. |
| `bench.cpu_window_ms` | `1000` | `QSTATE_BENCH_CPU_WINDOW_MS` | Minimum wall time of every loop that reports CPU time per operation (refresh rounds, rotations), and of any phase whose CPU ratio is reported: process CPU time is accounted at OS timer granularity (about 15.6 ms on Windows), so shorter windows give noise. Loops repeat past their configured count (up to 50x) until the window is reached. Default 1000. |

**`[report]`**

| key | default | environment override | meaning (from the struct's doc comment) |
|---|---|---|---|
| `report.formats` | `["json", "csv", "md", "html"]` | `QSTATE_REPORT_FORMATS` | Formats to write. Default all four. |
| `report.out_dir` | `"eval-out"` | `QSTATE_REPORT_OUT_DIR` | Output directory; each run writes into `<out_dir>/<run id>/`. Default `eval-out`. |

### 10.2 Live lab (`qstate-node`)

Launch-time sources, in order: defaults < `--config file.json` (same schema as `GET /api/v1/config`) < flags or their
environment variables. At run time: `PUT /api/v1/config` with a JSON merge patch (RFC 7396; `null` restores a default),
`qstate config set key=value ...`, or `POST /api/v1/network/reset` (structural fields; also accepts `nodes`,
`threshold`, `suite` and the other `network` fields at top level).

| key (`PUT /api/v1/config`, `qstate config set`) | default | flag / environment at launch | changed by | meaning (from the struct's doc comment) |
|---|---|---|---|---|
| `network.nodes` | `5` | `--nodes` / `QSTATE_NODES` | reset (`POST /api/v1/network/reset`) | Number of nodes `n` (default 5). Structural: changing it needs a reset. |
| `network.threshold` | `3` | `--threshold` / `QSTATE_THRESHOLD` | reset (`POST /api/v1/network/reset`) | Authorization and custody threshold `t` (default 3). Structural. |
| `network.suite` | `"mldsa87+slh-shake-256f"` | `--suite` / `QSTATE_SUITE` | reset (`POST /api/v1/network/reset`) | Signature suite of every node key (default `mldsa87+slh-shake-256f`). Structural. |
| `network.refresh_interval_ms` | `1000` | `--refresh-interval-ms` / `QSTATE_REFRESH_INTERVAL_MS` | live | Custody refresh period in milliseconds (default 1000; 0 = manual refresh only). |
| `network.rotation_every_refreshes` | `10` | `--rotation-every-refreshes` / `QSTATE_ROTATION_EVERY_REFRESHES` | live | Key-set rotation every this many refreshes (default 10; 0 = never automatically). |
| `network.chain_id` | `9001` | `--chain-id` / `QSTATE_CHAIN_ID` | reset (`POST /api/v1/network/reset`) | Chain id of the synthetic ledger (default 9001). Structural. |
| `network.sign_fanout` | `"all"` | `--sign-fanout` / `QSTATE_SIGN_FANOUT` | live | Which nodes are asked to sign a transaction (default `all` alive nodes). |
| `network.initial_balance` | `1000000000000` | config file / API only | reset (`POST /api/v1/network/reset`) | Synthetic opening balance of the network's treasury account (default 10^12). Structural. |
| `latency.mean_ms` | `0.0` | `--latency-mean-ms` / `QSTATE_LATENCY_MEAN_MS` | live | Mean one-way delay per message leg in milliseconds (default 0). |
| `latency.jitter_ms` | `0.0` | `--latency-jitter-ms` / `QSTATE_LATENCY_JITTER_MS` | live | Uniform jitter: each delay is `mean +- jitter`, clamped at 0 (default 0). |
| `latency.loss` | `0.0` | `--latency-loss` / `QSTATE_LATENCY_LOSS` | live | Probability that a request leg is dropped and has to be retried (default 0, max 0.9). |
| `latency.max_attempts` | `8` | `--latency-max-attempts` / `QSTATE_LATENCY_MAX_ATTEMPTS` | live | Attempts per message before the send fails (default 8). |
| `latency.retry_timeout_ms` | `50` | `--latency-retry-timeout-ms` / `QSTATE_LATENCY_RETRY_TIMEOUT_MS` | live | Simulated timeout before a dropped message is retried, in milliseconds (default 50). |
| `adversary.auto_every_refreshes` | `0` | `--adversary-every-refreshes` / `QSTATE_LAB_ADVERSARY_EVERY_REFRESHES` | live | Compromise `nodes_per_compromise` nodes after every this many refreshes (default 0 = off). |
| `adversary.nodes_per_compromise` | `1` | `--adversary-nodes-per-compromise` / `QSTATE_LAB_ADVERSARY_NODES_PER_COMPROMISE` | live | Nodes compromised per automatic step (default 1). |
| `adversary.strategy` | `"random"` | `--adversary-strategy` / `QSTATE_LAB_ADVERSARY_STRATEGY` | live | How automatic targets are chosen (default `random`). |
| `adversary.fixed_nodes` | `[]` | `--adversary-fixed-nodes` / `QSTATE_LAB_ADVERSARY_FIXED_NODES` | live | Targets for the `fixed` strategy (node ids). |
| `adversary.capabilities` | `["read-shares", "read-seed"]` | `--adversary-capabilities` / `QSTATE_LAB_ADVERSARY_CAPABILITIES` | live | What a compromise reads (default `read-shares` + `read-seed`). |
| `adversary.seed` | `1` | `--adversary-seed` / `QSTATE_LAB_ADVERSARY_SEED` | live | Seed of the target-selection RNG (default 1), so runs repeat. |
| `adversary.prove_with_signatures` | true | config file / API only | live | In lab mode, prove a signing capability by forging a transaction with the stolen keys and running it through `Ledger::validate` (never applied). Default true. |
| `resources.worker_threads` | `0` | `--worker-threads` / `QSTATE_WORKER_THREADS` | process start (a reset only records it) | CPU allocation of this process: tokio workers, blocking pool and rayon pool sizes, applied at process start (0 = one per logical core). |
| `resources.memory_limit_mb` | `0` | `--memory-limit-mb` / `QSTATE_MEMORY_LIMIT_MB` | reset (recorded; Docker `mem_limit` enforces) | Memory limit in MiB (0 = none). Enforced in Docker (`mem_limit`); recorded elsewhere. |

Process flags of `qstate-node` (not part of the configuration document): `--public-addr` / `QSTATE_PUBLIC_ADDR`
(default `127.0.0.1:8080`; `lab` and `coordinator`), `--internal-addr` / `QSTATE_INTERNAL_ADDR` (coordinator, default
`127.0.0.1:9000`), `--listen` / `QSTATE_LISTEN_ADDR`, `--coordinator` / `QSTATE_COORDINATOR_URL` and `--advertise` /
`QSTATE_ADVERTISE_URL` (node role), `--reports-dir` / `QSTATE_REPORTS_DIR` (default `eval-out`), `--eval-bin` /
`QSTATE_EVAL_BIN`, `--quiet` / `QSTATE_QUIET`; environment only: `QSTATE_ALLOWED_HOSTS` (extra `Host` names the API
answers to) and `QSTATE_EVAL_MAX_SECONDS` (wall-clock limit of API-started runs, default 3600).

### 10.3 Docker (`deploy/.env`)

| variable | default | used by `docker-compose.yml` as | comment in `deploy/.env.example` |
|---|---|---|---|
| `QSTATE_NODES` | `5` | coordinator `QSTATE_NODES` = lab `network.nodes`; node `replicas` | Node containers started (deploy.replicas) AND the network size the coordinator waits for. |
| `QSTATE_THRESHOLD` | `3` | coordinator `QSTATE_THRESHOLD` = lab `network.threshold` | Authorization and custody threshold t (1..=QSTATE_NODES). |
| `QSTATE_SUITE` | `mldsa87+slh-shake-256f` | coordinator `QSTATE_SUITE` = lab `network.suite` | Signature suite: mldsa{44,65,87}+slh-{shake,sha2}-{128,192,256}{s,f}, mldsa{44,65,87}, or slh-{shake,sha2}-{128,192,256}{s,f}. `qstate suites` lists all 51. |
| `QSTATE_REFRESH_INTERVAL_MS` | `1000` | coordinator `QSTATE_REFRESH_INTERVAL_MS` = lab `network.refresh_interval_ms` | Custody refresh period in ms (0 = manual: POST /api/v1/epochs/refresh). |
| `QSTATE_ROTATION_EVERY_REFRESHES` | `10` | coordinator `QSTATE_ROTATION_EVERY_REFRESHES` = lab `network.rotation_every_refreshes` | Key-set rotation every K refreshes (0 = manual: POST /api/v1/epochs/rotate). |
| `QSTATE_CHAIN_ID` | `9001` | coordinator `QSTATE_CHAIN_ID` = lab `network.chain_id` |  |
| `QSTATE_SIGN_FANOUT` | `all` | coordinator `QSTATE_SIGN_FANOUT` = lab `network.sign_fanout` | all = ask every alive node, keep the first t valid; threshold = ask exactly t nodes. |
| `QSTATE_LATENCY_MEAN_MS` | `0` | coordinator `QSTATE_LATENCY_MEAN_MS` = lab `latency.mean_ms` |  |
| `QSTATE_LATENCY_JITTER_MS` | `0` | coordinator `QSTATE_LATENCY_JITTER_MS` = lab `latency.jitter_ms` |  |
| `QSTATE_LATENCY_LOSS` | `0` | coordinator `QSTATE_LATENCY_LOSS` = lab `latency.loss` | Drop probability per request leg (0..0.9); dropped messages are resent. |
| `QSTATE_LATENCY_MAX_ATTEMPTS` | `8` | coordinator `QSTATE_LATENCY_MAX_ATTEMPTS` = lab `latency.max_attempts` |  |
| `QSTATE_LATENCY_RETRY_TIMEOUT_MS` | `50` | coordinator `QSTATE_LATENCY_RETRY_TIMEOUT_MS` = lab `latency.retry_timeout_ms` |  |
| `QSTATE_LAB_ADVERSARY_EVERY_REFRESHES` | `0` | coordinator `QSTATE_LAB_ADVERSARY_EVERY_REFRESHES` = lab `adversary.auto_every_refreshes` | The live lab's adversary: strategies random \| sliding-window \| fixed, capabilities read-shares, read-seed, memory-snapshot. Adaptive strategies, malicious dealers and crash runs exist only in qstate-eval (whose overrides are QSTATE_ADVERSARY_*; see `qstate-eval config --keys`). Compromise nodes automatically every N refreshes (0 = only on API command). |
| `QSTATE_LAB_ADVERSARY_NODES_PER_COMPROMISE` | `1` | coordinator `QSTATE_LAB_ADVERSARY_NODES_PER_COMPROMISE` = lab `adversary.nodes_per_compromise` |  |
| `QSTATE_LAB_ADVERSARY_STRATEGY` | `random` | coordinator `QSTATE_LAB_ADVERSARY_STRATEGY` = lab `adversary.strategy` | random \| sliding-window \| fixed (fixed targets are set through PUT /api/v1/config). |
| `QSTATE_LAB_ADVERSARY_CAPABILITIES` | `read-shares,read-seed` | coordinator `QSTATE_LAB_ADVERSARY_CAPABILITIES` = lab `adversary.capabilities` | read-shares, read-seed, memory-snapshot (comma separated). |
| `QSTATE_LAB_ADVERSARY_SEED` | `1` | coordinator `QSTATE_LAB_ADVERSARY_SEED` = lab `adversary.seed` |  |
| `COORDINATOR_CPUS` | `2` | coordinator `cpus` |  |
| `COORDINATOR_MEM_LIMIT_MB` | `1024` | coordinator `mem_limit` |  |
| `COORDINATOR_WORKER_THREADS` | `0` | coordinator `QSTATE_WORKER_THREADS` = lab `resources.worker_threads` | 0 = one tokio worker per visible core. |
| `NODE_CPUS` | `1` | node `cpus` |  |
| `NODE_MEM_LIMIT_MB` | `512` | coordinator `QSTATE_MEMORY_LIMIT_MB` = lab `resources.memory_limit_mb`; node `mem_limit` |  |
| `NODE_WORKER_THREADS` | `0` | node `QSTATE_WORKER_THREADS` |  |
| `QSTATE_BIND` | `127.0.0.1` | coordinator `ports` | Host address and port for the public API (127.0.0.1 keeps the lab off the LAN). |
| `QSTATE_PUBLIC_PORT` | `8080` | coordinator `ports` |  |
| `CARGO_BUILD_JOBS` | `4` | image build arg `CARGO_BUILD_JOBS` | Parallel compile jobs inside the image build. |
| `RUST_VERSION` | `1` | image build arg `RUST_VERSION` | Rust image tag (rust:${RUST_VERSION}-bookworm); e.g. 1.100 to pin. |
| `QSTATE_ALLOWED_HOSTS` | (empty) | coordinator `QSTATE_ALLOWED_HOSTS` | Extra Host names the API answers to (localhost and 127.0.0.1 always work). Needed only if you publish the port beyond 127.0.0.1 (QSTATE_BIND) and open it by another name. |

Scale the node service beyond `QSTATE_NODES` with `docker compose -f deploy/docker-compose.yml up -d --scale node=N`,
then `qstate reset --nodes N` (the coordinator refuses a reset to more nodes than are registered).
