# qstate evaluation infrastructure: build contract

Companion to DESIGN.md (whose ground rules all still apply: no invented primitives, no homebrew threshold
lattice signatures, no fabricated numbers, zeroize everything secret, domain separation everywhere).
Goal: an external engineer clones the repo, launches a network with one command, configures their own
requirements, runs adversarial simulations and benchmarks, and gets a downloadable report built only from
results that were actually measured on their machine.

## Non-negotiable honesty rules

1. Every report, dashboard panel and API response that shows adversary results carries the label
   `simulated operational attack (classical simulation; no quantum cryptanalysis performed)`. Nothing claims
   quantum resistance beyond "uses FIPS 204/205 algorithms whose security rests on their stated assumptions".
2. Every report includes: machine info, git commit, crate versions, exact config, exact command, timestamps,
   and the sentence "Experimental research software. Not audited. Not production-certified."
3. No number is written by hand. Reports are generated from raw samples the run recorded.
4. Secret material (seeds, shares, signing keys, ratchet state, commitment salts) never appears in any API
   response, SSE event, log line, report or dashboard. A test enforces this (see "secret-leak test").
5. Blockchain adapters state their integration level: `application-level` (works today with unmodified
   chains; on-chain security is still whatever the chain uses, e.g. ECDSA/Schnorr/Ed25519, which is NOT
   post-quantum) or `requires-consensus-change` (native on-chain PQ verification; not possible on mainnet
   today). Never blur the two.

## Workspace layout

```
qstate/                      root package = the library, published to crates.io as `qstate`
  src/                       library (existing modules + `suite`, `config` additions below)
  crates/qstate-eval/        lib + bin `qstate-eval`: scenario config, security suite, perf harness,
                             exports (JSON/CSV), reports (Markdown/HTML), workload loader
  crates/qstate-node/        bin `qstate-node`: roles `coordinator`, `node`, and `lab` (coordinator + n
                             nodes in one process); REST API (axum), SSE events, embedded dashboard
  crates/qstate-cli/         bin `qstate`: CLI over the REST API plus offline commands
  crates/qstate-adapters/    lib: experimental bitcoin / ethereum / solana / custody adapters + examples
  web/dashboard/             index.html, app.js, style.css: no build step, no CDN, embedded with include_str!
  deploy/                    Dockerfile, docker-compose.yml, .env.example
  scenarios/                 ready-made TOML configs (baseline, high-refresh, threshold-boundary, ...)
  workloads/                 sample synthetic workloads (JSONL) + schema
  tests/vectors/             NIST ACVP vectors (pinned commit + SHA-256 manifest)
  scripts/                   reproduce.sh / reproduce.ps1, fetch-vectors, ci helpers
  .github/workflows/ci.yml   CI
```

Root `Cargo.toml` gets `[workspace] members = ["crates/*"]` and keeps being the `qstate` package.
`publish = false` on every crate except `qstate`. Shared deps via `[workspace.dependencies]`.

## Library additions (root crate)

- `suite`: `SignatureSuite` describing what a node key is. Variants:
  - `Hybrid { ml_dsa: MlDsaLevel, slh_dsa: SlhDsaParams }` (the qstate default: ML-DSA-87 + SLH-DSA-SHAKE-256f)
  - `MlDsaOnly(MlDsaLevel)` and `SlhDsaOnly(SlhDsaParams)`: single-algorithm baselines for comparisons
  - `MlDsaLevel` = 44 | 65 | 87; `SlhDsaParams` = SHAKE-{128,192,256}{s,f} and SHA2-{128,192,256}{s,f}
  - each has `nist_category()` (ML-DSA-44=2, 65=3, 87=5; SLH-DSA 128=1, 192=3, 256=5) and a stable string id
    (`mldsa87+slh-shake-256f`, `mldsa65`, `slh-sha2-128s`, ...) used in configs, API and reports.
  The policy/ledger/ratchet layers work for every suite. Encodings carry the suite id.
- `serde` feature (off by default) for config and public types; `qstate-*` crates enable it.
- Existing public behaviour stays; existing tests keep passing (update them where encodings change).

## Scenario config (`qstate-eval`, TOML or JSON, one schema, all fields optional with documented defaults)

```toml
[network]
nodes = 5
threshold = 3
suite = "mldsa87+slh-shake-256f"
refresh_interval_ms = 1000        # custody refresh period
rotation_every_refreshes = 10      # key-set rotation period, in refreshes (0 = never)
worker_threads = 4                 # rayon/tokio threads ("CPU allocation" outside Docker)
memory_limit_mb = 0                # enforced in Docker; recorded (not enforced) elsewhere
[network.latency]
mean_ms = 0
jitter_ms = 0
loss = 0.0                         # message drop probability (retries counted)
[workload]
tx_count = 200
rate_per_s = 0                     # 0 = as fast as possible
payload_bytes = 256
file = ""                          # optional JSONL workload in the lab format (workloads/lab-transfers.jsonl)
[adversary]
strategy = "adaptive-greedy"       # random | fixed | sliding-window | adaptive-greedy | targeted
nodes_per_epoch = 1
compromise_every_epochs = 1
capabilities = ["read-shares", "read-seed"]   # + "memory-snapshot", "malicious-dealer", "crash"
epochs = 40
runs = 16
seed = 1
[bench]
iterations = 100
warmup = 10
threads = [1, 2, 4, 8]
[report]
formats = ["json", "csv", "md", "html"]
out_dir = "eval-out"
```

Every field also has a CLI flag / env var override. No security or performance setting is hardcoded.

## Security suite (each test = a named check with PASS / FAIL / BOUNDARY result + evidence)

adaptive adversaries over time; historical + current share combination (checked API and raw interpolation);
replay (same chain, cross chain, stale epoch, expired, reordered); node failures (crash < t, crash >= n-t+1 →
liveness lost, recovery); malicious participants (malicious refresh dealer → secret corrupted, show
detection by consistency check with > t shares and its limits; equivocating signer; junk authorization);
memory exposure (snapshot of a node's live state: what is present now, and that erased past epochs are absent
from the node's structures); simultaneous threshold compromise (k = t-1, t, t+1 in one epoch → find the
boundary); compromise window vs refresh frequency (sweep); ACVP vectors for ML-DSA (keyGen, sigGen, sigVer)
and SLH-DSA (keyGen, sigGen, sigVer) for the parameter sets we expose.

## Performance harness

Static-key baseline vs evolving, same suite (equivalent assumptions). Metrics: sign / verify throughput and
latency p50 / p95 / p99 / max from raw samples; refresh round latency; key evolution; bytes on the wire per
transaction and per refresh (counted at the serialization layer); CPU utilization (process CPU time / wall
time); memory (peak RSS + counting allocator where available); multicore scaling of sign AND verify for the
configured thread list; security-performance tradeoff: for each refresh interval in a sweep, compromise window
(from the simulator, converted to time) next to refresh overhead (CPU-seconds and bytes per hour). Raw samples
exported as JSON and CSV; summary tables derived from them.

## REST API (coordinator, port 8080; spec in docs/api/openapi.yaml, served at /api/v1/openapi.yaml)

health, config get/put, network reset (n, t, suite, ...), nodes list + crash / recover / compromise,
epochs + manual refresh, transactions submit (synthetic), workload start/stop/upload, ledger view,
adversary state, metrics, SSE `/api/v1/events`, sim run, bench run, reports list + download
(`/api/v1/reports/{id}.{json,csv,md,html}`). Node-to-node and coordinator-to-node traffic uses an internal
API on port 9000 (not published to the host), JSON over HTTP, with configurable latency/jitter/loss injected
in the client. Transport is plaintext inside the Docker network: documented as a lab simplification (gap G5),
never presented as secure transport.

## One-command launch

- Docker: `docker compose -f deploy/docker-compose.yml up --build` → coordinator + N nodes, dashboard on
  http://localhost:8080. N, t, suite, refresh, latency, CPU and memory limits from `deploy/.env`.
- No Docker: `cargo run --release -p qstate-node -- lab --nodes 5 --threshold 3` → same API + dashboard.

## Dashboard

Live: node activity, refresh events, simulated compromises, authorization outcomes, compromise windows,
throughput, comparative benchmark results. Parameter panel changes config and shows results immediately.
Plain JS + SVG/canvas, no external assets. Every adversary panel shows the honesty label. Only public data
(fingerprints, epochs, counts, timings).

## Build rules on this machine (unchanged)

At most 2 cargo builds at once, `CARGO_BUILD_JOBS=4`, build with `-p <crate>` while other agents work, release
mode for anything signing with SLH-DSA. Never open a visible browser; headless Chrome screenshots are OK
(kill it afterwards). Docker Desktop: start it only for the compose test and stop it when done. Do not commit;
the lead commits.
