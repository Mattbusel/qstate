# Reproducing qstate's published results

Experimental research software. Not audited. Not production-certified. Adversary results are a simulated
operational attack (classical simulation; no quantum cryptanalysis performed).

Every number this repository publishes lives in a file under `results/` or `bench-results/`, and every one of
those files was written by a command. This page lists each artifact with the exact command that produces it,
the one-command reproduction scripts, and what CI checks on every push.

## One command

```sh
bash scripts/reproduce.sh           # Linux / macOS / Git Bash: everything below, into repro-out/<UTC time>-full/
bash scripts/reproduce.sh --quick   # minutes: ACVP vectors, simulator sweep, every results/ run (reduced benches)
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\reproduce.ps1          # Windows, same steps
powershell -ExecutionPolicy Bypass -File scripts\reproduce.ps1 -Quick
```

Options (sh / ps1): `--out DIR` / `-Out DIR` (must not exist), `--strict` / `-Strict` (exit 1 when a
deterministic result differs from the published one), `--full-acvp` / `-FullAcvp` (also download the complete
NIST files at the pinned commit, about 120 MB, and run the vectors against them), `--no-bench` / `-NoBench`
(skip the criterion benches), `--dry-run` / `-DryRun` (print every command and exit).

What the full run does, in order (each step's complete output goes to `DIR/logs/<step>.log`):

| step | command |
|---|---|
| build | `cargo build --release --locked --workspace --all-targets` (quick: only `qstate-eval`) |
| tests | `cargo test --workspace --release --locked` (full mode only) |
| acvp | `cargo test --release --locked --test acvp -- --nocapture` |
| acvp-full | `scripts/fetch-vectors.sh DIR/acvp-full` then the same test with `QSTATE_ACVP_DIR=DIR/acvp-full` (`--full-acvp`) |
| adversary-sim | `cargo run --release --locked -q --example adversary_sim` |
| security-&lt;scenario&gt; | `cargo run --release --locked -q -p qstate-eval -- security --config scenarios/<scenario>.toml --out DIR/security --run-id <scenario>` for every file in `scenarios/` (full mode) |
| example-* | `cargo run --release --locked -q --example memory_profile` / `distributed_demo` / `blockchain_auth` (full mode) |
| bench-* | `cargo bench --locked --bench primitives` / `evolving` / `sharing` / `scaling` (full mode, unless `--no-bench`) |
| bench-medians | `python bench-results/medians.py --snapshot DIR/criterion <target dir>/criterion <groups>` (when Python is installed) |
| eval-&lt;run&gt; | `cargo run --release --locked -q -p qstate-eval -- <kind> --config results/<run>/config.toml --out DIR/results --run-id <run>` for every published run (quick mode adds reduced `bench.*` settings and `workload.tx_count=10`; security and simulator settings stay as published) |

Outputs:

- `DIR/summary.txt`: deterministic results only, one tab-separated fact per line (step status, test totals,
  ACVP totals per set, every security check's status and summary, and the comparisons below). It holds no
  timings and no machine data, so `diff run1/summary.txt run2/summary.txt` between two machines or two commits
  shows only real differences. Both scripts write the same format; on 2026-12-06 the `--quick` summaries of
  `reproduce.sh` (Git Bash) and `reproduce.ps1` (Windows PowerShell 5.1) on the same tree were identical.
- `DIR/env.txt`: date, mode, command, git commit (+dirty), rustc, cargo, OS, CPU, memory, `CARGO_BUILD_JOBS`.
- The reports `qstate-eval` wrote (`DIR/results/<run>/`, `DIR/security/<scenario>/`): results.json, report.md,
  report.html, config.toml, csv/, json/.

Automatic comparisons with the published files (any difference is listed as `DIFFERS` with a diff in `logs/`):

- `adversary-sim`: every table row and section-E line of the simulator sweep against
  `bench-results/adversary_sim_2026-12-05.txt`, with wall times masked (the simulator is seeded, so counts must
  match exactly).
- `checks-<run>`: id, status and summary text of every security check of each `results/<run>/` against the
  re-run (seeded, so they must match exactly).

Timings (benchmarks, network latency, CPU and memory figures) are regenerated in the logs and reports but never
compared: they depend on the machine and its load. Exit status: 0 = every step ran and no security check
FAILed (with `--strict`, also every comparison matched); 1 otherwise; 2 = usage error.

## Published artifacts and the command behind each

All commands run from the repository root with `CARGO_BUILD_JOBS=4` (the recording machine is described in
`bench-results/SUMMARY.md` and in each run's metadata). "In reproduce" names the step of `scripts/reproduce.*`
that regenerates the artifact.

### results/

| artifact | command | in reproduce |
|---|---|---|
| `results/2026-12-06-baseline/` (report.md/html, results.json, config.toml, csv/, json/, console.txt) | `cargo run --release -p qstate-eval -- all --config scenarios/baseline.toml --set bench.compare_suites=mldsa44,mldsa65,mldsa87,slh-shake-128f,slh-shake-256f,mldsa65+slh-shake-128f --out results --run-id 2026-12-06-baseline` (recorded in `console.txt` and in the report's run metadata); to re-run it without touching the published copy: `... -- all --config results/2026-12-06-baseline/config.toml --out eval-out` (the config's `out_dir = "results"` is the published location; qstate-eval refuses to overwrite an existing run directory unless `--force`) | `eval-2026-12-06-baseline` (security checks compared) |
| `results/README.md` | written by hand; contains no numbers | n/a |

### bench-results/

| artifact | command | in reproduce |
|---|---|---|
| `primitives.txt` | `cargo bench --bench primitives > bench-results/primitives.txt 2>&1` | `bench-primitives` |
| `evolving.txt` | `cargo bench --bench evolving > bench-results/evolving.txt 2>&1` | `bench-evolving` |
| `sharing.txt` | `cargo bench --bench sharing > bench-results/sharing.txt 2>&1` | `bench-sharing` |
| `scaling.txt` | `cargo bench --bench scaling > bench-results/scaling.txt 2>&1` | `bench-scaling` |
| `primitives_rerun_verify_decode.txt` | `cargo bench --bench primitives -- "verify\|public_key_decode"` | covered by `bench-primitives` (full bench) |
| `sharing_rerun_refresh_round.txt` | `cargo bench --bench sharing -- refresh_round_32B` | covered by `bench-sharing` |
| `criterion-2026-12-05/` | `python bench-results/medians.py --snapshot bench-results/criterion-2026-12-05 <target dir>/criterion <groups>` (groups listed in `SUMMARY.md`) | `bench-medians` (snapshot into `DIR/criterion`) |
| `medians_2026-12-05.txt` | `python bench-results/medians.py bench-results/criterion-2026-12-05 <groups>` | `bench-medians` (prints the table for the new run) |
| `medians_2026-12-05_pre_rerun.txt` | the same script on the snapshot before the re-runs listed in `SUMMARY.md` (historical record) | no (superseded) |
| `SUMMARY.md` | written from the files above; every number traces to one of them | n/a |
| `memory_profile_2026-12-06_suites.txt` | `cargo run --release -q -p qstate --example memory_profile` | `example-memory_profile` |
| `memory_profile_2026-12-05.txt` | `cargo run --release --example memory_profile` (before signature suites; historical) | `example-memory_profile` (current code) |
| `distributed_demo_2026-12-05.txt` | `cargo run --release --example distributed_demo` | `example-distributed_demo` |
| `blockchain_auth_2026-12-06.txt` | `cargo run --release --example blockchain_auth` | `example-blockchain_auth` |
| `adversary_sim_2026-12-05.txt` | `cargo run --release --example adversary_sim` | `adversary-sim` (compared line by line) |
| `adversary_sim_2026-12-06_repro.txt` | the same command, recorded as a reproduction check | `adversary-sim` |
| `tests_2026-12-06.txt` | `cargo test --release` (root crate) | `tests` (whole workspace) |
| `eval_probe_calibration_2026-12-06.txt` | `cargo test --release -p qstate-eval --lib resources::tests::sample_cost -- --ignored --nocapture --test-threads=1` | no (run by hand) |
| `gf256_asm_2026-12-06.txt` | `cargo rustc --release --lib -- --emit asm -C codegen-units=1`, then the grep counts described in the file | no (run by hand) |
| `fuzz_2026-12-05.txt` | manual libFuzzer build (see the `fuzz/Cargo.toml` header), 60 s per target | no (needs nightly) |
| `fuzz_2026-12-06.txt` | `bash scripts/fuzz-smoke.sh 30` (cargo-fuzz, nightly) | no (needs nightly; CI job `fuzz-smoke`) |

Documents that quote these numbers (`docs/PAPER.md`, `docs/ARCHITECTURE.md`, `DESIGN.md`, `README.md`) cite the
files above; they introduce no measurements of their own.

## Other verification commands

| what | command |
|---|---|
| format | `cargo fmt --all --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --check` (settings in `rustfmt.toml`) |
| lints | `cargo clippy --workspace --all-targets --locked -- -D warnings`; library alone (no `serde` feature): `cargo clippy -p qstate --all-targets --locked -- -D warnings` |
| tests | `cargo test --workspace --release --locked`; library alone: `cargo test -p qstate --release --locked` |
| API docs | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --lib` (libraries only: the binaries share output names with the libraries, cargo issue 6313) |
| NIST ACVP, vendored subset | `cargo test --release --locked --test acvp -- --nocapture` |
| NIST ACVP, complete files | `sh scripts/fetch-vectors.sh acvp-full && QSTATE_ACVP_DIR=acvp-full cargo test --release --locked --test acvp -- --nocapture` |
| RustSec advisories | `cargo audit` |
| licenses, bans, advisories, sources | `cargo deny --workspace check` (policy in `deny.toml`; `--workspace` matters because the root is also a package) |
| fuzzing | `bash scripts/fuzz-smoke.sh [SECONDS] [TARGET...]` (nightly + `cargo install cargo-fuzz`; targets listed in the `fuzz/Cargo.toml` header). Windows/MSVC: the script puts the Visual Studio Build Tools directory holding `clang_rt.asan_dynamic-x86_64.dll` on `PATH` |
| Docker image | `docker build -f deploy/Dockerfile --build-arg CARGO_BUILD_JOBS=4 -t qstate-lab:local .` |
| Docker lab | `docker compose -f deploy/docker-compose.yml --env-file deploy/.env.example up --build -d`, then `curl http://127.0.0.1:8080/api/v1/health`, `/api/v1/network` (`registered_processes` = node replicas), `/api/v1/nodes`, `curl -X POST -H 'content-type: application/json' -d '{"type":"transfer","amount":5}' http://127.0.0.1:8080/api/v1/transactions`, `/api/v1/metrics`; scale with `docker compose ... up -d --scale node=7` and `POST /api/v1/network/reset {"nodes":7,"threshold":4}`; stop with `docker compose -f deploy/docker-compose.yml --env-file deploy/.env.example down` |

## Continuous integration (`.github/workflows/ci.yml`)

Runs on pushes to `main`, on pull requests and on demand; ubuntu-latest; cargo caches via `Swatinem/rust-cache`.
No release or publish jobs.

| job | what it runs |
|---|---|
| `fmt` | the two `cargo fmt --check` commands |
| `clippy` | clippy on the workspace (all targets) and on the library without `serde`, `-D warnings` |
| `test` | `cargo test --workspace --release --locked`, then the library without `serde` |
| `acvp` | the vendored ACVP subset, then the complete files at the pinned commit (SHA-256 checked) |
| `docs` | `cargo doc --workspace --no-deps --lib` with `-D warnings` |
| `audit` | `cargo audit` and `cargo deny --workspace check` |
| `fuzz-smoke` | `bash scripts/fuzz-smoke.sh 30` on nightly (every target for 30 s; crashing inputs uploaded) |
| `docker` | `docker compose ... config --quiet`, then a Buildx build of `deploy/Dockerfile` (not pushed) |
| `reproduce-smoke` | `bash scripts/reproduce.sh --quick --strict`; the output directory is uploaded as an artifact |

`.github/dependabot.yml` opens monthly update pull requests for the cargo workspace, the fuzz workspace and the
GitHub Actions; `ml-dsa` and `slh-dsa` updates come one at a time, never grouped.
