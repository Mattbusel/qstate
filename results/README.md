# Published evaluation results

Each subdirectory is one `qstate-eval` run exactly as the tool wrote it. Nothing in these directories was edited
by hand; every number is in the generated files and comes from samples recorded in that run.

| file | contents |
|---|---|
| `report.md`, `report.html` | the report: security checks, measured sections with their summary tables, run metadata, reproduce commands |
| `results.json` | everything: metadata (machine, git commit, crate versions, exact configuration, command, timestamps), checks, sections, every table |
| `config.toml` | the effective configuration; re-run with `cargo run --release -p qstate-eval -- all --config <dir>/config.toml --out eval-out` (without `--out` the run would go to `results/`, where it was published; an existing run directory is never overwritten unless `--force`) |
| `csv/<table>.csv` | one file per table (raw samples, and summaries derived from them), with `#` metadata comment lines first |
| `json/<table>.json` | the same tables as JSON, each with a `metadata` object |
| `console.txt` | the console output of the run, as printed |

Experimental research software. Not audited. Not production-certified. Adversary results are a simulated
operational attack (classical simulation; no quantum cryptanalysis performed). Timings depend on the machine
and its load at the time; the machine and its state are described in each run's metadata.

| run | command |
|---|---|
| [2026-12-06-baseline](2026-12-06-baseline/report.md) | see `console.txt` and the report's Run metadata |

`2026-12-06-baseline` was produced from commit `c4895b3` with a clean tree (`metadata.git` in `results.json`), with the
command in `console.txt`. Earlier development runs of the same command were made from uncommitted trees, were never
committed and are not kept. The last of them (after the review fixes) had the same check statuses and summaries as this
run; the first predates those fixes and differed (for example memory-exposure was a PASS it could not fail).
