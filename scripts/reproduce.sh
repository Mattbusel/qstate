#!/usr/bin/env bash
# Reproduce qstate's published results from a clean checkout, into a fresh directory, and print a
# diff-friendly summary. Windows: scripts/reproduce.ps1 (same steps, same summary format).
#
#   scripts/reproduce.sh                 full: tests, NIST ACVP vectors, the security suite on every
#                                        scenario, the simulator sweep, the examples, the criterion
#                                        benches, and `qstate-eval` on every published run in results/
#   scripts/reproduce.sh --quick         CI smoke (minutes): ACVP vectors, the simulator sweep, and
#                                        every published run in results/ with the same security
#                                        settings but reduced benchmark iterations
#   options: --out DIR      output directory (default: repro-out/<UTC timestamp>; must not exist)
#            --strict       exit 1 if a deterministic result differs from the published one
#            --full-acvp    also download the complete ACVP files at the pinned commit
#                           (scripts/fetch-vectors.sh, ~120 MB) and run the vectors against them
#            --no-bench     full mode without the criterion benches (about 9 minutes of the run)
#            --dry-run      print the plan (every command) and exit
#
# Output: DIR/summary.txt (deterministic results only: test counts, ACVP counts, check statuses and
# summaries, comparisons with the published files; no timings, so two summaries diff cleanly),
# DIR/env.txt (machine, toolchain, git state), DIR/logs/*.log (every command's full output), and the
# reports qstate-eval wrote (DIR/results/<run>/, DIR/security/<scenario>/).
#
# What "reproduce" means here: seeded simulator results, check statuses and their summaries, test and
# ACVP counts must match exactly (compared automatically). Timings depend on the machine and its load;
# they are regenerated (reports, bench logs) but never compared. Exit status: 0 = every step ran, no
# security check FAILed (and, with --strict, every comparison matched); 1 otherwise; 2 = usage error.
# Experimental research software. Not audited. Not production-certified.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

ARGS="$*"
QUICK=0
STRICT=0
FULL_ACVP=0
NO_BENCH=0
DRY=0
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --strict) STRICT=1 ;;
    --full-acvp) FULL_ACVP=1 ;;
    --no-bench) NO_BENCH=1 ;;
    --dry-run) DRY=1 ;;
    --out) shift; OUT=${1:?--out needs a directory} ;;
    -h|--help) sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

MODE=full
[ "$QUICK" = 1 ] && MODE=quick
[ -n "$OUT" ] || OUT="repro-out/$(date -u +%Y%m%dT%H%M%SZ)-$MODE"
if [ "$DRY" = 0 ]; then
  if [ -e "$OUT" ]; then echo "error: $OUT already exists (results go into a fresh directory)" >&2; exit 2; fi
  mkdir -p "$OUT/logs"
  OUT=$(cd "$OUT" && pwd)
fi
SUMMARY="$OUT/summary.txt"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
export CARGO_TERM_COLOR=never

# Reduced benchmark settings for --quick (security and simulator settings are left as published).
QUICK_SETS=(
  --set bench.iterations=5 --set bench.warmup=1 --set bench.threads=1,2 --set bench.scaling_batch=4
  --set bench.scaling_reps=1 --set bench.refresh_nodes=3,5 --set bench.network_rounds=3
  --set bench.rotations=1 --set bench.cpu_window_ms=200 --set workload.tx_count=10
)
CRITERION_GROUPS="ml_dsa_87 slh_dsa_shake_256f slh_dsa_shake_256s hybrid_mldsa87_slh256f hybrid_mldsa87_slh256s \
static_vs_evolving_256f static_vs_evolving_256s threshold_3of5_256f shamir_32B shamir_4KiB_3of5 refresh_round_32B \
refresh_node_local batch_verify_96_hybrid_256f"

FAILED_STEPS=0
RC=0
MISMATCHES=0
CHECK_FAILS=0

say() { printf '%s\n' "$*"; }
emit() { [ "$DRY" = 1 ] || printf '%s\n' "$*" >> "$SUMMARY"; }

# run NAME CMD...: run a command with its full output in logs/NAME.log; record ok/FAILED.
run() {
  local name=$1; shift
  local log="$OUT/logs/$name.log"
  if [ "$DRY" = 1 ]; then
    local shown="$*"
    say "  [$name] ${shown/#eval_cmd/cargo run --release --locked -q -p qstate-eval --}"
    return 0
  fi
  local t0; t0=$(date +%s)
  printf '%-34s ' "$name"
  { printf '# %s\n# started %s\n' "$*" "$(date -u +%FT%TZ)"; } > "$log"
  "$@" >> "$log" 2>&1
  local rc=$?
  RC=$rc
  printf '# exit status %s, finished %s\n' "$rc" "$(date -u +%FT%TZ)" >> "$log"
  if [ "$rc" = 0 ]; then
    say "ok      ($(( $(date +%s) - t0 )) s)"
    emit "step	$name	ok"
  else
    say "FAILED  (exit $rc; last lines of $log:)"
    tail -n 25 "$log" | sed 's/^/    /'
    emit "step	$name	FAILED (exit $rc)"
    FAILED_STEPS=$((FAILED_STEPS + 1))
  fi
  return $rc
}

# True if the last `run` really ran (not --dry-run) and succeeded.
ok() { [ "$DRY" = 0 ] && [ "$RC" = 0 ]; }

# CSV fields 1 (id), 4 (status) and 7 (summary) of a qstate-eval checks.csv, tab separated.
checks_tsv() {
  grep -v '^#' "$1" | tail -n +2 | awk '
    function parse(line,   i, c, q, f, n) {
      n = 0; f = ""; q = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (q) {
          if (c == "\"") { if (substr(line, i + 1, 1) == "\"") { f = f "\""; i++ } else q = 0 }
          else f = f c
        } else if (c == "\"") q = 1
        else if (c == ",") { fld[++n] = f; f = "" }
        else f = f c
      }
      fld[++n] = f
      return n
    }
    { parse($0); print fld[1] "\t" fld[4] "\t" fld[7] }'
}

# Deterministic lines of an adversary_sim log: tables and section-E lines, wall times masked.
sim_lines() {
  grep -v '^#' "$1" \
    | grep -vE '^[[:space:]]*(Finished|Running|Compiling|Blocking|real|user|sys)([[:space:]]|$)|^total wall time|^exit( status)?:|^[[:space:]]*$' \
    | sed -E 's/[0-9]+(\.[0-9]+)?(ns|µs|us|ms|s)([^A-Za-z0-9]|$)/<t>\3/g'
}

compare_files() { # LABEL PUBLISHED REPRODUCED
  if diff -u "$2" "$3" > "$OUT/logs/compare-$1.diff"; then
    emit "compare	$1	identical ($(wc -l < "$3" | tr -d ' ') lines)"
    say "  compare $1: identical"
    rm -f "$OUT/logs/compare-$1.diff"
  else
    emit "compare	$1	DIFFERS (see logs/compare-$1.diff)"
    say "  compare $1: DIFFERS (see $OUT/logs/compare-$1.diff)"
    MISMATCHES=$((MISMATCHES + 1))
  fi
}

record_checks() { # LABEL CHECKS_CSV
  [ -f "$2" ] || return 0
  checks_tsv "$2" | while IFS=$'\t' read -r id status summary; do
    emit "check	$1	$id	$status	$summary"
  done
  local fails; fails=$(checks_tsv "$2" | awk -F'\t' '$2 == "FAIL"' | wc -l | tr -d ' ')
  CHECK_FAILS=$((CHECK_FAILS + fails))
}

eval_cmd() { cargo run --release --locked -q -p qstate-eval -- "$@"; }

# ---------------------------------------------------------------------------------------------------
say "qstate reproduction ($MODE) -> $OUT"
if [ "$DRY" = 0 ]; then
  {
    echo "date_utc	$(date -u +%FT%TZ)"
    echo "mode	$MODE"
    echo "command	scripts/reproduce.sh $ARGS"
    echo "git	$(git rev-parse HEAD 2>/dev/null || echo 'not a git checkout')$(git diff --quiet HEAD 2>/dev/null || echo '+dirty')"
    echo "rustc	$(rustc -V)"
    echo "cargo	$(cargo -V)"
    echo "os	$(uname -srm)"
    echo "cpus	$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown)"
    echo "cpu	$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //' || true)"
    echo "memory	$(grep -m1 MemTotal /proc/meminfo 2>/dev/null | awk '{print $2 " kB"}' || true)"
    echo "CARGO_BUILD_JOBS	$CARGO_BUILD_JOBS"
  } > "$OUT/env.txt"
  {
    echo "# qstate reproduction summary: deterministic results only (no timings, no machine data; see env.txt)."
    echo "# Compare two runs with: diff <dir1>/summary.txt <dir2>/summary.txt"
    echo "mode	$MODE"
  } > "$SUMMARY"
else
  say "plan:"
fi

# 1. Build first, so a compile error shows up as its own step (later steps reuse the build).
if [ "$QUICK" = 1 ]; then
  run build cargo build --release --locked -p qstate-eval --bin qstate-eval
else
  run build cargo build --release --locked --workspace --all-targets
fi

# 2. Tests (full mode; CI runs them in its own job).
if [ "$QUICK" = 0 ]; then
  run tests cargo test --workspace --release --locked
  if ok; then
    grep -h '^test result:' "$OUT/logs/tests.log" | awk '
      { for (i = 1; i <= NF; i++) { if ($(i) ~ /^passed;?$/) p += $(i-1); if ($(i) ~ /^failed;?$/) f += $(i-1); if ($(i) ~ /^ignored;?$/) g += $(i-1) } }
      END { printf "tests\tpassed=%d failed=%d ignored=%d\n", p, f, g }' >> "$SUMMARY"
  fi
fi

# 3. NIST ACVP vectors through the exact ml-dsa / slh-dsa calls qstate makes.
run acvp cargo test --release --locked --test acvp -- --nocapture
if ok; then
  # The ACVP tests run in parallel, so their TOTAL lines come in any order: sort them.
  grep '^TOTAL ' "$OUT/logs/acvp.log" | sed -E 's/^TOTAL ([^:]+): /acvp\t\1\t/' | LC_ALL=C sort >> "$SUMMARY"
fi
if [ "$FULL_ACVP" = 1 ]; then
  run fetch-acvp sh scripts/fetch-vectors.sh "$OUT/acvp-full"
  if ok || [ "$DRY" = 1 ]; then
    run acvp-full env QSTATE_ACVP_DIR="$OUT/acvp-full" cargo test --release --locked --test acvp -- --nocapture
    ok && grep '^TOTAL ' "$OUT/logs/acvp-full.log" | sed -E 's/^TOTAL ([^:]+): /acvp-full\t\1\t/' | LC_ALL=C sort >> "$SUMMARY"
  fi
fi

# 4. Simulator sweep (seeded; every count must match the published log).
run adversary-sim cargo run --release --locked -q --example adversary_sim
if ok; then
  sim_lines bench-results/adversary_sim_2026-12-05.txt > "$OUT/logs/adversary_sim.published.txt"
  sim_lines "$OUT/logs/adversary-sim.log" > "$OUT/logs/adversary_sim.reproduced.txt"
  compare_files adversary-sim "$OUT/logs/adversary_sim.published.txt" "$OUT/logs/adversary_sim.reproduced.txt"
fi

# 5. Full mode: the security suite on every scenario, the examples and the criterion benches.
if [ "$QUICK" = 0 ]; then
  for s in scenarios/*.toml; do
    name=$(basename "$s" .toml)
    run "security-$name" eval_cmd security --config "$s" --out "$OUT/security" --run-id "$name" --quiet
    ok && record_checks "scenario:$name" "$OUT/security/$name/csv/checks.csv"
  done
  for ex in memory_profile distributed_demo blockchain_auth; do
    run "example-$ex" cargo run --release --locked -q --example "$ex"
  done
  if [ "$NO_BENCH" = 0 ]; then
    for b in primitives evolving sharing scaling; do
      run "bench-$b" cargo bench --locked --bench "$b"
    done
    PY=$(command -v python3 || command -v python || true)
    if [ "$DRY" = 0 ] && [ -n "$PY" ]; then
      TD=$(cargo metadata --format-version 1 --no-deps 2>/dev/null | sed -E 's/.*"target_directory":"([^"]*)".*/\1/' | sed 's#\\\\#/#g')
      # shellcheck disable=SC2086
      run bench-medians "$PY" bench-results/medians.py --snapshot "$OUT/criterion" "$TD/criterion" $CRITERION_GROUPS
    fi
  fi
fi

# 6. Every published evaluation run in results/, from its own effective configuration.
for dir in results/*/; do
  dir=${dir%/}
  run_id=$(basename "$dir")
  [ -f "$dir/config.toml" ] || continue
  kind=$(grep -m1 '"kind"' "$dir/results.json" 2>/dev/null | sed -E 's/.*"kind": *"([a-z]+)".*/\1/')
  [ -n "$kind" ] || kind=all
  only=$(grep -m1 '^# command:' "$dir/csv/checks.csv" 2>/dev/null | sed -n -E 's/.*--only ([^ ]+).*/\1/p')
  args=("$kind" --config "$dir/config.toml" --out "$OUT/results" --run-id "$run_id" --quiet)
  [ -n "$only" ] && args+=(--only "$only")
  [ "$QUICK" = 1 ] && args+=("${QUICK_SETS[@]}")
  run "eval-$run_id" eval_cmd "${args[@]}"
  if [ "$DRY" = 0 ] && [ -f "$OUT/results/$run_id/csv/checks.csv" ]; then
    record_checks "$run_id" "$OUT/results/$run_id/csv/checks.csv"
    if [ -f "$dir/csv/checks.csv" ]; then
      checks_tsv "$dir/csv/checks.csv" > "$OUT/logs/checks-$run_id.published.tsv"
      checks_tsv "$OUT/results/$run_id/csv/checks.csv" > "$OUT/logs/checks-$run_id.reproduced.tsv"
      compare_files "checks-$run_id" "$OUT/logs/checks-$run_id.published.tsv" "$OUT/logs/checks-$run_id.reproduced.tsv"
    fi
  fi
done

[ "$DRY" = 1 ] && exit 0

# ---------------------------------------------------------------------------------------------------
STATUS=ok
[ "$FAILED_STEPS" -gt 0 ] && STATUS="FAILED ($FAILED_STEPS step(s) failed)"
[ "$CHECK_FAILS" -gt 0 ] && STATUS="FAILED ($CHECK_FAILS security check(s) FAILed)"
emit "steps_failed	$FAILED_STEPS"
emit "checks_failed	$CHECK_FAILS"
emit "mismatches	$MISMATCHES"
emit "result	$STATUS"
say ""
say "summary: $SUMMARY"
cat "$SUMMARY"
if [ "$FAILED_STEPS" -gt 0 ] || [ "$CHECK_FAILS" -gt 0 ]; then exit 1; fi
if [ "$STRICT" = 1 ] && [ "$MISMATCHES" -gt 0 ]; then
  say "strict: $MISMATCHES comparison(s) with the published results differ"
  exit 1
fi
exit 0
