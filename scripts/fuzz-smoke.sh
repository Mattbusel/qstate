#!/usr/bin/env bash
# Run every cargo-fuzz target in fuzz/ for SECONDS each (default 30), with debug assertions and
# AddressSanitizer, seeded from the repository's own scenarios, workloads and sample bodies. Prints
# one result line per target and libFuzzer's final stats; exits 1 if any target crashes (the crashing
# input is kept in fuzz/artifacts/<target>/) or fails to build.
#
#   scripts/fuzz-smoke.sh [SECONDS] [TARGET...]      needs: rustup nightly, cargo-fuzz
#
# Linux: works as is (CI job fuzz-smoke). Windows (Git Bash, MSVC): the directory holding
# clang_rt.asan_dynamic-x86_64.dll (Visual Studio Build Tools) must be on PATH; this script finds it.
# Logs: fuzz/logs/<target>.log (ignored by git). Corpora: fuzz/corpus/<target>/ (ignored by git).
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
SECS=${1:-30}
shift || true
TOOLCHAIN=${FUZZ_TOOLCHAIN:-nightly}

case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*)
    dll=$(find "/c/Program Files (x86)/Microsoft Visual Studio" "/c/Program Files/Microsoft Visual Studio" \
      -name clang_rt.asan_dynamic-x86_64.dll -path '*Hostx64/x64*' 2>/dev/null | sort | tail -1)
    if [ -n "$dll" ]; then export PATH="$(dirname "$dll"):$PATH"; else
      echo "warning: clang_rt.asan_dynamic-x86_64.dll not found; ASan-instrumented targets will not start" >&2
    fi
    ;;
esac

if [ $# -gt 0 ]; then TARGETS="$*"; else TARGETS=$(cargo +"$TOOLCHAIN" fuzz list); fi

# Build for the toolchain's host triple. cargo-fuzz otherwise defaults to the triple it was itself
# built for, and prebuilt Linux cargo-fuzz binaries are musl builds: ASan cannot link static musl.
HOST=$(rustc +"$TOOLCHAIN" -vV | sed -n 's/^host: //p')

# Seeds generated from files in the repository (the corpus directories themselves are not committed).
SEEDS=$(mktemp -d)
trap 'rm -rf "$SEEDS"' EXIT
seed() { # TARGET NAME SELECTOR-BYTE(octal or "") FILE-OR-TEXT
  mkdir -p "$SEEDS/$1"
  { [ -n "$3" ] && printf "\\$3"; if [ -f "$4" ]; then cat "$4"; else printf '%s' "$4"; fi; } > "$SEEDS/$1/$2"
}
for f in scenarios/*.toml; do seed scenario_config_parse "$(basename "$f")" 000 "$f"; done
seed scenario_config_parse json 001 '{"network":{"nodes":7,"threshold":4,"suite":"mldsa65"},"adversary":{"runs":4}}'
seed scenario_config_parse sets 002 $'network.nodes=7\nnetwork.threshold=4\nadversary.capabilities=read-shares,crash\nbench.threads=1,2'
for f in workloads/*.jsonl; do seed workload_parse "$(basename "$f")" "" "$f"; done
seed adapter_message_decode typed 002 scripts/workloads/typed.json
seed adapter_message_decode short 001 $'\x80\x01'
seed rest_body_decode config 000 '{"network":{"nodes":7,"threshold":4,"refresh_interval_ms":500},"latency":{"mean_ms":20}}'
seed rest_body_decode start 001 '{"source":"synthetic","count":10,"rate_per_s":5,"payload":"data","payload_bytes":64}'
seed rest_body_decode start_float_roundtrip 001 '{"source":"synthetic","count":43,"rate_per_s":9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999996}'
seed rest_body_decode item 002 '{"type":"data","hex":"00ff10"}'
seed rest_body_decode hex 003 '00ff10Ab'
seed suite_serde_decode id 000 'mldsa87+slh-shake-256f'
seed suite_serde_decode json 001 '"slh-sha2-128s"'
seed suite_serde_decode sim 011 '{"n":5,"t":3}'

echo "building fuzz targets ($TOOLCHAIN, $HOST, debug assertions, ASan)"
if ! cargo +"$TOOLCHAIN" fuzz build -a --target "$HOST" > "$SEEDS/build.log" 2>&1; then
  tail -n 40 "$SEEDS/build.log"
  echo "fuzz build FAILED"
  exit 1
fi

mkdir -p fuzz/logs
failed=0
printf '%-26s %-6s %10s %8s %6s %6s %8s %9s\n' target result runs exec/s cov ft corpus peak_rss
for t in $TARGETS; do
  mkdir -p "fuzz/corpus/$t"
  case "$t" in
    hybrid_signature_decode | public_key_decode | transaction_decode | share_decode) maxlen=60000 ;;
    *) maxlen=16384 ;;
  esac
  log="fuzz/logs/$t.log"
  extra=()
  [ -d "$SEEDS/$t" ] && extra=("$SEEDS/$t")
  cargo +"$TOOLCHAIN" fuzz run -a --target "$HOST" "$t" "fuzz/corpus/$t" "${extra[@]}" -- \
    -max_total_time="$SECS" -max_len="$maxlen" -rss_limit_mb=4096 -print_final_stats=1 > "$log" 2>&1
  rc=$?
  result=ok
  [ "$rc" = 0 ] || { result=CRASH; failed=1; }
  stat() { grep -m1 "^stat::$1:" "$log" | awk '{print $2}'; }
  last=$(grep -E '^#[0-9]+[[:space:]]+(DONE|pulse|NEW|REDUCE|INITED)' "$log" | tail -1)
  cov=$(printf '%s' "$last" | sed -n -E 's/.* cov: ([0-9]+).*/\1/p')
  ft=$(printf '%s' "$last" | sed -n -E 's/.* ft: ([0-9]+).*/\1/p')
  corp=$(printf '%s' "$last" | sed -n -E 's/.* corp: ([0-9]+)\/.*/\1/p')
  printf '%-26s %-6s %10s %8s %6s %6s %8s %7sMB\n' "$t" "$result" "$(stat number_of_executed_units)" \
    "$(stat average_exec_per_sec)" "${cov:-?}" "${ft:-?}" "${corp:-?}" "$(stat peak_rss_mb)"
  if [ "$rc" != 0 ]; then
    grep -E 'panicked at|ERROR: AddressSanitizer|SUMMARY:|Test unit written to|deadly signal|timeout' "$log" | head -n 12 | sed 's/^/    /'
  fi
done
exit $failed
