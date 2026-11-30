#!/usr/bin/env bash
# Run every fuzz target for a short time (default 30 s each) from fresh seeds.
# Any crash, leak, sanitizer report or timeout fails the script.
#   CXX=clang++-19 cmake --preset fuzz && cmake --build --preset fuzz
#   fuzz/smoke.sh [seconds-per-target]
set -euo pipefail
cd "$(dirname "$0")/.."
secs="${1:-30}"
bin=build/fuzz/fuzz
work=build/fuzz/corpus
rm -rf "$work"
python3 fuzz/make_seeds.py "$work"
status=0
for t in fuzz_chunk fuzz_text fuzz_messages fuzz_cert fuzz_profile fuzz_device_raw fuzz_device_session fuzz_configurator fuzz_receipt; do
  mkdir -p "$work/artifacts/$t"
  printf '%-22s ' "$t"
  if "$bin/$t" "$work/$t" -max_total_time="$secs" -max_len=8192 -timeout=10 -rss_limit_mb=2048 \
       -artifact_prefix="$work/artifacts/$t/" -print_final_stats=1 >"$work/$t.log" 2>&1; then
    runs=$(grep -m1 'stat::number_of_executed_units' "$work/$t.log" | awk '{print $2}')
    cov=$(grep -o 'cov: [0-9]*' "$work/$t.log" | tail -1)
    echo "ok   runs=${runs:-?} ${cov}"
  else
    echo "FAIL (see $work/$t.log)"; tail -30 "$work/$t.log"; status=1
  fi
done
exit $status
