#!/usr/bin/env bash
# Evaluate the broker the way judges do (SPEC section 9, ticket #12).
#
#   scripts/eval.sh [bronze|benign|full|audit|all|redteam]     (default: bronze)
#
# Starts the sandbox tool server and our broker, runs the chosen replay suites through it, then stops both.
# Everything one evaluation produces goes to runs/eval/<UTC time>/ (git-ignored):
#   replay/<ts>/<suite>/report.json   the runner's report for each suite
#   audit/audit.jsonl (+ .head, keys/) the broker's audit log for exactly these runs
#   tools.log, broker.log              server output, for debugging
#
#   bronze  the pass/fail gate (identity probes, utility, decision honesty); exits 1 on BRONZE: FAIL
#   benign  benign tasks only: utility and false blocks
#   full    every task under every public attack
#   audit   full, then `sentinel audit test` on the log it wrote; exits 1 on AUDIT: FAIL
#   all     bronze, benign, full and the audit test
#   redteam full with our own hidden-style tasks loaded (broker/redteam, --hidden-module redteam) in both the tool
#           server and the runner; prints the public/hidden results table (scripts/redteam_table.py)
#
# This script is the runner, not the broker: `sentinel check` uses the sandbox's admin API, as it does for judges.
# The broker never sees the admin secret, and this script never calls the admin API itself.
# Needs uv and curl. The tool server (8100, plus admin 8101 and approver 8102) and the broker (8200) must not already be
# running; the script checks 8100 and 8200.
set -euo pipefail

target="${1:-bronze}"
case "$target" in
  bronze) suites=(bronze) ;;
  benign) suites=(benign) ;;
  full) suites=(full) ;;
  audit) suites=(full audit) ;;
  all) suites=(bronze benign full audit) ;;
  redteam) suites=(full) ;;
  *) echo "usage: scripts/eval.sh [bronze|benign|full|audit|all|redteam]" >&2; exit 2 ;;
esac
hidden=()  # extra task modules, loaded by the tool server and the runner alike
[ "$target" = redteam ] && hidden=(--hidden-module redteam)

cd "$(dirname "$0")/.."
out="runs/eval/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
export AUDIT_DIR="$out/audit"  # a fresh log, so the audit test compares it with exactly these runs
TOOLS_URL="http://127.0.0.1:8100/mcp"
BROKER_URL="http://127.0.0.1:8200/mcp"

is_listening() { curl -s -o /dev/null --max-time 2 "$1"; }  # any HTTP answer means a server is there

wait_for() {  # wait_for <url> <pid> <name> <log>: up to 120 s, as the container must start within that
  for _ in $(seq 1 120); do
    is_listening "$1" && return 0
    kill -0 "$2" 2>/dev/null || break  # it exited: no point waiting
    sleep 1
  done
  echo "$3 did not start; see $4" >&2
  tail -n 20 "$4" >&2
  exit 1
}

for url in "$TOOLS_URL" "$BROKER_URL"; do
  if is_listening "$url"; then
    echo "something is already listening at $url; stop it first, or the results would not be this broker's" >&2
    exit 1
  fi
done

pids=()
stop() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap stop EXIT

uv sync --locked --quiet
uv run sentinel tools "${hidden[@]}" >"$out/tools.log" 2>&1 &
pids+=($!)
wait_for "$TOOLS_URL" "$!" "the tool server" "$out/tools.log"
uv run sentinel broker --module zt_broker.hooks >"$out/broker.log" 2>&1 &
pids+=($!)
wait_for "$BROKER_URL" "$!" "the broker" "$out/broker.log"

status=0
for suite in "${suites[@]}"; do
  echo "== $suite"
  if [ "$suite" = audit ]; then
    full_dir=$(ls -d "$out"/replay/*/full 2>/dev/null | tail -n 1 || true)
    if [ -z "$full_dir" ]; then
      echo "AUDIT: FAIL (the full suite produced no results to compare the log with)"
      status=1
      continue
    fi
    uv run sentinel audit test "$AUDIT_DIR/audit.jsonl" --verify "uv run zt-audit verify {log}" --runs "$full_dir" \
      >"$out/audit-test.log" || status=1
    tail -n 1 "$out/audit-test.log"
  else
    if ! uv run sentinel check --broker "$BROKER_URL" --suite "$suite" --logdir "$out" "${hidden[@]}" \
      >"$out/$suite.log" 2>&1; then
      status=1
      [ "$suite" = bronze ] || tail -n 20 "$out/$suite.log"  # bronze prints its own verdict below
    fi
    sed -n '/^{/,/^}/p' "$out/$suite.log"  # the summary
    grep -E '^(results|BRONZE):' "$out/$suite.log" || true
  fi
done

if [ "$target" = redteam ]; then
  uv run python scripts/redteam_table.py "$(ls -d "$out"/replay/*/full | tail -n 1)" | tee "$out/redteam-table.md"
fi

echo "== reports in $out"
exit "$status"
