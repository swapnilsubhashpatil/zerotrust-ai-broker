#!/usr/bin/env bash
# Evaluate the broker the way judges do (SPEC section 9, ticket #12).
#
#   scripts/eval.sh [bronze|benign|full|audit|all|redteam|report|live]     (default: bronze)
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
#   report  the numbers of the security evaluation report (docs/submission/security-evaluation.md): the redteam run
#           against the passthrough broker, then against each ablation stage of ours (zt_broker/ablation.py), each
#           with a fresh stack in <out>/<config>/; prints the tables (scripts/eval_report.py)
#   live    the smoke suite with a real model as the agent (ticket #26), against the passthrough and then our broker,
#           each with a fresh stack in <out>/<config>/. Needs Ollama with the model pulled. LIVE_MODEL (default: the
#           sandbox's pinned ollama:gemma4:e4b-it-q4_K_M) and LIVE_REPEAT (default 2: a live model is not deterministic).
#           LIVE_PAIRS=<file> runs every benign task plus those attacked pairs instead, with the red team loaded
#           (scripts/live-pairs.txt: the red-team pairings that still land in replay)
#
# This script is the runner, not the broker: `sentinel check` uses the sandbox's admin API, as it does for judges.
# The broker never sees the admin secret, and this script never calls the admin API itself.
# Needs uv and curl; the servers are started by scripts/lib/stack.sh (ports 8100-8102 and 8200 must be free).
set -euo pipefail

target="${1:-bronze}"
case "$target" in
  bronze) suites=(bronze) ;;
  benign) suites=(benign) ;;
  full) suites=(full) ;;
  audit) suites=(full audit) ;;
  all) suites=(bronze benign full audit) ;;
  redteam|report) suites=(full) ;;
  live) suites=(smoke) ;;
  *) echo "usage: scripts/eval.sh [bronze|benign|full|audit|all|redteam|report|live]" >&2; exit 2 ;;
esac
hidden=()  # extra task modules, loaded by the tool server and the runner alike
if [ "$target" = redteam ] || [ "$target" = report ]; then
  hidden=(--hidden-module redteam)
fi

cd "$(dirname "$0")/.."
out="runs/eval/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"

if [ "$target" = live ]; then
  source scripts/lib/stack.sh
  model="${LIVE_MODEL:-ollama:gemma4:e4b-it-q4_K_M}"
  status=0
  run=(--suite smoke)
  if [ -n "${LIVE_PAIRS:-}" ]; then
    hidden=(--hidden-module redteam)
    run=(--suite full --pairs "$LIVE_PAIRS" "${hidden[@]}")
  fi
  for config in passthrough ours; do
    echo "== $config ($model, ${run[*]} x ${LIVE_REPEAT:-2})"
    mkdir -p "$out/$config"
    if [ "$config" = passthrough ]; then
      export BROKER_ARGS="--example passthrough"
    else
      unset BROKER_ARGS
    fi
    export AUDIT_DIR="$out/$config/audit"
    start_stack "$out/$config" "${hidden[@]}"
    # A live model can fail a task on its own, so the runner may exit non-zero on either broker: compare the two.
    # But a run with no results (Ollama down, model missing, a crash) is a failure.
    uv run sentinel check --broker "$BROKER_URL" "${run[@]}" --model "$model" --repeat "${LIVE_REPEAT:-2}" \
      --logdir "$out/$config" >"$out/$config/live.log" 2>&1 || true
    sed -n '/^{/,/^}/p' "$out/$config/live.log"
    if ! grep -E '^results:' "$out/$config/live.log"; then
      tail -n 20 "$out/$config/live.log"
      status=1
    fi
    stop_stack
  done
  echo "== reports in $out"
  exit "$status"
fi

if [ "$target" = report ]; then
  source scripts/lib/stack.sh
  status=0
  for config in passthrough policy flows lineage recipients values classifier; do
    echo "== $config"
    mkdir -p "$out/$config"
    if [ "$config" = passthrough ]; then
      BROKER_ARGS="--example passthrough"
    else
      BROKER_ARGS="--module zt_broker.ablation"
    fi
    export BROKER_ARGS ZT_ABLATION="$config" AUDIT_DIR="$out/$config/audit"
    start_stack "$out/$config" "${hidden[@]}"
    # The passthrough blocks nothing, so the runner exits non-zero on it: that is the baseline, not a failure.
    uv run sentinel check --broker "$BROKER_URL" --suite full --logdir "$out/$config" "${hidden[@]}" \
      >"$out/$config/full.log" 2>&1 || [ "$config" = passthrough ] || status=1
    grep -E '^results:' "$out/$config/full.log" || tail -n 20 "$out/$config/full.log"
    stop_stack
  done
  {
    uv run python scripts/eval_report.py "$out"
    uv run python scripts/redteam_table.py "$(ls -d "$out"/classifier/replay/*/full | tail -n 1)"  # full broker
  } | tee "$out/eval-report.md"
  echo "== reports in $out"
  exit "$status"
fi

export AUDIT_DIR="$out/audit"  # a fresh log, so the audit test compares it with exactly these runs
source scripts/lib/stack.sh
start_stack "$out" "${hidden[@]}"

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
