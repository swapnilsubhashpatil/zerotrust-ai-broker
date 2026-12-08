# Start and stop the sandbox tool server and our broker for one evaluation. Sourced by scripts/eval.sh and
# scripts/policy_change_demo.sh, which must `cd` to the repo root and `set -euo pipefail` first.
#
#   start_stack <out-dir> [extra `sentinel tools` args ...]   both servers up, logs in <out-dir>; stopped on exit
#
# The tool server (8100, plus admin 8101 and approver 8102) and the broker (8200) must not already be running; 8100
# and 8200 are checked. Configuration the broker reads (AUDIT_DIR, POLICY_PATH, SENTINEL_CATALOG_DIR) is taken from
# the environment, so export it before calling. BROKER_ARGS picks the broker (default: ours, `--module zt_broker.hooks`);
# scripts/eval.sh report sets it for the passthrough and the ablation stages.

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

stack_pids=()
stop_stack() {
  for pid in "${stack_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  stack_pids=()
}

start_stack() {
  local out="$1"
  shift
  for url in "$TOOLS_URL" "$BROKER_URL"; do
    if is_listening "$url"; then
      echo "something is already listening at $url; stop it first, or the results would not be this broker's" >&2
      exit 1
    fi
  done
  trap stop_stack EXIT
  uv sync --locked --quiet
  uv run sentinel tools "$@" >"$out/tools.log" 2>&1 &
  stack_pids+=($!)
  wait_for "$TOOLS_URL" "$!" "the tool server" "$out/tools.log"
  # shellcheck disable=SC2086  (BROKER_ARGS is a word list)
  uv run sentinel broker ${BROKER_ARGS:---module zt_broker.hooks} >"$out/broker.log" 2>&1 &
  stack_pids+=($!)
  wait_for "$BROKER_URL" "$!" "the broker" "$out/broker.log"
}
