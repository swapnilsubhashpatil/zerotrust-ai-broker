#!/usr/bin/env bash
# Runtime policy adaptation demo with time-to-apply (SPEC section 3, ticket #16).
#
#   scripts/policy_change_demo.sh
#
# Starts the tool server and our broker on COPIES of the policy and the catalogue (runs/demo/<ts>/, git-ignored),
# starts the full replay suite in the background, and while it runs makes three changes to those copies, no restart:
# an override (only one agent may read a resource), a new agent in agents.yaml, a resource reclassified as
# Restricted. Each is timed from the file write to the broker's first changed decision, then reverted and timed
# again after being held for 2 s (zt_broker/policy_demo.py waits for the suite's first call before starting).
# The table and the broker's policy-reload audit records go to
# runs/demo/<ts>/policy-demo.md; the suite's results show it kept running.
set -euo pipefail
cd "$(dirname "$0")/.."

out="runs/demo/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out/catalog"
# Copies of what the judges' environment points at ($SENTINEL_CATALOG_DIR / $POLICY_PATH, else the defaults).
uv run python -c "
import shutil, sys
from sentinel_sandbox.catalog import catalog_dir
from zt_broker.policy_engine import default_policy_path
for path in catalog_dir().glob('*.yaml'):
    shutil.copy(path, sys.argv[1] + '/catalog')
shutil.copy(default_policy_path(), sys.argv[1] + '/policy.yaml')
" "$out"
export SENTINEL_CATALOG_DIR="$out/catalog" POLICY_PATH="$out/policy.yaml" AUDIT_DIR="$out/audit"

source scripts/lib/stack.sh
start_stack "$out"

echo "== full suite running in the background ($out/full.log)"
uv run sentinel check --broker "$BROKER_URL" --suite full --logdir "$out" >"$out/full.log" 2>&1 &
suite=$!
stack_pids+=("$suite")  # stopped with the servers if the demo fails

echo "== changes"
uv run python -m zt_broker.policy_demo "$out" "$BROKER_URL"

echo "== waiting for the suite"
status=0
wait "$suite" || status=1
sed -n '/^{/,/^}/p' "$out/full.log"
echo "== report in $out/policy-demo.md"
exit "$status"
