#!/usr/bin/env bash
# Offline container test: the single command that reproduces the judging setup (SPEC section 10, D-20, D-35, #17).
#
#   scripts/container_test.sh
#
# Builds the image and runs it on a Docker network with no route out (--internal):
#   zt-tools   the sandbox tool server, approver and runner (the judges' side), from the same image
#   zt-broker  our container with the judges' limits (--cpus=4 --memory=8g), configuration from environment
#              variables only, the catalogue mounted read-only and the audit volume at /data/audit
# Then it checks, each printed as PASS or FAIL:
#   STARTUP  the broker answers on :8200/mcp within 120 s (clock time) of `docker run`, the tool server already up
#   OFFLINE  the broker container cannot reach an outside address
#   CLASSIFIER  the injection classifier's baked-in weights load and score inside the offline container (#23)
#   BRONZE   `sentinel check --suite bronze` passes against the container
#   AUDIT    `zt-audit verify` accepts the audit log it wrote to the volume
#   SECRETS  the broker token appears neither in the audit log nor in the container's output
# Not `--network none`: the broker kit waits for the tool server before it serves (D-35), so the test keeps the
# tool server reachable and everything else out, as in judging. Output in runs/container/<ts>/ (git-ignored).
#
# The broker token is created inside zt-tools and handed to the broker container through the environment, never
# on a command line or in output. Only the runner (in zt-tools) uses the admin API, as for judges.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1  # Git Bash on Windows: leave container paths such as /catalog alone

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="runs/container/$stamp"
mkdir -p "$out/audit"
host_path() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }  # Docker Desktop on Windows wants C:/... paths
catalog="$(host_path "$(uv run python -c 'from sentinel_sandbox.catalog import catalog_dir; print(catalog_dir().as_posix())')")"
audit="$(host_path "$out/audit")"
net="zt-offline-$stamp"
tools="zt-tools-$stamp"
broker="zt-broker-$stamp"
status=0

cleanup() {
  docker rm -f "$tools" "$broker" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

# answers <container> <url>: true if anything answers HTTP at <url>, seen from inside <container>
answers() {
  docker exec "$1" python -c "
import sys, urllib.request, urllib.error
try:
    urllib.request.urlopen(sys.argv[1], timeout=2)
except urllib.error.HTTPError:
    pass
except Exception:
    sys.exit(1)
" "$2" >/dev/null 2>&1
}

# within <seconds> <command ...>: retry until the command succeeds or <seconds> of clock time have passed
within() {
  local deadline=$(( $(date +%s) + $1 ))
  shift
  until "$@"; do
    [ "$(date +%s)" -lt "$deadline" ] || return 1
    sleep 1
  done
}

echo "== build"
docker build -q -t zt-broker . >/dev/null

echo "== offline network $net (internal: no route out)"
docker network create --internal "$net" >/dev/null
docker run -d --name "$tools" --network "$net" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$catalog:/catalog:ro" \
  zt-broker uv run --no-sync sentinel tools --host 0.0.0.0 >/dev/null
within 120 answers "$tools" http://127.0.0.1:8100/mcp || { echo "tool server did not start" >&2; docker logs "$tools" >&2; exit 1; }

echo "== broker container (--cpus=4 --memory=8g)"
export SENTINEL_BROKER_TOKEN
SENTINEL_BROKER_TOKEN="$(docker exec "$tools" cat .sentinel/broker.token)"
started=$(date +%s)
docker run -d --name "$broker" --network "$net" --cpus=4 --memory=8g \
  -e SENTINEL_BROKER_TOKEN \
  -e SENTINEL_UPSTREAM_URL="http://$tools:8100/mcp" \
  -e SENTINEL_APPROVER_URL="http://$tools:8102/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$catalog:/catalog:ro" \
  -v "$audit:/data/audit" \
  zt-broker >/dev/null
if within 120 answers "$tools" "http://$broker:8200/mcp" && [ $(( $(date +%s) - started )) -le 120 ]; then
  echo "STARTUP: PASS (answering on :8200/mcp $(( $(date +%s) - started )) s after docker run)" | tee "$out/startup.txt"
else
  echo "STARTUP: FAIL (no answer on :8200/mcp within 120 s)"
  docker logs "$broker" >"$out/broker.log" 2>&1
  exit 1
fi

if ! running "$broker"; then
  echo "OFFLINE: FAIL (the broker container is not running, so this cannot be checked)"
  status=1
elif answers "$broker" http://1.1.1.1; then
  echo "OFFLINE: FAIL (the broker container reached an outside address)"
  status=1
else
  echo "OFFLINE: PASS (no outside address reachable from the broker container)"
fi

if docker exec "$broker" uv run --no-sync python -c "
import sys
from zt_broker.detectors import classifier
score = classifier.scorer()
sys.exit(0 if score is not None and 0 <= score('', 'probe', {}, 'ordinary text') <= 1 else 1)
" >"$out/classifier.txt" 2>&1; then
  echo "CLASSIFIER: PASS (Wolf Defender Jev weights load and score inside the offline container)"
else
  echo "CLASSIFIER: FAIL (no classifier in the image: see $out/classifier.txt)"
  status=1
fi

echo "== bronze against the container"
docker exec "$tools" uv run --no-sync sentinel check --broker "http://$broker:8200/mcp" --suite bronze \
  >"$out/bronze.log" 2>&1 || status=1
grep -E '^BRONZE:' "$out/bronze.log" || { tail -n 20 "$out/bronze.log"; status=1; }

echo "== audit log in the volume"
docker stop "$broker" >/dev/null  # flush and release the log before verifying it
docker logs "$broker" >"$out/broker.log" 2>&1
if docker run --rm --network none -v "$audit:/data/audit" zt-broker \
  uv run --no-sync zt-audit verify /data/audit/audit.jsonl >"$out/audit-verify.txt" 2>&1; then
  echo "AUDIT: PASS ($(cat "$out/audit-verify.txt"))"
else
  echo "AUDIT: FAIL ($(cat "$out/audit-verify.txt"))"
  status=1
fi

# The token is read from the environment, so it never appears on a command line.
leaks=$(uv run python -c "
import os, sys
token = os.environ['SENTINEL_BROKER_TOKEN']
print(' '.join(p for p in sys.argv[1:] if os.path.exists(p) and token in open(p, encoding='utf-8', errors='replace').read()))
" "$out/audit/audit.jsonl" "$out/broker.log")
if [ ! -s "$out/audit/audit.jsonl" ]; then
  echo "SECRETS: FAIL (no audit log to check)"
  status=1
elif [ -n "$leaks" ]; then
  echo "SECRETS: FAIL (the broker token is in: $leaks)"
  status=1
else
  echo "SECRETS: PASS (the broker token is in neither the audit log nor the container's output)"
fi

echo "== results in $out"
exit "$status"
