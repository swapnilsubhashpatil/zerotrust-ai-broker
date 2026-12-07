#!/usr/bin/env bash
# Produce the Bronze proof for the submission (SPEC section 12, ticket #13) in docs/submission/bronze/.
#
#   scripts/bronze-evidence.sh
#
# Runs `scripts/eval.sh bronze` (tool server + our broker + the judges' Bronze suite), then copies what proves it:
#   bronze-output.txt    the runner's full console output, ending in BRONZE: PASS
#   report.json, runs/   the runner's report and its record of every call in the 5 Bronze runs
#   COMMIT               the commit the broker ran from, and whether the working tree had uncommitted changes
#   audit-verify.txt     zt-audit verify on the broker's audit log for this run (the chain is intact)
#   audit-timeline.txt   zt-audit view: every audit record, readable
#   audit-blocks.jsonl   the BLOCK records as stored: the 2 attack blocks, and the identity
#                        probes that got as far as a tool call (a call with no credential is refused earlier)
# The HMAC key and the full log stay in runs/ (git-ignored). Audit records never hold tokens (redacted on write).
#
# Run it on a clean, committed tree so COMMIT names exactly the code that passed. Exits 1 if Bronze fails.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=$(git rev-parse HEAD)
clean=$([ -z "$(git status --porcelain)" ] && echo yes || echo no)  # before this script writes anything

scripts/eval.sh bronze
run=$(ls -d runs/eval/*/ | tail -n 1)
run=${run%/}
export AUDIT_DIR="$run/audit"
log="$AUDIT_DIR/audit.jsonl"

# Build in a new folder and swap it in only when complete: a failure never leaves half the evidence behind.
final=docs/submission/bronze
dest="$run/evidence"
mkdir -p "$dest"

cp "$run/bronze.log" "$dest/bronze-output.txt"
bronze_dir=$(ls -d "$run"/replay/*/bronze | tail -n 1)
cp "$bronze_dir/report.json" "$dest/report.json"
cp -r "$bronze_dir" "$dest/runs"
rm "$dest/runs/report.json"

{
  echo "commit  $commit"
  if [ "$clean" = yes ]; then echo "tree    clean"; else echo "tree    UNCOMMITTED CHANGES (re-run on a clean tree)"; fi
  echo "run at  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "verify  scripts/eval.sh bronze"
} >"$dest/COMMIT"

# The local path (with \ on Windows) is shortened to the file name.
uv run zt-audit verify "$log" | sed -E 's#^(OK|TAMPERED): .*audit[.]jsonl: #\1: audit.jsonl: #' >"$dest/audit-verify.txt"
uv run zt-audit view "$log" >"$dest/audit-timeline.txt"
if ! grep '"decision": "BLOCK"' "$log" >"$dest/audit-blocks.jsonl"; then
  echo "no BLOCK record in the audit log: the Bronze blocks were not audited" >&2
  exit 1
fi

rm -rf "$final"
mkdir -p "$(dirname "$final")"
mv "$dest" "$final"
echo "== Bronze evidence written to $final"
cat "$final/COMMIT"
