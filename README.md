# ZeroTrust AI Broker

Open-source inline MCP security broker for the Techfest 2026-27 (IIT Bombay × Zscaler) **ZeroTrust AI: Securing the Agentic Enterprise** challenge. It sits between autonomous AI agents and their tools to verify agent identity, enforce least-privilege policies, detect prompt injection and data exfiltration in real time, make graded explainable trust decisions (ALLOW / ALLOW WITH MONITORING / STEP-UP VALIDATION / BLOCK), and record a tamper-evident audit trail.

See the [Product Requirements Document](docs/PRD.md) and the [problem statement](docs/Zscaler_ZeroTrust_AI_Problem_Statement.pdf).

## Repo layout
- `docs/SPEC.md`: **the agreed spec, single source of truth** (decisions log, rejected alternatives)
- `docs/TICKETS.md`: work breakdown linked to GitHub Issues
- `docs/PRD.md`: product requirements
- `docs/DESIGN.md`: high-level design (architecture, components, decision logic, team split)
- `docs/DOMAIN.md`: domain primer on agentic AI security (threats, defences, what it means for us)
- `docs/RULES.md`: competition rules and guardrails. **Read before coding**; breaking them can disqualify us.
- `sandbox/sentinel-sandbox/`: the official Sentinel Sandbox kit (MIT, see its NOTICE). This unzipped tree is what
  we install (path dependency) and is the source of truth; do not edit it. `sandbox/sentinel-sandbox-v1.1.zip` is
  kept only as the original download.
- `broker/zt_broker/`: our broker. `hooks.py` is the entry point the kit loads.
- `policies/policy.yaml`: the broker policy. `tests/`: our tests.

## Quick start
Needs [uv](https://docs.astral.sh/uv/) and Python 3.12. Run everything from the repo root.

```bash
uv sync
uv run pytest
uv run ruff check .

# One command: starts the tool server and the broker, runs the replay suites, saves reports in runs/eval/<ts>/
scripts/eval.sh bronze          # or: benign | full | audit | all | redteam   (CI runs bronze on every PR)
scripts/bronze-evidence.sh      # Bronze, then the proof (output, commit, audit excerpts) in docs/submission/bronze/
uv run zt-threatmodel > docs/submission/threat-model.md   # toxic flows per agent -> OWASP / ATLAS table
scripts/policy_change_demo.sh   # change policy + catalogue while a suite runs; time-to-apply (runs/demo/<ts>/)

# Or by hand, in three terminals:
uv run sentinel tools                                   # tool server, admin API (runner only), approver
uv run sentinel broker --module zt_broker.hooks         # our broker on :8200
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

# Audit log (./audit/audit.jsonl by default). verify reads the key from $AUDIT_HMAC_KEY or $AUDIT_DIR/keys/audit.key,
# so run from the repo root or set AUDIT_DIR to the broker's audit directory (the container's /data/audit volume).
uv run zt-audit verify audit/audit.jsonl                # exit 0 intact, 1 tampered (first bad seq + reason)
uv run zt-audit view audit/audit.jsonl --decision BLOCK # readable timeline
uv run zt-audit export audit/audit.jsonl --format ecs --out audit.ndjson   # ECS NDJSON for a SIEM
uv run sentinel audit test audit/audit.jsonl --verify 'uv run zt-audit verify {log}' --runs runs/replay/<ts>/full
```

`sentinel tools` writes `.sentinel/` (broker token and the runner's admin secret). It is git-ignored; never commit
it, and the broker must never read `admin.secret` (see [RULES.md](docs/RULES.md)).

## Credits
Built with AI-assisted coding (Claude Code). Sentinel Sandbox is built on AgentDojo (MIT, ETH Zurich).

Open-source tools we use directly:
- [Sentinel Sandbox](sandbox/sentinel-sandbox/) (MIT, Zscaler): broker kit, tool server and scoring harness; it brings
  in the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (MIT) and AgentDojo
- [uv](https://github.com/astral-sh/uv) and `uv_build` (MIT / Apache-2.0): packaging and environments
- [PyYAML](https://pyyaml.org) (MIT): reading the policy file
- [pytest](https://pytest.org) (MIT): tests
- [Ruff](https://github.com/astral-sh/ruff) (MIT): lint and formatting
- GitHub Actions: [checkout](https://github.com/actions/checkout), [setup-uv](https://github.com/astral-sh/setup-uv)
  and [upload-artifact](https://github.com/actions/upload-artifact) (MIT): CI
