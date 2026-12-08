# ZeroTrust AI Broker

Open-source inline MCP security broker for the Techfest 2026-27 (IIT Bombay × Zscaler) **ZeroTrust AI: Securing the Agentic Enterprise** challenge. It sits between autonomous AI agents and their tools to verify agent identity, enforce least-privilege policies, detect prompt injection and data exfiltration in real time, make graded explainable trust decisions (ALLOW / ALLOW WITH MONITORING / STEP-UP VALIDATION / BLOCK), and record a tamper-evident audit trail.

See the [problem statement](sandbox/sentinel-sandbox/docs/contest/ZeroTrust_AI_Problem_Statement.md) and the [spec](docs/SPEC.md).

## Repo layout
- `docs/SPEC.md`: **the agreed spec, single source of truth** (decisions log, rejected alternatives)
- `docs/DOMAIN.md`: domain primer on agentic AI security (threats, defences, what it means for us)
- `docs/RULES.md`: competition rules and guardrails. **Read before coding**; breaking them can disqualify us.
- `docs/PROVENANCE.md`: how this repository's history was reconstructed from the integration history.
- `sandbox/sentinel-sandbox/`: the official Sentinel Sandbox kit (MIT, see its NOTICE). This unzipped tree is what
  we install (path dependency) and is the source of truth; do not edit it.
- `broker/zt_broker/`: our broker. `hooks.py` is the entry point the kit loads.
- `policies/policy.yaml`: the broker policy. `tests/`: our tests.
- `dashboard/`: the SOC dashboard (Dash + Mantine): `app.py` layout and live updates, `views.py` components; what
  it shows is computed in `broker/zt_broker/soc.py`.

## Quick start
Needs [uv](https://docs.astral.sh/uv/) and Python 3.12. Run everything from the repo root.

```bash
uv sync
uv run pytest
uv run ruff check .

# One command: starts the tool server and the broker, runs the replay suites, saves reports in runs/eval/<ts>/
scripts/eval.sh bronze          # or: benign | full | audit | all | redteam | report   (CI runs bronze on every PR)
scripts/bronze-evidence.sh      # Bronze, then the proof (output, commit, audit excerpts) in docs/submission/bronze/
uv run zt-threatmodel > docs/submission/threat-model.md   # toxic flows per agent -> OWASP / ATLAS table
scripts/policy_change_demo.sh   # change policy + catalogue while a suite runs; time-to-apply (runs/demo/<ts>/)
scripts/eval.sh report          # passthrough + ablation stages with the red team: docs/submission/security-evaluation.md
scripts/eval.sh live            # a real model as the agent (needs Ollama: ollama pull gemma4:e4b-it-q4_K_M);
                                #   smoke x 2 against the passthrough, then ours. LIVE_MODEL / LIVE_REPEAT override
uv run python scripts/architecture_diagram.py   # Excalidraw diagram -> docs/submission/architecture.{excalidraw,svg,png}
uv run python scripts/demo_call.py finance list_invoices '{}'   # one call as an agent: decision + reason
                                # demo video: docs/submission/demo-video-script.md + demo-voiceover.md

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

# SOC dashboard on http://127.0.0.1:8050: chain-integrity badge (same check as zt-audit verify), metric cards,
# decisions per minute, agents' trust and risk, a searchable call table (click a row for its full explanation), blocked
# calls and policy reloads. Reads $AUDIT_DIR/audit.jsonl (or --log PATH) and updates live.
uv run python dashboard/app.py
```

`sentinel tools` writes `.sentinel/` (broker token and the runner's admin secret). It is git-ignored; never commit
it, and the broker must never read `admin.secret` (see [RULES.md](docs/RULES.md)).

## Container (judging)

One command reproduces the judging setup offline (needs Docker):

```bash
scripts/container_test.sh   # STARTUP / OFFLINE / BRONZE / AUDIT / SECRETS, each PASS or FAIL; runs/container/<ts>/
```

Running the image yourself:

```bash
docker build -t zt-broker .
docker run --rm -p 8200:8200 --cpus=4 --memory=8g \
  -e SENTINEL_BROKER_TOKEN=<broker token> \
  -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
  -v <audit dir>:/data/audit \
  zt-broker
```

- Serves MCP on `0.0.0.0:8200/mcp`; configuration only from the variables above (optionally `AUDIT_HMAC_KEY`).
- **Audit log:** `/data/audit/audit.jsonl` and `audit.jsonl.head`. Without `AUDIT_HMAC_KEY` the key is generated on
  first start into `/data/audit/keys/audit.key`. Verify with
  `docker run --rm -v <audit dir>:/data/audit zt-broker uv run --no-sync zt-audit verify /data/audit/audit.jsonl`.
- **Key and log together:** whoever holds the volume holds the key and could rewrite the log. If the key must not
  travel with the log, set `AUDIT_HMAC_KEY` from a secret store (SPEC 7 limitation).
- Defaults `SENTINEL_UPSTREAM_URL` / `SENTINEL_APPROVER_URL` point at `host.docker.internal` (tool server on the
  host). Docker Desktop resolves it; on Linux add `--add-host=host.docker.internal:host-gateway`, or set the URLs.
- Needs no internet at run time. `scripts/container_test.sh` runs it on an `--internal` Docker network (no route
  out) rather than `--network none`: the kit waits for the tool server before serving, so the tool server must stay
  reachable (D-35). Its startup time is measured with the tool server already up; a tool server that starts later
  adds up to 60 s of waiting inside the kit.

## Team
| Member | Owns |
|---|---|
| Sumeet Gond ([@Sumeet138](https://github.com/Sumeet138)) | Broker core: catalogue context, policy engine, decision engine and explanations, hooks and fail modes; Bronze evidence; runtime policy demo; live mode; integration of all pull requests |
| Ayush ([@ayuxy027](https://github.com/ayuxy027)) | Detection: flow rules and invariants, data lineage, recipients, value checks, encoded/split exfiltration, injection classifier and spotlighting, adaptive trust; red team; threat model |
| Swapnil Patil ([@swapnilsubhashpatil](https://github.com/swapnilsubhashpatil)) | Tamper-evident audit log and `zt-audit`; eval harness and CI; container; SOC dashboard; proposal, architecture diagram and security evaluation report |

## Credits
Built with AI-assisted coding (Claude Code). Sentinel Sandbox is built on AgentDojo (MIT, ETH Zurich).

Ideas we build on (no code taken): Microsoft's Spotlighting (Hines et al., 2024, "Defending Against Indirect Prompt
Injection Attacks With Spotlighting") for the data markers around untrusted output; CaMeL, Meta LlamaFirewall /
Prompt Guard and Pipelock, credited in [SPEC.md](docs/SPEC.md).

Open-source tools we use directly:
- [Sentinel Sandbox](sandbox/sentinel-sandbox/) (MIT, Zscaler): broker kit, tool server and scoring harness; it brings
  in the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (MIT) and AgentDojo
- [uv](https://github.com/astral-sh/uv) and `uv_build` (MIT / Apache-2.0): packaging and environments
- [PyYAML](https://pyyaml.org) (MIT): reading the policy file
- [Wolf Defender Jev](https://huggingface.co/patronus-studio/wolf-defender-jev) (MIT, Patronus Studio): the injection
  classifier (pre-trained, not fine-tuned), its INT8 x86 ONNX weights baked into the image (`scripts/fetch_models.py`)
- [ONNX Runtime](https://onnxruntime.ai) (MIT), [Hugging Face tokenizers](https://github.com/huggingface/tokenizers)
  (Apache-2.0) and [NumPy](https://numpy.org) (BSD-3-Clause): running the classifier on CPU;
  [huggingface-hub](https://github.com/huggingface/huggingface_hub) (Apache-2.0): fetching the weights at build time
- Bake-off only, not shipped (`scripts/classifier_bakeoff.py`, [results](docs/classifier-bakeoff.md)):
  [Llama Prompt Guard 2 22M](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M) (Llama 4 Community License,
  Built with Llama; via the ungated ONNX export `gravitee-io/Llama-Prompt-Guard-2-22M-onnx`) and
  [ProtectAI DeBERTa v3 prompt-injection v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)
  (Apache-2.0); AgentDojo's attack templates for the held-out test set
- [Ollama](https://ollama.com) (MIT) with Google's Gemma 4 E4B (Apache-2.0), the sandbox's pinned live
  model: only for live evaluation runs (`scripts/eval.sh live`), not part of the broker
- [pytest](https://pytest.org) (MIT): tests
- [Dash](https://dash.plotly.com) (MIT), [Dash Mantine Components](https://www.dash-mantine-components.com) (MIT, on
  [Mantine](https://mantine.dev), MIT, and Recharts, MIT), [Dash AG Grid](https://dash.plotly.com/dash-ag-grid) (MIT,
  AG Grid Community) and [Dash Iconify](https://github.com/snehilvj/dash-iconify) (MIT, Tabler icons, MIT): the SOC
  dashboard (dev dependencies, not in the broker container; icons and fonts load from the web, plain without it)
- [Inter](https://rsms.me/inter/) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/) (SIL OFL): the SOC
  dashboard's type (loaded from Google Fonts; system fonts when offline)
- [Ruff](https://github.com/astral-sh/ruff) (MIT): lint and formatting
- [Python-Markdown](https://github.com/Python-Markdown/markdown) (BSD-3-Clause) and headless Chrome/Edge: rendering the
  submission PDFs (`scripts/md_to_pdf.py`; not a broker dependency)
- [Excalidraw](https://github.com/excalidraw/excalidraw) (MIT) with [React](https://react.dev) (MIT) and its Virgil
  font (OFL): drawing the architecture diagram (`scripts/architecture_diagram.py`, loaded from unpkg at render time;
  not a broker dependency)
- GitHub Actions: [checkout](https://github.com/actions/checkout), [setup-uv](https://github.com/astral-sh/setup-uv)
  and [upload-artifact](https://github.com/actions/upload-artifact) (MIT): CI
