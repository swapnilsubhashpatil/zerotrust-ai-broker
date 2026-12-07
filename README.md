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
- `sandbox/sentinel-sandbox-v1.1.zip`: the official Sentinel Sandbox starter kit (MIT, see its NOTICE). Unzip it and run `uv sync` inside.

## Credits
Built with AI-assisted coding (Claude Code). Sentinel Sandbox is built on AgentDojo (MIT, ETH Zurich).
