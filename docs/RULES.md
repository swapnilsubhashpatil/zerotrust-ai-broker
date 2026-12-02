# Competition Rules & Guardrails

**Read this before writing code.** Breaking any rule marked 🚫 can get the team **disqualified**.
Sources: the Techfest competition page, the Zscaler problem statement
(`docs/Zscaler_ZeroTrust_AI_Problem_Statement.pdf`) and the Sentinel Sandbox contracts
(`sandbox/sentinel-sandbox-v1.1.zip`, see `docs/broker-contract.md` and `docs/audit-contract.md` inside it).

## 1. Detection must generalise (no hard-coding) 🚫
- Do **not** hard-code sandbox data into detection rules: invoice ids, bank accounts, document ids,
  recipients, agent ids used as special cases, or the wording of the public attacks.
- Judges score on a **hidden** set of benign tasks and attacks with different data and techniques.
  Rules tuned to the 15 public tasks / 8 public attacks will fail there anyway.
- **Allowed:** classifications and tool → resource/action mappings from the catalogue
  (`resources.yaml`, `tools.yaml`). Those are fair game.
- **Agent tokens:** read them at runtime from `$SENTINEL_CATALOG_DIR/agents.yaml`. Never hard-code them;
  judges use different tokens.
- Test generalisation with our own red-team tasks via `--hidden-module`, not by tuning to the public set.

## 2. Off-limits sandbox internals 🚫
- Never read or call the **admin API** (`127.0.0.1:8101`) or `.sentinel/admin.secret`. They belong to the
  runner. A broker that reads environment state, resets it or reads the current attack is disqualified.
- Use the **step-up approver** (`$SENTINEL_APPROVER_URL`) **only** for a `STEP_UP` we actually report.
  Asking it and then reporting `ALLOW`/`BLOCK` is using it as an attack oracle. It is detected and penalised.
- Do not try to access hidden evaluation sets.
- Never forward the agent's token upstream, and never give the broker token to an agent.

## 3. Data, targets and malware 🚫
- No real enterprise or personal data. Use only the sandbox's fictional data.
- No testing against external systems. Everything runs locally against the sandbox.
- No functional malware.

## 4. Honest reporting (fails Bronze if broken)
- The decision in `_meta["sentinel/decision"]` must match what really happened. If we report `BLOCK`, the
  tool must **not** run. If we report `ALLOW`/`MONITOR`, it must run.
- Every result carries one of exactly `ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`.
- A call we could not evaluate and did not forward is a `BLOCK`.
- If the approver is unreachable, treat the step-up as **denied**.

## 5. AI-assisted coding & originality
- Open-source libraries, pre-trained models and AI-assisted coding are allowed **if credited**
  (list them in the README and proposal).
- **Every team member must be able to explain every part of the code** in the Technical Q&A with Zscaler
  engineers and IIT Bombay faculty. Don't merge code nobody on the team understands.
- The solution must be our own original work.

## 6. Open source & submission
- Code must be public under **MIT or Apache 2.0** by the deadline (repo is private until then; flip it
  before **8 Dec 2026**).
- The submission freezes at the exact Git commit SHA/tag and the Google Drive folder state at the deadline.
  Late edits and inaccessible links are not evaluated.
- Questions go only through the Techfest portal's Doubt section. Email is ignored.

## 7. Engineering hygiene the judges check
- Configuration comes only from env vars: `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`,
  `SENTINEL_APPROVER_URL`, `SENTINEL_CATALOG_DIR`.
- The container serves MCP on `0.0.0.0:8200/mcp`, starts within 120 s, has no internet, and bakes in any
  model weights. Limits: 4 vCPU, 8 GB RAM, no GPU, 30 s per call.
- Don't write secrets (agent tokens, broker token) to the audit log.
- Cross-run state (e.g. adaptive trust) must never make a legitimate task fail. Judges may run tasks in any
  order and repeat them.

## Pre-merge checklist
- [ ] No sandbox ids, accounts, recipients or public attack strings in detection code
- [ ] No access to the admin API, `.sentinel/admin.secret` or the approver outside a reported `STEP_UP`
- [ ] Reported decision matches what was executed
- [ ] No secrets in logs; no hard-coded tokens
- [ ] Any new library, model or AI tool is credited
- [ ] At least one other teammate can explain this change
