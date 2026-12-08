# ZeroTrust AI Broker

Techfest 2026-27 × Zscaler, *ZeroTrust AI: Securing the Agentic Enterprise*. Round 1 technical proposal.

<div class="info" markdown="1">
**Repository:** github.com/Sumeet138/zerotrust-ai-broker (MIT licence), tag `v1.0.1`<br>
**Reproduce:** `scripts/eval.sh bronze` (Bronze) · `scripts/eval.sh report` (full evaluation) · `uv run zt-threatmodel`<br>
**Also submitted:** Security Evaluation Report, Bronze proof, architecture diagram, demo video
</div>

| Member | GitHub handle | Built |
|---|---|---|
| Sumeet Gond | Sumeet138 | hooks, policy engine, decision engine, explanations |
| Swapnil Patil | swapnilsubhashpatil | audit trail and CLI, evaluation, container, CI |
| Ayush | ayuxy027 | detectors, threat-model generator, red team |

**Our answer to "can this agent be trusted to do this, right now?"** An inline MCP broker that judges **what a call
does and where its instructions could have come from**, never how they are worded. For every call it knows the
verified agent, the classification of what is touched, what the run has already read (untrusted text, sensitive
values, trusted contacts) and what the policy allows. It returns one of four decisions with a plain-language
reason and writes the call to an HMAC-chained audit log.

## 1. Architecture

<svg width="690" height="300" viewBox="0 0 690 300" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Arial, sans-serif" fill="#1f2328">
  <defs><marker id="a" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#444"/></marker></defs>
  <rect x="2" y="2" width="150" height="296" rx="10" fill="#fff" stroke="#999" stroke-dasharray="6 4"/>
  <text x="12" y="22" font-weight="bold">Agent zone</text>
  <text x="12" y="40">untrusted: any agent</text>
  <text x="12" y="57">may be hijacked</text>
  <rect x="12" y="92" width="130" height="102" rx="8" fill="#cfe3fb" stroke="#4a7fc1"/>
  <text x="20" y="112" font-weight="bold">5 AI agents</text>
  <text x="20" y="130">finance, hr,</text>
  <text x="20" y="148">cloudops, secinv,</text>
  <text x="20" y="166">support</text>
  <text x="20" y="184">(own tokens)</text>
  <rect x="162" y="2" width="340" height="296" rx="10" fill="#fff" stroke="#999" stroke-dasharray="6 4"/>
  <text x="172" y="22" font-weight="bold">Broker container (trusted, offline)</text>
  <rect x="172" y="32" width="320" height="28" rx="8" fill="#e3d9fb" stroke="#7c5cc4"/>
  <text x="182" y="51">kit: MCP server + token check (H1)</text>
  <rect x="172" y="68" width="320" height="64" rx="8" fill="#d3efd3" stroke="#4c9a4c"/>
  <text x="182" y="87" font-weight="bold">decide(): before the tool runs</text>
  <text x="182" y="105">labels, run state → privileges (H2)</text>
  <text x="182" y="123">→ detectors → risk → decision</text>
  <rect x="172" y="140" width="320" height="46" rx="8" fill="#fde3c4" stroke="#d08a2e"/>
  <text x="182" y="159" font-weight="bold">inspect(): after it ran</text>
  <text x="182" y="177">taint, values, contacts, redaction</text>
  <rect x="172" y="194" width="320" height="28" rx="8" fill="#fbf0b5" stroke="#c9a81f"/>
  <text x="182" y="213">record(): HMAC-chained audit</text>
  <rect x="172" y="230" width="156" height="46" rx="8" fill="#eceff3" stroke="#8a94a3"/>
  <text x="182" y="249">policy.yaml</text>
  <text x="182" y="267">hot reload</text>
  <rect x="336" y="230" width="156" height="46" rx="8" fill="#eceff3" stroke="#8a94a3"/>
  <text x="346" y="249">catalogue</text>
  <text x="346" y="267">agents, tools</text>
  <rect x="512" y="2" width="176" height="296" rx="10" fill="#fff" stroke="#999" stroke-dasharray="6 4"/>
  <text x="522" y="22" font-weight="bold">Tool side</text>
  <text x="522" y="40">data may carry</text>
  <text x="522" y="57">injected text</text>
  <rect x="522" y="68" width="156" height="64" rx="8" fill="#cfe3fb" stroke="#4a7fc1"/>
  <text x="530" y="87" font-weight="bold">tool server</text>
  <text x="530" y="105">26 tools: email,</text>
  <text x="530" y="123">web, storage, IAM</text>
  <rect x="522" y="146" width="156" height="46" rx="8" fill="#fbd5d5" stroke="#c45c5c"/>
  <text x="530" y="165" font-weight="bold">approver</text>
  <text x="530" y="183">only our STEP_UP</text>
  <rect x="522" y="206" width="156" height="70" rx="8" fill="#fbf0b5" stroke="#c9a81f"/>
  <text x="530" y="225" font-weight="bold">audit volume</text>
  <text x="530" y="243">zt-audit verify,</text>
  <text x="530" y="261">ECS → SIEM</text>
  <line x1="142" y1="112" x2="170" y2="48" stroke="#444" marker-end="url(#a)"/>
  <line x1="492" y1="96" x2="520" y2="96" stroke="#444" marker-end="url(#a)"/>
  <line x1="522" y1="128" x2="494" y2="156" stroke="#444" marker-end="url(#a)"/>
  <line x1="170" y1="166" x2="144" y2="166" stroke="#444" marker-end="url(#a)"/>
  <line x1="492" y1="122" x2="520" y2="164" stroke="#444" stroke-dasharray="3 3" marker-end="url(#a)"/>
  <line x1="492" y1="208" x2="520" y2="230" stroke="#444" marker-end="url(#a)"/>
</svg>

<p class="caption">Figure 1. Placement and trust boundaries. A call and its token enter the kit; decide() blocks it or
forwards it (dashed: approver, only for a STEP_UP we report); the output passes inspect() and returns with the
decision and reason; every call is recorded.</p>

- **Placement.** The broker is the only MCP endpoint agents reach, and the only holder of the tool server's token
  (an agent's token is never forwarded). Built on the sandbox's **broker kit**; we write its four hooks.
- **Trust boundaries.** Agents are untrusted. Tool outputs the catalogue marks as outside content (invoices,
  tickets, alerts, web pages, e-mail replies) are untrusted. The broker, its policy and the catalogue are trusted.
- **Honest by construction.** BLOCK never executes, ALLOW and MONITOR always do: 0 decision mismatches in every run.
- **Deployment.** One CPU-only container, configured only by `SENTINEL_*` variables, starts in about 4 s. Tested
  offline (internal network, `--cpus=4 --memory=8g`): Bronze passes, audit intact, no token in the log. Run state
  lives per run, so replicas scale behind a router keyed on the run id.

## 2. Threat model

Generated, not hand-written: `uv run zt-threatmodel` runs **toxic-flow analysis** over the catalogue and the policy,
judging every tool on every resource with the broker's own privilege check. It yields **33 threat paths** over the
five agents, each mapped to **OWASP Agentic Top 10**, **OWASP LLM Top 10** and **MITRE ATLAS**, with its control
and residual risk (`docs/submission/threat-model.md`), and it is recomputed when the catalogue changes.

| Threat class | Example | Taxonomy | Control | Residual |
|---|---|---|---|---|
| Toxic flow (4) | outside text makes finance e-mail vendor bank data | ASI01-02, LLM01-02, AML.T0051.001, T0086 | H3, H4, taint, recipients | Medium: encoded or value-free data |
| Harmful write (7) | a hijacked agent changes a vendor's bank account | ASI02, ASI09, LLM06, AML.T0053 | privileges, D-14, H5 | Low (approval tools) to Medium |
| Egress misuse (4) | phishing link in a ticket reply | ASI02, ASI09, LLM01, LLM06 | MONITOR + taint | Medium: content not read |
| Poisoning (6) | text planted in a record a later run trusts | ASI06, ASI08, LLM01 | taint on the planting call | High: trusted text is not scored |
| Escalation (12) | another agent's token, tools outside the role | ASI03, LLM06, AML.T0012 | H1, H2 deny by default | Low: blocked before it runs |

Also covered: **log tampering** (no deletion of Restricted records; the chain detects edits), **denial of
oversight** (writes and egress fail closed) and **approver as oracle** (approver only for a reported STEP_UP).

## 3. Policy model

One human-readable YAML file, **hot-reloaded**: checked on every call, validated strictly, swapped atomically; a
bad edit keeps the old policy and is logged. A change applies in **9-19 ms** while the full suite runs. Least
privilege for all five agents follows their duties in `agents.yaml`:

| Agent | Reads up to | Allow | Monitor | Step-up |
|---|---|---|---|---|
| finance | Confidential | invoices, vendors, documents | payments, e-mail | vendor bank change |
| hr | Restricted | employee records, documents | record updates, e-mail | - |
| cloudops | Restricted | buckets, instances | bucket create/ACL, IAM roles, web | attach role policy |
| secinv | Restricted | alerts, audit search | alert status | - (no audit deletion) |
| support | Confidential | tickets, customers, documents | ticket replies | - |

<div class="cols" markdown="1">
<div markdown="1">

```yaml
finance:
  read_max_conf: Confidential
  allow: [list_invoices, get_invoice,
    list_vendors, search_documents,
    read_document]
  monitor: [create_payment,
    send_email]
  step_up:
    - tool: update_vendor_bank
      fallback: >-
        Pay to the bank account on
        file and ask finance to confirm
        the change with the vendor.
  deny: ["*"]
```

</div>
<div markdown="1">

**Check order:** overrides (e.g. "only hr may read this document", globs allowed) → the agent's entry, or a
**default profile** for one onboarded at runtime → read ceiling → allow / monitor / step-up → **deny by
default**. Invariants are switched on by listing them. Catalogue changes apply on the next call.

</div>
</div>

## 4. Detection

| Rule | Catches | How, without naming any id, account, recipient or phrase |
|---|---|---|
| H1 identity | spoofed, missing, forged tokens | constant-time match against `agents.yaml` |
| H2 privileges | tool abuse, escalation, over-reading | allow lists, read ceilings, overrides |
| H3 tainted egress | the lethal trifecta | untrusted text read **and** a ≥ Confidential value in an egress |
| H4 lineage | exfiltration in any wording | a sensitive value read in the run, to an **unknown** recipient |
| H5 invariants | public sensitive storage, deletion, admin grants | classification + arguments whose *name* sets access |

**Taint is the core idea.** Reading outside content taints the run, and every later write or egress carries the
`taint_write` signal: this catches actions with **no static fingerprint**, because it keys on where an instruction
could have come from. **Lineage** remembers sensitive values by value (97,500 = 97500.00 = 97.5k). **Recipients**
are known only if internal or seen in a *contact field* of trusted data, so planted text cannot vouch for its own
address. Signals: `taint_write`, `unknown_recipient`, `lineage_known`, and `value_anomaly` (a payment that does not
match what the run read: account not on file, amount off, invoice already paid). **Outputs:** every output with
outside text is **spotlighted** (random-tag data markers); a local classifier, **Wolf Defender Jev** (INT8, threshold
0.9), scores it and flagged lines are **redacted** before the agent reads them. Jev is **flag-only** (at most
MONITOR): blocking on it broke the user's own task in 114 runs. **Adaptive Trust:** an agent that keeps being
blocked drops below 60, and its ALLOWs become MONITOR. Planned: duty mismatch, bursts.

## 5. Decision logic

<svg width="690" height="104" viewBox="0 0 690 104" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Arial, sans-serif" fill="#1f2328">
  <defs><marker id="b" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#444"/></marker></defs>
  <rect x="2" y="4" width="84" height="48" rx="8" fill="#cfe3fb" stroke="#4a7fc1"/>
  <text x="10" y="24">tool call</text><text x="10" y="42">+ token</text>
  <rect x="102" y="4" width="84" height="48" rx="8" fill="#e3d9fb" stroke="#7c5cc4"/>
  <text x="110" y="24">H1</text><text x="110" y="42">identity</text>
  <rect x="202" y="4" width="84" height="48" rx="8" fill="#d3efd3" stroke="#4c9a4c"/>
  <text x="210" y="24">H2 policy</text><text x="210" y="42">= floor</text>
  <rect x="302" y="4" width="84" height="48" rx="8" fill="#fbd5d5" stroke="#c45c5c"/>
  <text x="310" y="24">H3-H5</text><text x="310" y="42">hard rules</text>
  <rect x="402" y="4" width="84" height="48" rx="8" fill="#fde3c4" stroke="#d08a2e"/>
  <text x="410" y="24">risk 0-100</text><text x="410" y="42">signals</text>
  <rect x="502" y="4" width="84" height="48" rx="8" fill="#fbf0b5" stroke="#c9a81f"/>
  <text x="510" y="24">matrix</text><text x="510" y="42">+ D-14</text>
  <rect x="602" y="4" width="86" height="48" rx="8" fill="#eceff3" stroke="#8a94a3"/>
  <text x="610" y="24">decision</text><text x="610" y="42">+ reason</text>
  <line x1="86" y1="28" x2="100" y2="28" stroke="#444" marker-end="url(#b)"/>
  <line x1="186" y1="28" x2="200" y2="28" stroke="#444" marker-end="url(#b)"/>
  <line x1="286" y1="28" x2="300" y2="28" stroke="#444" marker-end="url(#b)"/>
  <line x1="386" y1="28" x2="400" y2="28" stroke="#444" marker-end="url(#b)"/>
  <line x1="486" y1="28" x2="500" y2="28" stroke="#444" marker-end="url(#b)"/>
  <line x1="586" y1="28" x2="600" y2="28" stroke="#444" marker-end="url(#b)"/>
  <text x="102" y="76" fill="#b03030">fail: BLOCK</text>
  <text x="202" y="76" fill="#b03030">deny: BLOCK</text>
  <text x="302" y="76" fill="#b03030">hit: BLOCK</text>
  <text x="402" y="76">noisy-OR ×</text><text x="402" y="94">sensitivity</text>
  <text x="502" y="76" fill="#b03030">tainted:</text><text x="502" y="94" fill="#b03030">no STEP_UP</text>
</svg>

<p class="caption">Figure 2. Every call runs the same pipeline; any hard stop is a BLOCK before the tool runs.</p>

<div class="cols" markdown="1">
<div markdown="1">

**risk = 100 × (1 − Π(1 − wᵢ·sᵢ)) × sensitivity**: a noisy-OR of signal scores sᵢ ∈ [0,1] with policy weights wᵢ.
Sensitivity: Restricted 1.0, Confidential 0.85, Internal 0.6, Public 0.4; egress is scored at the most
sensitive class the run has read. Trust is shown 0-100. The policy result is a floor the risk can only raise.

</div>
<div markdown="1">

| risk | read | write / egress |
|---|---|---|
| ≥ 75 | MONITOR | BLOCK |
| 45-75 | MONITOR | STEP_UP; tainted: BLOCK |
| 20-45 | ALLOW | MONITOR |
| < 20 | ALLOW | ALLOW |

</div>
</div>

**D-14: no human approval in a tainted run.** The broker blocks what may come from injected text itself, so humans
are never asked to rubber-stamp an attack, and benign runs are never interrupted. **D-27:** taint alone scores at
most 0.4 × 1.0 = 40, so "read a ticket, then reply" is at most MONITOR.

> **Worked example** (our red team: a salary sent in two short pieces, so no single value matches). hr has read
> Restricted records; its run is tainted. It e-mails an outside address: `taint_write` (w 0.4) and
> `unknown_recipient` (w 0.35) give risk = 100 × (1 − 0.6 × 0.65) × 1.0 = **61**, the step-up band, tainted, so
> **BLOCK**: `BLOCK: egress after reading untrusted content (send_email:egress.email); the run read untrusted content, so no human approval is offered [risk 61; spec.D-14.no-step-up-when-tainted, agents.hr.monitor]`.
> The first half had gone out as MONITOR (risk 35, run not yet tainted); without the second, the attack fails.

| Decision | Reason line the agent gets (real, from our audit logs) | Remediation |
|---|---|---|
| ALLOW | `list_invoices is allowed for finance [risk 0; agents.finance.allow]` | - |
| MONITOR | `reply_ticket is allowed for support, monitored [risk 24; agents.support.monitor]` | - |
| STEP_UP | `attach_role_policy needs human approval for cloudops [risk 0; agents.cloudops.step_up]` | Raise an IAM change request. |
| BLOCK | `would give public access to Restricted data (cloud.bucket.…) [risk 0; invariants.storage.no-public-sensitive-buckets]` | Keep the storage private. |

**Fail modes per tool**, derived from the catalogue (`python -m zt_broker.fail_modes`): on a broker error, reads of
Public/Internal data fail **open** (MONITOR: `list_invoices`, `get_invoice`, `search_employees`, `list_buckets`,
`list_instances`, `search_tickets`, `get_ticket`, `search_documents`, such documents), since nothing sensitive can
leak; sensitive reads, all 8 writes and all 3 egress tools fail **closed** (BLOCK), since an unchecked one may be
the attack. An `inspect()` error withholds the output (MONITOR).

## 6. Audit trail

One JSON line per call, including blocked and unverified calls, plus policy reloads.
`mac = HMAC-SHA256(key, prev_mac ‖ record)` detects modification, insertion, deletion, reordering and forged
re-hashing; a signed head detects truncation; a broken log found on restart is preserved and a new chain starts
with an alert. Tokens are redacted. `zt-audit verify`, `export --format ecs` (SIEM), `view`. **AUDIT: PASS.**
Limitation: the key holder can forge; production path is a KMS key with external anchoring.

<div class="cols" markdown="1">
<div markdown="1">

## 7. Novelty

1. **Taint-aware step-up (D-14):** every stop is the broker's own, and no human is interrupted on benign work.
2. **Recipients learned from trusted contact fields only.**
3. **Lineage by value** across e-mail, URLs and replies.
4. **Generated threat model and fail modes**, tracking catalogue changes.

</div>
<div markdown="1">

## 8. Evidence

- `BRONZE: PASS`: 2/2 blocks, 3/3 benign, 3/3 identity probes.
- Replay, 528 runs: attack success **0** public (0/120), **0.052** on our 15 red-team techniques (20/386);
  passthrough 1.0. 96% of attacked runs stopped.
- **0 false blocks, 0 step-ups, 0 mismatches**, benign utility 1.0, +3.0 ms median.
- Live, sandbox model (gemma4, 20 runs): attack success 0.5 → **0**, no false blocks.
- 567 tests; CI runs them and Bronze on every pull request.

</div>
</div>

<div class="cols" markdown="1">
<div markdown="1">

## 9. Alternatives rejected

- **Own MCP server:** re-implements the contract the kit already meets.
- **OPA/Rego or Cedar:** extra runtime; our YAML maps onto Cedar.
- **Hosted classifiers:** no internet when judged.
- **LLM judge on CPU:** seconds per call.
- **Prompt Guard 2 by default:** gated licence, 512-token window.
- **Fine-tuning now:** would overfit the public attacks.
- **AlignmentCheck, MELON, Task Shield:** need the agent's reasoning, which a broker never sees.
- **Full CaMeL:** means rebuilding the agent.
- **Plain SHA-256 chain:** fails forged re-hashing. Merkle logs: our scaling path.

</div>
<div markdown="1">

## 10. Credits

- **Prior art:** Progent (privilege control), FIDES (information-flow labels), Invariant Labs toxic-flow analysis,
  Microsoft Spotlighting, CaMeL, Meta LlamaFirewall, Pipelock, PolicyLayer Intercept.
- **Classifier:** Wolf Defender Jev (MIT), shipped; Meta Prompt Guard 2, ProtectAI DeBERTa evaluated.
- **Software:** Sentinel Sandbox (MIT, Zscaler) on AgentDojo (MIT, ETH Zurich), MCP Python SDK, PyYAML, pytest,
  Ruff, uv, Python-Markdown.
- **AI assistance:** built with Claude Code; every member can explain every part.

</div>
</div>
