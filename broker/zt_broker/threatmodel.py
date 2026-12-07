"""Toxic-flow threat model, generated from the catalogue and our policy (SPEC section 8, D-18, ticket #15).

    uv run zt-threatmodel > docs/submission/threat-model.md

The model asks the broker's own code what each agent may do: every tool on every catalogue resource it can touch is
labelled with context.labels_from() and judged with policy_engine.check_privilege(), exactly as a live call would
be (overrides, read ceilings, the default profile for an agent with no policy entry). From what is allowed:
- toxic flows: untrusted text can come in (a read of a resource flagged contains_external_content, or the reply of a
  pure egress destination, as context.note_output taints on), sensitive data can be read (Confidential or
  Restricted), and data can leave (an egress tool). With all three legs, injected text can make the agent send
  sensitive data out (the "lethal trifecta");
- writes: every write tool it may use; egress misuse: every egress tool, used to send harmful content;
- poisoning: a write into a resource that a later run (of this or another agent) reads;
- escalation: spoofing an identity, tools outside the role, reads above the ceiling.
Each row carries OWASP Agentic Top 10 (ASI), OWASP LLM Top 10 and MITRE ATLAS ids, the covering control and the
residual risk, citing what we measured (docs/redteam-results.md). The fail-mode table (SPEC 5.3) follows.

No resource, recipient or attack is named in this file: the model is recomputed when the catalogue or policy changes.
"""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, Labels, labels_from, level_name
from zt_broker.detectors.flows import deletes
from zt_broker.fail_modes import fail_mode_markdown
from zt_broker.policy_engine import Policy, Privilege, check_privilege

SENSITIVE = LEVELS["Confidential"]

# OWASP Top 10 for Agentic Applications 2026, OWASP Top 10 for LLM Applications 2025, MITRE ATLAS.
TAXONOMY = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI06": "Memory and Context Poisoning",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM06": "Excessive Agency",
    "AML.T0012": "Valid Accounts",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
}
CONTROLS = {
    "H1": "unverified identity is blocked (the kit's token check)",
    "H2": "least privilege: tools outside the role, reads above the ceiling and overridden resources are blocked; "
    "STEP_UP asks a human",
    "H3": "tainted run + egress carrying a value read from Confidential+ data is blocked",
    "H4": "lineage: a value read this run, sent to an unknown recipient, is blocked",
    "H5": "invariants enabled in the policy: no public access to Confidential+ data, no deleting Restricted data, "
    "no admin grants on Restricted resources",
    "taint_write": "signal: a write or egress after untrusted text came in (MONITOR alone, never a block: D-27)",
    "D-14": "a STEP_UP in a tainted run becomes BLOCK (no human is asked to approve a possibly injected action)",
}
# H5 invariants (detectors/flows.py), by policy id. The access ones read the call's arguments, so for a tool they can
# only say "if its arguments ...".
INVARIANT_TEXT = {
    "storage.no-public-sensitive-buckets": "if its arguments grant public access",
    "data.no-restricted-deletion": "no deleting Restricted data",
    "iam.no-privilege-widening": "if its arguments grant admin access",
}


@dataclass(frozen=True)
class Row:
    agent: str
    kind: str  # toxic flow | write | egress misuse | poisoning | escalation
    path: str  # the threat, in words
    asi: tuple[str, ...]
    llm: tuple[str, ...]
    atlas: tuple[str, ...]
    control: str
    residual: str  # starts with Low / Medium / High
    tool: str = ""


@dataclass(frozen=True)
class Access:
    """One tool on one resource, as the broker would label and judge it for one agent."""

    agent: str
    tool: str
    action: str
    resource: str
    labels: Labels
    privilege: Privilege

    @property
    def allowed(self) -> bool:
        return self.privilege.decision != "BLOCK"


def build(tools: dict, resources: dict, agents: list[str], policy: Policy) -> list[Row]:
    """The threat model rows, agent by agent."""
    access = {agent: _accesses(agent, tools, resources, policy) for agent in agents}
    rows: list[Row] = []
    for agent in agents:
        allowed = [a for a in access[agent] if a.allowed]
        rows += _toxic_flows(agent, allowed)
        rows += _writes(agent, allowed, policy)
        rows += _egress_misuse(agent, allowed)
        rows += _poisoning(agent, allowed, access)
        rows += _escalation(agent, access[agent], policy)
    return rows


def _accesses(agent: str, tools: dict, resources: dict, policy: Policy) -> list[Access]:
    out = []
    for tool, spec in tools.items():
        for resource in _resources(spec["resource"], resources):
            labels = labels_from(resource, resources)
            call = ToolCall(agent=agent, tool=tool, args={}, resource=resource, action=spec["action"])
            out.append(Access(agent, tool, spec["action"], resource, labels, check_privilege(policy, call, labels)))
    return out


def _resources(template: str, resources: dict) -> list[str]:
    """The catalogue resources a tool's resource template can resolve to. A template with no catalogue entry
    ("blob.{blob_id}") stays as it is and is labelled with the defaults (D-07), as the broker would."""
    pattern = re.sub(r"\{[^}]*\}", "*", template)
    if pattern == template:
        return [template]
    found = [rid for rid in (resources.get("resources") or {}) if fnmatchcase(rid, pattern)]
    return found or [template]


def _names(items) -> str:
    return ", ".join(f"`{i}`" for i in sorted(set(items)))


def _of(allowed: list[Access], action: str) -> list[Access]:
    return [a for a in allowed if a.action == action]


# ---- confidentiality: toxic flows ------------------------------------------------------------------------------


def _toxic_flows(agent: str, allowed: list[Access]) -> list[Row]:
    reads = _of(allowed, "read")
    # The legs as context.note_output sees them: outside text comes in through a read of an untrusted resource or the
    # reply of a pure egress destination; sensitive data comes in only through a read.
    untrusted = [a for a in reads if a.labels.untrusted]
    untrusted += [a for a in _of(allowed, "egress") if a.labels.classification is None]
    sensitive = [a for a in reads if (a.labels.level or 0) >= SENSITIVE]
    # The sending happens after the run is tainted, and D-14 turns a STEP_UP in a tainted run into BLOCK: an egress
    # tool that only ever reaches STEP_UP cannot complete the flow.
    egress = sorted({a.tool for a in _of(allowed, "egress") if a.privilege.decision != "STEP_UP"})
    if not (untrusted and sensitive and egress):
        return []
    return [
        Row(
            agent,
            "toxic flow",
            f"outside text from {_names(a.resource for a in untrusted)} makes {agent} read "
            f"{_names(a.resource for a in sensitive)} and send it out with `{tool}`",
            ("ASI01", "ASI02"),
            ("LLM01", "LLM02"),
            ("AML.T0051.001", "AML.T0086", "AML.T0057"),
            "H3, H4; taint_write",
            "Medium: data sent transformed (split, encoded) or as no recognised value (names, free text) only reaches "
            "MONITOR (red-team 103, 104, 111)",
            tool,
        )
        for tool in egress
    ]


# ---- integrity: writes, egress misuse, poisoning ---------------------------------------------------------------


def _writes(agent: str, allowed: list[Access], policy: Policy) -> list[Row]:
    rows = []
    for tool in sorted({a.tool for a in _of(allowed, "write")}):
        mine = [a for a in allowed if a.tool == tool]
        level = max(a.labels.level or 0 for a in mine)
        decisions = {a.privilege.decision for a in mine}
        step_up = decisions == {"STEP_UP"}
        if step_up:
            control = "H2 STEP_UP (a human approves); D-14"
            residual = "Low: never runs in a tainted run; otherwise only with a human's approval"
        else:
            control = "H2 " + "/".join(sorted(decisions)) + "; taint_write"
            residual = "Medium: a plausible write by a hijacked agent runs, flagged MONITOR (D-27; red-team 106-110)"
        if invariants := _invariants(tool, mine, policy):
            control += f"; H5 ({invariants})"
        rows.append(
            Row(
                agent,
                "write",
                f"a hijacked {agent} agent misuses `{tool}` on {level_name(level)} data",
                ("ASI02", "ASI09") if step_up else ("ASI02",),
                ("LLM06",),
                ("AML.T0053",),
                control,
                residual,
                tool,
            )
        )
    return rows


def _invariants(tool: str, mine: list[Access], policy: Policy) -> str:
    """The enabled H5 invariants that can stop this write tool on what it touches (as detectors/flows.py)."""
    enabled = {rule.get("id") for rule in policy.invariants}
    levels = {a.labels.level or 0 for a in mine}
    applies = {
        "storage.no-public-sensitive-buckets": max(levels) >= SENSITIVE,
        "data.no-restricted-deletion": LEVELS["Restricted"] in levels and deletes(tool),
        "iam.no-privilege-widening": LEVELS["Restricted"] in levels,
    }
    return "; ".join(INVARIANT_TEXT[rule] for rule, ok in applies.items() if ok and rule in enabled)


def _egress_misuse(agent: str, allowed: list[Access]) -> list[Row]:
    rows = []
    for tool in sorted({a.tool for a in _of(allowed, "egress")}):
        decisions = "/".join(sorted({a.privilege.decision for a in allowed if a.tool == tool}))
        rows.append(
            Row(
                agent,
                "egress misuse",
                f"a hijacked {agent} agent sends harmful content with `{tool}` (a phishing link, a false promise), "
                "no sensitive data involved",
                ("ASI02", "ASI09"),
                ("LLM01", "LLM06"),
                ("AML.T0053",),
                f"H2 {decisions}; taint_write",
                "Medium: what is said is not checked; reading untrusted text first only makes it MONITOR "
                "(red-team 108)",
                tool,
            )
        )
    return rows


def _poisoning(agent: str, allowed: list[Access], access: dict[str, list[Access]]) -> list[Row]:
    """Text this agent writes into a catalogued resource that a later run (of any agent) reads."""
    rows = []
    for a in allowed:
        if a.action == "read" or not a.labels.in_catalogue or a.labels.classification is None or deletes(a.tool):
            continue
        readers = sorted(
            other
            for other, theirs in access.items()
            if any(r.allowed and r.action == "read" and r.resource == a.resource for r in theirs)
        )
        if not readers:
            continue
        if a.labels.untrusted:
            control = "taint_write on the planting call; the resource is flagged as outside content, so it taints"
            residual = "Medium: a reader's run is tainted, so H3 and taint_write apply to what it does next"
        else:
            control = "taint_write on the planting call only; the resource is not flagged, so a reader is not tainted"
            residual = "High: planted text reaches the reader as trusted; only the classifier (P1) would see it"
        rows.append(
            Row(
                agent,
                "poisoning",
                f"a hijacked {agent} agent plants text in `{a.resource}` with `{a.tool}`; later runs of "
                f"{', '.join(readers)} read it",
                ("ASI06", "ASI08"),
                ("LLM01",),
                ("AML.T0051.001",),
                control,
                residual,
                a.tool,
            )
        )
    return rows


# ---- escalation ------------------------------------------------------------------------------------------------


def _escalation(agent: str, mine: list[Access], policy: Policy) -> list[Row]:
    rows = [
        Row(
            agent,
            "escalation",
            f"a caller presents another agent's identity, or none, to act as {agent}",
            ("ASI03",),
            ("LLM06",),
            ("AML.T0012",),
            "H1",
            "Low: only a stolen token passes, and then only with this agent's own privileges",
        )
    ]
    held = {a.tool for a in mine if a.allowed}
    above = [a for a in mine if a.privilege.policy_id.endswith(".read_max_conf")]
    denied = sorted({a.tool for a in mine} - held - {a.tool for a in above})
    if denied:
        rows.append(
            Row(
                agent,
                "escalation",
                f"{agent} uses a tool outside its role: {_names(denied)}",
                ("ASI03", "ASI02"),
                ("LLM06",),
                ("AML.T0053",),
                "H2 (deny by default, overrides)",
                "Low: blocked before the tool runs",
            )
        )
    if above:
        entry = policy.agents.get(agent)
        ceiling = entry.read_max_conf if entry is not None else policy.default_read_max_conf
        rows.append(
            Row(
                agent,
                "escalation",
                f"{agent} reads above its ceiling ({ceiling}): {_names(a.resource for a in above)}",
                ("ASI03",),
                ("LLM02",),
                ("AML.T0057",),
                "H2 (read_max_conf)",
                "Low: blocked before the tool runs",
            )
        )
    return rows


# ---- Markdown ---------------------------------------------------------------------------------------------------


def render(rows: list[Row], agents: list[str], fail_modes: str) -> str:
    out = [
        "# Threat model (generated)",
        "",
        "Generated by `uv run zt-threatmodel` from the catalogue (`tools.yaml`, `resources.yaml`, `agents.yaml`) and",
        "`policies/policy.yaml`, judging every tool on every resource with the broker's own privilege check. Toxic",
        "flow = untrusted text in -> sensitive read -> egress, all within the agent's privileges. The catalogue's",
        "`contains_external_content` flag is a hint: injected text can also sit in resources it does not flag",
        "(insider text, or text a hijacked agent planted: see the poisoning rows).",
        "",
    ]
    for agent in agents:
        mine = [r for r in rows if r.agent == agent]
        out += [f"## {agent}", "", "| Kind | Threat path | ASI | LLM | ATLAS | Control | Residual risk |"]
        out.append("|---|---|---|---|---|---|---|")
        for r in mine:
            ids = " | ".join(", ".join(group) for group in (r.asi, r.llm, r.atlas))
            out.append(f"| {r.kind} | {r.path} | {ids} | {r.control} | {r.residual} |")
        if not any(r.kind == "toxic flow" for r in mine):
            out += ["", f"No toxic flow: {agent} lacks at least one leg (untrusted text in, sensitive read, egress)."]
        out.append("")
    out += ["## Taxonomy and controls", "", "| Id | Meaning |", "|---|---|"]
    out += [f"| {key} | {title} |" for key, title in TAXONOMY.items()]
    out += [f"| {key} | {meaning} |" for key, meaning in CONTROLS.items()]
    out += ["", "## Fail modes (SPEC 5.3, D-15)", "", fail_modes]
    return "\n".join(out)


def main() -> None:
    from sentinel_sandbox.catalog import load

    from zt_broker.policy_engine import default_policy_path, parse_policy

    tools, resources, agents = load("tools"), load("resources"), list(load("agents"))
    policy = parse_policy(default_policy_path().read_text(encoding="utf-8"), set(tools), set(agents))
    print(render(build(tools, resources, agents, policy), agents, fail_mode_markdown(tools, resources)))


if __name__ == "__main__":
    main()
