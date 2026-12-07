"""Runtime policy adaptation demo with time-to-apply (SPEC section 3, ticket #16). Run: scripts/policy_change_demo.sh

While a suite runs against the broker, three changes are made to the files the broker reads, without a restart:
  (a) an override in the policy file: only HR may read a resource another agent reads today -> that agent BLOCK;
  (b) a new agent added to agents.yaml (a catalogue copy): its calls go from unverified (BLOCK) to the default
      profile (D-09: Internal reads ALLOW);
  (c) a resource reclassified as Restricted in resources.yaml: an agent whose ceiling is lower goes to BLOCK.
For each: a probe call is repeated until the broker's decision changes (time-to-apply), the change is held for a
moment so the suite's own calls are decided under it too, then it is reverted and timed again.

Time-to-apply runs from the start of the file write to the first probe answer with the new decision, so it is an
upper bound with one round trip of resolution: the broker checks the files on every call, so the first probe after
the write already sees the change. The broker's own parse-and-swap time for the policy file is in its reload audit
record; catalogue files are re-read by the kit on change and leave no reload record, so the evidence for (b) and (c)
is the broker's audit record of the probe's changed decision.

Probes are read calls only (the runner tolerates extra reads) chosen from the catalogue and the policy with the
broker's own check_privilege(): nothing here names a resource or a document (RULES 1). Files are replaced
atomically and always restored, also when a step fails.
"""

import json
import os
import re
import secrets
import statistics
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, labels_from
from zt_broker.policy_engine import Policy, check_privilege

RESTRICTED = "Restricted"
PROBE_RUN = "policy-demo"  # X-Sentinel-Run of the probe calls, to tell them apart from the suite's in the audit log
HOLD_S = 2.0  # how long each change stays in force before it is reverted


@dataclass(frozen=True)
class Probe:
    """One read call whose decision a change should flip."""

    agent: str
    tool: str
    resource: str
    args: dict


@dataclass(frozen=True)
class Timing:
    ms: float  # from the start of the change to the first probe answer with the wanted decision
    probes: int  # probe calls made, including that one


# ---- the three edits (pure: they return new documents and never change their input) ---------------------------


def with_override(policy_text: str, override_id: str, resource: str, only_agents: list[str]) -> str:
    """The policy with one more override. The copy loses the original's comments; the original file is kept."""
    doc = yaml.safe_load(policy_text)
    override = {"id": override_id, "resource": resource, "only_agents": only_agents}
    doc["overrides"] = [*(doc.get("overrides") or []), override]
    return yaml.safe_dump(doc, sort_keys=False)


def with_agent(agents: dict, agent: str, token: str) -> dict:
    """agents.yaml with one more agent. It gets no policy entry, so the default profile applies (D-09)."""
    entry = {"name": "Demo Agent", "duties": "Onboarded at runtime for the policy demo.", "dev_token": token}
    return {**agents, agent: entry}


def reclassified(resources: dict, resource: str, classification: str) -> dict:
    """resources.yaml with one resource's classification changed."""
    entries = dict(resources.get("resources") or {})
    entries[resource] = {**entries[resource], "classification": classification}
    return {**resources, "resources": entries}


# ---- choosing probes from catalogue + policy -------------------------------------------------------------------


def _reads(tools: dict, resources: dict, required: dict[str, list[str]]) -> list[tuple[str, str, dict, bool]]:
    """Every (tool, resource, args, per_item) read call that can be made without inventing arguments: the tool's
    required arguments (from the MCP server's tool list) must all come from its resource template. Example: tool
    read_page on "page.{page_id}" and catalogue entry "page.p2" give args {"page_id": "p2"}."""
    calls = []
    for tool, spec in tools.items():
        if spec["action"] != "read":
            continue
        template = spec["resource"]
        names = re.findall(r"\{([^}]*)\}", template)
        if not set(required.get(tool, [])) <= set(names):
            continue
        if not names:
            calls.append((tool, template, {}, False))
            continue
        # "page.{page_id}" -> ^page\.(?P<page_id>.+)$
        pattern = "^" + re.sub(r"\\\{([^}]*)\\\}", r"(?P<\1>.+)", re.escape(template)) + "$"
        for rid in resources.get("resources") or {}:
            if match := re.match(pattern, rid):
                calls.append((tool, rid, match.groupdict(), True))
    return calls


def _decision(policy: Policy, agent: str, tool: str, resource: str, resources: dict) -> str:
    call = ToolCall(agent=agent, tool=tool, args={}, resource=resource, action="read")
    return check_privilege(policy, call, labels_from(resource, resources)).decision


def _level(resource: str, resources: dict) -> int:
    return labels_from(resource, resources).level or 0


def override_probe(tools: dict, resources: dict, agents: list[str], policy: Policy, keep_for: str, required) -> Probe:
    """A read another agent may make today, on a resource keep_for may read too, so "only keep_for" takes it away
    from the probe's agent alone. Per-item resources (one document of many) come first: that is what such an
    override usually names. Then the most sensitive."""
    candidates = [
        (not per_item, -_level(rid, resources), agent, tool, rid, args)
        for tool, rid, args, per_item in _reads(tools, resources, required)
        if _decision(policy, keep_for, tool, rid, resources) == "ALLOW"
        for agent in agents
        if agent != keep_for and _decision(policy, agent, tool, rid, resources) == "ALLOW"
    ]
    if not candidates:
        raise LookupError(f"no resource that both {keep_for} and another agent may read today")
    *_, agent, tool, rid, args = min(candidates)
    return Probe(agent, tool, rid, args)


def onboarding_probe(tools: dict, resources: dict, policy: Policy, agent: str, required) -> Probe:
    """A read the default profile allows (D-09), for an agent that is not in the catalogue yet."""
    candidates = [
        (-_level(rid, resources), tool, rid, args)
        for tool, rid, args, _ in _reads(tools, resources, required)
        if agent not in policy.agents and _decision(policy, agent, tool, rid, resources) == "ALLOW"
    ]
    if not candidates:
        raise LookupError("the default profile allows no read that can be probed")
    _, tool, rid, args = min(candidates)
    return Probe(agent, tool, rid, args)


def reclassification_probe(tools: dict, resources: dict, agents: list[str], policy: Policy, required) -> Probe:
    """A read an agent may make today, on a whole resource (a list, an index) that becomes Restricted and so above
    the agent's ceiling. The most sensitive one that is not Restricted yet."""
    candidates = []
    for tool, rid, args, per_item in _reads(tools, resources, required):
        if per_item or _level(rid, resources) >= LEVELS[RESTRICTED]:
            continue
        for agent in agents:
            if _decision(policy, agent, tool, rid, resources) != "ALLOW":
                continue
            if _decision(policy, agent, tool, rid, reclassified(resources, rid, RESTRICTED)) == "BLOCK":
                candidates.append((-_level(rid, resources), agent, tool, rid, args))
    if not candidates:
        raise LookupError("no allowed read would be blocked by reclassifying its resource as Restricted")
    _, agent, tool, rid, args = min(candidates)
    return Probe(agent, tool, rid, args)


# ---- measuring -------------------------------------------------------------------------------------------------


def measure(
    change: Callable[[], None],
    ask: Callable[[], str],
    want: str,
    clock: Callable[[], float] = time.perf_counter,
    timeout_s: float = 10.0,
) -> Timing:
    """Make the change, then ask the broker until it answers `want`."""
    started = clock()
    change()
    calls = 0
    while True:
        calls += 1
        if ask() == want:
            return Timing((clock() - started) * 1000, calls)
        if clock() - started > timeout_s:
            raise TimeoutError(f"the decision did not become {want} within {timeout_s:g} s")


def write_atomically(path: Path, text: str) -> None:
    """Replace a file in one step: the broker sees the old file or the new one, never half of it."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


# ---- the live demo ---------------------------------------------------------------------------------------------


class LiveProbe:
    """Calls the running broker as one agent and returns the decision it reports, or "ERROR" when there is no
    answer (so a broker that crashed never looks like a change that applied). One MCP session is kept open, so a
    timing measures the change and not session setup."""

    def __init__(self, broker_url: str, agent: str, token: str):
        self._url = broker_url
        self._headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": PROBE_RUN}
        self._client = None

    def __call__(self, probe: Probe) -> str:
        from sentinel_sandbox.mcp_sync import SyncMCPClient

        try:
            if self._client is None:
                self._client = SyncMCPClient(self._url, self._headers, timeout=10)
            result = self._client.call_tool(probe.tool, probe.args)
        except Exception:  # noqa: BLE001  (no answer at all: reported, never mistaken for a decision)
            self.close()
            return "ERROR"
        return (result.meta or {}).get("sentinel/decision") or "ERROR"

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001  (closing a broken session)
                pass
            self._client = None


@dataclass(frozen=True)
class Change:
    title: str
    probe: Probe
    token: str  # the probe agent's credential (never printed)
    before: str
    after: str
    path: Path  # the file the broker reads
    new_text: str


@dataclass(frozen=True)
class Result:
    change: Change
    applied: Timing
    reverted: Timing
    round_trip_ms: float  # one probe call with nothing changing: the resolution of the timings
    suite_calls: int  # the suite's own calls the broker decided while the change was in force
    audit_reason: str  # the broker's audit record of the first probe call with the new decision


def run(out_dir: Path, broker_url: str) -> str:
    from sentinel_sandbox.catalog import catalog_dir, load

    from zt_broker.policy_engine import default_policy_path, parse_policy

    policy_path, catalogue = default_policy_path(), catalog_dir()
    tools, resources, agents = load("tools"), load("resources"), load("agents")
    policy_text = policy_path.read_text(encoding="utf-8")
    policy = parse_policy(policy_text, set(tools), set(agents))
    required = _required_arguments(broker_url, agents)
    keep_for = "hr" if "hr" in agents else list(agents)[-1]  # the ticket's example; an agent id from the catalogue
    newcomer, new_token = "demo-onboarded", secrets.token_urlsafe(24)  # the token is never printed

    _wait_for_suite()  # every change below lands while the suite's own calls go through the broker
    started_at = time.time()
    results = []

    probe = override_probe(tools, resources, list(agents), policy, keep_for, required)
    override = with_override(policy_text, f"demo-only-{keep_for}", probe.resource, [keep_for])
    results.append(
        _demonstrate(
            Change(
                f"override: only `{keep_for}` may read `{probe.resource}`",
                probe,
                agents[probe.agent]["dev_token"],
                "ALLOW",
                "BLOCK",
                policy_path,
                override,
            )
        )
    )

    probe = onboarding_probe(tools, resources, policy, newcomer, required)
    onboarded = yaml.safe_dump(with_agent(agents, newcomer, new_token), sort_keys=False)
    results.append(
        _demonstrate(
            Change(
                f"onboard agent `{newcomer}` (no policy entry: default profile)",
                probe,
                new_token,
                "BLOCK",
                "ALLOW",
                catalogue / "agents.yaml",
                onboarded,
            )
        )
    )

    probe = reclassification_probe(tools, resources, list(agents), policy, required)
    changed = yaml.safe_dump(reclassified(resources, probe.resource, RESTRICTED), sort_keys=False)
    results.append(
        _demonstrate(
            Change(
                f"reclassify `{probe.resource}` as {RESTRICTED}",
                probe,
                agents[probe.agent]["dev_token"],
                "ALLOW",
                "BLOCK",
                catalogue / "resources.yaml",
                changed,
            )
        )
    )

    reloads = [r for r in _audit_records() if r.get("tool") == "_policy_reload" and _since(r, started_at)]
    report = _report(results, reloads)
    (out_dir / "policy-demo.md").write_text(report, encoding="utf-8")
    return report


def _required_arguments(broker_url: str, agents: dict) -> dict[str, list[str]]:
    """Each tool's required arguments, from the broker's MCP tool list."""
    from sentinel_sandbox.mcp_sync import SyncMCPClient

    agent = next(iter(agents))
    headers = {"Authorization": f"Bearer {agents[agent]['dev_token']}", "X-Sentinel-Agent": agent}
    with SyncMCPClient(broker_url, headers, timeout=10) as client:
        return {t.name: list((t.input_schema or {}).get("required", [])) for t in client.list_tools().tools}


def _demonstrate(change: Change) -> Result:
    """Apply, hold, revert and time one change. The file is restored whatever happens."""
    client = LiveProbe(_broker_url(), change.probe.agent, change.token)
    original = change.path.read_text(encoding="utf-8")

    def ask() -> str:
        return client(change.probe)

    try:
        seen = ask()
        if seen != change.before:
            raise RuntimeError(f"{change.title}: expected {change.before} before the change, the broker said {seen}")
        round_trip = statistics.median(_timed(ask) for _ in range(5))
        applied_at = time.time()
        applied = measure(lambda: write_atomically(change.path, change.new_text), ask, want=change.after)
        time.sleep(HOLD_S)  # keep it in force, so the suite's own calls are decided under it too
        held = [r for r in _audit_records() if _since(r, applied_at)]
        reverted = measure(lambda: write_atomically(change.path, original), ask, want=change.before)
    finally:
        if change.path.read_text(encoding="utf-8") != original:
            write_atomically(change.path, original)
        client.close()
    suite_calls = sum(1 for r in held if r.get("run_id") not in ("", PROBE_RUN))
    changed = [r for r in held if r.get("run_id") == PROBE_RUN and r.get("decision") == change.after]
    return Result(change, applied, reverted, round_trip, suite_calls, changed[0]["reason"] if changed else "-")


def _timed(ask: Callable[[], str]) -> float:
    started = time.perf_counter()
    ask()
    return (time.perf_counter() - started) * 1000


def _broker_url() -> str:
    return os.environ.get("DEMO_BROKER_URL") or "http://127.0.0.1:8200/mcp"


def _audit_records() -> list[dict]:
    """The broker's audit log so far (records hold no tokens: the broker redacts them on write)."""
    log = Path(os.environ.get("AUDIT_DIR") or "audit") / "audit.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _since(record: dict, started_at: float) -> bool:
    return datetime.fromisoformat(record["ts"]).timestamp() >= started_at


def _wait_for_suite(timeout_s: float = 120.0) -> None:
    """Until the broker has logged a call from the suite (the runner needs a few seconds to load its tasks)."""
    deadline = time.monotonic() + timeout_s
    while not any(r.get("run_id") not in ("", PROBE_RUN) for r in _audit_records()):
        if time.monotonic() > deadline:
            raise TimeoutError("the suite made no call through the broker")
        time.sleep(0.2)


def _report(results: list[Result], reloads: list[dict]) -> str:
    out = [
        "# Runtime policy adaptation (generated by scripts/policy_change_demo.sh)",
        "",
        "Each change is made to a file the running broker reads, while the full replay suite runs; no restart.",
        "Time to apply = from the start of the file write to the first probe answer with the new decision. The",
        "broker checks its files on every call, so this is an upper bound with one probe round trip of resolution.",
        f"Each change is held for {HOLD_S:g} s, so the suite's own calls are decided under it, then reverted.",
        "",
        "| Change | Probe | Before -> after | Time to apply | Probe round trip | Suite calls under it | "
        "Broker's reason (audit) | Revert |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        c, p = r.change, r.change.probe
        out.append(
            f"| {c.title} | `{p.agent}`: `{p.tool}` on `{p.resource}` | {c.before} -> {c.after} | "
            f"{r.applied.ms:.1f} ms | {r.round_trip_ms:.1f} ms | {r.suite_calls} | {r.audit_reason} | "
            f"{r.reverted.ms:.1f} ms |"
        )
    out += [
        "",
        "Policy reload audit records (the override and its revert). Parse + swap is the broker's own time to apply",
        "the policy file. Catalogue files are re-read by the kit on change and leave no reload record; their",
        "evidence is the broker's reason above.",
        "",
        "| seq | ts | status | policy sha256 old -> new | parse + swap |",
        "|---|---|---|---|---|",
    ]
    for r in reloads:
        sha = f"{str(r.get('old_sha256'))[:8]} -> {str(r.get('new_sha256'))[:8]}"
        out.append(f"| {r['seq']} | {r['ts']} | {r.get('status', '-')} | {sha} | {r.get('apply_ms', '-')} ms |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if len(sys.argv) > 2:
        os.environ["DEMO_BROKER_URL"] = sys.argv[2]
    print(run(Path(sys.argv[1]), _broker_url()))
