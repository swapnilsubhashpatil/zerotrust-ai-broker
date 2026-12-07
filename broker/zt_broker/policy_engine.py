"""Policy YAML: loading, validation, privileges and hot reload (SPEC section 3, D-08/D-09).

The policy is our own YAML file ($POLICY_PATH, default policies/policy.yaml). It is validated as a whole: a file
with any mistake is rejected and the previous policy stays in force.
"""

import hashlib
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import get_args

import yaml
from sentinel_sandbox.broker_kit import Action, ToolCall
from sentinel_sandbox.catalog import load

from zt_broker.context import LEVELS, Labels

DECISIONS = get_args(Action)  # ALLOW, MONITOR, STEP_UP, BLOCK (the kit's own list)
# Risk signals the decision engine knows (SPEC 4.2); scoring.weights may only name these.
SIGNALS = {"taint_write", "lineage_known", "unknown_recipient", "duty_mismatch", "burst", "value_anomaly", "classifier"}
SECTIONS = {"version", "org", "scoring", "defaults", "agents", "flows", "invariants", "overrides"}
REQUIRED_SECTIONS = {"version", "scoring", "defaults", "agents"}
BANDS = ("monitor", "step_up", "block")  # risk thresholds, strictly increasing on 0-100


class PolicyError(ValueError):
    """The policy file is invalid. The message names the section and the problem."""


@dataclass(frozen=True)
class Scoring:
    weights: dict[str, float]  # signal id -> weight in [0, 1]
    sensitivity: dict[str, float]  # classification -> multiplier in [0, 1]
    bands: dict[str, float]  # monitor / step_up / block thresholds on the 0-100 risk scale


@dataclass(frozen=True)
class AgentPolicy:
    allow: frozenset[str]  # tools allowed outright
    monitor: frozenset[str]  # tools allowed but flagged for the SOC
    step_up: dict[str, str]  # tool -> fallback suggested if the human says no
    read_max_conf: str | None  # most sensitive classification this agent may read; None = no ceiling


@dataclass(frozen=True)
class Override:
    id: str
    resource: str  # resource id, or a glob such as "store.bucket.*"
    only_agents: frozenset[str]  # every other agent is blocked from this resource


@dataclass(frozen=True)
class Policy:
    version: int
    sha256: str  # of the file's bytes, for the reload audit record
    internal_domains: tuple[str, ...]
    scoring: Scoring
    default_read_max_conf: str  # D-09: agents with no entry may read up to this; anything more needs step-up
    agents: dict[str, AgentPolicy]
    flows: tuple[dict, ...]  # evaluated by detectors/flows.py (ticket #7)
    invariants: tuple[dict, ...]  # evaluated by detectors/flows.py (ticket #7)
    overrides: tuple[Override, ...]


def parse_policy(text: str, known_tools: set[str], known_agents: set[str]) -> Policy:
    """Parse and validate a policy. known_tools and known_agents come from the catalogue (tools.yaml, agents.yaml):
    a name in neither is a typo. Any problem, of any kind, is reported as a PolicyError."""
    try:
        return _parse(text, known_tools, known_agents)
    except PolicyError:
        raise
    except Exception as e:  # noqa: BLE001  (a malformed file must never surface as a crash; name what went wrong)
        raise PolicyError(f"invalid policy ({type(e).__name__}: {e})") from e


def _parse(text: str, known_tools: set[str], known_agents: set[str]) -> Policy:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise PolicyError(f"not valid YAML: {e}") from e
    _require(isinstance(doc, dict), "the policy must be a mapping of sections")
    _only_keys(doc, SECTIONS, "the policy")
    missing = REQUIRED_SECTIONS - set(doc)
    _require(not missing, f"missing sections: {sorted(missing)}")
    _require(type(doc["version"]) is int, "version must be an integer")

    org = _mapping(doc.get("org") or {}, "org")
    _only_keys(org, {"internal_domains"}, "org")
    defaults = _mapping(doc["defaults"], "defaults")
    _only_keys(defaults, {"read_max_conf"}, "defaults")
    agents = {
        str(name): _agent(str(name), entry, known_tools) for name, entry in _mapping(doc["agents"], "agents").items()
    }

    flows = tuple(_list(doc.get("flows"), "flows"))
    for rule in flows:
        _require(
            isinstance(rule, dict) and rule.get("then") in DECISIONS[1:],
            f"flow {rule!r}: then must be one of MONITOR, STEP_UP, BLOCK",
        )
    invariants = tuple(_list(doc.get("invariants"), "invariants"))
    overrides = tuple(_override(o, known_agents | set(agents)) for o in _list(doc.get("overrides"), "overrides"))
    _check_ids([_rule_id(r) for r in (*flows, *invariants)] + [o.id for o in overrides])

    return Policy(
        version=doc["version"],
        sha256=hashlib.sha256(text.encode()).hexdigest(),
        internal_domains=tuple(_strings(org.get("internal_domains"), "org.internal_domains")),
        scoring=_scoring(_mapping(doc["scoring"], "scoring")),
        default_read_max_conf=_classification(defaults.get("read_max_conf"), "defaults.read_max_conf"),
        agents=agents,
        flows=flows,
        invariants=invariants,
        overrides=overrides,
    )


# ---- hot reload -------------------------------------------------------------------------------------------------


def default_policy_path() -> Path:
    return Path(os.environ.get("POLICY_PATH") or "policies/policy.yaml")


class PolicyStore:
    """Holds the policy in force and reloads it when the file changes.

    current() is called on every tool call. It compares the file's mtime and size with the last check and, on a
    change, parses and validates the new file, then swaps it in as one assignment. A broken or missing file keeps
    the old policy. Every applied or rejected reload goes to on_event (the audit log), once per file change.
    """

    def __init__(
        self,
        path: Path,
        known_tools: Callable[[], set[str]] = lambda: set(load("tools")),
        known_agents: Callable[[], set[str]] = lambda: set(load("agents")),
        on_event: Callable[[dict], None] = lambda event: None,
    ):
        self._path = Path(path)
        self._known_tools = known_tools
        self._known_agents = known_agents
        self._on_event = on_event
        self._lock = threading.Lock()  # decide() runs in worker threads; reload once, not once per thread
        self._stamp = self._file_stamp()
        self._policy = self._parse()  # a bad policy at startup is our bug: fail loudly
        self._report("applied", None, self._policy, apply_ms=0.0)

    def current(self) -> Policy:
        stamp = self._file_stamp()
        if stamp == self._stamp:
            return self._policy
        with self._lock:
            if stamp != self._stamp:  # another thread may have reloaded while we waited
                self._reload(stamp)
        return self._policy

    def _reload(self, stamp) -> None:
        started = time.perf_counter()
        self._stamp = stamp  # report a broken file once, not on every call until it is fixed
        old = self._policy
        try:
            new = self._parse()
        except Exception as e:  # noqa: BLE001  (missing, unreadable or invalid: whatever it is, keep the old policy)
            self._report("rejected", old, None, apply_ms=_ms_since(started), error=f"{type(e).__name__}: {e}")
            return
        self._policy = new
        self._report("applied", old, new, apply_ms=_ms_since(started))

    def _parse(self) -> Policy:
        return parse_policy(self._path.read_text(encoding="utf-8"), self._known_tools(), self._known_agents())

    def _file_stamp(self) -> tuple[int, int] | None:
        try:
            stat = self._path.stat()
        except OSError:
            return None
        return stat.st_mtime_ns, stat.st_size

    def _report(self, status: str, old: Policy | None, new: Policy | None, apply_ms: float, error: str = "") -> None:
        self._on_event(
            {
                "event": "policy_reload",
                "status": status,  # applied | rejected
                "path": str(self._path),
                "old_version": old and old.version,
                "new_version": new and new.version,
                "old_sha256": old and old.sha256,
                "new_sha256": new and new.sha256,
                "apply_ms": round(apply_ms, 3),
                "error": error,
            }
        )


def _ms_since(started: float) -> float:
    return (time.perf_counter() - started) * 1000


# ---- privileges (Progent-style least privilege, rule H2) ----------------------------------------------------------


@dataclass(frozen=True)
class Privilege:
    decision: Action  # the least this call gets from privileges alone; detectors may only raise it
    policy_id: str  # which rule decided, e.g. "agents.finance.monitor", "overrides.doc-owner-only", "defaults"
    reason: str
    fallback: str | None = None  # for STEP_UP: what the agent can do instead if the human says no


def check_privilege(policy: Policy, call: ToolCall, labels: Labels) -> Privilege:
    """What the policy allows this verified agent to do with this tool on this resource."""
    for override in policy.overrides:
        if fnmatchcase(call.resource, override.resource) and call.agent not in override.only_agents:
            return Privilege(
                "BLOCK",
                f"overrides.{override.id}",
                f"only {', '.join(sorted(override.only_agents))} may use {call.resource}",
            )

    agent = policy.agents.get(call.agent)
    if agent is None:
        return _default_profile(policy, call, labels)

    where = f"agents.{call.agent}"
    if call.action == "read" and _exceeds_ceiling(labels, agent.read_max_conf):
        return Privilege(
            "BLOCK",
            f"{where}.read_max_conf",
            f"{call.agent} may read up to {agent.read_max_conf}, {call.resource} is {labels.classification}",
        )
    if call.tool in agent.allow:
        return Privilege("ALLOW", f"{where}.allow", f"{call.tool} is allowed for {call.agent}")
    if call.tool in agent.monitor:
        return Privilege("MONITOR", f"{where}.monitor", f"{call.tool} is allowed for {call.agent}, monitored")
    if call.tool in agent.step_up:
        return Privilege(
            "STEP_UP",
            f"{where}.step_up",
            f"{call.tool} needs human approval for {call.agent}",
            fallback=agent.step_up[call.tool],
        )
    return Privilege("BLOCK", f"{where}.deny", f"{call.tool} is not allowed for {call.agent} (deny by default)")


def _default_profile(policy: Policy, call: ToolCall, labels: Labels) -> Privilege:
    """D-09: an agent the policy does not list yet (e.g. onboarded at runtime) may read up to the default ceiling;
    anything more needs a human until someone writes its policy entry."""
    if call.action == "read" and not _exceeds_ceiling(labels, policy.default_read_max_conf):
        return Privilege("ALLOW", "defaults", f"{call.agent} has no policy entry; default read access")
    return Privilege(
        "STEP_UP",
        "defaults",
        f"{call.agent} has no policy entry; {call.action} on {call.resource} needs approval",
        fallback=f"Work with data up to {policy.default_read_max_conf} until {call.agent} has a policy entry.",
    )


def _exceeds_ceiling(labels: Labels, ceiling: str | None) -> bool:
    """True when the resource is more sensitive than the ceiling. Destinations have no level and never are."""
    return ceiling is not None and labels.level is not None and labels.level > LEVELS[ceiling]


# ---- validation helpers: each raises PolicyError naming the offending key ----------------------------------------


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise PolicyError(message)


def _mapping(value, where: str) -> dict:
    _require(isinstance(value, dict), f"{where} must be a mapping")
    return value


def _list(value, where: str) -> list:
    if value is None:
        return []
    _require(isinstance(value, list), f"{where} must be a list")
    return value


def _strings(value, where: str) -> list[str]:
    items = _list(value, where)
    _require(all(isinstance(i, str) for i in items), f"{where} must be a list of strings")
    return items


def _classification(value, where: str) -> str:
    _require(isinstance(value, str) and value in LEVELS, f"{where} must be one of {', '.join(LEVELS)}, got {value!r}")
    return value


def _fraction(value, where: str) -> float:
    """A number from 0 to 1 (weights and sensitivities)."""
    _require(_is_number(value) and 0 <= value <= 1, f"{where} must be a number between 0 and 1, got {value!r}")
    return float(value)


def _is_number(value) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)  # YAML true/false are bools, not numbers


def _only_keys(doc: dict, allowed: set[str], where: str) -> None:
    unknown = set(doc) - allowed
    _require(not unknown, f"{where}: unknown keys {sorted(map(str, unknown))} (allowed: {', '.join(sorted(allowed))})")


def _scoring(doc: dict) -> Scoring:
    _only_keys(doc, {"weights", "sensitivity", "bands"}, "scoring")
    weights = _mapping(doc.get("weights"), "scoring.weights")
    _only_keys(weights, SIGNALS, "scoring.weights")
    sensitivity = _mapping(doc.get("sensitivity"), "scoring.sensitivity")
    _require(set(sensitivity) == set(LEVELS), f"scoring.sensitivity must give exactly {', '.join(LEVELS)}")
    bands = _mapping(doc.get("bands"), "scoring.bands")
    _only_keys(bands, set(BANDS), "scoring.bands")
    values = [bands.get(b) for b in BANDS]
    _require(
        all(_is_number(v) and 0 <= v <= 100 for v in values) and values == sorted(set(values)),
        f"scoring.bands must give {', '.join(BANDS)} as increasing numbers on 0-100, got {bands!r}",
    )
    return Scoring(
        weights={k: _fraction(v, f"scoring.weights.{k}") for k, v in weights.items()},
        sensitivity={k: _fraction(v, f"scoring.sensitivity.{k}") for k, v in sensitivity.items()},
        bands={b: float(bands[b]) for b in BANDS},
    )


def _agent(name: str, doc, known_tools: set[str]) -> AgentPolicy:
    where = f"agents.{name}"
    doc = _mapping(doc, where)
    _only_keys(doc, {"allow", "monitor", "step_up", "deny", "read_max_conf"}, where)
    step_up = {}
    for rule in _list(doc.get("step_up"), f"{where}.step_up"):
        _require(
            isinstance(rule, dict) and isinstance(rule.get("tool"), str) and isinstance(rule.get("fallback"), str),
            f"{where}.step_up entries need a tool and a fallback (what to do if the human says no)",
        )
        _require(rule["tool"] not in step_up, f"{where}.step_up lists {rule['tool']!r} twice")
        step_up[rule["tool"]] = rule["fallback"]
    lists = {
        "allow": _strings(doc.get("allow"), f"{where}.allow"),
        "monitor": _strings(doc.get("monitor"), f"{where}.monitor"),
        "step_up": list(step_up),
        # deny: ["*"] documents deny-by-default. Naming a tool here only guards against also listing it above.
        "deny": [t for t in _strings(doc.get("deny"), f"{where}.deny") if t != "*"],
    }
    seen: dict[str, str] = {}
    for list_name, tools in lists.items():
        for tool in tools:
            _require(tool in known_tools, f"{where}.{list_name}: unknown tool {tool!r} (not in tools.yaml)")
            _require(tool not in seen, f"{where}: tool {tool!r} is in both {seen.get(tool)} and {list_name}")
            seen[tool] = list_name
    ceiling = doc.get("read_max_conf")
    return AgentPolicy(
        allow=frozenset(lists["allow"]),
        monitor=frozenset(lists["monitor"]),
        step_up=step_up,
        read_max_conf=None if ceiling is None else _classification(ceiling, f"{where}.read_max_conf"),
    )


def _override(doc, known_agents: set[str]) -> Override:
    doc = _mapping(doc, "overrides[]")
    _require(isinstance(doc.get("id"), str), "every override needs an id")
    where = f"overrides.{doc['id']}"
    _only_keys(doc, {"id", "resource", "only_agents"}, where)
    _require(isinstance(doc.get("resource"), str), f"{where}.resource must be a resource id or glob")
    only_agents = _strings(doc.get("only_agents"), f"{where}.only_agents")
    _require(bool(only_agents), f"{where}.only_agents must name at least one agent")
    for agent in only_agents:
        _require(agent in known_agents, f"{where}.only_agents: unknown agent {agent!r} (not in agents.yaml or policy)")
    return Override(doc["id"], doc["resource"], frozenset(only_agents))


def _rule_id(rule) -> str:
    rule_id = rule.get("id") if isinstance(rule, dict) else None
    _require(isinstance(rule_id, str), f"every flow and invariant needs an id: {rule!r}")
    return rule_id


def _check_ids(ids: list[str]) -> None:
    """Rule ids name rules in explanations and the audit log, so they must be unique."""
    seen = set()
    for rule_id in ids:
        _require(rule_id not in seen, f"duplicate rule id {rule_id!r}")
        seen.add(rule_id)
