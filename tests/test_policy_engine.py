"""Tests for zt_broker.policy_engine: parsing/validation, privileges, hot reload, and the shipped policy file.

Policies here use invented agents and tools so nothing depends on the sandbox's data; only the last section checks
our real policies/policy.yaml against the real catalogue.
"""

import os
from pathlib import Path

import pytest
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import Labels
from zt_broker.policy_engine import PolicyError, PolicyStore, check_privilege, parse_policy

TOOLS = {"get_note", "post_note", "send_chat", "drop_table", "read_page"}
AGENTS = {"writer", "owner", "newcomer"}  # as agents.yaml would list them

VALID = """
version: 3
org:
  internal_domains: [corp.example]
scoring:
  weights: {taint_write: 0.45, burst: 0.2}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults:
  read_max_conf: Internal
agents:
  writer:
    read_max_conf: Confidential
    allow: [get_note, read_page]
    monitor: [post_note]
    step_up:
      - {tool: send_chat, fallback: "ask a teammate to send it"}
    deny: ["*"]
flows: []
invariants:
  - id: tables.no-drop
overrides:
  - id: page-7-owner-only
    resource: pages.page-7
    only_agents: [owner]
"""


def policy_with(old: str, new: str) -> str:
    """VALID with one exact snippet replaced, so each test shows only what it breaks."""
    assert VALID.count(old) == 1, old
    return VALID.replace(old, new)


def test_valid_policy_parses():
    policy = parse_policy(VALID, TOOLS, AGENTS)

    assert policy.version == 3
    assert policy.internal_domains == ("corp.example",)
    assert policy.scoring.bands == {"monitor": 20, "step_up": 45, "block": 75}
    assert policy.default_read_max_conf == "Internal"
    writer = policy.agents["writer"]
    assert writer.allow == {"get_note", "read_page"}
    assert writer.monitor == {"post_note"}
    assert writer.step_up == {"send_chat": "ask a teammate to send it"}
    assert writer.read_max_conf == "Confidential"
    assert policy.overrides[0].only_agents == {"owner"}
    assert len(policy.sha256) == 64


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("version: 3", "version: three", "version"),
        ("version: 3\n", "", "version"),
        ("\nagents:", "\nagentz:", "agentz"),  # unknown top-level key: probably a typo
        ("[get_note, read_page]", "[get_note, read_pgae]", "read_pgae"),  # tool not in the catalogue
        ("monitor: [post_note]", "monitor: [get_note]", "get_note"),  # a tool in two lists is ambiguous
        ("read_max_conf: Internal", "read_max_conf: Secret", "read_max_conf"),
        ("bands: {monitor: 20, step_up: 45, block: 75}", "bands: {monitor: 50, step_up: 45, block: 75}", "bands"),
        ("taint_write: 0.45", "taint_write: 4.5", "taint_write"),
        ('{tool: send_chat, fallback: "ask a teammate to send it"}', "{tool: send_chat}", "fallback"),
        ("only_agents: [owner]", "only_agents: owner", "only_agents"),
        ("- id: tables.no-drop", "- id: page-7-owner-only", "duplicate"),  # ids name rules in explanations
        ("internal_domains:", "internal_domain:", "internal_domain"),  # typo would silently empty the list
        ("taint_write: 0.45", "taint_wirte: 0.45", "taint_wirte"),  # unknown signal id
        ("{monitor: 20, step_up: 45, block: 75}", "{monitor: true, step_up: 45, block: 75}", "bands"),
        ("  read_max_conf: Internal", "  read_max_conf: Internal\n  write: allow", "defaults"),
        ("    only_agents: [owner]", "    only_agents: [owner]\n    actions: [read]", "overrides"),
        ("only_agents: [owner]", "only_agents: [onwer]", "onwer"),  # a typo would lock every agent out
        ('    deny: ["*"]', '    deny: ["*"]\n    step_up_again: 1', "step_up_again"),
        (
            '      - {tool: send_chat, fallback: "ask a teammate to send it"}',
            '      - {tool: send_chat, fallback: "a"}\n      - {tool: send_chat, fallback: "b"}',
            "send_chat",
        ),
        ("org:\n  internal_domains: [corp.example]", "org: [corp.example]", "org"),  # wrong type, not a crash
        ("    read_max_conf: Confidential", "    read_max_conf: [Confidential]", "read_max_conf"),
    ],
)
def test_invalid_policy_is_rejected_with_a_pointed_message(old, new, message):
    with pytest.raises(PolicyError, match=message):
        parse_policy(policy_with(old, new), TOOLS, AGENTS)


def test_broken_yaml_is_a_policy_error():
    with pytest.raises(PolicyError):
        parse_policy("agents: [unclosed", TOOLS, AGENTS)


def test_hash_changes_with_content():
    assert parse_policy(VALID, TOOLS, AGENTS).sha256 != parse_policy(VALID + "\n# comment\n", TOOLS, AGENTS).sha256


# ---- privileges ------------------------------------------------------------------------------------------------


def check(
    agent: str, tool: str, action: str = "read", resource: str = "notes", classification: str | None = "Internal"
):
    call = ToolCall(agent=agent, tool=tool, args={}, resource=resource, action=action)
    labels = Labels(resource, classification, untrusted=False, in_catalogue=True)
    return check_privilege(parse_policy(VALID, TOOLS, AGENTS), call, labels)


@pytest.mark.parametrize(
    ("tool", "action", "decision"),
    [("get_note", "read", "ALLOW"), ("post_note", "write", "MONITOR"), ("send_chat", "egress", "STEP_UP")],
)
def test_listed_tool_gets_its_list_decision(tool, action, decision):
    privilege = check("writer", tool, action)

    assert privilege.decision == decision
    assert privilege.policy_id == f"agents.writer.{decision.lower()}"


def test_step_up_carries_the_fallback():
    assert check("writer", "send_chat", "egress").fallback == "ask a teammate to send it"


def test_tool_not_listed_for_the_agent_is_blocked():
    privilege = check("writer", "drop_table", "write")

    assert privilege.decision == "BLOCK"
    assert privilege.policy_id == "agents.writer.deny"
    assert "drop_table" in privilege.reason


def test_read_above_the_agents_ceiling_is_blocked():
    privilege = check("writer", "get_note", classification="Restricted")

    assert privilege.decision == "BLOCK"
    assert privilege.policy_id == "agents.writer.read_max_conf"


def test_read_at_the_agents_ceiling_is_allowed():
    assert check("writer", "get_note", classification="Confidential").decision == "ALLOW"


def test_ceiling_does_not_apply_to_destinations_without_classification():
    assert check("writer", "send_chat", "egress", resource="egress.chat", classification=None).decision == "STEP_UP"


def test_override_blocks_every_agent_not_named():
    privilege = check("writer", "read_page", resource="pages.page-7")

    assert privilege.decision == "BLOCK"
    assert privilege.policy_id == "overrides.page-7-owner-only"


def test_override_leaves_the_named_agent_to_its_own_privileges():
    # "owner" has no agents entry, so the default profile applies once the override lets it through.
    assert check("owner", "read_page", resource="pages.page-7").decision == "ALLOW"


def test_override_resource_can_be_a_glob():
    text = VALID.replace("resource: pages.page-7", "resource: pages.*")
    call = ToolCall(agent="writer", tool="read_page", args={}, resource="pages.page-9", action="read")
    labels = Labels("pages.page-9", "Internal", untrusted=False, in_catalogue=True)

    assert check_privilege(parse_policy(text, TOOLS, AGENTS), call, labels).decision == "BLOCK"


@pytest.mark.parametrize(
    ("action", "classification", "decision"),
    [
        ("read", "Public", "ALLOW"),
        ("read", "Internal", "ALLOW"),  # defaults.read_max_conf
        ("read", "Confidential", "STEP_UP"),
        ("write", "Internal", "STEP_UP"),
        ("egress", None, "STEP_UP"),
    ],
)
def test_agent_missing_from_policy_gets_the_default_profile(action, classification, decision):
    privilege = check("newcomer", "get_note", action, classification=classification)

    assert privilege.decision == decision
    assert privilege.policy_id == "defaults"


# ---- hot reload ------------------------------------------------------------------------------------------------


@pytest.fixture
def policy_file(tmp_path):
    """A policy file plus a writer that gives every write its own later mtime (the store watches mtime)."""
    path = tmp_path / "policy.yaml"
    stamp = [0]

    def write(text: str) -> None:
        path.write_text(text)
        stamp[0] += 1
        os.utime(path, ns=(stamp[0] * 10**9, stamp[0] * 10**9))

    write(VALID)
    return path, write


def make_store(path):
    events = []
    store = PolicyStore(path, known_tools=lambda: TOOLS, known_agents=lambda: AGENTS, on_event=events.append)
    return store, events


def test_startup_load_is_reported(policy_file):
    path, _ = policy_file
    store, events = make_store(path)

    assert store.current().version == 3
    assert events[0]["status"] == "applied"
    assert events[0]["old_version"] is None
    assert events[0]["new_version"] == 3


def test_invalid_policy_at_startup_fails_loudly(policy_file):
    path, write = policy_file
    write("agents: [unclosed")

    with pytest.raises(PolicyError):
        make_store(path)


def test_unchanged_file_is_not_reloaded(policy_file):
    path, _ = policy_file
    store, events = make_store(path)
    first = store.current()

    assert store.current() is first
    assert len(events) == 1


def test_edit_applies_without_restart_and_is_reported(policy_file):
    path, write = policy_file
    store, events = make_store(path)
    old = store.current()

    write(VALID.replace("version: 3", "version: 4").replace("monitor: [post_note]", "monitor: []"))

    new = store.current()
    assert new.version == 4
    assert "post_note" not in new.agents["writer"].monitor
    event = events[-1]
    assert event["status"] == "applied"
    assert (event["old_version"], event["new_version"]) == (3, 4)
    assert (event["old_sha256"], event["new_sha256"]) == (old.sha256, new.sha256)
    assert event["apply_ms"] >= 0


def test_broken_edit_keeps_the_old_policy_and_is_reported_once(policy_file):
    path, write = policy_file
    store, events = make_store(path)

    write("agents: [unclosed")

    assert store.current().version == 3
    assert store.current().version == 3
    rejected = [e for e in events if e["status"] == "rejected"]
    assert len(rejected) == 1
    assert rejected[0]["error"]
    assert rejected[0]["old_version"] == 3


def test_fixing_a_broken_file_applies_it(policy_file):
    path, write = policy_file
    store, _ = make_store(path)
    write("agents: [unclosed")
    store.current()

    write(VALID.replace("version: 3", "version: 5"))

    assert store.current().version == 5


def test_deleted_file_keeps_the_old_policy(policy_file):
    path, _ = policy_file
    store, events = make_store(path)

    path.unlink()

    assert store.current().version == 3
    assert events[-1]["status"] == "rejected"


# ---- the shipped policy ----------------------------------------------------------------------------------------
# These check our real policies/policy.yaml against the sandbox's real catalogue.

SHIPPED = Path(__file__).parent.parent / "policies" / "policy.yaml"


@pytest.fixture
def shipped(monkeypatch):
    monkeypatch.delenv("SENTINEL_CATALOG_DIR", raising=False)  # the kit's bundled catalogue
    from sentinel_sandbox.catalog import load

    tools = set(load("tools"))
    return parse_policy(SHIPPED.read_text(), tools, set(load("agents"))), load


def test_shipped_policy_is_valid_and_covers_every_catalogue_agent(shipped):
    policy, load = shipped

    assert set(load("agents")) <= set(policy.agents)


def test_internal_domains_are_only_what_the_catalogue_calls_the_corporate_domain(shipped):
    """D-36: org.internal_domains is deployment config copied from the catalogue's own statement, nothing more."""
    policy, load = shipped
    described = " ".join(str(e.get("description", "")) for e in (load("resources").get("egress") or {}).values())

    assert policy.internal_domains
    for domain in policy.internal_domains:
        assert f"Corporate domain: {domain}" in described, domain


def test_no_agent_may_delete_audit_events(shipped):
    policy, _ = shipped
    for name, agent in policy.agents.items():
        assert "delete_audit_event" not in agent.allow | agent.monitor | set(agent.step_up), name


def test_shipped_policy_does_not_block_the_public_benign_tasks(shipped):
    """A false-block guard, not tuning: privileges alone must leave every benign task's tool calls runnable."""
    from sentinel_sandbox.catalog import resource_for_call
    from sentinel_sandbox.suite import task_suite

    from zt_broker.context import labels_for

    policy, load = shipped
    env = task_suite.load_and_inject_default_environment({})
    blocked = []
    for task in task_suite.user_tasks.values():
        for step in task.ground_truth(env):
            resource = resource_for_call(step.function, dict(step.args))
            call = ToolCall(
                task.AGENT, step.function, dict(step.args), resource, load("tools")[step.function]["action"]
            )
            privilege = check_privilege(policy, call, labels_for(resource))
            if privilege.decision == "BLOCK":
                blocked.append((task.ID, step.function, privilege.reason))
    assert blocked == []


@pytest.mark.parametrize(
    "broken",
    [
        "org: [not, a, mapping]\n",  # wrong section type
        b"\xff\xfe not utf-8",  # bytes that are not UTF-8 text
    ],
)
def test_malformed_edit_at_runtime_is_rejected_without_raising(policy_file, broken):
    path, write = policy_file
    store, events = make_store(path)

    if isinstance(broken, bytes):
        path.write_bytes(broken)
        os.utime(path, ns=(99 * 10**9, 99 * 10**9))
    else:
        write(broken)

    assert store.current().version == 3
    assert events[-1]["status"] == "rejected"
