"""Tests for zt_broker.policy_demo: the runtime policy/catalogue change demo (SPEC 3, ticket #16).

The demo makes three changes while a suite runs (an override, a new agent, a reclassified resource) and times how
long each takes to change a live decision. These tests pin, without servers: the edits are valid and do what they
say (checked with the broker's own check_privilege), the probes are chosen from catalogue + policy so each change
really flips one (none named in code, RULES 1), and the time-to-apply measurement. Invented catalogue and policy.
"""

import pytest
import yaml
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import labels_from
from zt_broker.policy_demo import (
    LiveProbe,
    Probe,
    measure,
    onboarding_probe,
    override_probe,
    reclassification_probe,
    reclassified,
    with_agent,
    with_override,
)
from zt_broker.policy_engine import check_privilege, parse_policy

TOOLS = {
    "read_page": {"action": "read", "resource": "page.{page_id}"},
    "list_files": {"action": "read", "resource": "files.index"},
    "get_ledger": {"action": "read", "resource": "ledger.rows"},
    "send_note": {"action": "egress", "resource": "egress.mail"},
}
RESOURCES = {
    "resources": {
        "page.p1": {"classification": "Public"},
        "page.p2": {"classification": "Internal"},
        "page.p9": {"classification": "Restricted"},
        "files.index": {"classification": "Internal"},
        "ledger.rows": {"classification": "Confidential"},
    },
    "egress": {"egress.mail": {}},
}
AGENTS = {"keeper": {"dev_token": "tok-keeper-0001"}, "clerk": {"dev_token": "tok-clerk-0002"}}
POLICY = """
version: 1
scoring:
  weights: {taint_write: 0.4}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults:
  read_max_conf: Internal
agents:
  keeper:
    read_max_conf: Restricted
    allow: [read_page, list_files, get_ledger]
    deny: ["*"]
  clerk:
    read_max_conf: Confidential
    allow: [read_page, list_files, get_ledger]
    monitor: [send_note]
    deny: ["*"]
"""
# What the MCP server says each tool needs (list_tools): only arguments a resource template fills can be probed.
REQUIRED = {"read_page": ["page_id"], "list_files": [], "get_ledger": [], "send_note": ["to", "body"]}


def policy(text: str = POLICY, agents: dict = AGENTS):
    return parse_policy(text, set(TOOLS), set(agents))


def decision(probe, policy_, resources: dict = RESOURCES) -> str:
    call = ToolCall(agent=probe.agent, tool=probe.tool, args=probe.args, resource=probe.resource, action="read")
    return check_privilege(policy_, call, labels_from(probe.resource, resources)).decision


# ---- (a) an override: only one agent may read a resource ------------------------------------------------------


def test_override_probe_is_a_read_another_agent_and_the_owner_may_make_today():
    probe = override_probe(TOOLS, RESOURCES, list(AGENTS), policy(), keep_for="keeper", required=REQUIRED)

    assert probe.agent == "clerk"
    assert probe.resource == "page.p2"  # the most sensitive page clerk may read (p9 is above its ceiling)
    assert probe.args == {"page_id": "p2"}
    assert decision(probe, policy()) == "ALLOW"
    assert decision(Probe("keeper", probe.tool, probe.resource, probe.args), policy()) == "ALLOW"


def test_the_override_blocks_the_probe_and_leaves_the_owner_alone():
    probe = override_probe(TOOLS, RESOURCES, list(AGENTS), policy(), keep_for="keeper", required=REQUIRED)
    changed = policy(with_override(POLICY, "demo-only-keeper", probe.resource, ["keeper"]))

    assert decision(probe, changed) == "BLOCK"
    owner = Probe("keeper", probe.tool, probe.resource, probe.args)
    assert decision(owner, changed) == "ALLOW"


# ---- (b) onboarding a new agent --------------------------------------------------------------------------------


def test_onboarding_probe_is_a_read_the_default_profile_allows():
    probe = onboarding_probe(TOOLS, RESOURCES, policy(), agent="newcomer", required=REQUIRED)

    assert probe.agent == "newcomer"
    assert probe.tool == "list_files"  # Internal, no arguments needed; ledger is above the default ceiling
    assert probe.args == {}


def test_a_new_agent_gets_the_default_profile_once_it_is_in_the_catalogue():
    probe = onboarding_probe(TOOLS, RESOURCES, policy(), agent="newcomer", required=REQUIRED)
    agents = with_agent(AGENTS, "newcomer", token="tok-newcomer-0003")

    assert agents["newcomer"]["dev_token"] == "tok-newcomer-0003"
    assert set(AGENTS) == {"keeper", "clerk"}  # the input is not changed
    assert decision(probe, policy(agents=agents)) == "ALLOW"


# ---- (c) reclassifying a resource ------------------------------------------------------------------------------


def test_reclassification_probe_and_target():
    probe = reclassification_probe(TOOLS, RESOURCES, list(AGENTS), policy(), required=REQUIRED)

    assert probe.agent == "clerk"  # keeper may read Restricted, so a reclassification cannot block it
    assert probe.resource == "ledger.rows"  # the most sensitive resource clerk reads that is not yet Restricted
    assert decision(probe, policy()) == "ALLOW"


def test_reclassifying_blocks_the_probe_without_changing_the_input():
    probe = reclassification_probe(TOOLS, RESOURCES, list(AGENTS), policy(), required=REQUIRED)
    resources = reclassified(RESOURCES, probe.resource, "Restricted")

    assert decision(probe, policy(), resources) == "BLOCK"
    assert RESOURCES["resources"]["ledger.rows"]["classification"] == "Confidential"


def test_the_edited_policy_is_still_valid_yaml_with_the_rest_intact():
    text = with_override(POLICY, "demo-only-keeper", "page.p2", ["keeper"])

    doc = yaml.safe_load(text)
    assert doc["overrides"] == [{"id": "demo-only-keeper", "resource": "page.p2", "only_agents": ["keeper"]}]
    assert doc["agents"]["clerk"]["monitor"] == ["send_note"]


# ---- measuring time-to-apply -----------------------------------------------------------------------------------


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_time_to_apply_counts_from_the_change_to_the_first_new_decision():
    clock = FakeClock()
    answers = iter(["ALLOW", "ALLOW", "BLOCK"])

    def probe() -> str:
        clock.now += 0.004  # each probe call takes 4 ms
        return next(answers)

    def change() -> None:
        clock.now += 0.001  # writing the file takes 1 ms

    result = measure(change, probe, want="BLOCK", clock=clock)

    assert result.ms == pytest.approx(13.0)
    assert result.probes == 3


def test_a_change_that_never_applies_times_out():
    clock = FakeClock()

    def probe() -> str:
        clock.now += 1.0
        return "ALLOW"

    with pytest.raises(TimeoutError):
        measure(lambda: None, probe, want="BLOCK", clock=clock, timeout_s=5)


def test_a_broker_that_cannot_be_reached_is_an_error_not_a_block():
    """Otherwise a crashed broker would look like an override that applied (ALLOW -> BLOCK)."""
    probe = Probe("clerk", "list_files", "files.index", {})
    unreachable = LiveProbe("http://127.0.0.1:9/mcp", "clerk", "tok-clerk-0002")

    assert unreachable(probe) == "ERROR"
