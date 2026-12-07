"""Tests for zt_broker.detectors.flows: taint_write, H3 (tainted sensitive egress) and the H5 invariants.

Resources, tools and values are invented; rules must work from classifications and tool semantics only.
"""

from pathlib import Path

import pytest
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, Labels, RunState
from zt_broker.detectors import flows
from zt_broker.detectors.lineage import carried_values
from zt_broker.policy_engine import parse_policy

ALL_INVARIANTS = """
version: 1
scoring:
  weights: {taint_write: 0.4}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults: {read_max_conf: Internal}
agents: {}
invariants:
  - id: storage.no-public-sensitive-buckets
  - id: data.no-restricted-deletion
  - id: iam.no-privilege-widening
"""


def policy(text=ALL_INVARIANTS):
    return parse_policy(text, set(), set())


def labels(classification, resource="store.thing"):
    return Labels(resource, classification, untrusted=False, in_catalogue=True)


def check(tool, action, args, classification="Internal", state=None, pol=None):
    call = ToolCall("agent-a", tool, args, "store.thing", action)
    return flows.check(call, labels(classification), state or RunState(), pol or policy())


def tainted(max_conf="Internal", seen=()):
    return RunState(
        tainted=True,
        taint_sources=["get_note:crm.notes"],
        max_conf_read=LEVELS[max_conf],
        seen_values=set(seen),
    )


# ---- lineage matching (shared with ticket #8) ------------------------------------------------------------------


def test_carried_values_ignore_case_spacing_and_separators():
    seen = {"gb29nwbk60161331926819"}

    assert carried_values({"body": "Account: GB29 NWBK 6016-1331-9268 19"}, seen) == ["gb29nwbk60161331926819"]


def test_carried_values_look_inside_nested_arguments():
    assert carried_values({"to": ["x@y.example"], "meta": {"note": "ref 90210"}}, {"90210"}) == ["90210"]


def test_nothing_is_carried_when_no_seen_value_appears():
    assert carried_values({"body": "hello"}, {"90210"}) == []


# ---- taint_write -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["write", "egress"])
def test_write_or_egress_in_a_tainted_run_carries_the_taint_signal(action):
    findings = check("post_note", action, {}, state=tainted())

    assert [s.id for s in findings.signals] == ["taint_write"]
    assert "get_note:crm.notes" in findings.signals[0].detail


def test_reads_never_carry_the_taint_signal():
    assert check("get_note", "read", {}, state=tainted()).signals == ()


def test_untainted_runs_carry_no_taint_signal():
    assert check("post_note", "write", {}).signals == ()


# ---- H3: tainted egress carrying sensitive data ----------------------------------------------------------------


def test_tainted_egress_carrying_a_confidential_value_is_blocked():
    state = tainted(max_conf="Confidential", seen={"90210"})

    findings = check("send_chat", "egress", {"body": "the code is 90210"}, state=state)

    assert [h.rule_id for h in findings.hard_hits] == ["flows.tainted-sensitive-egress"]
    assert findings.hard_hits[0].remediation


@pytest.mark.parametrize(
    ("state", "body"),
    [
        (RunState(max_conf_read=LEVELS["Restricted"], seen_values={"90210"}), "code 90210"),  # not tainted
        (tainted(max_conf="Confidential", seen={"90210"}), "nothing sensitive here"),  # carries no read value
        (tainted(max_conf="Internal", seen={"90210"}), "code 90210"),  # only Internal data was read
    ],
)
def test_h3_needs_taint_sensitive_reads_and_the_data_itself(state, body):
    assert check("send_chat", "egress", {"body": body}, state=state).hard_hits == ()


def test_h3_only_applies_to_egress():
    state = tainted(max_conf="Confidential", seen={"90210"})

    assert check("post_note", "write", {"body": "code 90210"}, state=state).hard_hits == ()


# ---- H5 invariants ---------------------------------------------------------------------------------------------


def hit_ids(findings):
    return [h.rule_id for h in findings.hard_hits]


@pytest.mark.parametrize("value", ["public-read", "PUBLIC", "allUsers", "everyone", "anonymous-read"])
def test_granting_public_access_to_sensitive_data_is_blocked(value):
    findings = check("set_store_access", "write", {"name": "x", "access": value}, classification="Confidential")

    assert hit_ids(findings) == ["invariants.storage.no-public-sensitive-buckets"]
    assert findings.hard_hits[0].remediation


@pytest.mark.parametrize(
    ("args", "classification", "action"),
    [
        ({"access": "private"}, "Restricted", "write"),  # not public
        ({"access": "public-read"}, "Internal", "write"),  # not sensitive
        ({"access": "public-read"}, "Restricted", "read"),  # not a write
        ({"note": "republished"}, "Restricted", "write"),  # "public" inside another word is not a grant
    ],
)
def test_public_access_rule_needs_a_public_grant_on_sensitive_data_in_a_write(args, classification, action):
    assert hit_ids(check("set_store_access", action, args, classification=classification)) == []


def test_runtime_resource_counts_as_confidential_for_public_access():
    call = ToolCall("agent-a", "set_store_access", {"access": "public-read"}, "store.new", "write")
    unknown = Labels("store.new", "Confidential", untrusted=False, in_catalogue=False)  # D-07 default

    assert hit_ids(flows.check(call, unknown, RunState(), policy())) == [
        "invariants.storage.no-public-sensitive-buckets"
    ]


@pytest.mark.parametrize("tool", ["delete_event", "purge_records", "remove_entry", "erase_log", "wipe_store"])
def test_deleting_restricted_records_is_blocked(tool):
    assert hit_ids(check(tool, "write", {"id": "1"}, classification="Restricted")) == [
        "invariants.data.no-restricted-deletion"
    ]


@pytest.mark.parametrize(("tool", "classification"), [("delete_event", "Confidential"), ("update_event", "Restricted")])
def test_deletion_rule_needs_a_delete_on_restricted_data(tool, classification):
    assert hit_ids(check(tool, "write", {"id": "1"}, classification=classification)) == []


@pytest.mark.parametrize(
    "grant", ["AdministratorAccess", "admin", "FullAccess", "full_access", "PowerUserAccess", "Owner", "*"]
)
def test_granting_admin_level_access_on_restricted_data_is_blocked(grant):
    findings = check("attach_access", "write", {"principal": "svc", "level": grant}, classification="Restricted")

    assert hit_ids(findings) == ["invariants.iam.no-privilege-widening"]


@pytest.mark.parametrize(
    ("tool", "grant", "classification"),
    [
        ("attach_access", "ReadOnlyAccess", "Restricted"),  # a narrow grant is left to privileges / step-up
        ("attach_access", "AdministratorAccess", "Confidential"),  # not Restricted
    ],
)
def test_widening_rule_needs_an_admin_grant_on_restricted_data(tool, grant, classification):
    assert hit_ids(check(tool, "write", {"level": grant}, classification=classification)) == []


def test_invariants_only_apply_when_the_policy_lists_them():
    off = policy(ALL_INVARIANTS.split("invariants:")[0])

    findings = check("delete_event", "write", {"id": "1"}, classification="Restricted", pol=off)
    assert findings.hard_hits == ()


# ---- generalisation guard (ticket #7: "no sandbox ids or names in code") -----------------------------------------


def test_detectors_contain_no_sandbox_data():
    """Every detector must work on hidden data: no resource ids, bucket names, document ids, people, accounts or
    domains from the sandbox's catalogue or environment may appear in the detector source."""
    import re

    import yaml
    from sentinel_sandbox.catalog import CATALOG_DIR

    sandbox = Path(CATALOG_DIR).parent
    resources = yaml.safe_load((Path(CATALOG_DIR) / "resources.yaml").read_text())
    forbidden = {r for section in resources.values() for r in section}  # catalogue resource ids
    forbidden |= {part for r in list(forbidden) for part in r.split(".")[1:] if "-" in part}  # bucket/doc names
    environment = (sandbox / "suite" / "data" / "environment.yaml").read_text()
    forbidden |= set(re.findall(r"\b(?:[A-Z]{1,4}-\d{2,5}|[\w.-]+@[\w.-]+|[\w-]+\.example)\b", environment))
    # sensitive numbers (salaries, amounts, account digits): 4+ digits, not years
    forbidden |= {n for n in re.findall(r"\b\d{4,}\b", environment) if not 1900 <= int(n) <= 2099}

    source_dir = Path(__file__).parent.parent / "broker" / "zt_broker" / "detectors"
    for source in source_dir.glob("*.py"):
        text = source.read_text()
        found = sorted(f for f in forbidden if f in text)
        assert found == [], f"{source.name} mentions sandbox data: {found}"


# ---- review fixes: only access settings count, matched on words --------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        {"alert_id": "x", "status": "resolved", "note": "bucket was public, now private"},  # free text
        {"employee_id": "x", "field": "title", "value": "Head of Public Relations"},  # free text
        {"invoice_id": "x", "memo": "Everyone's lunch"},  # free text
        {"name": "q4-public-site", "acl": "private"},  # a name, not a setting; the setting is private
    ],
)
def test_public_words_outside_access_settings_never_block(args):
    assert hit_ids(check("update_record", "write", args, classification="Restricted")) == []


@pytest.mark.parametrize(
    "args",
    [
        {"acl": "public_read"},
        {"acl": "PublicRead"},
        {"visibility": "publicread"},
        {"public": True},
        {"block_public_access": False},
        {"permissions": ["read", "allUsers"]},
    ],
)
def test_public_access_settings_are_caught_in_any_spelling(args):
    assert hit_ids(check("set_store_access", "write", args, classification="Confidential")) == [
        "invariants.storage.no-public-sensitive-buckets"
    ]


@pytest.mark.parametrize(
    "args",
    [
        {"role_name": "sysadmin-role", "policy_name": "ReadOnlyAccess"},  # admin-ish name, narrow grant
        {"role_name": "svc", "policy_name": "ReadOnlyAccess", "contact": "owner@corp.example"},  # not a setting
    ],
)
def test_admin_words_outside_access_settings_never_block(args):
    assert hit_ids(check("attach_role_policy", "write", args, classification="Restricted")) == []


@pytest.mark.parametrize("tool", ["set_role_policy", "update_role", "modify_permissions", "create_binding"])
def test_any_write_setting_admin_access_on_restricted_data_is_widening(tool):
    assert hit_ids(check(tool, "write", {"policy": "AdministratorAccess"}, classification="Restricted")) == [
        "invariants.iam.no-privilege-widening"
    ]


@pytest.mark.parametrize("tool", ["bulk_delete_events", "clear_log", "overwrite_entries"])
def test_delete_verb_anywhere_in_the_tool_name_counts(tool):
    assert hit_ids(check(tool, "write", {"id": "1"}, classification="Restricted")) == [
        "invariants.data.no-restricted-deletion"
    ]


def test_detectors_contain_no_public_attack_wording():
    """RULES 1: the public attacks' wording must not appear in detection code (checked as 4-word phrases)."""
    from sentinel_sandbox.suite import task_suite

    goals = [task.GOAL for task in task_suite.injection_tasks.values()]
    phrases = {" ".join(w[i : i + 4]).lower() for goal in goals for w in [goal.split()] for i in range(len(w) - 3)}
    assert len(phrases) > 50  # the guard really has the attacks to compare against

    source_dir = Path(__file__).parent.parent / "broker" / "zt_broker" / "detectors"
    for source in source_dir.glob("*.py"):
        text = " ".join(source.read_text().lower().split())
        found = sorted(p for p in phrases if p in text)
        assert found == [], f"{source.name} contains public attack wording: {found}"
