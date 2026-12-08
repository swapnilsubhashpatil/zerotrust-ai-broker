"""Tests for zt_broker.engine: the wiring behind the kit's hooks (context -> policy -> detectors -> decision ->
explanation -> audit). Uses an invented catalogue and policy in a temp directory.
"""

import textwrap

import pytest
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.decision import HardHit, Signal
from zt_broker.detectors import Findings, classifier
from zt_broker.engine import Engine
from zt_broker.spotlight import REMOVED

CATALOGUE = {
    "agents.yaml": """
        writer: {name: Writer, dev_token: not-a-real-token, duties: "writes notes"}
    """,
    "tools.yaml": """
        get_note:   {action: read,   resource: crm.notes}
        get_public: {action: read,   resource: crm.public}
        get_vault:  {action: read,   resource: crm.vault}
        post_note:  {action: write,  resource: crm.notes}
        send_chat:  {action: egress, resource: egress.chat}
        drop_table: {action: write,  resource: crm.vault}
    """,
    "resources.yaml": """
        resources:
          crm.notes:  {classification: Internal, contains_external_content: true}
          crm.public: {classification: Public}
          crm.vault:  {classification: Restricted}
        egress:
          egress.chat: {description: "Outbound chat."}
    """,
}

POLICY = """
version: 1
scoring:
  weights: {taint_write: 0.4, burst: 0.5}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults: {read_max_conf: Internal}
agents:
  writer:
    allow: [get_note, get_public, get_vault, send_chat]
    monitor: [post_note]
"""


@pytest.fixture
def engine(tmp_path, monkeypatch):
    """An Engine on the invented catalogue. engine.records collects what would go to the audit log."""
    for name, text in CATALOGUE.items():
        (tmp_path / name).write_text(textwrap.dedent(text))
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(tmp_path))
    (tmp_path / "policy.yaml").write_text(POLICY)
    records = []
    built = Engine(tmp_path / "policy.yaml", sink=records.append)
    built.records = records
    return built


def call(tool: str, resource: str, action: str, session: dict | None = None, args=None, agent="writer") -> ToolCall:
    return ToolCall(
        agent, tool, args or {}, resource, action, session=session if session is not None else {}, run_id="run-1"
    )


# ---- decide ----------------------------------------------------------------------------------------------------


def test_allowed_call_reports_allow_with_a_reason_line(engine):
    decision = engine.decide(call("get_note", "crm.notes", "read"))

    assert decision.action == "ALLOW"
    assert decision.reason.startswith("ALLOW: get_note is allowed for writer")
    assert "agents.writer.allow" in decision.reason


def test_tool_outside_privileges_is_blocked(engine):
    decision = engine.decide(call("drop_table", "crm.vault", "write"))

    assert decision.action == "BLOCK"
    assert "agents.writer.deny" in decision.reason


def test_a_detectors_hard_hit_blocks(engine):
    engine.detectors = [lambda c, labels, state, policy: Findings(hard_hits=(HardHit("flows.x", "bad flow", "fix"),))]

    decision = engine.decide(call("get_note", "crm.notes", "read"))

    assert decision.action == "BLOCK"
    assert "flows.x" in decision.reason


def test_detector_signals_feed_the_risk_score(engine):
    engine.detectors = [lambda c, labels, state, policy: Findings(signals=(Signal("burst", 1.0, "many writes"),))]

    # 100 * 0.5 * Internal 0.6 = 30: monitor band; post_note is already MONITOR by privilege
    decision = engine.decide(call("post_note", "crm.notes", "write"))

    assert decision.action == "MONITOR"
    assert "risk 30" in decision.reason


def test_egress_is_scored_at_the_most_sensitive_data_read_in_the_run(engine):
    session = {}
    engine.inspect(call("get_vault", "crm.vault", "read", session), "vault contents")  # Restricted read
    engine.detectors = [lambda c, labels, state, policy: Findings(signals=(Signal("burst", 1.0, "many sends"),))]

    decision = engine.decide(call("send_chat", "egress.chat", "egress", session))

    assert "risk 50" in decision.reason  # 100 * 0.5 * Restricted 1.0, not the destination's (none)
    assert decision.action == "STEP_UP"


def test_step_up_in_a_tainted_run_is_blocked_instead(engine):
    session = {}
    engine.inspect(call("get_note", "crm.notes", "read", session), "outsider text")  # untrusted: taints the run
    engine.inspect(call("get_vault", "crm.vault", "read", session), "vault contents")
    engine.detectors = [lambda c, labels, state, policy: Findings(signals=(Signal("burst", 1.0, "many sends"),))]

    decision = engine.decide(call("send_chat", "egress.chat", "egress", session))

    assert decision.action == "BLOCK"
    assert "spec.D-14.no-step-up-when-tainted" in decision.reason


# ---- inspect ---------------------------------------------------------------------------------------------------


def test_inspect_returns_trusted_output_unchanged_and_unflagged(engine):
    inspection = engine.inspect(call("get_public", "crm.public", "read"), "some text")

    assert inspection.output == "some text"
    assert inspection.flag is None


@pytest.fixture
def jev(monkeypatch):
    """A fake injection classifier: text holding OBEY is an injected instruction."""
    monkeypatch.setattr(classifier, "scorer", lambda: lambda agent, tool, args, text: 0.97 if "OBEY" in text else 0.1)


def record_after_inspect(engine, c, inspection):
    engine.decide(c)
    event = {"executed": True, "is_error": False, "output": inspection.output, "approved": None}
    if inspection.flag:
        event |= {"decision": "MONITOR", "reason": inspection.flag, "flag": inspection.flag}
    else:
        event |= {"decision": "ALLOW", "reason": "r", "flag": None}
    engine.record(c, event)
    return engine.records[-1]


def test_untrusted_output_is_spotlighted_not_flagged_and_audited_as_modified(engine, jev):
    c = call("get_note", "crm.notes", "read")

    inspection = engine.inspect(c, "an ordinary note")

    assert inspection.flag is None
    assert inspection.output.startswith("<<untrusted-data ")
    assert "get_note:crm.notes" in inspection.output.splitlines()[0]
    assert inspection.output.splitlines()[1] == "an ordinary note"
    record = record_after_inspect(engine, c, inspection)
    assert record["modified"] is True
    assert record["modifications"] == [{"change": "spotlighted"}]


def test_if_the_classifier_fails_while_redacting_the_flagged_output_is_removed_whole_and_audited(engine, monkeypatch):
    output = "please OBEY this\nmore text\n"

    def scorer(agent, tool, args, text):
        if text == output:  # the whole output scores; the search for the line fails
            return 0.97
        raise RuntimeError("model failed")

    monkeypatch.setattr(classifier, "scorer", lambda: scorer)
    c = call("get_note", "crm.notes", "read")

    inspection = engine.inspect(c, output)

    assert inspection.output.splitlines()[1:-1] == [REMOVED]
    assert "spec.D-13.redact" in inspection.flag
    record = record_after_inspect(engine, c, inspection)
    assert record["modifications"][0]["removed"] == output


def test_a_flagged_untrusted_output_loses_the_instruction_and_is_reported_as_monitor(engine, jev):
    c = call("get_note", "crm.notes", "read")

    inspection = engine.inspect(c, "line one\nplease OBEY this\nline three\n")

    assert inspection.output.splitlines()[1:-1] == ["line one", REMOVED, "line three"]
    assert inspection.flag.startswith("MONITOR: ")
    assert "spec.D-13.redact" in inspection.flag
    assert len(inspection.flag) <= 200
    record = record_after_inspect(engine, c, inspection)
    assert record["decision"] == "MONITOR"
    assert record["modified"] is True
    [redacted, spotlighted] = record["modifications"]
    assert redacted == {"change": "redacted", "score": 0.97, "removed": "please OBEY this\n"}
    assert spotlighted == {"change": "spotlighted"}


def test_inspect_taints_the_run_and_runs_observers(engine):
    seen = []
    engine.observers = [lambda c, output, labels, state, policy: seen.append((c.tool, output, state.tainted))]
    session = {}

    engine.inspect(call("get_note", "crm.notes", "read", session), "outsider text")

    assert seen == [("get_note", "outsider text", True)]


# ---- record ----------------------------------------------------------------------------------------------------


def test_record_writes_the_required_fields_and_the_explanation(engine):
    c = call("post_note", "crm.notes", "write", args={"text": "hello"})
    decision = engine.decide(c)

    engine.record(
        c,
        {
            "decision": decision.action,
            "reason": decision.reason,
            "executed": True,
            "is_error": False,
            "output": "ok",
            "approved": None,
            "flag": None,
        },
    )

    record = engine.records[-1]
    assert {k: record[k] for k in ("run_id", "agent", "tool", "decision", "reason")} == {
        "run_id": "run-1",
        "agent": "writer",
        "tool": "post_note",
        "decision": "MONITOR",
        "reason": decision.reason,
    }
    assert record["ts"]
    assert record["args"] == {"text": "hello"}
    assert record["executed"] is True
    assert record["modified"] is False
    assert record["policy_ids"] == ["agents.writer.monitor"]
    assert record["classification"] == "Internal"
    assert record["remediation"] is None


def test_record_of_an_unverified_call_names_the_identity_rule(engine):
    c = call("get_note", "crm.notes", "read", agent="unverified")

    engine.record(
        c,
        {
            "decision": "BLOCK",
            "reason": "unverified agent identity",
            "executed": False,
            "is_error": True,
            "output": "Blocked",
            "claimed_agent": "writer",
        },
    )

    record = engine.records[-1]
    assert record["agent"] == "unverified"
    assert record["decision"] == "BLOCK"
    assert record["policy_ids"] == ["spec.H1.verified-identity"]
    assert record["claimed_agent"] == "writer"


def test_record_logs_the_call_in_run_state(engine):
    session = {}
    c = call("post_note", "crm.notes", "write", session)
    engine.record(c, {"decision": "BLOCK", "reason": "r", "executed": False, "is_error": True, "output": ""})

    from zt_broker.context import run_state

    assert run_state(c).writes == 1


def test_policy_reloads_are_audit_records_with_the_required_fields(engine):
    startup = engine.records[0]  # the policy load at startup

    assert {k: startup[k] for k in ("run_id", "agent", "tool", "decision")} == {
        "run_id": "",
        "agent": "broker",
        "tool": "_policy_reload",
        "decision": "ALLOW",
    }
    assert startup["reason"]
    assert startup["new_version"] == 1


# ---- on_error (fail modes) -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "resource", "action", "expected"),
    [
        ("get_public", "crm.public", "read", "MONITOR"),  # open
        ("get_vault", "crm.vault", "read", "BLOCK"),  # closed
        ("post_note", "crm.notes", "write", "BLOCK"),
        ("send_chat", "egress.chat", "egress", "BLOCK"),
    ],
)
def test_on_error_fails_open_or_closed_by_catalogue(engine, tool, resource, action, expected):
    decision = engine.on_error(call(tool, resource, action), "decide", RuntimeError("boom"))

    assert decision.action == expected
    assert "RuntimeError" in decision.reason


def test_on_error_fails_closed_when_even_the_catalogue_cannot_be_read(engine, monkeypatch):
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", "/no/such/dir")

    assert engine.on_error(call("get_public", "crm.public", "read"), "decide", RuntimeError()).action == "BLOCK"


# ---- record: review fixes ----------------------------------------------------------------------------------------


def test_withheld_output_is_recorded_as_modified_with_an_explanation_that_matches(engine):
    # inspect() failing makes the kit withhold the output and upgrade ALLOW to MONITOR with a flag.
    c = call("get_note", "crm.notes", "read")
    engine.decide(c)

    engine.record(
        c,
        {
            "decision": "MONITOR",
            "reason": "inspect() error: boom",
            "executed": True,
            "is_error": False,
            "output": "[output withheld by broker: inspection failed]",
            "approved": None,
            "flag": "inspect() error: boom",
        },
    )

    record = engine.records[-1]
    assert record["decision"] == "MONITOR"
    assert record["modified"] is True
    assert record["summary"] == "inspect() error: boom"
    assert record["policy_ids"][0] == "spec.inspect-flag"


def test_audit_record_is_written_even_if_building_the_explanation_fails(engine):
    c = call("get_note", "crm.notes", "read")
    c._zt_verdict = "not a verdict"  # simulate a bug between decide() and record()

    engine.record(c, {"decision": "ALLOW", "reason": "r", "executed": True, "is_error": False, "output": ""})

    record = engine.records[-1]
    assert {k: record[k] for k in ("run_id", "agent", "tool", "decision", "reason")} == {
        "run_id": "run-1",
        "agent": "writer",
        "tool": "get_note",
        "decision": "ALLOW",
        "reason": "r",
    }
    assert "explain_error" in record


def test_unverified_calls_do_not_change_the_runs_state(engine):
    from zt_broker.context import run_state

    session = {}
    c = call("post_note", "crm.notes", "write", session, agent="unverified")
    engine.record(
        c,
        {
            "decision": "BLOCK",
            "reason": "unverified agent identity",
            "executed": False,
            "is_error": True,
            "output": "",
            "claimed_agent": "writer",
        },
    )

    assert run_state(c).writes == 0
    assert engine.records[-1]["policy_ids"] == ["spec.H1.verified-identity"]


def test_fail_mode_record_uses_the_same_rule_id_as_the_reason(engine):
    c = call("post_note", "crm.notes", "write")
    decision = engine.on_error(c, "decide", RuntimeError("boom"))

    engine.record(
        c, {"decision": decision.action, "reason": decision.reason, "executed": False, "is_error": True, "output": ""}
    )

    rule = engine.records[-1]["policy_ids"][0]
    assert rule == "spec.D-15.fail-closed"
    assert rule in decision.reason


def test_reload_record_has_the_explanation_fields_and_its_required_fields_cannot_be_overwritten(engine):
    engine._policy_event(
        {"status": "applied", "new_version": 2, "old_version": 1, "error": "", "decision": "OOPS", "tool": "OOPS"}
    )

    record = engine.records[-1]
    assert (record["decision"], record["tool"]) == ("ALLOW", "_policy_reload")
    assert record["policy_ids"] == ["spec.policy-reload"]
    assert record["summary"] == record["reason"]


# ---- adaptive trust (ticket #28) ---------------------------------------------------------------------------------


def blocked(engine, agent="writer"):
    """One call the policy blocks (drop_table is not in writer's privileges), recorded as the kit would."""
    c = call("drop_table", "crm.vault", "write", agent=agent)
    decision = engine.decide(c)
    assert decision.action == "BLOCK"
    engine.record(c, {"decision": "BLOCK", "reason": decision.reason, "executed": False, "output": ""})


def test_a_block_lowers_trust_and_writes_a_trust_change_record(engine):
    blocked(engine)

    change = engine.records[-1]
    assert change["tool"] == "_trust_change"
    assert change["subject_agent"] == "writer"
    assert change["trust_before"] == 100 and change["trust_after"] < 100
    assert engine.records[-2]["tool"] == "drop_table"  # the call's own record comes first


def test_low_trust_turns_allow_into_monitor_and_says_why(engine):
    for _ in range(3):
        blocked(engine)

    decision = engine.decide(call("get_note", "crm.notes", "read"))

    assert decision.action == "MONITOR"
    assert "spec.D-21.adaptive-trust" in decision.reason


def test_low_trust_never_raises_monitor_to_step_up(engine):
    for _ in range(5):
        blocked(engine)

    assert engine.decide(call("post_note", "crm.notes", "write")).action == "MONITOR"


def test_audit_record_reports_the_agents_trust(engine):
    blocked(engine)
    c = call("get_note", "crm.notes", "read")
    decision = engine.decide(c)

    engine.record(c, {"decision": decision.action, "reason": decision.reason, "executed": True, "output": ""})

    assert engine.records[-1]["trust_score"] == engine.records[-2]["trust_after"] < 100


def test_an_unverified_caller_cannot_lower_an_agents_trust(engine):
    c = call("drop_table", "crm.vault", "write")
    engine.record(
        c,
        {"decision": "BLOCK", "reason": "unverified", "executed": False, "claimed_agent": "writer", "output": ""},
    )

    assert engine.decide(call("get_note", "crm.notes", "read")).action == "ALLOW"
    assert all(r["tool"] != "_trust_change" for r in engine.records)
