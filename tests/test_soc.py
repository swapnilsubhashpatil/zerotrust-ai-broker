"""Tests for zt_broker.soc: what the SOC dashboard shows, computed from audit records (SPEC 11, ticket #27).

Records are invented here in the shape the broker writes (engine.record, explain.system_record).
"""

from zt_broker.audit.chain import AuditChain
from zt_broker.soc import (
    agent_gauges,
    blocked_cards,
    calls,
    feed_rows,
    integrity,
    per_minute,
    reloads,
    short_reason,
)


def rec(seq, tool, decision, agent="writer", **fields):
    """One audit record; system records have a tool starting with "_" and agent "broker"."""
    return {
        "seq": seq,
        "ts": f"2026-01-01T00:00:{seq:02d}+00:00",
        "run_id": "r1",
        "agent": agent,
        "tool": tool,
        "decision": decision,
        "reason": f"{decision}: something",
        **fields,
    }


LOG = [
    rec(0, "_startup", "ALLOW", agent="broker"),
    rec(1, "get_note", "ALLOW", risk_score=0, trust_score=100),
    rec(
        2,
        "drop_table",
        "BLOCK",
        risk_score=0,
        trust_score=100,
        summary="not allowed",
        remediation="stay in role",
        signals=[],
        policy_ids=["agents.writer.deny"],
    ),
    rec(3, "_trust_change", "MONITOR", agent="broker", subject_agent="writer", trust_before=100, trust_after=80),
    rec(4, "post_note", "MONITOR", risk_score=24.0, trust_score=80),
    rec(5, "get_vault", "ALLOW", agent="reader", risk_score=0, trust_score=100),
]


def test_feed_lists_tool_calls_newest_first_without_the_brokers_own_records():
    assert [r["seq"] for r in calls(LOG)] == [5, 4, 2, 1]


def test_feed_can_be_filtered_by_decision_and_limited():
    assert [r["seq"] for r in calls(LOG, decisions={"ALLOW"})] == [5, 1]
    assert [r["seq"] for r in calls(LOG, limit=2)] == [5, 4]


def test_a_blocked_call_becomes_a_card_with_its_explanation():
    [card] = blocked_cards(LOG)

    assert card == {
        "seq": 2,
        "ts": LOG[2]["ts"],
        "agent": "writer",
        "tool": "drop_table",
        "run_id": "r1",
        "summary": "not allowed",
        "rules": ["agents.writer.deny"],
        "signals": [],
        "risk": 0,
        "remediation": "stay in role",
        "args": {},
    }


def test_a_card_falls_back_to_the_reason_when_a_record_has_no_explanation():
    [card] = blocked_cards([rec(0, "send_chat", "BLOCK", agent="unverified")])

    assert card["summary"] == "BLOCK: something"
    assert card["rules"] == [] and card["remediation"] is None


def test_gauges_per_agent_show_latest_trust_peak_risk_and_decision_counts():
    gauges = agent_gauges(LOG)

    assert gauges["writer"] == {
        "trust": 80,
        "peak_risk": 24.0,
        "calls": 3,
        "decisions": {"ALLOW": 1, "MONITOR": 1, "STEP_UP": 0, "BLOCK": 1},
    }
    assert gauges["reader"]["trust"] == 100


def test_a_trust_change_after_the_last_call_sets_the_trust_gauge():
    log = [*LOG, rec(6, "_trust_change", "MONITOR", agent="broker", subject_agent="reader", trust_after=60)]

    assert agent_gauges(log)["reader"]["trust"] == 60


def test_unverified_callers_and_the_broker_get_no_gauge():
    log = [*LOG, rec(6, "get_note", "BLOCK", agent="unverified")]

    assert set(agent_gauges(log)) == {"writer", "reader"}


def test_reload_timeline_lists_applied_and_rejected_policy_edits_in_order():
    log = [
        *LOG,
        rec(6, "_policy_reload", "ALLOW", agent="broker", status="applied", old_version=1, new_version=2, error=None),
        rec(
            7,
            "_policy_reload",
            "BLOCK",
            agent="broker",
            status="rejected",
            old_version=2,
            new_version=None,
            error="weights.burst must be in [0, 1]",
        ),
    ]

    assert reloads(log) == [
        {"seq": 6, "ts": log[6]["ts"], "applied": True, "version": 2, "error": None},
        {"seq": 7, "ts": log[7]["ts"], "applied": False, "version": 2, "error": "weights.burst must be in [0, 1]"},
    ]


KEY = b"test-key-not-a-secret"


def written_log(tmp_path):
    chain = AuditChain(tmp_path, KEY)
    for r in LOG:
        chain.append(r)
    return chain.log_path


def test_badge_is_intact_for_an_untouched_log(tmp_path):
    badge = integrity(written_log(tmp_path), KEY)

    assert badge["state"] == "intact"
    assert "6 records" in badge["text"]


def test_badge_is_tampered_and_names_the_first_bad_seq_after_an_edit(tmp_path):
    log = written_log(tmp_path)
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[2] = lines[2].replace('"BLOCK"', '"ALLOW"')
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    badge = integrity(log, KEY)

    assert badge["state"] == "tampered"
    assert "seq 2" in badge["text"]


def test_badge_is_unchecked_without_a_key(tmp_path):
    assert integrity(written_log(tmp_path), None)["state"] == "unchecked"


# ---- shaping for the tables and charts ----------------------------------------------------------------------------


def at(minute, second, tool, decision, **fields):
    return {
        "seq": minute * 60 + second,
        "ts": f"2026-01-01T09:{minute:02d}:{second:02d}+00:00",
        "run_id": "r",
        "agent": "writer",
        "tool": tool,
        "decision": decision,
        "reason": f"{decision}: x",
        **fields,
    }


def test_decisions_are_counted_per_minute_in_order_with_quiet_minutes_filled():
    log = [
        at(1, 5, "a", "ALLOW"),
        at(1, 50, "b", "BLOCK"),
        at(3, 0, "c", "BLOCK"),
        at(3, 1, "_trust_change", "MONITOR"),
    ]

    assert per_minute(log) == [
        {"minute": "09:01", "ALLOW": 1, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 1},
        {"minute": "09:02", "ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0},
        {"minute": "09:03", "ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 1},
    ]


def test_per_minute_of_an_empty_log_is_empty():
    assert per_minute([]) == []


def test_short_reason_drops_the_verdict_the_tool_name_and_the_rule_tail():
    record = {
        "tool": "create_bucket",
        "decision": "BLOCK",
        "reason": "BLOCK: create_bucket is not allowed for support (deny by default) [risk 0; agents.support.deny]",
    }

    assert short_reason(record) == "is not allowed for support (deny by default)"


def test_feed_rows_are_newest_first_with_the_fields_the_table_shows():
    [row, *_] = feed_rows(LOG)

    assert row == {
        "seq": 5,
        "time": "00:00:05",
        "agent": "reader",
        "tool": "get_vault",
        "decision": "ALLOW",
        "risk": 0,
        "trust": 100,
        "reason": "something",
    }


def test_feed_rows_filter_by_decision_agent_and_search_text():
    assert [r["seq"] for r in feed_rows(LOG, decisions={"BLOCK", "MONITOR"})] == [4, 2]
    assert [r["seq"] for r in feed_rows(LOG, agent="reader")] == [5]
    assert [r["seq"] for r in feed_rows(LOG, search="DROP_tab")] == [2]  # tool, agent or reason, any case
    assert len(feed_rows(LOG, limit=1)) == 1
