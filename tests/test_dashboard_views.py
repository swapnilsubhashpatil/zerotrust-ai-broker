"""Tests for dashboard/views.py: the SOC dashboard's components, built from soc.py data (ticket #27).

Components are checked through their JSON, which is exactly what Dash sends to the browser. Text from the audit log
must reach the page as text (React escapes it), never through an HTML-rendering prop.
"""

import importlib.util
import json
import sys
from pathlib import Path

from plotly.utils import PlotlyJSONEncoder

DASHBOARD = Path(__file__).parent.parent / "dashboard"
sys.path.insert(0, str(DASHBOARD))
spec = importlib.util.spec_from_file_location("views", DASHBOARD / "views.py")
views = importlib.util.module_from_spec(spec)
spec.loader.exec_module(views)

HOSTILE = '<img src=x onerror="alert(1)">'


def text_of(component) -> str:
    return json.dumps(component, cls=PlotlyJSONEncoder)


def call(seq, decision, **fields):
    return {
        "seq": seq,
        "ts": f"2026-01-01T09:00:{seq:02d}+00:00",
        "run_id": "r",
        "agent": "finance",
        "tool": "send_email",
        "decision": decision,
        "reason": f"{decision}: x",
        **fields,
    }


def test_summary_is_a_donut_of_the_split_with_plain_counts_and_shares():
    records = [call(1, "ALLOW"), call(2, "BLOCK"), call(3, "BLOCK"), call(4, "MONITOR")]

    text = text_of(views.summary(records))

    assert '"chartLabel": "4 calls"' in text
    assert '"name": "Blocked", "value": 2' in text
    assert "50%" in text  # 2 of 4 blocked
    assert "tabler:" not in text and "Sparkline" not in text  # no icons, no trend lines


def test_summary_of_an_empty_log_says_so():
    text = text_of(views.summary([]))

    assert "No tool calls yet" in text


def test_details_show_reason_fix_signals_rules_and_arguments_as_text():
    record = call(
        7,
        "BLOCK",
        summary=HOSTILE,
        remediation="Reply to the verified customer instead.",
        signals=[{"id": "classifier", "score": 0.9825, "detail": "looks injected"}],
        policy_ids=["flows.tainted-sensitive-egress"],
        args={"to": HOSTILE},
        risk_score=51.85,
    )

    text = text_of(views.details(record))

    assert "Reply to the verified customer instead." in text
    assert "0.98" in text and "looks injected" in text
    assert "flows.tainted-sensitive-egress" in text
    assert "onerror" in text  # shown as text...
    assert "dangerously" not in text  # ...never through an HTML-rendering prop


def test_agent_rows_handle_trust_that_was_never_recorded():
    gauges = {
        "hr": {
            "trust": None,
            "peak_risk": 12.0,
            "calls": 1,
            "decisions": {"ALLOW": 1, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0},
        },
        "finance": {
            "trust": 40,
            "peak_risk": 61.5,
            "calls": 3,
            "decisions": {"ALLOW": 1, "MONITOR": 1, "STEP_UP": 0, "BLOCK": 1},
        },
    }

    text = text_of(views.agent_rows(gauges))

    assert text.index("finance") < text.index("hr")  # sorted
    assert "not recorded" in text
    assert "Low" in text  # trust 40 is called out


def test_reload_timeline_names_applied_and_rejected_edits():
    entries = [
        {"seq": 1, "ts": "2026-01-01T09:00:01+00:00", "applied": True, "version": 2, "error": None},
        {"seq": 2, "ts": "2026-01-01T09:05:00+00:00", "applied": False, "version": 2, "error": "bad weight"},
    ]

    text = text_of(views.reload_timeline(entries))

    assert "Policy v2 applied" in text and "Edit rejected, v2 kept" in text and "bad weight" in text
