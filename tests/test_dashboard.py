"""Smoke test for dashboard/app.py (ticket #27): the Dash page builds, and each callback returns what its outputs
expect for a real audit log. What the components show is tested in test_dashboard_views.py; the numbers in test_soc.py.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest
from plotly.utils import PlotlyJSONEncoder

from zt_broker.audit.chain import AuditChain

DASHBOARD = Path(__file__).parent.parent / "dashboard"
KEY = "dashboard-test-key"


@pytest.fixture
def app(tmp_path, monkeypatch):
    chain = AuditChain(tmp_path, KEY.encode())
    chain.append(
        {
            "ts": "2026-01-01T09:00:01+00:00",
            "tool": "get_note",
            "agent": "writer",
            "decision": "ALLOW",
            "reason": "ALLOW: ok",
            "trust_score": 100,
            "risk_score": 0,
        }
    )
    chain.append(
        {
            "ts": "2026-01-01T09:00:02+00:00",
            "tool": "drop_table",
            "agent": "writer",
            "decision": "BLOCK",
            "reason": "BLOCK: no",
            "summary": "no",
            "policy_ids": ["agents.writer.deny"],
            "risk_score": 0,
        }
    )
    monkeypatch.setenv("ZT_DASHBOARD_LOG", str(chain.log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", KEY)
    monkeypatch.syspath_prepend(str(DASHBOARD))
    spec = importlib.util.spec_from_file_location("dashboard_app", DASHBOARD / "app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop("views", None)


def test_the_header_summary_and_chart_come_from_the_log(app):
    label, colour, _icon, tip, updated, summary, chart, agents, _timeline, blocked, agent_names = app.refresh(0)

    assert (label, colour) == ("Chain verified", "brand")
    assert "2 records" in tip and "2 records" in updated
    assert "2 calls" in json.dumps(summary, cls=PlotlyJSONEncoder)
    assert chart == [{"minute": "09:00", "Allowed": 1, "Flagged": 0, "Sent to a human": 0, "Blocked": 1}]
    assert blocked == "1" and agent_names == ["writer"]


def test_the_tables_follow_the_filters(app):
    activity, blocked = app.tables(0, "", "ALL", None)
    assert [r["tool"] for r in activity] == ["drop_table", "get_note"]
    assert [r["rule"] for r in blocked] == ["agents.writer.deny"]

    only_allowed, _ = app.tables(0, "", "ALLOW", None)
    assert [r["tool"] for r in only_allowed] == ["get_note"]
    searched, _ = app.tables(0, "DROP", "ALL", None)
    assert [r["tool"] for r in searched] == ["drop_table"]


def test_without_a_log_the_page_says_where_it_looked(app, tmp_path, monkeypatch):
    monkeypatch.setattr(app, "LOG", tmp_path / "nowhere" / "audit.jsonl")

    label, _colour, _icon, tip, updated, *_ = app.refresh(0)

    assert label == "Chain not checked" and "No audit log at" in tip and updated == "Waiting for the audit log"
