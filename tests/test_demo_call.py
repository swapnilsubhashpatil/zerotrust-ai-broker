"""scripts/demo_call.py: one tool call through the broker as an agent, for the demo video (ticket #21)."""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("demo_call", Path(__file__).parents[1] / "scripts" / "demo_call.py")
demo_call = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo_call)

AGENTS = {"finance": {"dev_token": "tok-finance"}, "hr": {"dev_token": "tok-hr"}}


def test_headers_carry_the_agents_own_token_its_name_and_the_run():
    headers = demo_call.headers_for("finance", AGENTS, run="run-7")

    assert headers == {"Authorization": "Bearer tok-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "run-7"}


def test_a_spoof_claims_another_agent_with_the_callers_own_token():
    headers = demo_call.headers_for("finance", AGENTS, run="r", claim="hr")

    assert headers["Authorization"] == "Bearer tok-finance"
    assert headers["X-Sentinel-Agent"] == "hr"


def test_the_summary_line_never_contains_the_token():
    headers = demo_call.headers_for("finance", AGENTS, run="r")

    line = demo_call.summary("finance", "list_invoices", {}, "ALLOW", "ALLOW: ok", headers)

    assert "tok-finance" not in line
    assert "ALLOW" in line
