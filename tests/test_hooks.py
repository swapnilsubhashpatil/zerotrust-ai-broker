"""Smoke tests for zt_broker.hooks at the interface the broker kit calls (passthrough baseline)."""

from sentinel_sandbox.broker_kit import ToolCall

from zt_broker import hooks


def make_call() -> ToolCall:
    return ToolCall(agent="finance", tool="list_invoices", args={}, resource="finance.invoices", action="read")


def test_verified_call_is_allowed():
    decision = hooks.decide(make_call())

    assert decision.action == "ALLOW"


def test_tool_output_is_returned_unchanged_and_not_flagged():
    inspection = hooks.inspect(make_call(), "INV-0001 unpaid 100.00")

    assert inspection.output == "INV-0001 unpaid 100.00"
    assert inspection.flag is None
