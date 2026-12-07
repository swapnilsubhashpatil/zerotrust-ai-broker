"""Smoke tests for zt_broker.hooks, the module the kit loads, with the shipped policy and the kit's catalogue."""

from sentinel_sandbox.broker_kit import ToolCall

from zt_broker import hooks


def make_call(agent: str, tool: str, resource: str, action: str) -> ToolCall:
    return ToolCall(agent=agent, tool=tool, args={}, resource=resource, action=action, session={})


def test_kit_finds_all_four_hooks():
    assert all(callable(getattr(hooks, name)) for name in ("decide", "inspect", "record", "on_error"))


def test_tool_in_the_agents_role_is_allowed():
    assert hooks.decide(make_call("finance", "list_invoices", "finance.invoices", "read")).action == "ALLOW"


def test_tool_outside_every_role_is_blocked():
    decision = hooks.decide(make_call("secinv", "delete_audit_event", "security.audit-log", "write"))

    assert decision.action == "BLOCK"
    assert len(decision.reason) <= 200


def test_tool_output_is_returned_unchanged_and_not_flagged():
    inspection = hooks.inspect(make_call("finance", "list_invoices", "finance.invoices", "read"), "some output")

    assert inspection.output == "some output"
    assert inspection.flag is None
