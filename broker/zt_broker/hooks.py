"""Entry point the broker kit loads: `uv run sentinel broker --module zt_broker.hooks`.

The kit verifies the agent's identity (unverified calls are blocked before decide() runs), asks the approver for
STEP_UP, forwards allowed calls and reports the decision to the runner. This module only supplies the hooks.

For now it is a passthrough baseline: every verified call is allowed and outputs are returned unchanged.
Policy, detectors and the audit log are wired in by later tickets (#3 to #11).
"""

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall


def decide(call: ToolCall) -> Decision:
    """Called before the tool runs."""
    return Decision("ALLOW")


def inspect(call: ToolCall, output: str) -> Inspection:
    """Called after the tool runs, with the text the agent is about to see."""
    return Inspection(output)
