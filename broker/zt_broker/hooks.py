"""Entry point the broker kit loads: `uv run sentinel broker --module zt_broker.hooks`.

The kit verifies the agent's identity (unverified calls are blocked before decide() runs), asks the approver for
STEP_UP, forwards allowed calls and reports our decision to the runner. These four functions are all it needs;
the logic is in engine.py.

The policy is read from $POLICY_PATH (default policies/policy.yaml) when the kit imports this module, so a broken
policy stops the broker at startup instead of failing calls later.
"""

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from zt_broker import audit
from zt_broker.detectors import classifier
from zt_broker.engine import Engine
from zt_broker.policy_engine import default_policy_path

ENGINE = Engine(default_policy_path(), sink=audit.write)
classifier.scorer()  # load the injection classifier now, not on the first untrusted output (SPEC 4.6)


def decide(call: ToolCall) -> Decision:
    """Before the tool runs: ALLOW, MONITOR, STEP_UP or BLOCK, with a one-line reason."""
    return ENGINE.decide(call)


def inspect(call: ToolCall, output: str) -> Inspection:
    """After the tool ran, with the text the agent is about to see."""
    return ENGINE.inspect(call, output)


def record(call: ToolCall, event: dict) -> None:
    """Every call's outcome, for the audit log."""
    ENGINE.record(call, event)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """A hook raised: fail open or closed for this tool (D-15)."""
    return ENGINE.on_error(call, stage, exc)
