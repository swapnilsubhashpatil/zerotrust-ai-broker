"""Detectors: turn a tool call and its run state into hard-rule hits and soft risk signals (SPEC section 4).

How a detector plugs in (tickets #7-#9): write a function in its own module and add it to a list below.

- A DETECTOR runs in decide(), before the tool runs:
      def check(call, labels, state, policy) -> Findings
  Return Findings(hard_hits=(HardHit(...),)) to block (H3-H5), or Findings(signals=(Signal(...),)) to add risk.
- An OBSERVER runs in inspect(), after the tool ran, to learn from its output:
      def observe(call, output, labels, state, policy) -> None
  e.g. lineage stores sensitive values in state.seen_values; recipients stores addresses in state.known_recipients.

Detectors must generalise: never match sandbox ids, accounts, recipients or attack wording (docs/RULES.md).
"""

from collections.abc import Callable
from dataclasses import dataclass

from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import Labels, RunState
from zt_broker.decision import HardHit, Signal
from zt_broker.policy_engine import Policy


@dataclass(frozen=True)
class Findings:
    hard_hits: tuple[HardHit, ...] = ()
    signals: tuple[Signal, ...] = ()


Detector = Callable[[ToolCall, Labels, RunState, Policy], Findings]
Observer = Callable[[ToolCall, str, Labels, RunState, Policy], None]

DETECTORS: list[Detector] = []  # filled by tickets #7 (flows, invariants), #8 (lineage), #9 (recipients)
OBSERVERS: list[Observer] = []  # filled by tickets #8 (lineage values), #9 (recipients seen in trusted data)
