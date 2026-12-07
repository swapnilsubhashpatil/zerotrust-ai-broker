"""The shapes every detector shares. Kept apart from __init__.py so detector modules can import them freely."""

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
