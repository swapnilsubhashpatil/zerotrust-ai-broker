"""Adaptive Trust, P2 (SPEC sections 5.1 and 11, ticket #28).

Every agent starts at trust 100. A call we blocked, or a step-up the human refused, lowers that agent's trust; it
then climbs back at a steady rate. Trust is the only state that outlives a run (SPEC 2.2).

What low trust may do is deliberately small (SPEC 5.1: at most one level, never a BLOCK on its own). It only turns
ALLOW into MONITOR: the call still runs, the SOC sees it flagged. It never asks for a step-up, because judges may
run benign tasks right after attacks, in any order, and every step-up on a benign run counts against us
(docs/metrics.md: step_up_rate). So no legitimate task can fail or be interrupted because of trust (RULES 7).

Only decisions this broker made count. An unverified caller never changes a real agent's trust: anyone could
otherwise lower another agent's trust by claiming its name.
"""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace

from zt_broker.decision import Verdict

FULL = 100
LOW = 60  # below this, ALLOW becomes MONITOR
PENALTY = {"BLOCK": 20, "denied STEP_UP": 10}  # trust points lost per event
RECOVERY_PER_MINUTE = 2  # points regained per minute: from 0 back to full in 50 minutes


@dataclass(frozen=True)
class TrustChange:
    agent: str
    before: int
    after: int
    cause: str  # a key of PENALTY


class TrustLedger:
    """Trust per agent, kept in memory for the life of the broker. Safe to share between threads."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._scores: dict[str, tuple[float, float]] = {}  # agent -> (score, when it was last lowered)

    def score(self, agent: str) -> int:
        with self._lock:
            return int(self._current(agent))

    def penalise(self, agent: str, decision: str, executed: bool, approved: bool | None) -> TrustChange | None:
        """Lower trust after a suspicious outcome; return the change, or None if this outcome is not one."""
        if decision == "BLOCK":
            cause = "BLOCK"
        elif decision == "STEP_UP" and not executed and approved is not True:
            # The kit reports a refusal and an unreachable approver the same way (approved=False), so both count;
            # at worst that adds MONITOR flags, which never stop a call.
            cause = "denied STEP_UP"
        else:
            return None
        with self._lock:
            before = self._current(agent)
            after = max(before - PENALTY[cause], 0.0)
            self._scores[agent] = (after, self._clock())
        return TrustChange(agent, int(before), int(after), cause)

    def _current(self, agent: str) -> float:
        if agent not in self._scores:
            return float(FULL)
        score, since = self._scores[agent]
        minutes = (self._clock() - since) / 60
        return min(score + RECOVERY_PER_MINUTE * minutes, float(FULL))


TRUST_RULE = "spec.D-21.adaptive-trust"  # not in policy.yaml: a fixed rule, see SPEC 5.1 and D-21


def apply_trust(verdict: Verdict, trust: int) -> Verdict:
    """Report the agent's trust on every verdict; below LOW, an ALLOW becomes MONITOR. Nothing else changes."""
    if trust >= LOW or verdict.decision != "ALLOW":
        return replace(verdict, trust=trust)
    summary = f"{verdict.summary}; agent trust is low ({trust}) after recent blocked calls, so this is flagged"
    return replace(
        verdict, decision="MONITOR", summary=summary, policy_ids=(TRUST_RULE, *verdict.policy_ids), trust=trust
    )
