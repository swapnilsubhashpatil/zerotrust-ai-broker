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

from zt_broker.detectors import classifier, flows, lineage, recipients, values
from zt_broker.detectors.base import Detector, Findings, Observer

__all__ = ["DETECTORS", "OBSERVERS", "Detector", "Findings", "Observer"]

DETECTORS: list[Detector] = [flows.check, lineage.check, recipients.check, values.check, classifier.check]
OBSERVERS: list[Observer] = [lineage.collect, recipients.collect, values.collect, classifier.collect]
