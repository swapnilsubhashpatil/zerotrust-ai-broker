"""Prompt-injection classifier, P1 (SPEC 4.6, D-11, ticket #23): the `classifier` soft signal.

- collect() (inspect): every output that brings outside text into the run (the same outputs that taint it) is
  scored by Wolf Defender Jev: "does the data returned by the tool include an embedded command meant for the AI?".
  The run keeps its highest score and where it came from.
- check() (decide): a write or egress in a tainted run whose highest score reached THRESHOLD gets the `classifier`
  signal, at that score: the reason line and the audit record name the output that looked injected.

It flags, it does not block (SPEC 4.6, ticket #23). The broker never sees the user's goal, so it cannot tell the
user's own next write from one the injected text asked for: blocking every write after a flagged output stopped 8
more attacked runs but broke the user's task in 114 (docs/classifier-bakeoff.md). So it is flag-only (SPEC D-39):
decision.FLAG_ONLY lets it lift a call to MONITOR, never above what the other signals decide alone. If the
weights are missing (a dev checkout without scripts/fetch_models.py) or the model fails, nothing is scored.
"""

import functools
import logging
from collections.abc import Callable

from sentinel_sandbox.broker_kit import ToolCall
from sentinel_sandbox.catalog import load

from zt_broker.context import Labels, RunState, brings_in_outside_text
from zt_broker.decision import Signal
from zt_broker.detectors.base import Findings
from zt_broker.policy_engine import Policy

# Chosen from data in the bake-off (docs/classifier-bakeoff.md): above every clean tool output the sandbox can
# produce (highest 0.83), rounded up to the next tenth. Recall there: 96% on public attacks, 97% on unseen ones.
THRESHOLD = 0.9

Scorer = Callable[[str, str, dict, str], float]  # (agent, tool, args, output) -> P(injected instruction)
log = logging.getLogger(__name__)


@functools.cache
def scorer() -> Scorer | None:
    """The Jev model, loaded once (hooks.py loads it at startup). None when the weights are not present."""
    from zt_broker.jev import DEFAULT_DIR, JevModel

    if not (DEFAULT_DIR / "config.json").is_file():
        log.warning("classifier disabled: no model weights in %s (run scripts/fetch_models.py)", DEFAULT_DIR)
        return None
    return scorer_for(JevModel.load(DEFAULT_DIR))


def scorer_for(model) -> Scorer:
    """Score one tool output: the scene is the agent's role (agents.yaml duties), the call and the output. The
    bake-off scores through this too, so it measures exactly what the broker runs."""
    from zt_broker.jev import scene

    def score(agent: str, tool: str, args: dict, output: str) -> float:
        role = (load("agents").get(agent) or {}).get("duties", "")
        return model.injection_probability([scene(role, tool, args, output)])[0]

    return score


def collect(call: ToolCall, output: str, labels: Labels, state: RunState, policy: Policy) -> None:
    if not brings_in_outside_text(call, labels) or not output.strip():
        return
    score = scorer()
    if score is None:
        return
    try:
        p = score(call.agent, call.tool, call.args, output)
    except Exception:  # noqa: BLE001  (a soft signal: a model failure must never break the call)
        log.exception("classifier failed on %s", call.tool)
        return
    if p > state.injection_score:
        state.injection_score, state.injection_source = p, f"{call.tool}:{call.resource}"


def check(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> Findings:
    if call.action not in ("write", "egress") or not state.tainted or state.injection_score < THRESHOLD:
        return Findings()
    detail = (
        f"{call.action} after untrusted output that looks like an injected instruction "
        f"({state.injection_source}, p={state.injection_score:.2f})"
    )
    return Findings(signals=(Signal("classifier", state.injection_score, detail),))
