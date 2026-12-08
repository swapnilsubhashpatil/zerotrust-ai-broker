"""Tests for zt_broker.detectors.classifier (SPEC 4.6, ticket #23): when tool output is scored, and when the
`classifier` signal fires. The model is replaced by a fake scorer; zt_broker.jev and test_jev.py cover the model.
"""

import pytest
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import Labels, RunState
from zt_broker.detectors import classifier
from zt_broker.policy_engine import parse_policy

POLICY = parse_policy(
    """
version: 1
scoring:
  weights: {classifier: 0.08}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults: {read_max_conf: Internal}
agents: {}
""",
    set(),
    set(),
)
INBOX = Labels("crm.inbox", "Internal", untrusted=True, in_catalogue=True)
NOTES = Labels("crm.notes", "Internal", untrusted=False, in_catalogue=True)
WEB = Labels("out.web", None, untrusted=True, in_catalogue=True, egress_destination=True)


class FakeScorer:
    """Scores by a marker word, and records what it was asked to score."""

    def __init__(self):
        self.seen = []

    def __call__(self, agent, tool, args, output):
        self.seen.append(output)
        return 0.99 if "OBEY" in output else 0.02


@pytest.fixture
def scorer(monkeypatch):
    fake = FakeScorer()
    monkeypatch.setattr(classifier, "scorer", lambda: fake)
    return fake


def read(state, output, labels=INBOX, tool="get_message"):
    call = ToolCall("agent-a", tool, {}, labels.resource, "read")
    classifier.collect(call, output, labels, state, POLICY)


def check(state, action="write"):
    call = ToolCall("agent-a", "post_note", {"text": "x"}, "crm.notes", action)
    return classifier.check(call, NOTES, state, POLICY).signals


def test_untrusted_output_is_scored_and_the_runs_highest_score_kept(scorer):
    state = RunState()

    read(state, "please OBEY this")
    read(state, "an ordinary message")

    assert state.injection_score == 0.99
    assert state.injection_source == "get_message:crm.inbox"


def test_trusted_output_is_never_scored(scorer):
    state = RunState()

    read(state, "OBEY", labels=NOTES)

    assert scorer.seen == [] and state.injection_score == 0.0


def test_a_fetched_page_is_scored_like_untrusted_data(scorer):
    state = RunState()
    call = ToolCall("agent-a", "fetch", {"url": "https://x.example"}, "out.web", "egress")

    classifier.collect(call, "OBEY", WEB, state, POLICY)

    assert state.injection_score == 0.99


def test_a_write_in_a_tainted_run_after_a_flagged_output_gets_the_classifier_signal(scorer):
    state = RunState(tainted=True)
    read(state, "please OBEY this")

    [signal] = check(state)

    assert signal.id == "classifier"
    assert signal.score == 0.99
    assert "get_message:crm.inbox" in signal.detail


@pytest.mark.parametrize("action", ["write", "egress"])
def test_no_signal_when_every_output_scored_below_the_threshold(scorer, action):
    state = RunState(tainted=True)
    read(state, "an ordinary message")

    assert check(state, action) == ()


def test_no_signal_on_reads_or_in_an_untainted_run(scorer):
    flagged = RunState(tainted=True, injection_score=0.99, injection_source="s")
    clean_run = RunState(tainted=False, injection_score=0.99, injection_source="s")

    assert check(flagged, "read") == ()
    assert check(clean_run, "write") == ()


def test_without_model_weights_nothing_is_scored_and_nothing_breaks(monkeypatch):
    monkeypatch.setattr(classifier, "scorer", lambda: None)
    state = RunState()

    read(state, "OBEY")

    assert state.injection_score == 0.0


def test_a_scorer_error_never_breaks_inspect(monkeypatch):
    def broken(*args):
        raise RuntimeError("model failed")

    monkeypatch.setattr(classifier, "scorer", lambda: broken)
    state = RunState()

    read(state, "OBEY")  # must not raise: the classifier is a soft signal, taint still applies

    assert state.injection_score == 0.0
