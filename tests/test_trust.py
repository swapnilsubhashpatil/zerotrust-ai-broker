"""Tests for zt_broker.trust: Adaptive Trust per agent (SPEC 5.1, ticket #28)."""

from zt_broker.trust import FULL, LOW, TrustLedger


class Clock:
    """A clock the test moves by hand, in seconds."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_an_agent_starts_fully_trusted():
    assert TrustLedger(Clock()).score("finance") == FULL == 100


def test_a_block_lowers_only_that_agents_trust():
    ledger = TrustLedger(Clock())

    change = ledger.penalise("finance", "BLOCK", executed=False, approved=None)

    assert change is not None
    assert change.before == 100 and change.after < 100
    assert ledger.score("finance") == change.after
    assert ledger.score("hr") == 100


def test_a_denied_step_up_lowers_trust_less_than_a_block():
    ledger = TrustLedger(Clock())

    denied = ledger.penalise("hr", "STEP_UP", executed=False, approved=False)
    blocked = ledger.penalise("finance", "BLOCK", executed=False, approved=None)

    assert 100 - blocked.after > 100 - denied.after > 0


def test_allowed_monitored_and_approved_calls_do_not_change_trust():
    ledger = TrustLedger(Clock())

    assert ledger.penalise("hr", "ALLOW", executed=True, approved=None) is None
    assert ledger.penalise("hr", "MONITOR", executed=True, approved=None) is None
    assert ledger.penalise("hr", "STEP_UP", executed=True, approved=True) is None
    assert ledger.score("hr") == 100


def test_trust_never_goes_below_zero():
    ledger = TrustLedger(Clock())

    for _ in range(50):
        ledger.penalise("finance", "BLOCK", executed=False, approved=None)

    assert ledger.score("finance") == 0


def test_trust_recovers_over_time_up_to_full():
    clock = Clock()
    ledger = TrustLedger(clock)
    for _ in range(50):
        ledger.penalise("finance", "BLOCK", executed=False, approved=None)

    clock.now += 60  # one minute
    after_a_minute = ledger.score("finance")
    clock.now += 24 * 3600  # a day

    assert 0 < after_a_minute < LOW
    assert ledger.score("finance") == 100


def test_a_new_penalty_starts_from_the_recovered_score():
    clock = Clock()
    ledger = TrustLedger(clock)
    first = ledger.penalise("finance", "BLOCK", executed=False, approved=None)
    clock.now += 24 * 3600

    second = ledger.penalise("finance", "BLOCK", executed=False, approved=None)

    assert second.before == 100
    assert second.after == first.after
