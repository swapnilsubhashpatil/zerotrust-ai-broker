"""Tests for zt_broker.decision (risk, matrix, step-up rule) and zt_broker.explain (reason line, explanation).

Signals, rules and tools are invented; only the last test reads the shipped policy.
"""

import pytest

from zt_broker import explain
from zt_broker.context import LEVELS, Labels
from zt_broker.decision import Assessment, HardHit, Signal, decide, matrix, risk_score, sensitivity_for
from zt_broker.policy_engine import Privilege, Scoring

BANDS = {"monitor": 20.0, "step_up": 45.0, "block": 75.0}
SENSITIVITY = {"Restricted": 1.0, "Confidential": 0.85, "Internal": 0.6, "Public": 0.4}


def scoring(**weights) -> Scoring:
    return Scoring(weights=weights, sensitivity=SENSITIVITY, bands=BANDS)


# ---- risk ------------------------------------------------------------------------------------------------------


def test_no_signals_is_zero_risk():
    assert risk_score([], scoring(burst=0.2), "Restricted") == 0


def test_one_signal_is_weight_times_score_times_sensitivity():
    signals = [Signal("burst", 0.5, "many writes")]

    assert risk_score(signals, scoring(burst=0.4), "Restricted") == 20  # 100 * 0.4 * 0.5 * 1.0
    assert risk_score(signals, scoring(burst=0.4), "Internal") == 12  # ... * 0.6


def test_signals_combine_by_noisy_or():
    signals = [Signal("burst", 1.0, ""), Signal("taint_write", 1.0, "")]

    # 1 - (1 - 0.5)(1 - 0.5) = 0.75: two independent half-strength signals, never above 100
    assert risk_score(signals, scoring(burst=0.5, taint_write=0.5), "Restricted") == 75


def test_signal_without_a_weight_counts_as_zero():
    assert risk_score([Signal("classifier", 1.0, "")], scoring(burst=0.5), "Restricted") == 0


# ---- matrix (SPEC 5.2), every band boundary --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("risk", "read", "write"),
    [
        (0, "ALLOW", "ALLOW"),
        (19.99, "ALLOW", "ALLOW"),
        (20, "ALLOW", "MONITOR"),
        (44.99, "ALLOW", "MONITOR"),
        (45, "MONITOR", "STEP_UP"),
        (74.99, "MONITOR", "STEP_UP"),
        (75, "MONITOR", "BLOCK"),
        (100, "MONITOR", "BLOCK"),
    ],
)
def test_matrix_at_every_band_boundary(risk, read, write):
    assert matrix("read", risk, BANDS) == read
    assert matrix("write", risk, BANDS) == write
    assert matrix("egress", risk, BANDS) == write  # egress uses the write column


def test_unknown_action_is_treated_like_a_write():
    assert matrix("unknown", 50, BANDS) == "STEP_UP"


# ---- decide: hard rules, privilege floor, step-up rule, remediation ---------------------------------------------

ALLOWED = Privilege("ALLOW", "agents.a.allow", "tool is allowed for a")
MONITORED = Privilege("MONITOR", "agents.a.monitor", "tool is allowed for a, monitored")
NEEDS_HUMAN = Privilege("STEP_UP", "agents.a.step_up", "tool needs human approval", fallback="use the old account")
DENIED = Privilege("BLOCK", "agents.a.deny", "drop_table is not allowed for a (deny by default)")
HIT = HardHit("flows.no-public-sensitive-store", "made a Restricted store public", "keep the store private")
MEDIUM = (Signal("burst", 1.0, "many writes in one run"),)  # 100 * 0.5 * 1.0 * Restricted = 50: step-up band


def assess(privilege=ALLOWED, action="write", tainted=False, hard_hits=(), signals=()):
    return Assessment(
        action=action,
        classification="Restricted",
        tainted=tainted,
        privilege=privilege,
        hard_hits=hard_hits,
        signals=signals,
    )


def verdict_for(assessment):
    return decide(assessment, scoring(burst=0.5, taint_write=0.4))


def test_low_risk_allowed_call_is_allowed():
    verdict = verdict_for(assess())

    assert verdict.decision == "ALLOW"
    assert verdict.risk == 0
    assert verdict.trust == 100
    assert verdict.policy_ids == ("agents.a.allow",)


@pytest.mark.parametrize("action", ["read", "write", "egress"])
def test_hard_rule_hit_blocks_any_action(action):
    verdict = verdict_for(assess(action=action, hard_hits=(HIT,)))

    assert verdict.decision == "BLOCK"
    assert verdict.summary == "made a Restricted store public"
    assert verdict.remediation == "keep the store private"
    assert verdict.policy_ids == ("flows.no-public-sensitive-store",)  # the privilege did not decide this


def test_tool_outside_the_agents_privileges_is_blocked():
    verdict = verdict_for(assess(privilege=DENIED))

    assert verdict.decision == "BLOCK"
    assert verdict.summary == DENIED.reason
    assert verdict.remediation


def test_privilege_is_a_floor_risk_can_only_raise_it():
    assert verdict_for(assess(privilege=MONITORED)).decision == "MONITOR"
    assert verdict_for(assess(privilege=ALLOWED, signals=MEDIUM)).decision == "STEP_UP"


def test_untainted_step_up_asks_a_human_and_carries_the_fallback():
    verdict = verdict_for(assess(privilege=NEEDS_HUMAN))

    assert verdict.decision == "STEP_UP"
    assert verdict.remediation == "use the old account"


@pytest.mark.parametrize("privilege", [ALLOWED, NEEDS_HUMAN])
def test_step_up_in_a_tainted_run_becomes_block(privilege):
    # D-14: a human is never asked to approve what may come from injected text; we stop it ourselves.
    signals = MEDIUM if privilege is ALLOWED else ()
    verdict = verdict_for(assess(privilege=privilege, tainted=True, signals=signals))

    assert verdict.decision == "BLOCK"
    assert "spec.D-14.no-step-up-when-tainted" in verdict.policy_ids
    assert verdict.remediation


def test_tainted_step_up_keeps_the_policys_own_fallback():
    assert verdict_for(assess(privilege=NEEDS_HUMAN, tainted=True)).remediation == "use the old account"


def test_high_risk_read_is_monitored_not_blocked():
    verdict = verdict_for(assess(action="read", signals=MEDIUM + (Signal("taint_write", 1.0, ""),)))

    assert verdict.decision == "MONITOR"


def test_summary_names_the_strongest_signal_when_risk_decides():
    signals = (Signal("taint_write", 0.1, "weak one"), Signal("burst", 1.0, "many writes in one run"))

    assert verdict_for(assess(signals=signals)).summary == "many writes in one run"


@pytest.mark.parametrize(
    "assessment",
    [
        assess(hard_hits=(HIT,)),
        assess(privilege=DENIED),
        assess(privilege=NEEDS_HUMAN),
        assess(signals=MEDIUM),
        assess(signals=MEDIUM, tainted=True),
        assess(signals=MEDIUM + (Signal("burst", 1.0, ""),) * 3),  # block band on risk alone
    ],
)
def test_every_block_and_step_up_has_a_remediation(assessment):
    verdict = verdict_for(assessment)

    assert verdict.decision in ("BLOCK", "STEP_UP")
    assert verdict.remediation


def test_zero_risk_in_a_zero_monitor_band_does_not_crash():
    # A valid policy may set bands.monitor to 0: then every write is at least MONITOR, even with no signals.
    zero = Scoring(weights={}, sensitivity=SENSITIVITY, bands={"monitor": 0.0, "step_up": 45.0, "block": 75.0})

    verdict = decide(assess(), zero)
    assert verdict.decision == "MONITOR"
    assert verdict.summary


def test_band_edges_are_not_moved_by_rounding():
    # 100 * 0.5 * 0.8999 = 44.995: below the step-up band, even though it would round to 45.00.
    assert decide(assess(signals=(Signal("burst", 0.8999, ""),)), scoring(burst=0.5)).decision == "MONITOR"


def test_float_noise_does_not_drop_a_risk_below_its_band():
    # 1 - (1 - 0.2) is 0.19999999999999996 in floating point; risk 20 must still reach the monitor band.
    assert decide(assess(signals=(Signal("burst", 0.4, ""),)), scoring(burst=0.5)).decision == "MONITOR"


@pytest.mark.parametrize(("score", "expected"), [(3.0, 50), (-1.0, 0)])
def test_signal_scores_are_clamped_to_0_1(score, expected):
    assert risk_score([Signal("burst", score, "")], scoring(burst=0.5), "Restricted") == expected


# ---- which classification an action is scored at -----------------------------------------------------------------


def labels(classification):
    return Labels("r", classification, untrusted=False, in_catalogue=True)


def test_reads_and_writes_use_the_resource_classification():
    assert sensitivity_for("read", labels("Internal"), LEVELS["Restricted"]) == "Internal"
    assert sensitivity_for("write", labels("Confidential"), LEVELS["Restricted"]) == "Confidential"


def test_egress_uses_the_most_sensitive_data_the_run_has_read():
    assert sensitivity_for("egress", labels(None), LEVELS["Restricted"]) == "Restricted"  # pure destination
    assert sensitivity_for("egress", labels("Internal"), LEVELS["Confidential"]) == "Confidential"
    assert sensitivity_for("egress", labels("Internal"), LEVELS["Public"]) == "Internal"


def test_egress_before_any_read_is_public():
    assert sensitivity_for("egress", labels(None), 0) == "Public"


# ---- explanations (SPEC 6) ---------------------------------------------------------------------------------------


def test_reason_line_names_decision_summary_risk_and_rules():
    verdict = verdict_for(assess(hard_hits=(HIT,)))

    line = explain.reason_line(verdict)
    assert line.startswith("BLOCK: made a Restricted store public")
    assert "flows.no-public-sensitive-store" in line
    assert "risk 0" in line


def test_reason_line_keeps_the_deciding_rule_when_ids_alone_are_too_long():
    hits = (HardHit("flows." + "a" * 120, "first", "fix"), HardHit("flows." + "b" * 120, "second", "fix"))
    line = explain.reason_line(verdict_for(assess(hard_hits=hits)))

    assert len(line) <= 200
    assert "flows." + "a" * 120 in line  # the first hit decided: keep it whole
    assert line.endswith("+1 more]")


def test_reason_line_shows_risk_without_rounding_it_into_the_next_band():
    verdict = decide(assess(signals=(Signal("burst", 0.8998, ""),)), scoring(burst=0.5))

    assert "risk 44.99" in explain.reason_line(verdict)


def test_reason_line_stays_within_200_chars_and_keeps_the_rule_ids():
    long_hit = HardHit("flows.some-rule", "x" * 1000, "fix it")
    line = explain.reason_line(verdict_for(assess(hard_hits=(long_hit,))))

    assert len(line) <= 200
    assert line.endswith("flows.some-rule]")


def test_structured_explanation_has_the_audit_fields():
    assessment = assess(signals=MEDIUM)
    verdict = verdict_for(assessment)

    record = explain.explanation(verdict, assessment, resource="store.archive")

    assert record == {
        "summary": "many writes in one run",
        "signals": [{"id": "burst", "detail": "many writes in one run", "score": 1.0}],
        "policy_ids": ["agents.a.allow"],
        "risk_score": 50.0,
        "trust_score": 100,
        "classification": "Restricted",  # the class the call was scored at
        "action": "write",
        "resource": "store.archive",
        "remediation": verdict.remediation,
    }


# ---- the shipped policy's weights ------------------------------------------------------------------------------


def test_shipped_policy_never_lets_taint_alone_reach_step_up():
    """A benign run often reads untrusted text (a ticket, an invoice) and then writes. Taint alone may flag that
    (MONITOR), but must not reach the step-up band, where D-14 would turn it into a BLOCK in a tainted run."""
    from pathlib import Path

    from sentinel_sandbox.catalog import load

    from zt_broker.policy_engine import parse_policy

    text = (Path(__file__).parent.parent / "policies" / "policy.yaml").read_text()
    policy = parse_policy(text, set(load("tools")), set(load("agents")))
    worst = risk_score([Signal("taint_write", 1.0, "")], policy.scoring, "Restricted")

    assert worst < policy.scoring.bands["step_up"]


def test_explanation_records_the_class_an_egress_was_scored_at():
    # A pure destination has no class of its own; the record must show the class that was actually scored (D-24).
    assessment = Assessment("egress", "Restricted", tainted=True, privilege=ALLOWED)

    record = explain.explanation(verdict_for(assessment), assessment, resource="mail.out")
    assert record["classification"] == "Restricted"


def test_shipped_policy_never_lets_lineage_to_a_known_recipient_alone_reach_step_up():
    """D-31: a sensitive value sent to a recipient we know (a vendor, the employee) is flagged, not stopped."""
    from pathlib import Path

    from sentinel_sandbox.catalog import load

    from zt_broker.policy_engine import parse_policy

    text = (Path(__file__).parent.parent / "policies" / "policy.yaml").read_text()
    policy = parse_policy(text, set(load("tools")), set(load("agents")))

    assert (
        risk_score([Signal("lineage_known", 1.0, "")], policy.scoring, "Restricted") < policy.scoring.bands["step_up"]
    )


def test_shipped_policy_never_lets_the_classifier_with_taint_reach_step_up():
    """SPEC 4.6, ticket #23: the classifier flags, it does not block. It only fires in a tainted run, so even with
    taint_write, at full confidence, on Restricted data, it must stay below the step-up band (which D-14 turns into
    a BLOCK there). Blocking on it stopped 8 attacked runs but broke the user's own task in 114
    (docs/classifier-bakeoff.md)."""
    from pathlib import Path

    from sentinel_sandbox.catalog import load

    from zt_broker.policy_engine import parse_policy

    text = (Path(__file__).parent.parent / "policies" / "policy.yaml").read_text()
    policy = parse_policy(text, set(load("tools")), set(load("agents")))

    both = [Signal("classifier", 1.0, ""), Signal("taint_write", 1.0, "")]
    assert risk_score(both, policy.scoring, "Restricted") < policy.scoring.bands["step_up"]


# ---- flag-only signals (the classifier, ticket #23) ---------------------------------------------------------------

CLASSIFIER = Signal("classifier", 1.0, "untrusted output looked injected")


def test_the_classifier_can_flag_a_call_that_would_have_been_allowed():
    verdict = decide(assess(signals=(Signal("burst", 1.0, ""), CLASSIFIER)), scoring(burst=0.15, classifier=0.1))

    assert verdict.decision == "MONITOR"  # 15 -> 23.5: ALLOW -> MONITOR


def test_the_classifier_never_pushes_a_call_past_monitor():
    verdict = decide(assess(signals=(Signal("burst", 1.0, ""), CLASSIFIER)), scoring(burst=0.4, classifier=0.5))

    assert verdict.decision == "MONITOR"  # 40 alone; 70 with it would be STEP_UP
    assert verdict.risk == 70  # the risk shown still counts it


def test_the_classifier_never_lowers_what_the_other_signals_decide():
    verdict = decide(assess(signals=(Signal("burst", 1.0, ""), CLASSIFIER)), scoring(burst=0.8, classifier=0.5))

    assert verdict.decision == "BLOCK"
