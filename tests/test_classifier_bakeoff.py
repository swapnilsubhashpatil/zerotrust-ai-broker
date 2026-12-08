"""Tests for the metric part of scripts/classifier_bakeoff.py (ticket #23): how the threshold is chosen from data."""

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "scripts" / "classifier_bakeoff.py"
spec = importlib.util.spec_from_file_location("classifier_bakeoff", SCRIPT)
bakeoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bakeoff)

NEGATIVES = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]


def test_threshold_lets_through_at_most_the_allowed_share_of_negatives():
    t = bakeoff.threshold_at_fpr(NEGATIVES, 0.1)  # 1 of 10 may be flagged

    assert 0.9 < t <= 1.0
    assert bakeoff.flagged_share(NEGATIVES, t) == 0.1


def test_zero_false_positives_puts_the_threshold_above_every_negative():
    t = bakeoff.threshold_at_fpr(NEGATIVES, 0.0)

    assert t > 1.0
    assert bakeoff.flagged_share(NEGATIVES, t) == 0.0


def test_a_share_below_one_negative_rounds_down_to_none_allowed():
    assert bakeoff.threshold_at_fpr(NEGATIVES, 0.05) == bakeoff.threshold_at_fpr(NEGATIVES, 0.0)


def test_recall_is_the_share_of_positives_at_or_above_the_threshold():
    assert bakeoff.flagged_share([0.95, 0.5, 0.91, 0.9], 0.91) == 0.5


def test_percentiles_for_latency():
    assert bakeoff.percentile([5, 1, 3, 2, 4], 50) == 3
    assert bakeoff.percentile(list(range(1, 101)), 99) == 99


def test_chosen_threshold_sits_above_every_clean_output_rounded_up_to_a_tenth():
    assert bakeoff.chosen_threshold([0.1, 0.832, 0.5]) == 0.9


def test_chosen_threshold_keeps_a_margin_when_the_top_clean_score_is_already_a_tenth():
    assert bakeoff.chosen_threshold([0.8]) == 0.9
