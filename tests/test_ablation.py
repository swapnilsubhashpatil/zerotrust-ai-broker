"""The ablation stages behind the security evaluation report (SPEC 9, ticket #20).

Each stage of `scripts/eval.sh report` must run the broker with exactly the detectors its row in the report names,
or the ablation table would credit the wrong component.
"""

from pathlib import Path

import pytest

from zt_broker import detectors
from zt_broker.ablation import STAGES, engine_for
from zt_broker.detectors import classifier, flows, lineage, recipients, values

POLICY = Path(__file__).parent.parent / "policies" / "policy.yaml"


def build(stage):
    return engine_for(stage, POLICY, sink=lambda record: None)


def test_policy_only_runs_no_detectors():
    engine = build("policy")
    assert list(engine.detectors) == []
    assert list(engine.observers) == []


def test_flows_adds_only_the_flow_rules():
    engine = build("flows")
    assert list(engine.detectors) == [flows.check]
    assert list(engine.observers) == []


def test_lineage_adds_value_tracking_with_the_contacts_it_judges_recipients_by():
    # H4 blocks sensitive values sent to an unknown recipient; without learning contacts from trusted data it would
    # be stricter than in the shipped broker, so the stage would not measure H4 as shipped.
    engine = build("lineage")
    assert list(engine.detectors) == [flows.check, lineage.check]
    assert list(engine.observers) == [lineage.collect, recipients.collect]


def test_recipients_adds_the_unknown_recipient_signal():
    engine = build("recipients")
    assert list(engine.detectors) == [flows.check, lineage.check, recipients.check]
    assert list(engine.observers) == [lineage.collect, recipients.collect]


def test_values_adds_the_value_anomaly_signal():
    engine = build("values")
    assert list(engine.detectors) == [flows.check, lineage.check, recipients.check, values.check]
    assert list(engine.observers) == [lineage.collect, recipients.collect, values.collect]


def test_last_stage_is_the_production_broker():
    engine = build("classifier")
    assert list(engine.detectors) == [flows.check, lineage.check, recipients.check, values.check, classifier.check]
    assert list(engine.observers) == [lineage.collect, recipients.collect, values.collect, classifier.collect]
    # ... and stays so: a detector added to the shipped broker must get its own ablation stage
    assert list(engine.detectors) == list(detectors.DETECTORS)
    assert list(engine.observers) == list(detectors.OBSERVERS)


def test_stages_are_cumulative_in_report_order():
    assert list(STAGES) == ["policy", "flows", "lineage", "recipients", "values", "classifier"]


def test_unknown_stage_fails_loudly():
    with pytest.raises(ValueError, match="classifier"):  # the message lists the stages that exist
        build("everything")
