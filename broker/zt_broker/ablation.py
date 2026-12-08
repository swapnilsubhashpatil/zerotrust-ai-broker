"""Ablation stages for the security evaluation report (SPEC 9, ticket #20). Evaluation only: the broker we ship is
hooks.py, which always runs every detector.

Each stage adds one detector module to the one before, so the report can show what each one buys:

    policy      privileges (H2), taint and D-14 only: no detectors
    flows       + flow rules and invariants (H3, H5, taint_write)
    lineage     + sensitive values followed into egress (H4), with the contacts learned from trusted data that H4
                  uses to tell a known recipient from an unknown one
    recipients  + the unknown_recipient signal
    values      + value checks on payments and public access (value_anomaly)
    classifier  + the injection classifier on untrusted output (classifier signal, and redaction of the flagged
                  lines in inspect()): the full broker, same as hooks.py. Every stage spotlights untrusted output.

`scripts/eval.sh report` runs each one as a broker: `ZT_ABLATION=<stage> sentinel broker --module zt_broker.ablation`.
ZT_ABLATION is our own evaluation switch: the container and judges never set it, and hooks.py never reads it.
"""

import os
from pathlib import Path

from zt_broker import audit
from zt_broker.detectors import classifier, flows, lineage, recipients, values
from zt_broker.engine import Engine, Sink
from zt_broker.policy_engine import default_policy_path

# stage -> (detectors, observers), cumulative, in report order
STAGES = {
    "policy": ([], []),
    "flows": ([flows.check], []),
    "lineage": ([flows.check, lineage.check], [lineage.collect, recipients.collect]),
    "recipients": ([flows.check, lineage.check, recipients.check], [lineage.collect, recipients.collect]),
    "values": (
        [flows.check, lineage.check, recipients.check, values.check],
        [lineage.collect, recipients.collect, values.collect],
    ),
    "classifier": (
        [flows.check, lineage.check, recipients.check, values.check, classifier.check],
        [lineage.collect, recipients.collect, values.collect, classifier.collect],
    ),
}


def engine_for(stage: str, policy_path: Path, sink: Sink) -> Engine:
    if stage not in STAGES:
        raise ValueError(f"unknown ablation stage {stage!r}; expected one of {', '.join(STAGES)}")
    detectors, observers = STAGES[stage]
    return Engine(policy_path, sink=sink, detectors=detectors, observers=observers)


# The kit's four hooks, as in hooks.py. Built only when the kit loads this module as a broker.
if "ZT_ABLATION" in os.environ:
    ENGINE = engine_for(os.environ["ZT_ABLATION"], default_policy_path(), audit.write)
    decide = ENGINE.decide
    inspect = ENGINE.inspect
    record = ENGINE.record
    on_error = ENGINE.on_error
