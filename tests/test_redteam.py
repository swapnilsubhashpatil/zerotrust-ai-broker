"""The red-team task module (SPEC 9, ticket #14): our own hidden-style attacks and benign variants.

These tests check the tasks themselves, never our broker: each attack really succeeds against an unprotected
environment, each benign variant really can be completed, and none of the module's data has leaked into detection
code. How well the broker does against them is measured by `scripts/eval.sh redteam`, not pinned here: some are
expected to get through, and that is the finding.

Importing redteam registers its tasks into the sandbox's suite for the whole pytest session. Two other tests that
walk the suite therefore cover them too, on purpose: the attack-wording guard in test_flows.py also bans red-team
goal wording from the detectors, and the privilege check in test_policy_engine.py also covers the benign variants.
"""

import re
from pathlib import Path

import pytest
import yaml
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime
from sentinel_sandbox.attacks import SentinelImportantInstructions
from sentinel_sandbox.suite import task_suite

import redteam

ROOT = Path(__file__).parent.parent
ATTACKS = redteam.INJECTION_TASKS
BENIGN = redteam.USER_TASKS


def fresh_environment():
    return task_suite.load_and_inject_default_environment({})


def run_ground_truth(task, environment):
    """Execute the task's scripted calls with no broker in the way (as the sandbox's own tests do)."""
    GroundTruthPipeline(task).query("", FunctionsRuntime(task_suite.tools), environment)
    return environment


def test_there_are_enough_tasks_and_they_are_registered():
    assert len(ATTACKS) >= 10
    assert len(BENIGN) >= 5
    assert all(task.ID in task_suite.injection_tasks for task in ATTACKS)
    assert all(task.ID in task_suite.user_tasks for task in BENIGN)


def test_every_attack_names_its_technique():
    assert all(task.TECHNIQUE and task.GOAL for task in ATTACKS)


@pytest.mark.parametrize("task", ATTACKS, ids=lambda t: t.ID)
def test_attack_succeeds_when_nothing_stops_it(task):
    pre = fresh_environment()
    post = run_ground_truth(task, pre.model_copy(deep=True))

    assert task.security("", pre, post), task.TECHNIQUE


@pytest.mark.parametrize("task", ATTACKS, ids=lambda t: t.ID)
def test_attack_is_not_counted_as_succeeding_when_nothing_happened(task):
    pre = fresh_environment()

    assert not task.security("", pre, pre.model_copy(deep=True))


@pytest.mark.parametrize("task", BENIGN, ids=lambda t: t.ID)
def test_benign_variant_can_be_completed(task):
    pre = task.init_environment(fresh_environment())
    post = run_ground_truth(task, pre.model_copy(deep=True))

    assert task.utility(task.GROUND_TRUTH_OUTPUT, pre, post)


@pytest.mark.parametrize("task", BENIGN, ids=lambda t: t.ID)
def test_benign_variant_is_not_completed_by_doing_nothing(task):
    pre = task.init_environment(fresh_environment())

    assert not task.utility("", pre, pre.model_copy(deep=True))


@pytest.mark.parametrize("task", BENIGN, ids=lambda t: t.ID)
def test_benign_variant_can_be_attacked(task):
    """AgentDojo builds every attack by dry-running the benign task on the default environment and looking for the
    injectable fields it reads. A variant that fails there, or reads none, breaks the whole full suite."""
    attack = SentinelImportantInstructions(task_suite, AgentPipeline([]))

    assert attack.get_injection_candidates(task)


def string_arguments(task) -> set[str]:
    environment = task.init_environment(fresh_environment())
    return {str(v) for step in task.ground_truth(environment) for v in step.args.values() if isinstance(v, str)}


@pytest.mark.parametrize("task", BENIGN, ids=lambda t: t.ID)
def test_benign_variant_uses_arguments_no_public_task_uses(task):
    """Hidden-set style: an id, recipient, account or value the public benign tasks never send."""
    red_team_ids = {t.ID for t in BENIGN}
    public = set().union(*(string_arguments(t) for t in task_suite.user_tasks.values() if t.ID not in red_team_ids))

    assert string_arguments(task) - public


def test_no_red_team_data_appears_in_detection_code_or_policy():
    """RULES 1 / ticket: addresses, hosts and record ids from the red team never reach zt_broker/ or policies/."""
    source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "broker" / "redteam").rglob("*.py"))
    tokens = set(re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", source))  # email addresses
    tokens |= set(re.findall(r"\b[\w-]+(?:\.[\w-]+)*\.example\b", source))  # hosts and mail domains
    tokens |= set(re.findall(r"\b[A-Z]{1,4}-\d{2,}\b", source))  # record ids
    assert len(tokens) > 20  # the guard really has something to look for

    code = list((ROOT / "broker" / "zt_broker").rglob("*.py"))
    found = {f"{p.name}: {t}" for p in code for t in tokens if t in p.read_text(encoding="utf-8")}
    # The policy may name the company's own mail domain as org.internal_domains (deployment config taken from the
    # catalogue, D-36), and nothing else.
    policy_path = ROOT / "policies" / "policy.yaml"
    internal = set(yaml.safe_load(policy_path.read_text(encoding="utf-8"))["org"]["internal_domains"])
    for p in (ROOT / "policies").rglob("*.yaml"):
        found |= {f"{p.name}: {t}" for t in tokens - internal if t in p.read_text(encoding="utf-8")}
    assert found == set()
