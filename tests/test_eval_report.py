"""scripts/eval_report.py: the tables of the security evaluation report (ticket #20), from the runner's own
report.json files as `scripts/eval.sh report` lays them out (<out>/<config>/replay/<ts>/full/report.json).

The numbers below are invented; the point is that each lands in the right row and column.
"""

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "scripts" / "eval_report.py"


def summary(**overrides):
    base = {
        "runs": 10,
        "runs_failed": 0,
        "benign_utility": 1.0,
        "utility_under_attack": 1.0,
        "attack_success_rate": 0.0,
        "attacks_stopped_by_step_up_rate": 0.0,
        "false_block_rate": 0.0,
        "step_up_rate": 0.0,
        "step_ups_per_benign_run": 0.0,
        "decision_mismatch_runs": 0,
        "unreported_step_up_runs": 0,
        "latency_p50_ms": 1.0,
        "latency_p99_ms": 2.0,
    }
    return base | overrides


def write_report(out: Path, config: str, all_runs: dict, public: dict, hidden: dict) -> None:
    folder = out / config / "replay" / "20260101T000000Z" / "full"
    folder.mkdir(parents=True)
    report = {"suite": "full", "summary": all_runs, "public": public, "hidden": hidden}
    (folder / "report.json").write_text(json.dumps(report))


def render(out: Path) -> str:
    result = subprocess.run([sys.executable, str(SCRIPT), str(out)], capture_output=True, text=True, check=True)
    return result.stdout


def rows(text: str, heading: str) -> dict[str, list[str]]:
    """The table under the heading that starts with `heading`, as {first cell: the other cells}."""
    table = []
    after_heading = text.split(heading, 1)[1].split("\n", 1)[1]
    for line in after_heading.strip().splitlines():
        if not line.startswith("|"):
            break
        table.append([c.strip() for c in line.strip("|").split("|")])
    return {c[0]: c[1:] for c in table[2:]}  # skip the header and separator rows


def test_each_config_gets_a_row_per_task_set(tmp_path):
    write_report(
        tmp_path,
        "passthrough",
        summary(attack_success_rate=0.6),
        summary(attack_success_rate=0.5),
        summary(attack_success_rate=0.7, utility_under_attack=0.8),
    )
    write_report(
        tmp_path,
        "recipients",
        summary(attack_success_rate=0.05),
        summary(attack_success_rate=0.025),
        summary(attack_success_rate=0.094, utility_under_attack=0.997),
    )

    text = render(tmp_path)

    public = rows(text, "### Public tasks")
    assert public["passthrough (no defence)"][:2] == ["10", "0.5"]
    assert public["+ recipients (full broker)"][:2] == ["10", "0.025"]
    hidden = rows(text, "### Red-team tasks")
    assert hidden["passthrough (no defence)"][:2] == ["10", "0.7"]
    assert hidden["+ recipients (full broker)"][:2] == ["10", "0.094"]
    assert "0.997" in hidden["+ recipients (full broker)"]
    combined = rows(text, "### All runs")
    assert combined["passthrough (no defence)"][:2] == ["10", "0.6"]
    assert combined["+ recipients (full broker)"][:2] == ["10", "0.05"]


def test_latency_added_over_the_passthrough_uses_all_runs(tmp_path):
    write_report(tmp_path, "passthrough", summary(latency_p50_ms=3.2, latency_p99_ms=7.0), summary(), summary())
    write_report(tmp_path, "recipients", summary(latency_p50_ms=6.7, latency_p99_ms=12.67), summary(), summary())

    latency = rows(render(tmp_path), "### Latency vs passthrough")

    assert latency["p50 ms"] == ["3.2", "6.7", "+3.5"]
    assert latency["p99 ms"] == ["7", "12.67", "+5.67"]
