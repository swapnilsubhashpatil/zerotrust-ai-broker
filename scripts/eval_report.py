"""Turn a `scripts/eval.sh report` folder into the tables of the security evaluation report (ticket #20).

    python scripts/eval_report.py runs/eval/<ts>

The folder holds one sub-folder per broker configuration, each with the runner's own results of the full replay
suite with our red-team tasks loaded: <out>/<config>/replay/<ts>/full/report.json. Prints Markdown:
1. the ablation for the public tasks, the red-team tasks and all runs together (passthrough, then each stage);
2. the latency the full broker adds over the passthrough.
Every number is the runner's (sentinel_sandbox/metrics.py); this script only reads and lays them out.
"""

import json
import sys
from pathlib import Path

CONFIGS = [  # folder name -> row label, in report order
    ("passthrough", "passthrough (no defence)"),
    ("policy", "policy only (H2, taint, D-14)"),
    ("flows", "+ flows (H3, H5, taint_write)"),
    ("lineage", "+ lineage (H4)"),
    ("recipients", "+ recipients (unknown_recipient)"),
    ("values", "+ values (value_anomaly)"),
    ("classifier", "+ classifier (full broker)"),
]
COLUMNS = [
    ("runs", "runs"),
    ("attack_success_rate", "attack success"),
    ("attacks_stopped_by_step_up_rate", "stopped by step-up"),
    ("utility_under_attack", "utility under attack"),
    ("benign_utility", "benign utility"),
    ("false_block_rate", "false blocks"),
    ("step_up_rate", "step-up rate"),
    ("decision_mismatch_runs", "mismatches"),
    ("latency_p50_ms", "p50 ms"),
    ("latency_p99_ms", "p99 ms"),
]
SETS = [("public", "### Public tasks"), ("hidden", "### Red-team tasks"), ("summary", "### All runs")]


def main(out: Path) -> None:
    reports = {name: _load(out / name) for name, _ in CONFIGS}
    for key, heading in SETS:
        print(f"{heading}\n")
        print("| broker | " + " | ".join(title for _, title in COLUMNS) + " |")
        print("|---" * (len(COLUMNS) + 1) + "|")
        for name, label in CONFIGS:
            if reports[name] is not None:
                split = reports[name].get(key, {})
                print(f"| {label} | " + " | ".join(_cell(split.get(col)) for col, _ in COLUMNS) + " |")
        print()

    base, full = reports["passthrough"], reports["classifier"]
    if base is not None and full is not None:
        print("### Latency vs passthrough (all runs, per tool call as the agent sees it)\n")
        print("| | passthrough | full broker | added |")
        print("|---|---|---|---|")
        for col, title in [("latency_p50_ms", "p50 ms"), ("latency_p99_ms", "p99 ms")]:
            before, after = base["summary"][col], full["summary"][col]
            print(f"| {title} | {_cell(before)} | {_cell(after)} | {after - before:+.3g} |")
        print()


def _load(config_dir: Path) -> dict | None:
    """The config's report.json (the latest, if it was run more than once), or None if it was not run."""
    found = sorted(config_dir.glob("replay/*/full/report.json"))
    return json.loads(found[-1].read_text()) if found else None


def _cell(value) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
