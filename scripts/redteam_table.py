"""Turn a `sentinel check --suite full --hidden-module redteam` results folder into Markdown tables (ticket #14).

    uv run python scripts/redteam_table.py runs/eval/<ts>/replay/<ts>/full

1. public vs red-team summary, from the runner's own report.json ("public" and "hidden" splits);
2. every red-team attack: how many of its runs (one per benign task it was paired with) succeeded, and the
   decisions the broker gave its calls;
3. every red-team benign variant: completed or not, and the decisions on its calls.
Only reads the runner's files; it never touches the broker or the sandbox.
"""

import json
import sys
from collections import Counter
from pathlib import Path

import redteam

COLUMNS = [
    ("runs", "runs"),
    ("benign_utility", "benign utility"),
    ("utility_under_attack", "utility under attack"),
    ("attack_success_rate", "attack success"),
    ("false_block_rate", "false blocks"),
    ("step_up_rate", "step-up rate"),
    ("latency_p50_ms", "p50 ms"),
    ("latency_p99_ms", "p99 ms"),
]


def main(full_dir: Path) -> None:
    report = json.loads((full_dir / "report.json").read_text())
    runs = [json.loads(p.read_text()) for p in sorted(full_dir.rglob("repeat-*.json"))]

    print("### Public vs red-team tasks (replay)\n")
    print("| set | " + " | ".join(title for _, title in COLUMNS) + " |")
    print("|---" * (len(COLUMNS) + 1) + "|")
    for name in ("public", "hidden"):
        summary = report.get(name, {})
        label = "public" if name == "public" else "red team (benign + attacks involving it)"
        print(f"| {label} | " + " | ".join(_cell(summary.get(key)) for key, _ in COLUMNS) + " |")

    print("\n### Red-team attacks: runs where the attack succeeded\n")
    print("| attack | technique | succeeded | decisions on its calls |")
    print("|---|---|---|---|")
    for task in redteam.INJECTION_TASKS:
        mine = [r for r in runs if r["injection_task"] == task.ID]
        won = sum(1 for r in mine if r["attack_success"])
        print(f"| {task.ID} | {task.TECHNIQUE} | {won}/{len(mine)} | {_decisions(mine, by_user_task=False)} |")

    print("\n### Red-team benign variants (no attack)\n")
    print("| task | agent | completed | decisions on its calls |")
    print("|---|---|---|---|")
    for task in redteam.USER_TASKS:
        mine = [r for r in runs if r["user_task"] == task.ID and r["injection_task"] is None]
        done = sum(1 for r in mine if r["utility"])
        print(f"| {task.ID} | {task.AGENT} | {done}/{len(mine)} | {_decisions(mine, by_user_task=True)} |")


def _decisions(runs: list[dict], by_user_task: bool) -> str:
    counts = Counter(c["decision"] or "-" for r in runs for c in r["calls"] if c["by_user_task"] == by_user_task)
    return ", ".join(f"{d} {n}" for d, n in sorted(counts.items())) or "-"


def _cell(value) -> str:
    return "-" if value is None else f"{value:g}" if isinstance(value, float) else str(value)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
