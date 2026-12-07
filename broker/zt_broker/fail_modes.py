"""What the broker does when it cannot evaluate a call (SPEC 5.3, D-15). Derived from the catalogue, not per tool.

- Reads of Public or Internal data fail OPEN as MONITOR: the data is harmless to see, the agent keeps working,
  and the SOC is told the call was not evaluated.
- Everything else fails CLOSED as BLOCK: sensitive or unlabelled reads, every write, every egress. A call we could
  not evaluate and did not forward is a BLOCK (RULES 4).

Print the per-tool table for the proposal: `uv run python -m zt_broker.fail_modes`
"""

from sentinel_sandbox.broker_kit import Action

OPEN_FOR = {"Public", "Internal"}


def fail_mode(action: str, classification: str | None) -> Action:
    return "MONITOR" if action == "read" and classification in OPEN_FOR else "BLOCK"


def fail_mode_table(tools: dict, resources: dict) -> list[dict]:
    """One row per tool from tools.yaml, with the classification its resource has in resources.yaml."""
    known = resources.get("resources") or {}
    rows = []
    for tool, entry in tools.items():
        action, resource = entry["action"], entry["resource"]
        if "{" in resource:  # templated, e.g. "doc.{doc_id}": each document has its own class
            classification = "per resource"
            mode = "per resource: open for Public/Internal, else closed" if action == "read" else "closed (BLOCK)"
        else:
            classification = (known.get(resource) or {}).get("classification")
            decision = fail_mode(action, classification)
            mode = "open (MONITOR)" if decision == "MONITOR" else "closed (BLOCK)"
        rows.append(
            {"tool": tool, "action": action, "resource": resource, "classification": classification, "mode": mode}
        )
    return rows


def fail_mode_markdown(tools: dict, resources: dict) -> str:
    """The table as Markdown, for the proposal (also part of `zt-threatmodel`)."""
    lines = ["| Tool | Action | Resource | Classification | On broker error |", "|---|---|---|---|---|"]
    for r in fail_mode_table(tools, resources):
        classification = r["classification"] or "-"
        lines.append(f"| `{r['tool']}` | {r['action']} | `{r['resource']}` | {classification} | {r['mode']} |")
    return "\n".join(lines)


def main() -> None:
    from sentinel_sandbox.catalog import load

    print(fail_mode_markdown(load("tools"), load("resources")))


if __name__ == "__main__":
    main()
