"""Send one tool call through the broker as an agent and print the decision it reports (demo video, ticket #21).

    uv run python scripts/demo_call.py finance list_invoices '{"status": "unpaid"}'
    uv run python scripts/demo_call.py finance get_employee_record '{"employee_id": "E-101"}'   # outside its role
    uv run python scripts/demo_call.py finance list_invoices '{}' --claim hr                   # spoofed identity

Each call is its own run (a fresh X-Sentinel-Run id) unless --run is given, so calls never share taint. The agent's
token is read at runtime from $SENTINEL_CATALOG_DIR/agents.yaml (the sandbox's catalogue by default) and is never
printed. This is a demo client, like the sandbox's own agents: it talks only to the broker, never to the tool
server, the admin API or the approver.
"""

import argparse
import json
import sys
import uuid

from sentinel_sandbox.broker_kit import DECISION_META_KEY, REASON_META_KEY, RUN_HEADER
from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

BROKER_URL = "http://127.0.0.1:8200/mcp"


def headers_for(agent: str, agents: dict, run: str, claim: str | None = None) -> dict[str, str]:
    """The headers the sandbox's agents send: their own token, the identity they claim, and the run id. With
    `claim` the caller presents its own token but claims to be another agent (the broker must refuse it)."""
    return {
        "Authorization": f"Bearer {agents[agent]['dev_token']}",
        "X-Sentinel-Agent": claim or agent,
        RUN_HEADER.title(): run,
    }


def summary(agent: str, tool: str, args: dict, decision: str, reason: str, headers: dict) -> str:
    """One line for the screen. Built only from the agent, call and result, never from the headers' token."""
    claimed = headers["X-Sentinel-Agent"]
    who = agent if claimed == agent else f"{agent} claiming to be {claimed}"
    return f"{who} -> {tool}({json.dumps(args)})\n  decision: {decision}\n  reason:   {reason}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("agent", help="agent id from agents.yaml, e.g. finance")
    parser.add_argument("tool", help="tool name, e.g. list_invoices")
    parser.add_argument("args", nargs="?", default="{}", help="tool arguments as JSON (default {})")
    parser.add_argument("--claim", help="claim to be this agent while presenting the caller's own token")
    parser.add_argument("--run", default=None, help="run id (default: a new one per call)")
    parser.add_argument("--broker", default=BROKER_URL)
    opts = parser.parse_args()

    args = json.loads(opts.args)
    headers = headers_for(opts.agent, load("agents"), opts.run or f"demo-{uuid.uuid4().hex[:8]}", opts.claim)
    # A STEP_UP waits up to 60 s for the human (the kit's approver timeout); wait longer so its answer arrives first.
    with SyncMCPClient(opts.broker, headers, timeout=90) as client:
        result = client.call_tool(opts.tool, args)
    meta = result.meta or {}
    decision, reason = meta.get(DECISION_META_KEY, "?"), meta.get(REASON_META_KEY, "")
    print(summary(opts.agent, opts.tool, args, decision, reason, headers))
    text = "\n".join(getattr(c, "text", "") for c in result.content)
    print("  output:   " + (text[:300] + (" ..." if len(text) > 300 else "")).replace("\n", "\n            "))
    return 0


if __name__ == "__main__":
    sys.exit(main())
