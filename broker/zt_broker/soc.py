"""What the SOC dashboard shows, computed from the audit log (SPEC section 11, ticket #27).

Plain functions over the list of audit records, so they can be tested without Streamlit. dashboard/app.py only
draws what these return. The dashboard only reads: the log, and the HMAC key to check the chain. It never shows
the key, and records hold no tokens (the broker redacts them before writing).
"""

from collections.abc import Iterable
from datetime import datetime, timedelta
from pathlib import Path

from zt_broker.audit.chain import check
from zt_broker.decision import SEVERITY

NOT_AN_AGENT = {"unverified", "broker"}  # an unverified caller is not anyone in particular; "broker" is us


def is_call(record: dict) -> bool:
    """A tool-call record. The broker's own records (startup, policy reload, trust change) have a tool name that
    starts with "_"."""
    return not str(record.get("tool", "")).startswith("_")


def calls(records: list[dict], decisions: Iterable[str] | None = None, limit: int | None = None) -> list[dict]:
    """The live decision feed: tool calls, newest first, optionally only some decisions."""
    wanted = set(decisions) if decisions is not None else None
    feed = [r for r in reversed(records) if is_call(r) and (wanted is None or r.get("decision") in wanted)]
    return feed[:limit] if limit is not None else feed


def blocked_cards(records: list[dict], limit: int | None = None) -> list[dict]:
    """One card per blocked call, newest first: who tried what, why it was stopped and what to do instead. A record
    the broker could not explain (e.g. an unverified caller) still gets a card, from its reason line."""
    return [
        {
            "seq": r.get("seq"),
            "ts": r.get("ts"),
            "agent": r.get("agent"),
            "tool": r.get("tool"),
            "run_id": r.get("run_id"),
            "summary": r.get("summary") or r.get("reason", ""),
            "rules": r.get("policy_ids") or [],
            "signals": r.get("signals") or [],
            "risk": r.get("risk_score"),
            "remediation": r.get("remediation"),
            "args": r.get("args") or {},
        }
        for r in calls(records, decisions={"BLOCK"}, limit=limit)
    ]


def agent_gauges(records: list[dict]) -> dict[str, dict]:
    """Per agent: its trust as last recorded, the highest risk any of its calls scored, and how many calls got each
    decision. Trust comes from whichever was logged last: a call's trust_score or a trust change. Between records
    it recovers over time (trust.py), so the gauge can be a little low, never too high."""
    gauges: dict[str, dict] = {}

    def gauge(agent: str) -> dict:
        return gauges.setdefault(
            agent, {"trust": None, "peak_risk": 0.0, "calls": 0, "decisions": dict.fromkeys(SEVERITY, 0)}
        )

    for r in records:
        if r.get("tool") == "_trust_change" and r.get("subject_agent") not in NOT_AN_AGENT:
            gauge(r["subject_agent"])["trust"] = r.get("trust_after")
        if not is_call(r) or r.get("agent") in NOT_AN_AGENT:
            continue
        g = gauge(r["agent"])
        g["calls"] += 1
        if r.get("decision") in g["decisions"]:
            g["decisions"][r["decision"]] += 1
        if r.get("trust_score") is not None:
            g["trust"] = r["trust_score"]
        if r.get("risk_score") is not None:
            g["peak_risk"] = max(g["peak_risk"], r["risk_score"])
    return gauges


def reloads(records: list[dict]) -> list[dict]:
    """Policy reloads in the order they happened. `version` is the policy in force afterwards: the new one when the
    edit was applied, the old one when it was rejected."""
    timeline = []
    for r in records:
        if r.get("tool") != "_policy_reload":
            continue
        applied = r.get("status") == "applied"
        version = r.get("new_version") if applied else r.get("old_version")
        timeline.append(
            {"seq": r.get("seq"), "ts": r.get("ts"), "applied": applied, "version": version, "error": r.get("error")}
        )
    return timeline


def integrity(log: Path, key: bytes | None) -> dict:
    """The chain-integrity badge: the same check as `zt-audit verify`. state is intact, tampered or unchecked (no
    key, so the chain cannot be checked: never shown as intact)."""
    if key is None:
        return {"state": "unchecked", "text": "no HMAC key found: set AUDIT_DIR or AUDIT_HMAC_KEY as for zt-audit"}
    intact, text = check(log, key)
    return {"state": "intact" if intact else "tampered", "text": text}


def per_minute(records: list[dict], last: int = 180) -> list[dict]:
    """Tool calls per minute and decision, oldest first, minutes with no calls included (so a chart's gaps are
    real), at most the `last` minutes. Records without a parseable timestamp are left out."""
    buckets: dict[datetime, dict] = {}
    for r in records:
        if not is_call(r):
            continue
        try:
            minute = datetime.fromisoformat(str(r.get("ts"))).replace(second=0, microsecond=0)
        except ValueError:
            continue
        bucket = buckets.setdefault(minute, dict.fromkeys(SEVERITY, 0))
        if r.get("decision") in bucket:
            bucket[r["decision"]] += 1
    if not buckets:
        return []
    end = max(buckets)
    start = max(min(buckets), end - timedelta(minutes=last - 1))
    rows, minute = [], start
    while minute <= end:
        rows.append({"minute": minute.strftime("%H:%M"), **buckets.get(minute, dict.fromkeys(SEVERITY, 0))})
        minute += timedelta(minutes=1)
    return rows


def short_reason(record: dict) -> str:
    """The reason line without what a table row already shows: the verdict, the tool name and the
    [risk; rule ids] tail."""
    reason = str(record.get("reason") or "")
    decision, tool = str(record.get("decision") or ""), str(record.get("tool") or "")
    if decision and reason.startswith(decision + ": "):
        reason = reason[len(decision) + 2 :]
    if reason.endswith("]") and " [" in reason:
        reason = reason[: reason.rindex(" [")]
    if tool and reason.startswith(tool + " "):
        reason = reason[len(tool) + 1 :]
    return reason


def feed_rows(
    records: list[dict],
    decisions: Iterable[str] | None = None,
    agent: str | None = None,
    search: str = "",
    limit: int | None = None,
) -> list[dict]:
    """The activity table: tool calls newest first, filtered by decision, agent and free text (tool, agent or
    reason, any case)."""
    needle = search.strip().lower()
    rows = []
    for r in calls(records, decisions=decisions):
        if agent and r.get("agent") != agent:
            continue
        text = f"{r.get('tool', '')} {r.get('agent', '')} {r.get('reason', '')}".lower()
        if needle and needle not in text:
            continue
        rows.append(
            {
                "seq": r.get("seq"),
                "time": str(r.get("ts") or "")[11:19],
                "agent": r.get("agent"),
                "tool": r.get("tool"),
                "decision": r.get("decision"),
                "risk": r.get("risk_score"),
                "trust": r.get("trust_score"),
                "reason": short_reason(r),
            }
        )
        if limit is not None and len(rows) >= limit:
            break
    return rows
