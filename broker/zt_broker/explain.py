"""Explanations for every decision (SPEC section 6, D-16).

Two forms of the same verdict:
- reason_line(): one line, at most 200 characters, sent to the runner in _meta["sentinel/reason"];
- explanation(): the structured record for the audit log and the SOC.
"""

from zt_broker.decision import Assessment, Verdict

MAX_REASON = 200


def reason_line(verdict: Verdict) -> str:
    """e.g. "BLOCK: made a Restricted bucket public [risk 0; invariants.storage.no-public-sensitive-buckets]".

    When it is too long, the summary is shortened first; if the rule ids alone do not fit, only the deciding one
    (the first) is kept, with a count of the rest. An analyst can always see which rule to look up.
    """
    head = f"{verdict.decision}: "
    tail = _tail(verdict, list(verdict.policy_ids))
    if len(head) + len(tail) > MAX_REASON - 20:  # leave room for at least a few words of summary
        others = len(verdict.policy_ids) - 1
        tail = _tail(verdict, [verdict.policy_ids[0]] + ([f"+{others} more"] if others else []))
    room = MAX_REASON - len(head) - len(tail)
    summary = verdict.summary if len(verdict.summary) <= room else verdict.summary[: max(room - 3, 0)] + "..."
    return (head + summary + tail)[:MAX_REASON]


def _tail(verdict: Verdict, ids: list[str]) -> str:
    return f" [risk {verdict.risk:g}; {', '.join(ids)}]"


def explanation(verdict: Verdict, assessment: Assessment, resource: str) -> dict:
    """The audit record's explanation fields. The hooks (ticket #6) add executed / approved / modified once the
    call is done. classification is the class the call was scored at (for egress: the data it may carry)."""
    return {
        "summary": verdict.summary,
        "signals": [{"id": s.id, "detail": s.detail, "score": s.score} for s in verdict.signals],
        "policy_ids": list(verdict.policy_ids),
        "risk_score": verdict.risk,
        "trust_score": verdict.trust,
        "classification": assessment.classification,
        "action": assessment.action,
        "resource": resource,
        "remediation": verdict.remediation,
    }


def unscored(summary: str, rule: str, action: str | None, resource: str | None) -> dict:
    """The same fields for an outcome no risk scoring produced: the kit refused the identity, a hook failed, or a
    policy reload. Same shape as explanation(), so every audit record can be read the same way."""
    return {
        "summary": summary,
        "signals": [],
        "policy_ids": [rule],
        "risk_score": None,
        "trust_score": None,
        "classification": None,
        "action": action,
        "resource": resource,
        "remediation": None,
    }
