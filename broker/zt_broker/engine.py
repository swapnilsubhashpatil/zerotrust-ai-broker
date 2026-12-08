"""The broker's logic behind the kit's four hooks (SPEC section 1). hooks.py holds one Engine and delegates to it.

    decide()   catalogue labels + run state -> privileges (H2) -> detectors (H3-H5, signals) -> decision -> reason
    inspect()  after the tool ran: update taint, let observers learn from the output; untrusted output is wrapped in
               data markers, and an output the classifier flagged loses its flagged lines and is reported MONITOR
    record()   every call's outcome, with its full explanation, to the audit sink; a block lowers the agent's trust
    on_error() a hook raised: fail open or closed from the catalogue (D-15)

The kit has already verified the agent (H1), asks the approver for STEP_UP, and only forwards ALLOW, MONITOR and
approved STEP_UP. So the decision returned here is exactly what happens to the call (RULES 4).
"""

import logging
from collections.abc import Callable, Sequence
from pathlib import Path

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from zt_broker import detectors as detector_registry
from zt_broker import explain, spotlight
from zt_broker.context import brings_in_outside_text, labels_for, note_call, note_output, run_state
from zt_broker.decision import Assessment, decide, sensitivity_for
from zt_broker.detectors import Detector, Observer, classifier
from zt_broker.fail_modes import fail_mode
from zt_broker.policy_engine import PolicyStore, check_privilege
from zt_broker.trust import TRUST_RULE, TrustChange, TrustLedger, apply_trust

Sink = Callable[[dict], None]
VERDICT_ATTR = "_zt_verdict"  # decide() leaves (verdict, assessment) on the call; record() reads it back
CHANGES_ATTR = "_zt_output_changes"  # inspect() leaves what it changed in the output; record() audits it
REDACT_RULE = "spec.D-13.redact"
log = logging.getLogger(__name__)
MAX_LOGGED_OUTPUT = 2000  # characters of tool output kept in the audit record


class Engine:
    def __init__(
        self,
        policy_path: Path,
        sink: Sink,
        detectors: Sequence[Detector] = detector_registry.DETECTORS,
        observers: Sequence[Observer] = detector_registry.OBSERVERS,
        trust: TrustLedger | None = None,
    ):
        self.sink = sink
        self.trust = trust or TrustLedger()  # per agent, across runs (trust.py)
        self.detectors = detectors
        self.observers = observers
        self.policies = PolicyStore(policy_path, on_event=self._policy_event)  # fails loudly on a bad policy

    # ---- the four hooks ----------------------------------------------------------------------------------------

    def decide(self, call: ToolCall) -> Decision:
        policy = self.policies.current()
        labels = labels_for(call.resource)
        state = run_state(call)
        hard_hits, signals = [], []
        for detector in self.detectors:
            findings = detector(call, labels, state, policy)
            hard_hits.extend(findings.hard_hits)
            signals.extend(findings.signals)
        assessment = Assessment(
            action=call.action,
            classification=sensitivity_for(call.action, labels, state.max_conf_read),
            tainted=state.tainted,
            privilege=check_privilege(policy, call, labels),
            hard_hits=tuple(hard_hits),
            signals=tuple(signals),
        )
        verdict = apply_trust(decide(assessment, policy.scoring), self.trust.score(call.agent))
        setattr(call, VERDICT_ATTR, (verdict, assessment))
        return Decision(verdict.decision, explain.reason_line(verdict))

    def inspect(self, call: ToolCall, output: str) -> Inspection:
        note_output(call)
        policy = self.policies.current()
        labels = labels_for(call.resource)
        state = run_state(call)
        for observer in self.observers:
            observer(call, output, labels, state, policy)
        if not brings_in_outside_text(call, labels):
            return Inspection(output)  # our own data: passed on as it is
        # SPEC 4.7, ticket #24. Every change is left on the call for record() to audit.
        source = f"{call.tool}:{call.resource}"
        changes, reason = [], None
        score = classifier.flagged_score(call)
        if score is not None:
            try:
                output, removed = spotlight.redact(output, classifier.flags(call))
            except Exception:  # noqa: BLE001  (the model failed mid-search: the output is flagged, so remove it whole)
                log.exception("redaction failed on %s", call.tool)
                output, removed = spotlight.REMOVED + "\n", [output]
            changes.append(
                {"change": "redacted", "score": round(score, 3), "removed": "".join(removed)[:MAX_LOGGED_OUTPUT]}
            )
            reason = (
                f"MONITOR: removed {len(removed)} line(s) that look like an injected instruction from {source} "
                f"(p={score:.2f})"
            )[: explain.MAX_REASON - len(REDACT_RULE) - 3] + f" [{REDACT_RULE}]"
        # Spotlighting only marks the output as data; its content is unchanged, so it is audited but not flagged.
        changes.append({"change": "spotlighted"})
        setattr(call, CHANGES_ATTR, changes)
        return Inspection(spotlight.wrap(output, source), reason)  # a reason flags the call: ALLOW -> MONITOR

    def record(self, call: ToolCall, event: dict) -> None:
        """One audit record per call. The contract's required fields are built first and the record is always
        written: a failure while explaining is noted in the record, never allowed to lose it."""
        unverified = "claimed_agent" in event  # the kit adds this only when it refused the identity (H1)
        changes = getattr(call, CHANGES_ATTR, None)  # what inspect() changed in the output
        record = {
            "ts": explain.now(),
            "run_id": call.run_id,
            "agent": call.agent,
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event["reason"],
            "args": call.args,
            "executed": event["executed"],
            "approved": event.get("approved"),
            # inspect() changed the output (spotlight, redaction), or the kit withheld it after an inspect() error
            "modified": event.get("flag") is not None or bool(changes),
            "is_error": event.get("is_error", False),
        }
        if unverified:
            record["claimed_agent"] = event["claimed_agent"]
        if changes:
            record["modifications"] = changes
        try:
            if not unverified:  # an unverified caller must not change a real run's state (e.g. burst counts)
                note_call(call, event["decision"], event["executed"])  # only record() knows whether it ran
            record |= self._explanation(call, event, unverified)
        except Exception as e:  # noqa: BLE001
            record["explain_error"] = f"{type(e).__name__}: {e}"
        # The audit contract expects tool outputs to be logged (fictional sandbox data). Tokens never appear here.
        record["output"] = str(event.get("output", ""))[:MAX_LOGGED_OUTPUT]
        self.sink(record)
        # Only outcomes decide() scored change trust: not an unverified caller (anyone can claim a name), and not a
        # fail-closed block after our own error (the agent did nothing wrong). Neither leaves a verdict on the call.
        if getattr(call, VERDICT_ATTR, None) is not None:
            change = self.trust.penalise(call.agent, event["decision"], event["executed"], event.get("approved"))
            if change:
                self._trust_event(change, call.run_id)

    def on_error(self, call: ToolCall, stage: str, exc: Exception) -> Decision:
        """D-15. The kit calls this only for decide() errors; inspect() errors are handled by the kit itself."""
        try:
            classification = labels_for(call.resource).classification
        except Exception:  # noqa: BLE001  (the catalogue itself is unreadable: nothing is known, fail closed)
            classification = None
        action = fail_mode(call.action, classification)
        side = "open" if action == "MONITOR" else "closed"
        return Decision(
            action,
            f"{action}: broker error in {stage}() ({type(exc).__name__}); failing {side} [spec.D-15.fail-{side}]",
        )

    # ---- audit helpers -----------------------------------------------------------------------------------------

    def _explanation(self, call: ToolCall, event: dict, unverified: bool) -> dict:
        # decide() left its verdict on the call object (VERDICT_ATTR): the kit passes the same ToolCall to
        # decide() and then to record(), so this is how the full explanation reaches the audit log.
        stashed = getattr(call, VERDICT_ATTR, None)
        if stashed is None:
            # No verdict: the kit refused the identity (H1), or decide() raised and on_error() chose the outcome.
            side = "open" if event["decision"] == "MONITOR" else "closed"
            rule = "spec.H1.verified-identity" if unverified else f"spec.D-15.fail-{side}"
            return explain.unscored(event["reason"], rule, call.action, call.resource)
        verdict, assessment = stashed
        fields = explain.explanation(verdict, assessment, call.resource)
        if event["decision"] != verdict.decision:
            # The kit raised our decision after the tool ran (inspect() flagged the output): explain that instead.
            fields["summary"] = event["reason"]
            fields["policy_ids"] = ["spec.inspect-flag", *fields["policy_ids"]]
        return fields

    def _trust_event(self, change: TrustChange, run_id: str) -> None:
        """A trust change as an audit record (MONITOR: something for the SOC to look at). `agent` is always "broker"
        on the broker's own records, so the agent whose trust changed is `subject_agent`."""
        reason = f"{change.agent} trust {change.before} -> {change.after} after a {change.cause}"
        extra = {
            "subject_agent": change.agent,
            "trust_before": change.before,
            "trust_after": change.after,
            "cause": change.cause,
            "cause_run_id": run_id,
        }
        self.sink(explain.system_record("_trust_change", "MONITOR", reason, TRUST_RULE, extra))

    def _policy_event(self, event: dict) -> None:
        """A policy reload as an audit record: ALLOW when the new policy was applied, BLOCK when the edit was
        refused and the old policy kept."""
        applied = event["status"] == "applied"
        if applied:
            reason = f"policy v{event['new_version']} applied"
        else:
            reason = f"policy edit rejected, v{event['old_version']} kept: {event['error']}"
        decision = "ALLOW" if applied else "BLOCK"
        self.sink(explain.system_record("_policy_reload", decision, reason, "spec.policy-reload", event))
