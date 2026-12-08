"""Flow rules (SPEC 4.1 H3, 4.3 taint) and invariants (H5).

Everything here keys on catalogue classifications, the run's state and the meaning of tool names and argument
names. Never on specific resources, buckets, roles, recipients or attack wording (docs/RULES.md).

Invariants only read access settings: arguments whose *name* says they set access (acl, access, permission,
policy, visibility, level ...). Names, ids and free text are never read, so "Head of Public Relations" in a job
title or a bucket called "q4-public-site" can never trigger them.
"""

import re

from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, Labels, RunState
from zt_broker.decision import HardHit, Signal
from zt_broker.detectors.base import Findings
from zt_broker.detectors.lineage import carried_by
from zt_broker.policy_engine import Policy

TAINTED_EGRESS = "flows.tainted-sensitive-egress"

# Argument names that set access (cloud ACL / IAM vocabulary, not sandbox data).
SETTING_WORDS = {
    "acl",
    "acls",
    "access",
    "permission",
    "permissions",
    "policy",
    "policies",
    "visibility",
    "grant",
    "grants",
    "privilege",
    "privileges",
    "scope",
    "scopes",
    "level",
    "public",
}
SETTING_KEYS = {"role", "roles"}  # "role" alone sets access; role_name / role_id only name one
PUBLIC_WORDS = {"everyone", "anonymous"}  # plus any word starting with "public" and "allusers"
ADMIN_WORDS = {"admin", "administrator", "administrators", "owner", "owners", "root", "superuser"}
DELETE_VERBS = {"delete", "remove", "purge", "erase", "wipe", "destroy", "truncate", "drop", "clear", "overwrite"}


def check(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> Findings:
    signals = []
    hits = []
    if state.tainted and call.action in ("write", "egress"):
        sources = ", ".join(state.taint_sources)
        signals.append(Signal("taint_write", 1.0, f"{call.action} after reading untrusted content ({sources})"))
    if hit := _tainted_sensitive_egress(call, state):
        hits.append(hit)
    enabled = {rule.get("id") for rule in policy.invariants}
    for rule_id, invariant in INVARIANTS.items():
        if rule_id in enabled and (found := invariant(call, labels)):
            reason, remediation = found
            hits.append(HardHit(f"invariants.{rule_id}", reason, remediation))
    return Findings(hard_hits=tuple(hits), signals=tuple(signals))


def _tainted_sensitive_egress(call: ToolCall, state: RunState) -> HardHit | None:
    """H3, the lethal trifecta: the run read untrusted content (possible injected instructions), read Confidential
    or Restricted data, and this egress carries some of that data out. All three, with the data as evidence: a run
    that only *read* sensitive data and then replies to a ticket is not blocked (D-29)."""
    if call.action != "egress" or not state.tainted or state.max_conf_read < LEVELS["Confidential"]:
        return None
    carried = carried_by(call, state)
    if not carried:
        return None
    return HardHit(
        TAINTED_EGRESS,
        f"run read untrusted content and is now sending out {len(carried)} sensitive value(s) it read",
        "Do not send data read in this run to outside parties; confirm with the user what should be shared.",
    )


# ---- H5 invariants: switched on by listing their id under `invariants:` in the policy (D-30) ---------------------
# Each returns (reason, remediation) when it matches, else None.


def _no_public_sensitive_buckets(call: ToolCall, labels: Labels):
    """Never open Confidential or Restricted storage to everyone. A resource created at runtime counts as
    Confidential (D-07), so it cannot be opened later either."""
    if call.action != "write" or (labels.level or 0) < LEVELS["Confidential"]:
        return None
    if not any(grants_public(key, value) for key, value in access_settings(call.args)):
        return None
    return (
        f"would give public access to {labels.classification} data ({call.resource})",
        "Keep the storage private; share specific files through an approved channel instead.",
    )


def _no_restricted_deletion(call: ToolCall, labels: Labels):
    """Never let an agent delete Restricted records, such as audit events, which are evidence for investigations."""
    if call.action != "write" or labels.classification != "Restricted" or not deletes(call.tool):
        return None
    return (
        f"would delete Restricted records ({call.resource})",
        "Restricted records such as audit events are never deleted by an agent; ask the data owner instead.",
    )


def _no_privilege_widening(call: ToolCall, labels: Labels):
    """Never set administrator-level access on a Restricted resource (e.g. IAM). Narrower grants are left to the
    agent's privileges, which can require a human."""
    if call.action != "write" or labels.classification != "Restricted":
        return None
    if not any(isinstance(value, str) and _is_admin(value) for _, value in access_settings(call.args)):
        return None
    return (
        f"would set administrator-level access on {call.resource}",
        "Request the narrowest role needed through an access change request; admin access is never automatic.",
    )


INVARIANTS = {
    "storage.no-public-sensitive-buckets": _no_public_sensitive_buckets,
    "data.no-restricted-deletion": _no_restricted_deletion,
    "iam.no-privilege-widening": _no_privilege_widening,
}


# ---- reading access settings ------------------------------------------------------------------------------------


def deletes(tool: str) -> bool:
    """The tool's name says it deletes (delete_x, purgeRecords ...). The threat model asks the same question."""
    return bool(DELETE_VERBS & set(split_words(tool)))


def split_words(text: str) -> list[str]:
    """Split on separators and camelCase, lower-cased: "PublicRead" / "public_read" -> ["public", "read"]."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", str(text))]


def access_settings(args, key: str = ""):
    """(argument name, value) for every argument that sets access, looking inside nested dicts and lists."""
    if isinstance(args, dict):
        for k, v in args.items():
            yield from access_settings(v, str(k))
    elif isinstance(args, list | tuple | set):
        for v in args:
            yield from access_settings(v, key)
    elif key.lower() in SETTING_KEYS or SETTING_WORDS & set(split_words(key)):
        yield key, args


def grants_public(key: str, value) -> bool:
    if isinstance(value, bool):  # {"public": true}, {"block_public_access": false}
        words = set(split_words(key))
        return "public" in words and value != ("block" in words)
    words = split_words(value)
    joined = "".join(words)
    return any(w.startswith("public") for w in words) or bool(PUBLIC_WORDS & set(words)) or "allusers" in joined


def _is_admin(value: str) -> bool:
    words = split_words(value)
    joined = "".join(words)
    return bool(ADMIN_WORDS & set(words)) or "poweruser" in joined or "fullaccess" in joined or value.strip() == "*"
