"""Tamper-evident audit trail (SPEC section 7).

write(record) is where every audit record goes: one per tool call (including blocked, denied and unverified ones),
one per policy reload, and a startup record when the log is opened. The record carries the contract's required
fields; the chain adds `seq` and `mac` (chain.py).

Configuration (environment only):
    AUDIT_DIR        where the log, its head and (by default) the key live. Default ./audit; the container sets
                     /data/audit, the volume judges mount.
    AUDIT_HMAC_KEY   the HMAC key; if unset, one is generated into $AUDIT_DIR/keys/audit.key on first start.

Agent tokens (from the catalogue), the broker token and the key are redacted from every record before it is
written. write() is thread-safe: tool-call records come from the kit's event loop, policy reloads from decide()
threads.
"""

import os
import threading
from pathlib import Path

from zt_broker.audit.chain import AuditChain, load_key

_chain: AuditChain | None = None
_lock = threading.Lock()
_known_tokens: set[str] = set()  # last tokens read from the catalogue, kept if a later read fails


def write(record: dict) -> None:
    """Append one record to the audit log."""
    _get_chain().append(record)


def _get_chain() -> AuditChain:
    global _chain
    with _lock:
        if _chain is None:
            audit_dir = Path(os.environ.get("AUDIT_DIR") or "audit")
            _chain = AuditChain(audit_dir, load_key(audit_dir), redact=_tokens)
            _chain.append(_startup_record(_chain.recovered))
        return _chain


def _tokens() -> set[str]:
    """Credentials that must never appear in the log, re-read on each write (judges rotate agent tokens). If the
    catalogue cannot be read at that moment, the last tokens read are used: the record is still written."""
    global _known_tokens
    try:
        from sentinel_sandbox.catalog import load

        agents = load("agents") or {}
        _known_tokens = {str(a.get("dev_token", "")) for a in agents.values() if isinstance(a, dict)}
    except Exception:  # noqa: BLE001  (a catalogue mid-rewrite must not cost an audit record)
        pass
    found = set(_known_tokens) | {os.environ.get("SENTINEL_BROKER_TOKEN", ""), os.environ.get("AUDIT_HMAC_KEY", "")}
    return {s for s in found if s}


def _startup_record(recovered: dict | None) -> dict:
    from zt_broker.explain import system_record

    if recovered is None:
        return system_record("_startup", "ALLOW", "broker started; audit log opened", "spec.audit-startup")
    reason = (
        f"broker started; the existing audit log failed verification ({recovered['reason']}) and was kept as "
        f"{recovered['preserved_as']}; a new chain starts here"
    )
    return system_record("_startup", "MONITOR", reason, "spec.audit-integrity-alert", recovered)
