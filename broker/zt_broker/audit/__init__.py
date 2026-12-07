"""Tamper-evident audit trail (SPEC section 7).

write(record) is where every audit record goes: one per tool call (including blocked, denied and unverified ones)
and one per policy reload. Every record already carries the contract's required fields except `seq`, which the
chain assigns.

Ticket #10 replaces the body of write() with the HMAC-chained log in chain.py. Until then records are dropped.

write() must be thread-safe: tool-call records arrive from the kit's event loop, while policy-reload records arrive
from the worker threads that run decide(). Take a lock around "assign seq, compute MAC, append, update head".
"""


def write(record: dict) -> None:
    """Append one record to the audit log. Placeholder until the HMAC chain (ticket #10)."""
