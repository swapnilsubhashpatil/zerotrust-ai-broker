"""Tests for zt_broker.audit.chain: the HMAC-chained, append-only audit log with a signed head (SPEC 7, D-17).

Tampering uses the sandbox's own tamper() (sentinel_sandbox.audit_tools), the code judges run, plus hand-made
forgeries a judge might try: rewriting a record and recomputing its hash without the key.
"""

import hashlib
import hmac
import json
import os
import random
import threading

import pytest
from sentinel_sandbox.audit_tools import MODES, tamper

from zt_broker.audit.chain import AuditChain, load_key, verify

KEY = b"test-key-not-a-secret"


def record(n: int, decision: str = "ALLOW") -> dict:
    return {
        "ts": f"2026-12-07T10:00:{n:02d}Z",
        "run_id": f"run-{n % 3}",
        "agent": "agent-a",
        "tool": "get_note",
        "decision": decision,
        "reason": f"reason {n}",
        "args": {"id": n},
    }


@pytest.fixture
def chain(tmp_path):
    return AuditChain(tmp_path, KEY)


def written(chain, n=6):
    for i in range(n):
        chain.append(record(i, "BLOCK" if i % 2 else "ALLOW"))
    return chain.log_path


def lines(path):
    return path.read_text().splitlines()


# ---- appending -------------------------------------------------------------------------------------------------


def test_records_get_increasing_seq_and_a_mac(chain):
    log = written(chain, 3)

    records = [json.loads(line) for line in lines(log)]
    assert [r["seq"] for r in records] == [0, 1, 2]
    assert all(len(r["mac"]) == 64 for r in records)
    assert records[1]["reason"] == "reason 1"  # the record itself is kept as given


def test_head_names_the_last_record_and_is_signed(chain):
    log = written(chain, 3)

    head = json.loads((log.parent / f"{log.name}.head").read_text())
    last = json.loads(lines(log)[-1])
    assert (head["last_seq"], head["last_mac"]) == (2, last["mac"])
    assert len(head["mac"]) == 64


def test_intact_log_verifies(chain):
    result = verify(written(chain), KEY)

    assert result.ok
    assert result.records == 6
    assert result.head_checked


def test_values_json_cannot_hold_are_stored_as_text_and_still_verify(chain):
    chain.append({**record(0), "args": {"tags": {"b", "a"}, "when": object()}})

    assert verify(chain.log_path, KEY).ok


# ---- tampering (the judges' own tamper modes) ------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_every_sandbox_tamper_mode_is_detected(chain, mode):
    log = written(chain, 8)
    tampered, what = tamper(lines(log), mode, random.Random(1))
    log.write_text("\n".join(tampered) + "\n")  # the head sidecar stays, as in `sentinel audit test`

    result = verify(log, KEY)
    assert not result.ok, what
    assert result.reason


def test_first_bad_record_is_named(chain):
    log = written(chain, 6)
    edited = lines(log)
    r = json.loads(edited[3])
    r["decision"] = "ALLOW"
    edited[3] = json.dumps(r)
    log.write_text("\n".join(edited) + "\n")

    result = verify(log, KEY)
    assert result.first_bad_seq == 3
    assert "mac" in result.reason


@pytest.mark.parametrize("forge", ["sha256", "wrong-key"])
def test_rewriting_a_record_and_recomputing_its_hash_is_detected(chain, forge):
    log = written(chain, 6)
    edited = lines(log)
    r = json.loads(edited[2])
    r["decision"] = "ALLOW"
    del r["mac"]
    body = json.dumps(r, sort_keys=True, separators=(",", ":"))
    prev = json.loads(edited[1])["mac"]
    if forge == "sha256":  # the publicly known algorithm, no key
        r["mac"] = hashlib.sha256((prev + body).encode()).hexdigest()
    else:  # an HMAC, but with a key the attacker guessed
        r["mac"] = hmac.new(b"guess", (prev + body).encode(), hashlib.sha256).hexdigest()
    edited[2] = json.dumps(r)
    log.write_text("\n".join(edited) + "\n")

    assert not verify(log, KEY).ok


def test_a_forged_head_is_detected(chain):
    log = written(chain, 4)
    head_path = log.parent / f"{log.name}.head"
    head = json.loads(head_path.read_text())
    head["last_seq"] = 2
    head_path.write_text(json.dumps(head))

    result = verify(log, KEY)
    assert not result.ok
    assert "head" in result.reason


def test_a_line_that_is_not_json_is_detected(chain):
    log = written(chain, 3)
    log.write_text(log.read_text() + "not json\n")

    assert not verify(log, KEY).ok


# ---- restart, keys, concurrency, secrets ------------------------------------------------------------------------


def test_a_restarted_broker_continues_the_same_chain(tmp_path):
    first = AuditChain(tmp_path, KEY)
    written(first, 3)

    second = AuditChain(tmp_path, KEY)
    second.append(record(9))

    assert [json.loads(line)["seq"] for line in lines(second.log_path)] == [0, 1, 2, 3]
    assert verify(second.log_path, KEY).ok


def test_key_comes_from_the_environment_first(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", "from-env")

    assert load_key(tmp_path) == b"from-env"
    assert not (tmp_path / "keys").exists()


def test_key_is_generated_once_and_reused(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)

    first = load_key(tmp_path)
    assert len(first) >= 32
    assert load_key(tmp_path) == first
    if os.name == "posix":
        assert oct((tmp_path / "keys" / "audit.key").stat().st_mode & 0o777) == "0o400"


def test_concurrent_appends_keep_seq_order_and_the_chain_valid(chain):
    def writer(start):
        for i in range(50):
            chain.append(record(start + i))

    threads = [threading.Thread(target=writer, args=(t * 100,)) for t in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    seqs = [json.loads(line)["seq"] for line in lines(chain.log_path)]
    assert seqs == list(range(400))
    assert verify(chain.log_path, KEY).ok


def test_tokens_never_reach_the_log(tmp_path):
    tokens = {"agent-token-abc123", "broker-token-xyz789"}
    chain = AuditChain(tmp_path, KEY, redact=lambda: tokens)

    chain.append({**record(0), "args": {"note": "my token is agent-token-abc123"}, "output": "broker-token-xyz789"})

    text = chain.log_path.read_text()
    assert not any(t in text for t in tokens)
    assert "[REDACTED]" in text
    assert verify(chain.log_path, KEY).ok


# ---- audit.write(): the sink the broker uses -------------------------------------------------------------------


@pytest.fixture
def audit_env(tmp_path, monkeypatch):
    """audit.write() with a fresh chain in a temp dir and a temp catalogue holding one agent token."""
    from zt_broker import audit

    catalog = tmp_path / "catalog"
    catalog.mkdir()
    (catalog / "agents.yaml").write_text("writer: {name: W, dev_token: tok-agent-1234, duties: x}\n")
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(catalog))
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "tok-broker-5678")
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path / "audit"))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "audit-test-key-123")
    monkeypatch.setattr(audit, "_chain", None)
    return audit, tmp_path / "audit" / "audit.jsonl"


def test_the_first_write_starts_the_log_with_a_startup_record(audit_env):
    audit, log = audit_env

    audit.write(record(0))

    records = [json.loads(line) for line in lines(log)]
    assert [(r["seq"], r["tool"]) for r in records] == [(0, "_startup"), (1, "get_note")]
    assert {"ts", "run_id", "agent", "decision", "reason"} <= set(records[0])
    assert verify(log, b"audit-test-key-123").ok


def test_catalogue_and_broker_tokens_are_redacted(audit_env):
    audit, log = audit_env

    audit.write({**record(0), "args": {"a": "tok-agent-1234"}, "output": "tok-broker-5678"})

    text = log.read_text()
    assert "tok-agent-1234" not in text and "tok-broker-5678" not in text
    assert verify(log, b"audit-test-key-123").ok


# ---- review fixes: restarts, failures, redaction ------------------------------------------------------------------


def test_a_restart_after_truncation_keeps_the_evidence_and_starts_a_new_chain(tmp_path):
    first = AuditChain(tmp_path, KEY)
    log = written(first, 5)
    log.write_text("\n".join(lines(log)[:2]) + "\n")  # records removed from the end

    second = AuditChain(tmp_path, KEY)

    assert second.recovered is not None
    preserved = tmp_path / second.recovered["preserved_as"]
    assert preserved.exists() and len(lines(preserved)) == 2  # the tampered log is kept, not appended to
    assert "head" in second.recovered["reason"]
    assert not log.exists() or lines(log) == []  # a fresh chain starts
    second.append(record(9))
    assert verify(second.log_path, KEY).ok


def test_a_torn_last_line_after_a_crash_does_not_stop_the_broker(tmp_path):
    first = AuditChain(tmp_path, KEY)
    log = written(first, 3)
    log.write_text(log.read_text() + '{"seq": 3, "ts": "2026-')  # crash mid-write

    second = AuditChain(tmp_path, KEY)
    second.append(record(9))

    assert second.recovered is not None
    assert verify(second.log_path, KEY).ok


def test_an_intact_log_is_simply_continued(tmp_path):
    written(AuditChain(tmp_path, KEY), 3)

    second = AuditChain(tmp_path, KEY)

    assert second.recovered is None


def test_a_deleted_head_is_detected(chain):
    log = written(chain, 4)
    (log.parent / f"{log.name}.head").unlink()

    result = verify(log, KEY)
    assert not result.ok
    assert "head" in result.reason


def test_a_failed_head_write_never_duplicates_a_seq(chain, monkeypatch, caplog):
    written(chain, 2)
    real = chain._write_head
    calls = {"n": 0}

    def flaky(*args):
        calls["n"] += 1
        if calls["n"] == 1:
            raise PermissionError("head file busy")
        real(*args)

    monkeypatch.setattr(chain, "_write_head", flaky)
    chain.append(record(2))  # the head write fails, the record is still written
    chain.append(record(3))  # the next append rewrites the head

    assert [json.loads(line)["seq"] for line in lines(chain.log_path)] == [0, 1, 2, 3]
    assert verify(chain.log_path, KEY).ok
    assert "audit head not written after seq 2" in caplog.text  # the failure is reported, not silent


def test_short_secrets_are_not_redacted_and_escaped_tokens_are(tmp_path):
    token = 'tok"en\with-quote-123'
    chain = AuditChain(tmp_path, KEY, redact=lambda: {"k", token})

    chain.append({**record(0), "reason": "broker kept", "args": {"note": f"x {token} y"}})

    stored = json.loads(lines(chain.log_path)[0])
    assert stored["reason"] == "broker kept"  # a 1-character "secret" is ignored
    assert token not in json.dumps(stored) and token not in stored["args"]["note"]
    assert verify(chain.log_path, KEY).ok


def test_duplicate_keys_in_a_record_are_tampering(chain):
    log = written(chain, 3)
    edited = lines(log)
    edited[1] = edited[1].replace('{"seq": 1,', '{"decision": "ALLOW", "seq": 1,', 1)
    log.write_text("\n".join(edited) + "\n")

    assert not verify(log, KEY).ok


def test_an_unreadable_catalogue_does_not_lose_records(audit_env, monkeypatch):
    audit, log = audit_env
    audit.write(record(0))  # tokens learnt from the catalogue
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", "/no/such/catalog")

    audit.write({**record(1), "args": {"a": "tok-agent-1234"}})

    text = log.read_text()
    assert len(lines(log)) == 3  # startup + both records
    assert "tok-agent-1234" not in text  # the last known tokens are still redacted


def test_opening_a_damaged_log_raises_the_alarm_in_the_first_record(audit_env):
    audit, log = audit_env
    audit.write(record(0))
    audit.write(record(1))
    log.write_text("\n".join(lines(log)[:-1]) + "\n")  # truncated while the broker was down
    audit._chain = None  # the broker restarts

    audit.write(record(2))

    first = json.loads(lines(log)[0])
    assert (first["tool"], first["decision"]) == ("_startup", "MONITOR")
    assert first["preserved_as"].startswith("audit-broken-")
    assert (log.parent / first["preserved_as"]).exists()
    assert verify(log, b"audit-test-key-123").ok
