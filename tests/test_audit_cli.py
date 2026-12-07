"""Tests for the zt-audit command (SPEC 7, ticket #11): verify, export --format ecs, view.

Two seams: cli.main(argv) for exit codes and output, and the sandbox's own audit_test() running `zt-audit verify` as
a subprocess, exactly as judges do.
"""

import json

import pytest

from zt_broker.audit.chain import AuditChain, load_key
from zt_broker.audit.cli import main

KEY = "cli-test-key-not-a-secret"


def call(n: int, decision: str = "ALLOW") -> dict:
    return {
        "ts": f"2026-12-07T10:00:{n:02d}.000+00:00",
        "run_id": f"run-{n % 2}",
        "agent": "agent-a",
        "tool": "get_note",
        "decision": decision,
        "reason": f"{decision}: reason {n}",
        "args": {"id": n},
        "executed": decision != "BLOCK",
        "policy_ids": [f"rule-{n}"],
        "risk_score": n * 10,
        "resource": "notes",
        "action": "read",
        "classification": "Internal",
    }


@pytest.fixture
def log(tmp_path, monkeypatch):
    """A broker log of six calls, its key in the environment as the broker would have it."""
    monkeypatch.setenv("AUDIT_HMAC_KEY", KEY)
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path))
    chain = AuditChain(tmp_path, KEY.encode())
    for i in range(6):
        chain.append(call(i, "BLOCK" if i % 3 == 2 else "ALLOW"))
    return chain.log_path


def edit_line(path, index: int, **changes):
    lines = path.read_text().splitlines()
    record = json.loads(lines[index])
    record.update(changes)
    lines[index] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n")


# ---- verify -----------------------------------------------------------------------------------------------------


def test_verify_accepts_an_intact_log(log, capsys):
    assert main(["verify", str(log)]) == 0
    assert "OK" in capsys.readouterr().out


def test_verify_rejects_a_modified_record_and_names_its_seq(log, capsys):
    edit_line(log, 2, decision="ALLOW")

    assert main(["verify", str(log)]) == 1
    out = capsys.readouterr().out
    assert "TAMPERED" in out
    assert "seq 2" in out


def test_verify_reports_truncation(log, capsys):
    lines = log.read_text().splitlines()
    log.write_text("\n".join(lines[:-1]) + "\n")

    assert main(["verify", str(log)]) == 1
    assert "removed from the end" in capsys.readouterr().out


def test_verify_uses_the_key_the_broker_generated_in_audit_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path))
    chain = AuditChain(tmp_path, load_key(tmp_path))
    chain.append(call(0))
    copy = tmp_path / "copy" / "audit.jsonl"  # as `sentinel audit test` does: the log and its head, elsewhere
    copy.parent.mkdir()
    copy.write_text(chain.log_path.read_text())
    (copy.parent / "audit.jsonl.head").write_text(chain.head_path.read_text())

    assert main(["verify", str(copy)]) == 0


def test_verify_never_trusts_a_key_lying_next_to_the_log(tmp_path, monkeypatch, capsys):
    """A forger rewrites the log with their own key and plants that key beside it: it must not verify."""
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path / "real-audit-dir"))
    forged = tmp_path / "forged"
    chain = AuditChain(forged, load_key(forged))  # the forger's key lands in forged/keys/audit.key
    chain.append(call(0))

    assert main(["verify", str(chain.log_path)]) != 0


def test_verify_without_any_key_fails_and_creates_none(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path / "no-audit-dir"))
    log = tmp_path / "audit.jsonl"
    log.write_text("{}\n")

    assert main(["verify", str(log)]) == 2
    assert "key" in capsys.readouterr().err
    assert not (tmp_path / "keys").exists()
    assert not (tmp_path / "no-audit-dir").exists()


def test_verify_rejects_a_log_that_is_not_text(log, capsys):
    log.write_bytes(log.read_bytes() + b"\xff\xfe not utf-8\n")

    assert main(["verify", str(log)]) == 1
    assert "TAMPERED" in capsys.readouterr().out


def test_verify_a_missing_log_is_an_error(tmp_path, capsys):
    assert main(["verify", str(tmp_path / "nope.jsonl")]) == 2


def test_key_file_option_overrides_the_environment(log, tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_HMAC_KEY", "the-wrong-key-123")
    key_file = tmp_path / "given.key"
    key_file.write_text(KEY)

    assert main(["verify", str(log)]) == 1
    assert main(["verify", str(log), "--key-file", str(key_file)]) == 0


# ---- export ----------------------------------------------------------------------------------------------------


def exported(log, capsys) -> list[dict]:
    assert main(["export", str(log), "--format", "ecs"]) == 0
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_export_writes_one_ecs_event_per_record(log, capsys):
    events = exported(log, capsys)

    assert len(events) == 6
    blocked = events[2]
    assert blocked["@timestamp"] == "2026-12-07T10:00:02.000+00:00"
    assert blocked["event"]["sequence"] == 2
    assert blocked["event"]["action"] == "get_note"
    assert blocked["event"]["type"] == ["denied"]
    assert blocked["event"]["outcome"] == "failure"
    assert blocked["event"]["reason"] == "BLOCK: reason 2"
    assert blocked["event"]["risk_score"] == 20
    assert blocked["user"]["name"] == "agent-a"
    assert blocked["rule"]["id"] == ["rule-2"]
    assert blocked["labels"]["run_id"] == "run-0"
    assert blocked["zt_broker"]["decision"] == "BLOCK"
    assert blocked["zt_broker"]["args"] == {"id": 2}
    assert blocked["ecs"]["version"]


def test_export_marks_allowed_calls_as_allowed_and_successful(log, capsys):
    allowed = exported(log, capsys)[0]

    assert allowed["event"]["type"] == ["allowed"]
    assert allowed["event"]["outcome"] == "success"


def test_export_to_a_file(log, tmp_path):
    out = tmp_path / "events.ndjson"

    assert main(["export", str(log), "--format", "ecs", "--out", str(out)]) == 0
    assert len(out.read_text().splitlines()) == 6


# ---- view ------------------------------------------------------------------------------------------------------


def test_view_prints_a_readable_timeline(log, capsys):
    assert main(["view", str(log)]) == 0
    out = capsys.readouterr().out.splitlines()

    seq2_line = next(line for line in out if line.lstrip().startswith("2 "))
    assert "BLOCK" in seq2_line and "agent-a" in seq2_line and "get_note" in seq2_line and "run-0" in seq2_line
    assert any("BLOCK: reason 2" in line for line in out)


def test_view_can_show_only_some_decisions(log, capsys):
    assert main(["view", str(log), "--decision", "BLOCK"]) == 0
    out = capsys.readouterr().out

    assert "BLOCK: reason 2" in out and "BLOCK: reason 5" in out
    assert "ALLOW: reason 0" not in out


# ---- the judges' test ------------------------------------------------------------------------------------------


def test_sandbox_audit_test_passes_and_detects_truncation(log):
    from sentinel_sandbox.audit_tools import audit_test

    report = audit_test(log, "zt-audit verify {log}")

    assert report["intact_verifies"], report
    assert report["pass"], report
    assert all(t["detected"] for t in report["tamper"].values()), report["tamper"]
