"""zt-audit: verify, export and view the broker's audit log (SPEC section 7, ticket #11).

    zt-audit verify <log> [--key-file F]         exit 0 intact, 1 tampered (prints the first bad seq and why),
                                                 2 cannot check (no log, no key)
    zt-audit export <log> --format ecs [--out F] one Elastic Common Schema event per line (NDJSON), for a SIEM
    zt-audit view <log> [--decision D ...]       a readable timeline

The key verify uses: --key-file, else $AUDIT_HMAC_KEY, else $AUDIT_DIR/keys/audit.key (AUDIT_DIR defaults to ./audit,
as for the broker), so point AUDIT_DIR at the broker's audit directory. It never looks next to the log: a forger who
rewrites a log could plant a key there. verify never creates a key: a missing key is an error (exit 2), not a reason
to make a new one. The key is never printed. Records hold no tokens (the broker redacts them before
writing), so export and view print records as stored.

export and view only read the log; they do not check it. Run verify first if the log may have been tampered with.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from zt_broker.audit.chain import default_audit_dir, key_path, verify
from zt_broker.decision import SEVERITY

ECS_VERSION = "8.11.0"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zt-audit", description="Verify, export and view the broker's audit log.")
    commands = parser.add_subparsers(dest="command", required=True)

    p = commands.add_parser("verify", help="check the HMAC chain and the signed head; exit 0 intact, 1 tampered")
    p.add_argument("log", type=Path)
    p.add_argument("--key-file", type=Path, help="file holding the HMAC key (default: see module help)")

    p = commands.add_parser("export", help="export as NDJSON for a SIEM")
    p.add_argument("log", type=Path)
    p.add_argument("--format", choices=["ecs"], default="ecs")
    p.add_argument("--out", type=Path, help="write here instead of standard output")

    p = commands.add_parser("view", help="print a readable timeline")
    p.add_argument("log", type=Path)
    p.add_argument("--decision", choices=list(SEVERITY), action="append", help="show only these decisions (repeatable)")

    args = parser.parse_args(argv)
    if not args.log.is_file():
        print(f"zt-audit: {args.log}: no such log file", file=sys.stderr)
        return 2
    if hasattr(sys.stdout, "reconfigure"):  # a Windows console cannot show every character: never crash on one
        sys.stdout.reconfigure(errors="replace")
    if args.command == "verify":
        return _verify(args.log, args.key_file)
    if args.command == "export":
        return _export(args.log, args.out)
    return _view(args.log, args.decision)


# ---- verify -----------------------------------------------------------------------------------------------------


def _verify(log: Path, key_file: Path | None) -> int:
    key = _find_key(key_file)
    if key is None:
        print("zt-audit: no HMAC key found (use --key-file, $AUDIT_HMAC_KEY or $AUDIT_DIR)", file=sys.stderr)
        return 2
    try:
        verdict = verify(log, key)
    except (OSError, ValueError) as e:  # e.g. bytes that are not UTF-8: the file was not written by the broker
        print(f"TAMPERED: {log}: cannot be read as an audit log ({type(e).__name__})")
        return 1
    if verdict.ok:
        head = "head checked" if verdict.head_checked else "no head"
        print(f"OK: {log}: {verdict.records} records, chain intact, {head}")
        return 0
    where = f"first bad seq {verdict.first_bad_seq}" if verdict.first_bad_seq is not None else "head"
    print(f"TAMPERED: {log}: {where}: {verdict.reason}")
    return 1


def _find_key(key_file: Path | None) -> bytes | None:
    if key_file is None and (env := os.environ.get("AUDIT_HMAC_KEY")):
        return env.encode()
    path = key_file or key_path(default_audit_dir())
    return path.read_text().strip().encode() if path.is_file() else None


# ---- export -----------------------------------------------------------------------------------------------------


def _export(log: Path, out: Path | None) -> int:
    lines = [json.dumps(_to_ecs(r)) for r in _records(log)]  # ASCII-only JSON: safe on any console or SIEM
    text = "".join(line + "\n" for line in lines)
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")
    return 0


def _to_ecs(record: dict) -> dict:
    """One audit record as an ECS event. The type and outcome follow what happened (`executed`), not the label: a
    call that ran was allowed, one that did not was denied. The full record is kept under `zt_broker`."""
    executed = record.get("executed")
    event = {
        "kind": "event",
        "category": ["intrusion_detection"],
        "type": ["allowed"] if executed else ["denied"] if executed is False else ["info"],
        "outcome": "success" if executed else "failure" if executed is False else "unknown",
        "module": "zt_broker",
        "dataset": "zt_broker.audit",
        "action": record.get("tool"),
        "sequence": record.get("seq"),
        "reason": record.get("reason"),
    }
    if record.get("risk_score") is not None:
        event["risk_score"] = record["risk_score"]
    return {
        "@timestamp": record.get("ts"),
        "ecs": {"version": ECS_VERSION},
        "message": record.get("reason"),
        "event": event,
        "user": {"name": record.get("agent")},
        "rule": {"id": record.get("policy_ids") or []},
        "labels": {"run_id": record.get("run_id", "")},
        "zt_broker": record,
    }


# ---- view -------------------------------------------------------------------------------------------------------


def _view(log: Path, decisions: list[str] | None) -> int:
    for r in _records(log):
        if decisions and r.get("decision") not in decisions:
            continue
        print(
            f"{r.get('seq', '?'):>6}  {r.get('ts', '')}  {r.get('decision', '?'):<8} {r.get('agent', ''):<16} "
            f"{r.get('tool', ''):<24} run={r.get('run_id', '') or '-'}"
        )
        print(f"{'':>8}{r.get('reason', '')}")
    return 0


def _records(log: Path):
    """Each record in the log; a line that is not a JSON object is reported on stderr and skipped."""
    with log.open(encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if isinstance(record, dict):
                yield record
            else:
                print(f"zt-audit: line {line_no} is not an audit record, skipped", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
