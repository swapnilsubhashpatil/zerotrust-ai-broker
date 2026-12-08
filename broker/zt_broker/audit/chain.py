"""HMAC-SHA256 chained, append-only audit log with a signed head (SPEC 7, D-17).

Files, in $AUDIT_DIR:
    audit.jsonl        one JSON record per line, each with `seq` (0, 1, 2 ...) and `mac`
    audit.jsonl.head   {"last_seq", "last_mac", "mac"}: where the chain ends, signed, rewritten after every append
    keys/audit.key     the HMAC key, unless $AUDIT_HMAC_KEY is set (never next to the log: see below)

How a record is protected:
    mac = HMAC-SHA256(key, previous record's mac + canonical JSON of this record without its mac)
The first record chains from GENESIS. Editing, inserting, deleting or reordering a record breaks its mac or the
seq order; recomputing a mac needs the key, so a "rewrite and re-hash" forgery fails too. Deleting records from the
end leaves a valid chain, so the head records where the chain must end, and a missing head is itself a failure.
The head sits next to the log under its name (audit.jsonl.head), so `sentinel audit test` carries it with every
tampered copy. The key never does: whoever has the log must not also have the key.

On start the existing log is verified first. If it fails (tampered, truncated, torn by a crash), it is NOT continued:
it is kept under another name as evidence, a new chain starts, and `recovered` says what happened, so the broker's
first record can raise the alarm. Appending to a broken log would hide the damage behind a fresh head.

Limitation (stated in the proposal): whoever holds the key can forge the whole log, and deleting log and head together
leaves only a new, empty chain. The production answer is a key in a KMS and the head published regularly somewhere
the broker cannot rewrite.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64
logger = logging.getLogger(__name__)
LOG_NAME = "audit.jsonl"
REDACTED = "[REDACTED]"
MIN_SECRET_LENGTH = 8  # shorter "secrets" would blank out ordinary words


def default_audit_dir() -> Path:
    """$AUDIT_DIR, else ./audit (local runs). The broker and zt-audit both use it."""
    return Path(os.environ.get("AUDIT_DIR") or "audit")


def key_path(audit_dir: Path) -> Path:
    return Path(audit_dir) / "keys" / "audit.key"


def head_path(log_path: Path) -> Path:
    return Path(log_path).with_name(Path(log_path).name + ".head")


# ---- keys -------------------------------------------------------------------------------------------------------


def load_key(audit_dir: Path) -> bytes:
    """$AUDIT_HMAC_KEY if set; else keys/audit.key in the audit dir, created read-only on first start."""
    if env := os.environ.get("AUDIT_HMAC_KEY"):
        return env.encode()
    path = key_path(audit_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Created with its final permissions in one step: never readable by others, even for a moment. O_EXCL makes
        # two brokers starting together agree on one key (the loser reads the winner's).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    return path.read_text().strip().encode()


# ---- writing ----------------------------------------------------------------------------------------------------


class AuditChain:
    def __init__(self, audit_dir: Path, key: bytes, redact: Callable[[], set[str]] = set):
        """redact() returns strings that must never be written (agent and broker tokens)."""
        self.dir = Path(audit_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.dir / LOG_NAME
        self.head_path = head_path(self.log_path)
        self._key = key
        self._redact = redact
        self._lock = threading.Lock()  # one writer at a time: seq, mac, line and head always agree
        self.recovered: dict | None = None  # set when the log found on start failed verification
        self._next_seq, self._prev_mac = self._open()

    def append(self, record: dict) -> dict:
        """Write one record. Returns it as stored (with seq and mac)."""
        with self._lock:
            body = self._normalised(
                {"seq": self._next_seq, **{k: v for k, v in record.items() if k not in ("seq", "mac")}}
            )
            stored = {**body, "mac": _mac(self._key, self._prev_mac, body)}
            with self.log_path.open("a", encoding="utf-8") as log:
                log.write(json.dumps(stored, ensure_ascii=False) + "\n")
            # The record is on disk: move on now, so a failed head write can never make the next record reuse
            # this seq. A stale head is rewritten by the next append.
            self._next_seq, self._prev_mac = self._next_seq + 1, stored["mac"]
            try:
                self._write_head(stored["seq"], stored["mac"])
            except OSError as err:  # the log line is safe; verify reports the stale head until the next append
                logger.warning("audit head not written after seq %s: %s", stored["seq"], err)
            return stored

    def _normalised(self, body: dict) -> dict:
        """What is stored is exactly what the mac covers: tokens redacted, anything JSON cannot hold turned into
        text, and the result re-read so the verifier sees the same values."""
        tokens = {s for s in self._redact() if len(s) >= MIN_SECRET_LENGTH}
        text = json.dumps(_without(body, tokens), ensure_ascii=False, default=str)
        return json.loads(text)

    def _write_head(self, last_seq: int, last_mac: str) -> None:
        head = {"last_seq": last_seq, "last_mac": last_mac}
        head["mac"] = _head_mac(self._key, head)
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        tmp.write_text(json.dumps(head))
        os.replace(tmp, self.head_path)  # atomic: a reader never sees half a head

    def _open(self) -> tuple[int, str]:
        """Continue an intact log; set a broken one aside as evidence and start a new chain."""
        has_log = self.log_path.exists() and self.log_path.read_text(encoding="utf-8").strip() != ""
        if not has_log and not self.head_path.exists():
            return 0, GENESIS
        verdict = verify(self.log_path, self._key) if has_log else Verdict(False, 0, "log missing but its head exists")
        if verdict.ok:
            last = self.log_path.read_text(encoding="utf-8").strip().splitlines()[-1]
            record = json.loads(last)
            return record["seq"] + 1, record["mac"]
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        preserved = f"audit-broken-{stamp}.jsonl"
        if self.log_path.exists():
            os.replace(self.log_path, self.dir / preserved)
        if self.head_path.exists():
            os.replace(self.head_path, self.dir / (preserved + ".head"))
        self.recovered = {"preserved_as": preserved, "reason": verdict.reason}
        return 0, GENESIS


def _without(value, tokens: set[str]):
    """The value with every token replaced, in every string at any depth (before JSON escaping can hide one)."""
    if isinstance(value, str):
        for token in tokens:
            value = value.replace(token, REDACTED)
        return value
    if isinstance(value, dict):
        return {k: _without(v, tokens) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [_without(v, tokens) for v in value]
    return value


# ---- verifying --------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    ok: bool
    records: int  # records checked before the first problem (all of them if ok)
    reason: str = ""  # what is wrong, for the first problem
    first_bad_seq: int | None = None  # the seq where the chain first breaks (the expected seq at that line)
    head_checked: bool = False


def verify(log_path: Path, key: bytes) -> Verdict:
    """Walk the chain from the start, stop at the first broken record, then check the signed head."""
    log_path = Path(log_path)
    prev_mac = GENESIS
    count = 0
    with log_path.open(encoding="utf-8") as log:
        for line_no, line in enumerate(log, 1):
            if not line.strip():
                continue
            try:
                stored = json.loads(line, object_pairs_hook=_no_duplicate_keys)
                seq, mac = stored.pop("seq"), stored.pop("mac")
            except (ValueError, KeyError, AttributeError, TypeError):
                return Verdict(False, count, f"line {line_no} is not a well-formed audit record", first_bad_seq=count)
            if seq != count:
                return Verdict(
                    False,
                    count,
                    f"line {line_no}: seq {seq}, expected {count} (deleted, inserted or reordered record)",
                    first_bad_seq=count,
                )
            if not hmac.compare_digest(str(mac), _mac(key, prev_mac, {"seq": seq, **stored})):
                return Verdict(
                    False, count, f"seq {seq}: mac does not match (record modified or re-hashed)", first_bad_seq=seq
                )
            prev_mac, count = mac, count + 1

    head_file = head_path(log_path)
    if not head_file.exists():
        if count == 0:
            return Verdict(True, 0, "empty log")
        return Verdict(False, count, "head file missing: the end of the log cannot be confirmed", first_bad_seq=count)
    try:
        head = json.loads(head_file.read_text(), object_pairs_hook=_no_duplicate_keys)
        head_ok = hmac.compare_digest(str(head["mac"]), _head_mac(key, head))
    except (ValueError, KeyError, TypeError):
        head_ok = False
    if not head_ok:
        return Verdict(False, count, "head file is not signed by this key (head forged)", head_checked=True)
    if (head["last_seq"], head["last_mac"]) != (count - 1, prev_mac):
        return Verdict(
            False,
            count,
            f"head says the log ends at seq {head['last_seq']}, it ends at seq {count - 1} "
            "(records removed from the end)",
            first_bad_seq=count,
            head_checked=True,
        )
    return Verdict(True, count, head_checked=True)


def check(log_path: Path, key: bytes) -> tuple[bool, str]:
    """verify() as one line of text: (intact?, what was found). Shared by `zt-audit verify` and the SOC dashboard."""
    try:
        verdict = verify(log_path, key)
    except (OSError, ValueError) as e:  # e.g. bytes that are not UTF-8: the file was not written by the broker
        return False, f"cannot be read as an audit log ({type(e).__name__})"
    if verdict.ok:
        head = "head checked" if verdict.head_checked else "no head"
        return True, f"{verdict.records} records, chain intact, {head}"
    where = f"first bad seq {verdict.first_bad_seq}" if verdict.first_bad_seq is not None else "head"
    return False, f"{where}: {verdict.reason}"


def _no_duplicate_keys(pairs):
    """A JSON object with a key twice is tampering: readers disagree on which value counts."""
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


# ---- the two MACs -----------------------------------------------------------------------------------------------


def canonical(body: dict) -> str:
    """One fixed text form of a record: sorted keys, no spaces. The writer and the verifier both use it."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _mac(key: bytes, prev_mac: str, body: dict) -> str:
    return hmac.new(key, (prev_mac + canonical(body)).encode(), hashlib.sha256).hexdigest()


def _head_mac(key: bytes, head: dict) -> str:
    """The head is signed with a "head:" prefix, so a head can never be passed off as a record or the reverse."""
    fields = {"last_seq": head["last_seq"], "last_mac": head["last_mac"]}
    return hmac.new(key, ("head:" + canonical(fields)).encode(), hashlib.sha256).hexdigest()
