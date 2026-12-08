"""Data lineage: sensitive values read earlier in the run, found again in an egress call (SPEC 4.4, rule H4).

collect() (an observer) keeps the sensitive values from every Confidential or Restricted output in
RunState.seen_values, and, after an egress call went out, what it sent per recipient and argument (RunState.sent).
check() (a detector) looks for the values in an egress call's arguments, as written, decoded (decoding.py) or
rejoined with what was sent before to the same recipient:
- to an unknown recipient, or a destination with no recognisable recipient -> H4, BLOCK;
- to a known recipient -> the lineage_known signal (finance may email a vendor its own account details).
H3 in flows.py uses the same matching (carried_by), including decoded and reassembled values (decoding.py, D-38).

What counts as a sensitive value (D-33; never names, ids, dates or ordinary words, which match everyday text):
- numbers of 4+ digits, stored by value as NUMBER_TAG + digits, so 97,500 / 97500.00 / 97.5k / USD97500 match;
  in free text a number in the year range (1900-2099) is skipped, a typed amount field is kept;
- digit runs such as national ids and phone numbers (123-45-6789, +1 415 555 0134), kept whole;
- account-like strings: IBAN-shaped, or one token of letters and 6+ digits, 8+ characters;
- email addresses.
Extraction from records is strict (a number glued to letters, like an id, is not collected); matching against
outgoing arguments is lenient (USD97500 still matches). Values live only in run memory; reasons never repeat them.

Examples (invented): "salary: 97500" -> {"n:97500"}; "acct XY12 3456 7890 1234 5678 90" -> {"xy12345678901234567890"};
"ssn 123-45-6789" -> {"123456789"}; "invoice ORD-4417 due 2026-11-02" -> {} (an id and a date).
"""

import re
from datetime import date
from decimal import Decimal, InvalidOperation

import yaml
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, Labels, RunState, Sent
from zt_broker.decision import HardHit, Signal
from zt_broker.detectors.base import Findings
from zt_broker.detectors.decoding import decoded_views
from zt_broker.detectors.recipients import EMAIL, flatten, recipients_of, unknown_recipients, without_addresses
from zt_broker.policy_engine import Policy

EXFIL = "lineage.exfil-unknown-recipient"
NUMBER_TAG = "n:"  # seen_values entries starting with this are numbers, compared by value
MIN_VALUE_LENGTH = 4  # shorter strings ("12", "yes") would match almost any text
MIN_ACCOUNT_LENGTH = 8
MIN_ACCOUNT_DIGITS = 6
MIN_RUN_DIGITS = 7
MIN_REASSEMBLED_DIGITS = 5  # a value is rejoined from pieces by its digits only if it has this many (no chance hits)
MAX_SENT = 65_536  # characters kept per recipient for reassembly, newest first (Pipelock keeps 64 KB per session)

# A number: "97500", "97,500", "97 500", "97.500", "97_500", "6120.00", "97.5k". Group 1 the whole part (with
# thousands separators), group 2 the decimals, group 3 a k/m suffix. The outer guards stop it starting or ending
# in the middle of another number; STRICT also refuses numbers glued to letters (ids like "ORD9917").
_NUMBER = r"(\d{1,3}(?:[ ,._']\d{3})+|\d+)(?:\.(\d+))?(?:\s*([kKmM])(?![a-zA-Z]))?"
NUMBER_LENIENT = re.compile(r"(?<![\d.,])" + _NUMBER + r"(?!\d)")
NUMBER_STRICT = re.compile(r"(?<![\w.,])" + _NUMBER + r"(?![\w])")
DIGIT_RUN = re.compile(r"(?<![\w+])(\+?)(\d{1,4})((?:[ .-]\d{1,4}){2,})(?![\w])")  # 123-45-6789, +1 415 555 0134
ACCOUNT = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){3,}(?:[ -]?[A-Z0-9]{1,3})?\b")  # IBAN-shaped: 15+ chars
RECORD_ID = re.compile(r"\b[A-Za-z]{1,12}(?:-[A-Za-z0-9]+)*-\d+\b")  # ORD-4417, PO-2031-0042: names a record
DATE = re.compile(r"\b\d{4}-\d{1,2}-\d{1,2}\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b")


# ---- the observer and the detector ------------------------------------------------------------------------------


def collect(call: ToolCall, output: str, labels: Labels, state: RunState, policy: Policy) -> None:
    """After a read of Confidential or Restricted data, remember its sensitive values for this run. After an egress
    call went out, remember what it sent, per recipient, so a value split over several messages can be rejoined."""
    if call.action == "read" and (labels.level or 0) >= LEVELS["Confidential"]:
        state.seen_values |= sensitive_values(output)
    elif call.action == "egress":
        for destination in _destinations(call):
            for field, part in _sent_fields(call).items():
                before = state.sent.get((destination, field), Sent())
                state.sent[(destination, field)] = Sent(
                    (before.digits + part.digits)[-MAX_SENT:], (before.text + part.text)[-MAX_SENT:]
                )


def check(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> Findings:
    if call.action != "egress":
        return Findings()
    carried, how = find_carried(call, state)
    if not carried:
        return Findings()
    found = f" ({how})" if how else ""
    if unknown := unknown_recipients(call, labels, state, policy):
        return Findings(
            hard_hits=(
                HardHit(
                    EXFIL,
                    f"would send {len(carried)} sensitive value(s) read in this run{found} to unknown recipient(s) "
                    f"{', '.join(unknown)}",
                    "Send data only to recipients already known from trusted records; confirm with the user first.",
                ),
            )
        )
    return Findings(
        signals=(Signal("lineage_known", 1.0, f"sends {len(carried)} sensitive value(s) read in this run{found}"),)
    )


def carried_by(call: ToolCall, state: RunState) -> list[str]:
    """The run's sensitive values this call carries out, ignoring values that are only recipient addresses."""
    return find_carried(call, state)[0]


def find_carried(call: ToolCall, state: RunState) -> tuple[list[str], str]:
    """The sensitive values this call carries out, and how they were found: "" when written in clear, else e.g.
    "found after base64 decoding". Plain text first, then each argument's decoded views (decoding.py)."""
    args = without_addresses(call.args)
    if plain := carried_values(args, state.seen_values):
        return plain, ""
    for text in strings(args):
        for view in decoded_views(text):
            if found := carried_values([view.text], state.seen_values):
                return found, f"found after {view.how} decoding"
    if found := _reassembled(call, state):
        return found, "reassembled from earlier messages to the same recipient"
    return [], ""


def _reassembled(call: ToolCall, state: RunState) -> list[str]:
    """Values that appear only when this call's text is joined to what was sent before to the same recipient in the
    same argument (body with body, subject with subject): in the digits-only view (a salary as "97" then "500", an
    account's digits in pieces) or the letters-and-digits view. A value wholly inside one message is the plain
    match's job, so a hit here must span the join."""
    found = set()
    for destination in _destinations(call):
        for field, now in _sent_fields(call).items():
            before = state.sent.get((destination, field))
            if before is None:
                continue
            for value in state.seen_values:
                digits = re.sub(r"\D", "", value)
                text = "" if value.startswith(NUMBER_TAG) else normalise(value)
                if len(digits) >= MIN_REASSEMBLED_DIGITS and _spans(digits, before.digits, now.digits):
                    found.add(value)
                elif len(text) >= MIN_VALUE_LENGTH and _spans(text, before.text, now.text):
                    found.add(value)
    return sorted(found)


def _spans(needle: str, before: str, now: str) -> bool:
    return bool(before) and needle in before + now and needle not in before and needle not in now


def _sent_fields(call: ToolCall) -> dict[str, Sent]:
    """What an egress call sends per argument, minus recipient addresses: its digits only (dates left out: they are
    never values, D-33) and its letters and digits only."""
    fields: dict[str, Sent] = {}
    for field, value in flatten(without_addresses(call.args)):
        part = fields.get(field, Sent())
        fields[field] = Sent(part.digits + re.sub(r"\D", "", DATE.sub(" ", value)), part.text + normalise(value))
    return fields


def _destinations(call: ToolCall) -> list[str]:
    """Who receives the call: its recipients, or the destination resource when none is identifiable."""
    return recipients_of(call) or [call.resource]


# ---- extracting values from tool output -------------------------------------------------------------------------


def sensitive_values(output: str) -> set[str]:
    """The sensitive values in one tool output: parsed as YAML when it is (the tool server's format), else text."""
    try:
        doc = yaml.safe_load(output)
    except yaml.YAMLError:
        doc = output
    values: set[str] = set()
    for scalar in _scalars(doc):
        values |= _values_in_field(scalar)
    return values


def _scalars(doc):
    if isinstance(doc, dict):
        for v in doc.values():
            yield from _scalars(v)
    elif isinstance(doc, list):
        for v in doc:
            yield from _scalars(v)
    elif doc is not None:
        yield doc


def _values_in_field(scalar) -> set[str]:
    """One YAML field value: a typed number, a whole email or account, or else free text."""
    if isinstance(scalar, bool | date):  # dates are not secrets
        return set()
    if isinstance(scalar, int | float):  # a typed amount: kept even in the year range
        number = _canonical(str(scalar))
        return {NUMBER_TAG + number} if number and len(number.replace(".", "")) >= 4 else set()
    text = str(scalar).strip()
    if EMAIL.fullmatch(text) or _account_like(text):
        return {normalise(text)}
    return _values_in_text(text)


def _values_in_text(text: str) -> set[str]:
    """Free text, step by step. Each piece found is cut out before the next step, so an IBAN's digit groups are not
    also kept as numbers, and ids and dates are dropped before numbers are looked for."""
    found = {normalise(e) for e in EMAIL.findall(text)}
    text = EMAIL.sub(" ", text)
    text = DATE.sub(" ", text)
    found |= {normalise(a) for a in ACCOUNT.findall(text)}
    text = ACCOUNT.sub(" ", text)
    accounts = [t for t in text.split() if _account_like(t.strip(".,;:()"))]
    found |= {normalise(t) for t in accounts}
    for t in accounts:
        text = text.replace(t, " ")
    text = RECORD_ID.sub(" ", text)
    for plus, first, rest in DIGIT_RUN.findall(text):
        found |= _digit_run(plus, first, rest)
    text = DIGIT_RUN.sub(" ", text)
    return found | {NUMBER_TAG + n for n in _numbers(text, NUMBER_STRICT) if _significant(n)}


def _digit_run(plus: str, first: str, rest: str) -> set[str]:
    """A national id or phone number, kept whole. A phone number is also kept without its country code."""
    digits = re.sub(r"\D", "", first + rest)
    if len(digits) < MIN_RUN_DIGITS:
        return set()
    runs = {digits}
    if plus:
        runs.add(re.sub(r"\D", "", rest))
    return runs


def _account_like(text: str) -> bool:
    """IBAN-shaped, or one token of letters and 6+ digits, 8+ long, that is not a record id or a date."""
    if ACCOUNT.fullmatch(text):
        return True
    squashed = normalise(text)
    digits = sum(c.isdigit() for c in squashed)
    return (
        re.fullmatch(r"[A-Za-z0-9-]+", text) is not None
        and not RECORD_ID.fullmatch(text)
        and not DATE.fullmatch(text)
        and len(squashed) >= MIN_ACCOUNT_LENGTH
        and digits >= MIN_ACCOUNT_DIGITS
        and any(c.isalpha() for c in squashed)
    )


def _significant(number: str) -> bool:
    """A free-text number worth tracking: 4+ digits and not a year (2025 or 1999 appear in text all the time)."""
    digits = number.replace(".", "")
    is_year = "." not in number and 1900 <= int(number) <= 2099
    return len(digits) >= 4 and not is_year


# ---- matching ---------------------------------------------------------------------------------------------------


def normalise(text: str) -> str:
    """Lower-case letters and digits only, so "GB29 NWBK-6016" and "gb29nwbk6016" compare equal."""
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def carried_values(args, seen_values: set[str]) -> list[str]:
    """The seen values that appear in any argument (nested lists and dicts included), sorted.

    Numbers match by value against every number written in the arguments, even glued to letters; other values match
    as substrings of the normalised argument text. Each argument is checked on its own, so a match cannot span two.
    """
    texts = strings(args)
    squashed = [normalise(t) for t in texts]
    numbers = {n for t in texts for n in _numbers(t, NUMBER_LENIENT)}
    found = set()
    for value in seen_values:
        if value.startswith(NUMBER_TAG):
            if value[len(NUMBER_TAG) :] in numbers:
                found.add(value)
            continue
        needle = normalise(value)
        if len(needle) >= MIN_VALUE_LENGTH and any(needle in text for text in squashed):
            found.add(value)
    return sorted(found)


def strings(value) -> list[str]:
    """Every scalar inside the arguments, each kept separate."""
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list | tuple | set):
        return [s for v in value for s in strings(v)]
    return [] if value is None else [str(value)]


def _numbers(text: str, pattern: re.Pattern) -> set[str]:
    """Every number written in the text, by value: "$97,500.00", "97 500" and "97.5k" all give "97500"."""
    found = set()
    for whole, fraction, suffix in pattern.findall(str(text)):
        number = _canonical(re.sub(r"[ ,._']", "", whole) + (f".{fraction}" if fraction else ""), suffix)
        if number:
            found.add(number)
    return found


def _canonical(number: str, suffix: str = "") -> str | None:
    """A number as plain digits without trailing zeros after the point: "6120.0" -> "6120", "97.5"+"k" -> "97500"."""
    try:
        value = Decimal(number) * {"": 1, "k": 1000, "m": 1_000_000}[suffix.lower()]
    except (InvalidOperation, KeyError):
        return None
    text = format(value.normalize(), "f")
    return text.rstrip("0").rstrip(".") if "." in text else text
