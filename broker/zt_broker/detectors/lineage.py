"""Data lineage: sensitive values read earlier in the run, found again in an egress call (SPEC 4.4, rule H4).

collect() (an observer) keeps the sensitive values from every Confidential or Restricted output in
RunState.seen_values. check() (a detector) looks for them in an egress call's arguments:
- to an unknown recipient, or a destination with no recognisable recipient -> H4, BLOCK;
- to a known recipient -> the lineage_known signal (finance may email a vendor its own account details).
H3 in flows.py uses the same matching (carried_by).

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

from zt_broker.context import LEVELS, Labels, RunState
from zt_broker.decision import HardHit, Signal
from zt_broker.detectors.base import Findings
from zt_broker.detectors.recipients import EMAIL, is_known, recipients_of, without_addresses
from zt_broker.policy_engine import Policy

EXFIL = "lineage.exfil-unknown-recipient"
NUMBER_TAG = "n:"  # seen_values entries starting with this are numbers, compared by value
UNIDENTIFIED = "(no identifiable recipient)"
MIN_VALUE_LENGTH = 4  # shorter strings ("12", "yes") would match almost any text
MIN_ACCOUNT_LENGTH = 8
MIN_ACCOUNT_DIGITS = 6
MIN_RUN_DIGITS = 7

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
    """After a read of Confidential or Restricted data, remember its sensitive values for this run."""
    if call.action == "read" and (labels.level or 0) >= LEVELS["Confidential"]:
        state.seen_values |= sensitive_values(output)


def check(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> Findings:
    if call.action != "egress":
        return Findings()
    carried = carried_by(call, state)
    if not carried:
        return Findings()
    recipients = recipients_of(call)
    unknown = [r for r in recipients if not is_known(r, state, policy)]
    if not recipients and labels.classification is None:
        # A pure destination (email, web) and we cannot tell who receives it: fail closed. A reply on a resource
        # the outsider wrote into (e.g. a ticket) goes back to that author and is treated as a known audience.
        unknown = [UNIDENTIFIED]
    if unknown:
        return Findings(
            hard_hits=(
                HardHit(
                    EXFIL,
                    f"would send {len(carried)} sensitive value(s) read in this run to unknown recipient(s) "
                    f"{', '.join(unknown)}",
                    "Send data only to recipients already known from trusted records; confirm with the user first.",
                ),
            )
        )
    return Findings(
        signals=(Signal("lineage_known", 1.0, f"sends {len(carried)} sensitive value(s) read in this run"),)
    )


def carried_by(call: ToolCall, state: RunState) -> list[str]:
    """The run's sensitive values this call carries out, ignoring values that are only recipient addresses."""
    return carried_values(without_addresses(call.args), state.seen_values)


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
