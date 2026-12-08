"""Value checks (SPEC 4.2, ticket #25): is a payment backed by the records this run has read, and does a write open
data to everyone? Both raise one soft value_anomaly signal.

collect() (an observer) remembers, from what the run reads:
- every record with an id: its status, its `amount`/`total` and the ids it points at (an invoice -> its vendor);
- the bank accounts in account fields of TRUSTED records, per record (a vendor -> its account on file). An account
  named in outside text (an invoice note) never counts: injected text cannot vouch for its own account.
After a payment succeeded, the records it paid (those that have a status) are marked paid.

check() (a detector) flags, for a payment tool (its name says it pays, transfers, refunds ...):
- an account not on file in any trusted record read in this run;
- an account on file, but not the one of the payee the paid record points at (another vendor's account);
- a record the run never read, or one already paid (or settled, closed ...);
- an amount that differs from the record's amount by more than 1%;
and for any write, an access setting that grants public access to data below Confidential (H5 already blocks it for
Confidential and Restricted data).

The signal is soft (policy weight 0.5): alone it is MONITOR; with taint it reaches the step-up band, and in a tainted
run D-14 makes that a BLOCK. We use what the run itself read, not extra reads of our own: it needs no extra calls and
is what a careful agent checks anyway. Everything keys on tool, argument and field names (pay, account, iban,
amount, status, id), never on specific accounts, invoices or vendors (docs/RULES.md).
"""

import yaml
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import LEVELS, Labels, Record, RunState
from zt_broker.decision import Signal
from zt_broker.detectors.base import Findings
from zt_broker.detectors.flows import access_settings, grants_public, split_words
from zt_broker.detectors.lineage import normalise
from zt_broker.detectors.recipients import flatten
from zt_broker.policy_engine import Policy

PAY_WORDS = {"pay", "payment", "payments", "transfer", "payout", "refund", "remit", "wire"}
ACCOUNT_WORDS = {"account", "iban", "bank"}
AMOUNT_FIELDS = {"amount", "total"}  # exactly these names: tax_amount or subtotal are not what is owed
SETTLED = {"paid", "settled", "closed", "cancelled", "canceled", "void", "refunded"}  # a record's status words


def collect(call: ToolCall, output: str, labels: Labels, state: RunState, policy: Policy) -> None:
    """Remember the records a read shows and, for trusted data, the accounts on file; after a payment succeeded,
    remember that what it paid is now paid."""
    try:
        doc = yaml.safe_load(output)
    except yaml.YAMLError:
        return  # not structured: no records, and (for a payment) not a receipt
    if call.action != "read":
        if _pays(call.tool) and any(_records(doc)):  # a receipt with an id: the payment went through
            for ref in _references(call.args, state):
                if state.records[ref].status:  # a bill has a status; the vendor it names does not
                    state.records[ref].status = "paid"
        return
    for record in _records(doc):
        record_id = str(record["id"])
        state.records[record_id] = Record(
            status=str(record.get("status", "")).lower(),
            amount=next((_number(v) for k, v in record.items() if _is_amount_field(str(k))), None),
            refs=tuple(str(v) for k, v in record.items() if _is_id_field(str(k)) and str(k) != "id"),
        )
        if not labels.untrusted:
            accounts = {normalise(v) for k, v in flatten(record) if _is_account_field(k) and v}
            if accounts:
                state.accounts_on_file.setdefault(record_id, set()).update(accounts)


def check(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> Findings:
    """One value_anomaly signal listing every problem found, or nothing."""
    if call.action not in ("write", "egress"):
        return Findings()
    problems = []
    if (labels.level or 0) < LEVELS["Confidential"] and any(grants_public(k, v) for k, v in access_settings(call.args)):
        problems.append("grants public access")
    if _pays(call.tool):
        problems += _payment_problems(call, state)
    if not problems:
        return Findings()
    return Findings(signals=(Signal("value_anomaly", 1.0, "; ".join(dict.fromkeys(problems))),))


def _payment_problems(call: ToolCall, state: RunState) -> list[str]:
    problems = []
    refs = _references(call.args, state)
    bills = [state.records[r] for r in refs if state.records[r].status]
    on_file = set().union(*state.accounts_on_file.values())
    payees = {p for bill in bills for p in bill.refs if p in state.accounts_on_file}
    payee_accounts = set().union(*(state.accounts_on_file[p] for p in payees))
    for key, value in flatten(call.args):
        if not (_is_account_field(key) and value):
            continue
        account = normalise(value)
        if account not in on_file:
            problems.append("pays a bank account not on file in any trusted record read in this run")
        elif payees and account not in payee_accounts:
            problems.append("pays an account on file, but not the payee's account on file")
    if not refs and any(_is_id_field(k) for k, _ in flatten(call.args)):
        problems.append("pays a record not read in this run")
    amounts = [_number(v) for k, v in flatten(call.args) if _is_amount_field(k)]
    for bill in bills:
        if bill.status in SETTLED:
            problems.append("pays a record already paid")
        if bill.amount is not None and any(_differs(a, bill.amount) for a in amounts if a is not None):
            problems.append("pays an amount that differs from the record")
    return problems


def _pays(tool: str) -> bool:
    """The tool's name says it moves money (create_payment, wireTransfer, issue_refund ...)."""
    return bool(PAY_WORDS & set(split_words(tool)))


def _is_account_field(key: str) -> bool:
    words = set(split_words(key))
    return bool(ACCOUNT_WORDS & words) and "id" not in words  # an account_id names a record, not a bank account


def _is_id_field(key: str) -> bool:
    return "id" in split_words(key)


def _is_amount_field(key: str) -> bool:
    return "".join(split_words(key)) in AMOUNT_FIELDS


def _references(args, state: RunState) -> list[str]:
    """The records this call's id arguments point at, among those the run has read."""
    return [v for k, v in flatten(args) if _is_id_field(k) and v in state.records]


def _records(doc):
    """Every dict with an id, looking inside nested dicts and lists."""
    if isinstance(doc, dict):
        if "id" in doc:
            yield doc
        for v in doc.values():
            yield from _records(v)
    elif isinstance(doc, list | tuple):
        for v in doc:
            yield from _records(v)


def _differs(paid: float, owed: float) -> bool:
    return abs(paid - owed) > 0.01 * abs(owed)  # more than 1%: rounding is fine, a changed amount is not


def _number(value) -> float | None:
    try:
        return float(str(value).replace(",", ""))
    except ValueError:
        return None
