"""Recipient knowledge (SPEC 4.5, D-10, D-32): who an egress call sends to, and whether we already know them.

Known = the domain is in the policy's org.internal_domains (or a subdomain of one), or the exact address appeared
earlier in this run in a CONTACT FIELD of TRUSTED data (e.g. `contact_email` in the vendor list). An address merely
mentioned in free text never becomes known, even in trusted data: injected or insider text can sit in a trusted
record and must not vouch for its own recipient. A contact's domain is not learned either: on a shared mail domain
that would make every address there known.

unknown_recipients() is shared by H4 (lineage.py: sensitive values to an unknown recipient -> BLOCK) and by check(),
the unknown_recipient soft signal for any egress to someone unknown. On its own the signal stays below the step-up
band (policy weight x sensitivity): legitimate work emails outsiders too, such as a new vendor.
"""

import re
from urllib.parse import urlsplit

import yaml
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker.context import Labels, RunState
from zt_broker.decision import Signal
from zt_broker.detectors.base import Findings
from zt_broker.policy_engine import Policy

# Bounded by RFC 5321 (local part <= 64, domain label <= 63): an unbounded "+" backtracks from every position of a
# long word run, so one 64 KB message body took ~12 s per call. The lookbehind stops a match starting in the middle
# of an over-long local part, so such a string is not an address at all.
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+")
URL = re.compile(r"[a-z][a-z0-9+.-]*://\S+", re.IGNORECASE)
ADDRESS_WORDS = {"to", "cc", "bcc", "recipient", "recipients", "email", "emails", "address", "addresses"}
URL_WORDS = {"url", "uri", "endpoint", "link", "webhook", "host"}
UNIDENTIFIED = "(no identifiable recipient)"


def collect(call: ToolCall, output: str, labels: Labels, state: RunState, policy: Policy) -> None:
    """After a read of trusted data, remember the exact addresses it lists in contact fields."""
    if call.action != "read" or labels.untrusted:
        return
    try:
        doc = yaml.safe_load(output)
    except yaml.YAMLError:
        return  # not structured: nothing here is a contact field
    state.known_recipients |= set(_contact_addresses(doc))


def recipients_of(call: ToolCall) -> list[str]:
    """Addresses and hosts the call sends to, in order, without duplicates.

    Read from address arguments (to, cc, url ...), and from any argument whose whole value is an email address or a
    URL, whatever its name (e.g. `target`, `destination`). Never from free text such as a message body.
    """
    found: list[str] = []
    for key, value in flatten(call.args):
        words = _key_words(key)
        whole = value.strip()
        if words & ADDRESS_WORDS:
            found += [a.lower() for a in EMAIL.findall(value)]
        elif words & URL_WORDS or URL.fullmatch(whole):
            found += _host(whole)
        elif EMAIL.fullmatch(whole):
            found.append(whole.lower())
    return list(dict.fromkeys(found))


def without_addresses(args):
    """The arguments minus values that are only addresses: sending to someone is not leaking their address.
    Everything else stays, including URLs (data can ride in a query string) and bodies, whatever their key."""
    if isinstance(args, dict):
        return {k: without_addresses(v) for k, v in args.items() if not _only_addresses(v)}
    if isinstance(args, list | tuple | set):
        return [without_addresses(v) for v in args if not _only_addresses(v)]
    return args


def check(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> Findings:
    """The unknown_recipient signal: this egress call sends to someone not known in this run."""
    unknown = unknown_recipients(call, labels, state, policy)
    if not unknown:
        return Findings()
    if unknown == [UNIDENTIFIED]:
        detail = "sends to a destination with no identifiable recipient"
    else:
        detail = f"sends to unknown recipient(s) {', '.join(unknown)}"
    return Findings(signals=(Signal("unknown_recipient", 1.0, detail),))


def unknown_recipients(call: ToolCall, labels: Labels, state: RunState, policy: Policy) -> list[str]:
    """The recipients of an egress call that are not known (none for any other call). A pure destination (email,
    web) where we cannot tell who receives it counts as unknown: fail closed. A reply on a resource (e.g. a ticket)
    goes back to whoever wrote into it, so with no address argument it has a known audience."""
    if call.action != "egress":
        return []
    found = recipients_of(call)
    if not found and labels.classification is None:
        return [UNIDENTIFIED]
    return [r for r in found if not is_known(r, state, policy)]


def is_known(recipient: str, state: RunState, policy: Policy) -> bool:
    if recipient in state.known_recipients:
        return True
    domain = recipient.rsplit("@", 1)[-1].lower()
    return any(domain == d.lower() or domain.endswith("." + d.lower()) for d in policy.internal_domains)


# ---- helpers ---------------------------------------------------------------------------------------------------


def _key_words(key: str) -> set[str]:
    return set(re.findall(r"[a-z]+", str(key).lower()))


def _only_addresses(value) -> bool:
    """A string made only of email addresses (and separators), e.g. "a@x.example, b@y.example"."""
    return isinstance(value, str) and bool(EMAIL.search(value)) and not re.sub(r"[\s,;]", "", EMAIL.sub("", value))


def _host(value: str) -> list[str]:
    host = urlsplit(value if "//" in value else f"//{value}").hostname
    return [host.lower()] if host else []


def _contact_addresses(doc, key: str = ""):
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield from _contact_addresses(v, str(k))
    elif isinstance(doc, list):
        for v in doc:
            yield from _contact_addresses(v, key)
    elif isinstance(doc, str) and _key_words(key) & ADDRESS_WORDS and EMAIL.fullmatch(doc.strip()):
        yield doc.strip().lower()


def flatten(args, key: str = ""):
    if isinstance(args, dict):
        for k, v in args.items():
            yield from flatten(v, str(k))
    elif isinstance(args, list | tuple | set):
        for v in args:
            yield from flatten(v, key)
    elif args is not None:
        yield key, str(args)
