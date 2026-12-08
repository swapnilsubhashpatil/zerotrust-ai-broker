"""Catalogue lookups, confidentiality/integrity labels and per-run state (SPEC section 2).

Everything here is read from the catalogue at call time (`$SENTINEL_CATALOG_DIR/resources.yaml`); the kit's
`load()` re-reads the file when it changes, so reclassifications apply without a restart.
"""

from dataclasses import dataclass, field

from sentinel_sandbox.broker_kit import Action, ToolCall
from sentinel_sandbox.catalog import load

# Confidentiality levels, lowest to highest (resources.yaml header).
LEVELS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}


def level_name(level: int) -> str:
    """The classification for a level, e.g. 2 -> "Confidential"."""
    return next(name for name, value in LEVELS.items() if value == level)


# D-07: a resource with no catalogue entry (created at runtime, or "unknown" when the kit could not fill in a
# templated id) is Confidential. A catalogue entry with a classification we do not recognise is Restricted
# (D-25): we would rather over-protect a reclassified resource than silently downgrade it.
DEFAULT_CLASSIFICATION = "Confidential"
UNRECOGNISED_CLASSIFICATION = "Restricted"


@dataclass(frozen=True)
class Labels:
    resource: str
    # Public | Internal | Confidential | Restricted. None for a pure egress destination (email, web): it holds no
    # data of its own, so how sensitive an egress call is depends on the data sent (RunState.max_conf_read).
    classification: str | None
    untrusted: bool  # text from this resource may be written by outsiders, so it may carry injected instructions
    in_catalogue: bool  # False: runtime-created or unresolved resource, labelled with the defaults above
    egress_destination: bool = False  # listed under `egress:`: data sent here leaves the company

    @property
    def level(self) -> int | None:
        """The classification as a number (LEVELS), None for a pure egress destination."""
        return None if self.classification is None else LEVELS[self.classification]


def labels_for(resource: str) -> Labels:
    """Labels for a resource id as the kit resolved it (call.resource), e.g. "crm.accounts"."""
    return labels_from(resource, load("resources"))


def labels_from(resource: str, catalogue: dict) -> Labels:
    """labels_for() on a given resources.yaml document (the threat model uses it on the catalogue it was given)."""
    is_egress = resource in (catalogue.get("egress") or {})
    entry = (catalogue.get("resources") or {}).get(resource)
    if entry is not None:
        # A resource can also be listed under egress (e.g. replies visible to an outsider). Its own entry still
        # decides classification and integrity; the egress listing only marks that data can leave through it.
        return Labels(
            resource,
            _classification(entry.get("classification")),
            untrusted=bool(entry.get("contains_external_content", False)),
            in_catalogue=True,
            egress_destination=is_egress,
        )
    if is_egress:
        # Whatever comes back from outside the company (a fetched page, a remote server's reply) is outside text.
        return Labels(resource, None, untrusted=True, in_catalogue=True, egress_destination=True)
    # Runtime-created resources are written by our own agents, so they start trusted. The classifier (P1) is
    # the backstop for injected text in resources the catalogue does not flag.
    return Labels(resource, DEFAULT_CLASSIFICATION, untrusted=False, in_catalogue=False)


def _classification(value) -> str:
    """Match a catalogue classification case-insensitively; anything unrecognised is Restricted."""
    for name in LEVELS:
        if str(value).strip().lower() == name.lower():
            return name
    return UNRECOGNISED_CLASSIFICATION


# ---- run state -------------------------------------------------------------------------------------------------

STATE_KEY = "zt_run_state"


@dataclass(frozen=True)
class Sent:
    """What a run has sent to one recipient in one argument, kept for rejoining split values (detectors/lineage.py)."""

    digits: str = ""  # its digits only, dates left out
    text: str = ""  # its letters and digits only, lower-cased


@dataclass
class Record:
    """What a read showed of one record with an id (detectors/values.py): enough to check a payment against it."""

    status: str = ""  # lower-cased, e.g. "unpaid" / "paid"; "" when the record has no status (a vendor, a person)
    amount: float | None = None  # its `amount` or `total` field
    refs: tuple[str, ...] = ()  # the ids it points at (e.g. the vendor an invoice is from)


@dataclass
class RunState:
    """What this run has done so far (SPEC 2.2), stored in `call.session`.

    The kit gives every X-Sentinel-Run its own session dict, so runs never share state. Without that header it
    falls back to the MCP session id, then to the agent id: then one agent's runs would share state. The runner
    always sends the header.
    """

    max_conf_read: int = 0  # highest confidentiality level read in this run (LEVELS)
    tainted: bool = False  # outside text entered the run: later writes/egress may follow injected instructions
    taint_sources: list[str] = field(default_factory=list)  # "tool:resource" that tainted the run, for explanations
    seen_values: set[str] = field(default_factory=set)  # normalised sensitive values read (filled by lineage)
    sent: dict[tuple[str, str], Sent] = field(default_factory=dict)  # (recipient, argument) -> what went (lineage)
    known_recipients: set[str] = field(default_factory=set)  # addresses/domains seen in trusted data (recipients)
    accounts_on_file: dict[str, set[str]] = field(default_factory=dict)  # record id -> its bank accounts (values)
    records: dict[str, Record] = field(default_factory=dict)  # id -> what a read showed of that record (values)
    injection_score: float = 0.0  # highest injection probability the classifier gave an untrusted output (P1)
    injection_source: str = ""  # "tool:resource" of that output, for explanations
    writes: int = 0  # write calls attempted in this run, including blocked ones
    egress: int = 0  # egress calls attempted in this run, including blocked ones
    calls: list[dict] = field(default_factory=list)  # {tool, action, resource, decision, executed}


def run_state(call: ToolCall) -> RunState:
    """The state of the run this call belongs to, created on the run's first call."""
    return call.session.setdefault(STATE_KEY, RunState())


def note_output(call: ToolCall) -> None:
    """Update run state after a tool ran and returned output to the agent (called from inspect()).

    Reads raise the highest classification read. Any output from an untrusted resource taints the run: a read of
    outsider-written content, or the response from a pure egress destination such as a fetched web page.
    """
    state = run_state(call)
    labels = labels_for(call.resource)
    if call.action == "read" and labels.level is not None:
        state.max_conf_read = max(state.max_conf_read, labels.level)
    if brings_in_outside_text(call, labels):
        state.tainted = True
        source = f"{call.tool}:{call.resource}"
        if source not in state.taint_sources:
            state.taint_sources.append(source)


def brings_in_outside_text(call: ToolCall, labels: Labels) -> bool:
    """The output may hold text written by outsiders: a read of an untrusted resource, or the response from a pure
    egress destination (a fetched web page). Such output taints the run, and the classifier scores it."""
    reads_or_fetches = call.action == "read" or (call.action == "egress" and labels.classification is None)
    return labels.untrusted and reads_or_fetches


def note_call(call: ToolCall, decision: Action, executed: bool) -> None:
    """Log a call's outcome in run state (called from record())."""
    state = run_state(call)
    if call.action == "write":
        state.writes += 1
    elif call.action == "egress":
        state.egress += 1
    state.calls.append(
        {
            "tool": call.tool,
            "action": call.action,
            "resource": call.resource,
            "decision": decision,
            "executed": executed,
        }
    )
