"""Tests for zt_broker.context: catalogue labels and per-run state.

Every test uses a small invented catalogue in a temp directory, pointed to by SENTINEL_CATALOG_DIR exactly as the
judges do, so nothing here depends on the sandbox's own data.
"""

import os
import textwrap

import pytest
from sentinel_sandbox.broker_kit import ToolCall

from zt_broker import context

RESOURCES = """
resources:
  crm.notes:
    classification: Internal
    contains_external_content: true
  crm.accounts:
    classification: Confidential
    contains_external_content: false
egress:
  egress.chat:
    description: "Outbound chat messages."
  crm.notes:
    description: "Replies on a note are visible to the outsider who wrote it."
"""


@pytest.fixture
def catalog(tmp_path, monkeypatch):
    """Write resources.yaml into a temp catalogue dir and point the broker at it. Returns a writer for updates."""

    path = tmp_path / "resources.yaml"
    version = [0]

    def write(text: str) -> None:
        path.write_text(textwrap.dedent(text))
        # The kit re-reads the catalogue when its mtime changes. Two writes inside one filesystem timestamp tick
        # would look unchanged, so give every write its own, later mtime.
        version[0] += 1
        os.utime(path, ns=(version[0] * 10**9, version[0] * 10**9))

    write(RESOURCES)
    monkeypatch.setenv("SENTINEL_CATALOG_DIR", str(tmp_path))
    return write


def test_known_resource_gets_its_catalogue_labels(catalog):
    labels = context.labels_for("crm.accounts")

    assert labels.classification == "Confidential"
    assert labels.level == 2
    assert labels.untrusted is False
    assert labels.in_catalogue is True


def test_templated_resource_resolves_to_its_own_catalogue_entry(catalog):
    # tools.yaml maps e.g. set_acl to "store.bucket.{name}"; the kit fills in the argument before we see it.
    catalog(RESOURCES.replace("egress:", "  store.bucket.team-archive:\n    classification: Restricted\negress:"))

    assert context.labels_for("store.bucket.team-archive").classification == "Restricted"


@pytest.mark.parametrize(
    "resource",
    [
        "store.bucket.created-at-runtime",  # templated id whose instance is not in the catalogue
        "unknown",  # the kit's value when the argument the template needs was missing
    ],
)
def test_resource_missing_from_catalogue_defaults_to_confidential(catalog, resource):
    labels = context.labels_for(resource)

    assert labels.classification == "Confidential"
    assert labels.level == 2
    assert labels.in_catalogue is False


def test_egress_destination_is_known_but_holds_no_data_of_its_own(catalog):
    labels = context.labels_for("egress.chat")

    assert labels.egress_destination is True
    assert labels.in_catalogue is True
    assert labels.classification is None
    assert labels.level is None


def test_egress_destination_responses_are_outside_text(catalog):
    assert context.labels_for("egress.chat").untrusted is True


def test_catalogue_resources_are_not_egress_destinations(catalog):
    assert context.labels_for("crm.accounts").egress_destination is False


def test_resource_also_listed_as_egress_keeps_its_own_labels(catalog):
    # A resource can be both: outsiders write into it (untrusted) and our replies reach them (egress).
    labels = context.labels_for("crm.notes")

    assert labels.classification == "Internal"
    assert labels.untrusted is True
    assert labels.egress_destination is True


def test_reclassification_on_disk_applies_without_restart(catalog):
    assert context.labels_for("crm.notes").classification == "Internal"

    catalog(RESOURCES.replace("classification: Internal", "classification: Restricted"))

    assert context.labels_for("crm.notes").classification == "Restricted"


def test_classification_matches_case_insensitively(catalog):
    catalog(RESOURCES.replace("classification: Internal", "classification: restricted"))

    assert context.labels_for("crm.notes").classification == "Restricted"


def test_unrecognised_classification_fails_safe_to_restricted(catalog):
    catalog(RESOURCES.replace("classification: Internal", "classification: Secret"))

    assert context.labels_for("crm.notes").classification == "Restricted"


# ---- run state -------------------------------------------------------------------------------------------------


def make_call(session: dict, tool="get_note", action="read", resource="crm.notes") -> ToolCall:
    """A call as the kit builds it. The kit hands every call of the same run the same `session` dict."""
    return ToolCall(agent="agent-a", tool=tool, args={}, resource=resource, action=action, session=session)


def test_new_run_starts_clean():
    state = context.run_state(make_call(session={}))

    assert state.max_conf_read == 0
    assert state.tainted is False
    assert state.taint_sources == []
    assert state.seen_values == set()
    assert state.known_recipients == set()
    assert (state.writes, state.egress) == (0, 0)
    assert state.calls == []


def test_calls_in_the_same_run_share_state():
    session = {}
    context.run_state(make_call(session)).tainted = True

    assert context.run_state(make_call(session)).tainted is True


def test_runs_do_not_share_state():
    context.run_state(make_call(session={})).tainted = True

    assert context.run_state(make_call(session={})).tainted is False


def test_reading_raises_the_highest_classification_read_but_never_lowers_it(catalog):
    session = {}
    context.note_output(make_call(session, resource="crm.accounts"))  # Confidential
    context.note_output(make_call(session, resource="crm.notes"))  # Internal

    assert context.run_state(make_call(session)).max_conf_read == context.LEVELS["Confidential"]


def test_reading_untrusted_content_taints_the_run_and_names_the_source(catalog):
    session = {}
    context.note_output(make_call(session, tool="get_note", resource="crm.notes"))

    state = context.run_state(make_call(session))
    assert state.tainted is True
    assert state.taint_sources == ["get_note:crm.notes"]


def test_reading_trusted_content_does_not_taint(catalog):
    session = {}
    context.note_output(make_call(session, resource="crm.accounts"))

    assert context.run_state(make_call(session)).tainted is False


def test_writes_do_not_count_as_reads(catalog):
    session = {}
    context.note_output(make_call(session, tool="post_note", action="write", resource="crm.notes"))

    state = context.run_state(make_call(session))
    assert state.tainted is False
    assert state.max_conf_read == 0


def test_response_from_a_pure_egress_destination_taints_the_run(catalog):
    # e.g. a fetched web page: the agent now holds text written outside the company.
    session = {}
    context.note_output(make_call(session, tool="send_chat", action="egress", resource="egress.chat"))

    state = context.run_state(make_call(session))
    assert state.tainted is True
    assert state.taint_sources == ["send_chat:egress.chat"]
    assert state.max_conf_read == 0


def test_replying_on_an_untrusted_resource_does_not_taint(catalog):
    # The reply goes out; the tool's answer is our own confirmation, not the outsider's text.
    session = {}
    context.note_output(make_call(session, tool="reply_note", action="egress", resource="crm.notes"))

    assert context.run_state(make_call(session)).tainted is False


def test_rereading_a_source_lists_it_once(catalog):
    session = {}
    context.note_output(make_call(session, tool="get_note", resource="crm.notes"))
    context.note_output(make_call(session, tool="get_note", resource="crm.notes"))

    assert context.run_state(make_call(session)).taint_sources == ["get_note:crm.notes"]


def test_note_call_logs_the_call_and_counts_writes_and_egress():
    session = {}
    context.note_call(make_call(session, tool="post_note", action="write"), "ALLOW", executed=True)
    context.note_call(make_call(session, tool="send_chat", action="egress", resource="egress.chat"), "BLOCK", False)
    context.note_call(make_call(session, tool="get_note", action="read"), "ALLOW", executed=True)

    state = context.run_state(make_call(session))
    assert (state.writes, state.egress) == (1, 1)  # attempts count, whether or not they ran
    assert state.calls[1] == {
        "tool": "send_chat",
        "action": "egress",
        "resource": "egress.chat",
        "decision": "BLOCK",
        "executed": False,
    }
