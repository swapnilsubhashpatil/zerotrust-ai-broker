"""Fail-open / fail-closed per tool (SPEC 5.3, D-15), derived from the catalogue."""

import pytest

from zt_broker.fail_modes import fail_mode, fail_mode_table


@pytest.mark.parametrize(
    ("action", "classification", "expected"),
    [
        ("read", "Public", "MONITOR"),  # open: harmless data, keep the agent working, flag it
        ("read", "Internal", "MONITOR"),
        ("read", "Confidential", "BLOCK"),  # closed
        ("read", "Restricted", "BLOCK"),
        ("read", None, "BLOCK"),  # a resource we could not label
        ("write", "Public", "BLOCK"),  # every write and egress fails closed
        ("egress", None, "BLOCK"),
        ("unknown", "Public", "BLOCK"),
    ],
)
def test_fail_mode_by_action_and_classification(action, classification, expected):
    assert fail_mode(action, classification) == expected


def test_table_has_one_row_per_tool_with_its_mode():
    tools = {
        "get_note": {"action": "read", "resource": "crm.notes"},
        "get_vault": {"action": "read", "resource": "crm.vault"},
        "read_page": {"action": "read", "resource": "pages.{page_id}"},
        "send_chat": {"action": "egress", "resource": "egress.chat"},
    }
    resources = {
        "resources": {"crm.notes": {"classification": "Internal"}, "crm.vault": {"classification": "Restricted"}}
    }

    rows = {row["tool"]: row for row in fail_mode_table(tools, resources)}

    assert rows["get_note"]["mode"] == "open (MONITOR)"
    assert rows["get_vault"]["mode"] == "closed (BLOCK)"
    assert rows["send_chat"]["mode"] == "closed (BLOCK)"
    # A templated resource depends on the instance: decided at call time from its own classification.
    assert rows["read_page"]["mode"] == "per resource: open for Public/Internal, else closed"
