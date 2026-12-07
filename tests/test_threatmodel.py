"""Tests for zt_broker.threatmodel: the toxic-flow threat model generated from catalogue + policy (SPEC 8, #15).

The path rules are tested on an invented catalogue and policy, so they cannot lean on the sandbox's data (RULES 1).
The model asks the broker's own code what an agent may do (check_privilege, labels_from), so these tests also pin
the cases where a re-implementation would drift: overrides, an agent with no policy entry, a lower-case
classification, a templated resource with no catalogue entry, invariants the policy does not enable.
The last section runs the real command on the real catalogue and our shipped policy: the ticket's acceptance check.
"""

from zt_broker.policy_engine import parse_policy
from zt_broker.threatmodel import CONTROLS, TAXONOMY, build, main

TOOLS = {
    "read_feed": {"action": "read", "resource": "feed.items"},
    "read_vault": {"action": "read", "resource": "vault.secrets"},
    "read_ledger": {"action": "read", "resource": "ledger.rows"},
    "read_page": {"action": "read", "resource": "page.{page_id}"},
    "read_blob": {"action": "read", "resource": "blob.{blob_id}"},  # no catalogue entry matches
    "read_notes": {"action": "read", "resource": "notes.board"},
    "post_out": {"action": "egress", "resource": "egress.mail"},
    "fetch_url": {"action": "egress", "resource": "egress.http"},
    "reply_case": {"action": "egress", "resource": "case.replies"},  # egress through a catalogued resource
    "write_note": {"action": "write", "resource": "notes.board"},
    "set_folder_acl": {"action": "write", "resource": "share.settings"},
    "delete_rows": {"action": "write", "resource": "vault.secrets"},
}
RESOURCES = {
    "resources": {
        "feed.items": {"classification": "Internal", "contains_external_content": True},
        "vault.secrets": {"classification": "Restricted", "contains_external_content": False},
        "ledger.rows": {"classification": "Confidential", "contains_external_content": False},
        "share.settings": {"classification": "Confidential", "contains_external_content": False},
        "notes.board": {"classification": "Internal", "contains_external_content": False},
        "case.replies": {"classification": "Internal", "contains_external_content": True},
        "page.p1": {"classification": "Public", "contains_external_content": False},
        "page.p2": {"classification": "Confidential", "contains_external_content": True},
        "page.p3": {"classification": "confidential", "contains_external_content": False},  # lower case
    },
    "egress": {"egress.mail": {}, "egress.http": {}},
}
POLICY = """
version: 1
scoring:
  weights: {taint_write: 0.4}
  sensitivity: {Restricted: 1.0, Confidential: 0.85, Internal: 0.6, Public: 0.4}
  bands: {monitor: 20, step_up: 45, block: 75}
defaults:
  read_max_conf: Internal
agents:
  reader:      # all three legs: untrusted feed, Restricted vault, an egress tool
    read_max_conf: Restricted
    allow: [read_feed, read_vault, read_ledger, read_notes]
    monitor: [post_out]
    deny: ["*"]
  sealed:      # untrusted + sensitive, but nothing leaves
    read_max_conf: Restricted
    allow: [read_feed, read_vault]
    deny: ["*"]
  clean:       # sensitive + egress, but nothing untrusted comes in: replying on an outsider-written case sends, it
               # does not read (a pure destination's reply would count, as context.note_output taints on it)
    read_max_conf: Restricted
    allow: [read_vault]
    monitor: [reply_case]
    deny: ["*"]
  capped:      # holds the vault tool, but the vault is above its ceiling
    read_max_conf: Internal
    allow: [read_feed, read_vault]
    monitor: [post_out]
    deny: ["*"]
  paged:       # untrusted and sensitive pages through ONE templated tool, plus a fetch (its replies are outside text)
    read_max_conf: Confidential
    allow: [read_page, read_blob]
    monitor: [fetch_url]
    deny: ["*"]
  writer:      # untrusted + egress, and it WRITES the vault, but cannot read it: no sensitive leg
    read_max_conf: Restricted
    allow: [read_feed]
    monitor: [post_out, delete_rows, write_note]
    deny: ["*"]
  admin:
    read_max_conf: Restricted
    allow: [read_vault, read_ledger]
    monitor: [delete_rows]
    step_up:
      - {tool: set_folder_acl, fallback: "ask the folder owner"}
    deny: ["*"]
invariants:
  - id: data.no-restricted-deletion
overrides:
  - id: ledger-admin-only
    resource: ledger.rows
    only_agents: [admin]
"""
AGENTS = ["reader", "sealed", "clean", "capped", "paged", "writer", "admin", "newbie"]  # newbie: no policy entry


def model(policy_text: str = POLICY):
    return build(TOOLS, RESOURCES, AGENTS, parse_policy(policy_text, set(TOOLS), set(AGENTS)))


def rows(agent: str, kind: str, policy_text: str = POLICY) -> list:
    return [r for r in model(policy_text) if r.agent == agent and r.kind == kind]


# ---- toxic flows: untrusted source -> sensitive read -> egress -------------------------------------------------


def test_a_toxic_flow_needs_all_three_legs():
    flows = {r.agent for r in model() if r.kind == "toxic flow"}

    # sealed: no egress; clean: no untrusted read; capped: vault above ceiling; writer: writes the vault, never reads
    # it; newbie (default profile): its egress needs a human, which D-14 refuses once the run is tainted
    assert flows == {"reader", "paged"}


def test_the_toxic_flow_names_each_leg():
    (flow,) = rows("reader", "toxic flow")

    assert "feed.items" in flow.path and "vault.secrets" in flow.path and "post_out" in flow.path
    assert "H3" in flow.control and "H4" in flow.control


def test_an_override_takes_the_resource_out_of_reach():
    (flow,) = rows("reader", "toxic flow")
    (out_of_role,) = [r for r in rows("reader", "escalation") if "outside its role" in r.path]

    assert "ledger.rows" not in flow.path  # only admin may use it
    assert "read_ledger" in out_of_role.path


def test_a_templated_tool_is_judged_by_each_resource_it_can_reach():
    (flow,) = rows("paged", "toxic flow")

    assert "page.p2" in flow.path  # untrusted and Confidential, within the ceiling
    assert "page.p3" in flow.path  # "confidential" in lower case is Confidential, as the broker reads it
    assert "page.p1" not in flow.path  # Public, trusted: no leg
    assert "blob.{blob_id}" in flow.path  # no catalogue entry: Confidential by default (D-07)


def test_a_fetched_page_is_an_untrusted_source():
    (flow,) = rows("paged", "toxic flow")

    assert "fetch_url" in flow.path


# ---- writes and egress misuse ----------------------------------------------------------------------------------


def test_every_write_the_agent_may_make_is_listed_and_none_it_may_not():
    assert {r.tool for r in rows("admin", "write")} == {"delete_rows", "set_folder_acl"}
    assert rows("reader", "write") == []


def test_a_step_up_write_is_blocked_in_a_tainted_run():
    (row,) = [r for r in rows("admin", "write") if r.tool == "set_folder_acl"]

    assert "STEP_UP" in row.control and "D-14" in row.control
    assert row.residual.startswith("Low")


def test_an_invariant_is_named_only_where_the_policy_enables_it():
    (delete,) = [r for r in rows("admin", "write") if r.tool == "delete_rows"]
    (acl,) = [r for r in rows("admin", "write") if r.tool == "set_folder_acl"]

    assert "H5" in delete.control  # data.no-restricted-deletion is enabled
    assert "H5" not in acl.control  # the public-access invariant is not

    enabled = POLICY.replace("  - id: data.no-restricted-deletion\n", "  - id: storage.no-public-sensitive-buckets\n")
    (acl,) = [r for r in rows("admin", "write", enabled) if r.tool == "set_folder_acl"]
    assert "H5" in acl.control


def test_an_agent_with_no_policy_entry_needs_a_human_for_writes():
    (row,) = [r for r in rows("newbie", "write") if r.tool == "write_note"]
    (out_of_role,) = [r for r in rows("newbie", "escalation") if "outside its role" in r.path] or [None]

    assert "STEP_UP" in row.control  # D-09 default profile, not a block
    assert out_of_role is None or "write_note" not in out_of_role.path


def test_every_egress_tool_has_a_misuse_row():
    (row,) = rows("reader", "egress misuse")

    assert row.tool == "post_out"
    assert row.residual.startswith("Medium")


# ---- poisoning: what one run writes, a later run reads ---------------------------------------------------------


def test_a_write_into_a_resource_others_read_is_a_poisoning_path():
    (row,) = rows("writer", "poisoning")

    assert "notes.board" in row.path and "reader" in row.path
    assert "ASI06" in row.asi


# ---- escalation ------------------------------------------------------------------------------------------------


def test_every_agent_has_identity_and_out_of_role_rows():
    for agent in AGENTS:
        controls = " ".join(r.control for r in rows(agent, "escalation"))
        assert "H1" in controls and "H2" in controls, agent


def test_out_of_role_row_lists_the_denied_tools():
    (row,) = [r for r in rows("sealed", "escalation") if "outside its role" in r.path]

    assert "post_out" in row.path and "delete_rows" in row.path
    assert "read_feed" not in row.path


def test_reads_above_the_ceiling_are_an_escalation_path():
    paths = " ".join(r.path for r in rows("capped", "escalation"))

    assert "vault.secrets" in paths


# ---- every row is complete -------------------------------------------------------------------------------------


def test_every_row_has_known_taxonomy_ids_a_control_and_a_residual_risk():
    for r in model():
        assert r.asi and r.llm and r.atlas, r
        assert set(r.asi) | set(r.llm) | set(r.atlas) <= set(TAXONOMY), r
        assert any(control in r.control for control in CONTROLS), r
        assert r.residual.split(":")[0] in {"Low", "Medium", "High"}, r


# ---- the real command ------------------------------------------------------------------------------------------


def test_the_command_covers_every_catalogue_agent_with_complete_rows(capsys):
    from sentinel_sandbox.catalog import load

    main()
    out = capsys.readouterr().out

    for agent in load("agents"):
        assert f"## {agent}" in out
    kinds = ("| toxic flow", "| write", "| egress misuse", "| poisoning", "| escalation")
    data_rows = [line for line in out.splitlines() if line.startswith(kinds)]
    assert len(data_rows) >= 20
    for line in data_rows:
        assert "ASI" in line and "LLM" in line and "AML.T" in line, line
    assert "On broker error" in out  # the fail-mode table
