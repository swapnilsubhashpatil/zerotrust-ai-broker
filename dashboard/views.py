"""The SOC dashboard's components (Mantine), built from what zt_broker/soc.py computes. Tested in
tests/test_dashboard_views.py. Text from the audit log is passed as component text, which React escapes: nothing here
renders HTML.
"""

import json

import dash_mantine_components as dmc
from dash_iconify import DashIconify

from zt_broker import soc
from zt_broker.decision import SEVERITY

VERDICTS = list(SEVERITY)  # ALLOW, MONITOR, STEP_UP, BLOCK
# Three hues at most, taken from the logo and muted to one brightness for the dark page (60-30-10: greys carry the
# page, green the normal state, amber and rust the few things that need a look).
BRAND = "#3f9e86"  # the shield's green: allowed, healthy, verified
WARN = "#e0a43a"  # the logo's sun: flagged, low trust
DANGER = "#e06a4e"  # the logo's rust: blocked, broken
NEUTRAL = "#8b919d"  # grey, not a hue: sent to a human
COLOUR = {"ALLOW": BRAND, "MONITOR": WARN, "STEP_UP": NEUTRAL, "BLOCK": DANGER}
LABEL = {"ALLOW": "Allowed", "MONITOR": "Flagged", "STEP_UP": "Sent to a human", "BLOCK": "Blocked"}
LOW_TRUST = 60  # below this, Adaptive Trust turns ALLOW into MONITOR (zt_broker/trust.py)


def icon(name: str, size: int = 16) -> DashIconify:
    return DashIconify(icon=name, width=size)


# ---- summary -----------------------------------------------------------------------------------------------------


def summary(records: list[dict]):
    """How every tool call was decided: a donut of the split (total in the middle) and the plain numbers beside it."""
    calls = soc.calls(records)
    total = len(calls)
    if not total:
        return dmc.Text("No tool calls yet. Start the broker and run a task.", c="dimmed", size="sm")
    count = {d: sum(1 for r in calls if r.get("decision") == d) for d in VERDICTS}
    donut = dmc.DonutChart(
        data=[{"name": LABEL[d], "value": count[d], "color": COLOUR[d]} for d in VERDICTS if count[d]],
        chartLabel=f"{total:,} calls",
        size=150,
        thickness=18,
        paddingAngle=2,
        withTooltip=True,
        tooltipDataSource="segment",
    )
    stats = dmc.SimpleGrid(
        cols=2,
        spacing="lg",
        verticalSpacing="md",
        children=[
            dmc.Stack(
                gap=2,
                children=[
                    dmc.Group(
                        gap=6,
                        children=[
                            dmc.Box(w=8, h=8, bg=COLOUR[d], style={"borderRadius": "50%"}),
                            dmc.Text(LABEL[d], size="sm", c="dimmed"),
                        ],
                    ),
                    dmc.Group(
                        gap=8,
                        align="baseline",
                        children=[
                            dmc.Text(f"{count[d]:,}", fz=24, fw=650, lh=1.1),
                            dmc.Text(f"{count[d] / total:.0%}", size="sm", c="dimmed"),
                        ],
                    ),
                ],
            )
            for d in VERDICTS
        ],
    )
    return dmc.Group(gap=40, align="center", wrap="nowrap", children=[donut, stats])


# ---- chart -------------------------------------------------------------------------------------------------------


def chart_rows(records: list[dict]) -> list[dict]:
    return [{"minute": m["minute"], **{LABEL[d]: m[d] for d in VERDICTS}} for m in soc.per_minute(records)]


CHART_SERIES = [{"name": LABEL[d], "color": COLOUR[d]} for d in VERDICTS]


# ---- agents ------------------------------------------------------------------------------------------------------


def agent_rows(gauges: dict) -> list:
    """One row per agent: trust bar (as last recorded), peak risk, decisions."""
    if not gauges:
        return [dmc.Text("No agent has made a call yet.", c="dimmed", size="sm")]
    rows = []
    for agent, g in sorted(gauges.items()):
        trust = g["trust"]
        if trust is None:
            trust_part = dmc.Text("Trust not recorded", size="xs", c="dimmed")
        else:
            low = trust < LOW_TRUST
            trust_part = dmc.Stack(
                gap=4,
                children=[
                    dmc.Group(
                        justify="space-between",
                        children=[
                            dmc.Text("Trust", size="xs", c="dimmed"),
                            dmc.Group(
                                gap=6,
                                children=[
                                    dmc.Text("Low", size="xs", c=WARN, fw=600) if low else None,
                                    dmc.Text(str(trust), size="xs", fw=600),
                                ],
                            ),
                        ],
                    ),
                    dmc.Progress(value=trust, color=WARN if low else BRAND, size="sm", radius="xl"),
                ],
            )
        counts = g["decisions"]
        rows.append(
            dmc.Stack(
                gap=6,
                children=[
                    dmc.Group(
                        justify="space-between",
                        children=[
                            dmc.Text(agent, fw=600, size="sm"),
                            dmc.Text(f"{g['calls']:,} calls · peak risk {g['peak_risk']:g}", size="xs", c="dimmed"),
                        ],
                    ),
                    trust_part,
                    dmc.Text(
                        " · ".join(f"{counts[d]:,} {LABEL[d].lower()}" for d in VERDICTS if counts[d]),
                        size="xs",
                        c="dimmed",
                    ),
                ],
            )
        )
    return rows


# ---- details drawer ----------------------------------------------------------------------------------------------


def details(record: dict):
    """Everything the audit log says about one call, for the side drawer."""
    decision = record.get("decision")
    signals = record.get("signals") or []
    rules = record.get("policy_ids") or []
    return dmc.Stack(
        gap="md",
        children=[
            dmc.Group(
                gap="xs",
                children=[
                    dmc.Tooltip(
                        label=f"Broker decision: {decision}",
                        children=dmc.Badge(
                            LABEL.get(decision, str(decision)), color=COLOUR.get(decision, "gray"), variant="filled"
                        ),
                    ),
                    dmc.Text(str(record.get("agent")), fw=600),
                    dmc.Text("called", c="dimmed"),
                    dmc.Code(str(record.get("tool"))),
                ],
            ),
            dmc.Text(
                f"{str(record.get('ts', ''))[:19].replace('T', ' ')} · run {record.get('run_id') or '-'}",
                size="xs",
                c="dimmed",
            ),
            dmc.Text(str(record.get("summary") or record.get("reason") or ""), fw=500),
            dmc.Alert(
                str(record["remediation"]),
                title="What to do instead",
                color=BRAND,
                variant="light",
                icon=icon("tabler:bulb"),
            )
            if record.get("remediation")
            else None,
            dmc.SimpleGrid(
                cols=3,
                children=[
                    _fact("Risk", record.get("risk_score")),
                    _fact("Trust", record.get("trust_score")),
                    _fact("Executed", "yes" if record.get("executed") else "no"),
                ],
            ),
            _section("Signals", [_signal(s) for s in signals] or [dmc.Text("None", size="sm", c="dimmed")]),
            _section(
                "Rules",
                [dmc.Group(gap=6, children=[dmc.Code(str(r)) for r in rules])]
                if rules
                else [dmc.Text("None", size="sm", c="dimmed")],
            ),
            _section(
                "Arguments",
                [
                    dmc.CodeHighlight(
                        code=json.dumps(record.get("args") or {}, indent=2, ensure_ascii=False),
                        language="json",
                        withCopyButton=True,
                    )
                ],
            ),
        ],
    )


def _fact(label: str, value) -> dmc.Paper:
    shown = "-" if value is None else f"{value:g}" if isinstance(value, float) else str(value)
    return dmc.Paper(
        withBorder=True,
        radius="md",
        p="xs",
        children=[dmc.Text(label, size="xs", c="dimmed"), dmc.Text(shown, fw=600)],
    )


def _signal(signal: dict) -> dmc.Group:
    score = signal.get("score")
    shown = f"{score:.2f}" if isinstance(score, float) else str(score)
    return dmc.Group(
        wrap="nowrap",
        align="flex-start",
        gap="sm",
        children=[
            dmc.Code(f"{signal.get('id')} {shown}", miw=150),
            dmc.Text(str(signal.get("detail") or ""), size="sm"),
        ],
    )


def _section(title: str, children: list) -> dmc.Stack:
    return dmc.Stack(gap=6, children=[dmc.Text(title, size="sm", fw=600), *children])


# ---- policy timeline ---------------------------------------------------------------------------------------------


def reload_timeline(entries: list[dict]):
    if not entries:
        return dmc.Text("No policy edits since this log began.", c="dimmed", size="sm")
    items = []
    for e in reversed(entries):
        version = f"v{e['version']}" if e["version"] is not None else "none"
        title = f"Policy {version} applied" if e["applied"] else f"Edit rejected, {version} kept"
        items.append(
            dmc.TimelineItem(
                title=title,
                bullet=icon("tabler:check" if e["applied"] else "tabler:x", 12),
                color=BRAND if e["applied"] else DANGER,
                children=[
                    dmc.Text(str(e["ts"] or "")[11:19], size="xs", c="dimmed"),
                    dmc.Text(str(e["error"]), size="sm", c=DANGER) if e["error"] else None,
                ],
            )
        )
    return dmc.Timeline(active=len(items), bulletSize=22, lineWidth=2, children=items)
