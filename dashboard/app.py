"""SOC dashboard for the broker's audit log (SPEC section 11, ticket #27).

    uv run python dashboard/app.py [--log PATH] [--port 8050] [--refresh 3]

Then open http://127.0.0.1:8050. Reads $AUDIT_DIR/audit.jsonl by default (AUDIT_DIR defaults to ./audit, as for the
broker and zt-audit) and refreshes while the broker writes; only what changed is redrawn. It only reads: the log, and
the HMAC key to check the chain the same way `zt-audit verify` does.

Where things are: zt_broker/soc.py computes everything shown; dashboard/views.py turns it into Mantine components;
this file lays them out and wires the live updates; assets/ holds the table's badge and risk-bar cells and a little CSS.
"""

import argparse
import os
from pathlib import Path

import dash_ag_grid as dag
import dash_mantine_components as dmc
import views
from dash import Dash, Input, Output, State, _dash_renderer, ctx, dcc, no_update

from zt_broker import soc
from zt_broker.audit.chain import LOG_NAME, default_audit_dir
from zt_broker.audit.cli import find_key, read_records

LOG = Path(os.environ.get("ZT_DASHBOARD_LOG", default_audit_dir() / LOG_NAME))
REFRESH_SECONDS = int(os.environ.get("ZT_DASHBOARD_REFRESH", "3"))
CHAIN = {
    "intact": ("Chain verified", "brand", "tabler:shield-check"),
    "tampered": ("Chain broken", views.DANGER, "tabler:shield-x"),
}

_cache: dict = {}


def load() -> list[dict]:
    """The log's records, re-read only when the file changed."""
    try:
        stat = LOG.stat()
    except OSError:
        return []
    key = (str(LOG), stat.st_mtime_ns, stat.st_size)
    if _cache.get("key") != key:
        _cache.update(key=key, records=list(read_records(LOG)))
    return _cache["records"]


# ---- layout ------------------------------------------------------------------------------------------------------

GRID_OPTIONS = {
    "rowSelection": {"mode": "singleRow", "checkboxes": False, "enableClickSelection": True},
    "animateRows": True,
    "rowHeight": 42,
    "headerHeight": 40,
    "suppressCellFocus": True,
    "tooltipShowDelay": 400,
    "localeText": {"noRowsToShow": "No calls match these filters."},  # plain text: no HTML template
}
SORTABLE = {"sortable": True, "resizable": True}
MONO = {"fontFamily": "var(--mantine-font-family-monospace)", "fontSize": "12px"}

ACTIVITY_COLUMNS = [
    {"field": "time", "headerName": "Time", "width": 100, **SORTABLE},
    {"field": "agent", "headerName": "Agent", "width": 120, **SORTABLE},
    {"field": "tool", "headerName": "Tool", "width": 210, "cellStyle": MONO, **SORTABLE},
    {"field": "decision", "headerName": "Decision", "width": 130, "cellRenderer": "DecisionBadge", **SORTABLE},
    {"field": "risk", "headerName": "Risk", "width": 150, "cellRenderer": "RiskBar", **SORTABLE},
    {"field": "trust", "headerName": "Trust", "width": 90, "type": "rightAligned", **SORTABLE},
    {"field": "reason", "headerName": "Reason", "flex": 1, "minWidth": 260, "tooltipField": "reason", **SORTABLE},
]
BLOCKED_COLUMNS = [
    {"field": "time", "headerName": "Time", "width": 100, **SORTABLE},
    {"field": "agent", "headerName": "Agent", "width": 120, **SORTABLE},
    {"field": "tool", "headerName": "Tool", "width": 210, "cellStyle": MONO, **SORTABLE},
    {"field": "why", "headerName": "Why it was stopped", "flex": 1, "minWidth": 280, "tooltipField": "why", **SORTABLE},
    {"field": "rule", "headerName": "Deciding rule", "width": 260, "cellStyle": MONO, **SORTABLE},
    {"field": "risk", "headerName": "Risk", "width": 150, "cellRenderer": "RiskBar", **SORTABLE},
]


def grid(grid_id: str, columns: list[dict]) -> dag.AgGrid:
    return dag.AgGrid(
        id=grid_id,
        columnDefs=columns,
        rowData=[],
        getRowId="params.data.id",  # rows update in place on refresh: selection and scroll stay put
        className="zt-grid",  # dark colours: assets/style.css
        dashGridOptions=GRID_OPTIONS,
        style={"height": 520},
    )


def card(title: str, body) -> dmc.Paper:
    return dmc.Paper(withBorder=True, radius="md", p="md", h="100%", children=[dmc.Text(title, fw=600, mb="sm"), body])


header = dmc.Container(
    size="xl",
    h="100%",
    children=dmc.Group(
        justify="space-between",
        h="100%",
        children=[
            dmc.Group(
                gap="sm",
                children=[
                    dmc.Image(src="/assets/mark.svg", w=34, h=34, alt="ZeroTrust AI Broker"),  # the landing page's mark
                    dmc.Stack(
                        gap=0,
                        children=[
                            dmc.Text("Security operations", fw=700, size="lg", lh=1.2),
                            dmc.Text("ZeroTrust AI Broker", size="xs", c="dimmed"),
                        ],
                    ),
                ],
            ),
            dmc.Group(
                gap="md",
                children=[
                    dmc.Tooltip(
                        id="chain-tip",
                        label="",
                        multiline=True,
                        w=280,
                        children=dmc.Badge(id="chain", variant="light", size="lg", radius="sm"),
                    ),
                    dmc.Group(
                        gap=6, children=[dmc.Box(className="live-dot"), dmc.Text(id="updated", size="xs", c="dimmed")]
                    ),
                ],
            ),
        ],
    ),
)

activity_tab = dmc.Stack(
    gap="sm",
    children=[
        dmc.Group(
            gap="sm",
            children=[
                dmc.TextInput(
                    id="search",
                    placeholder="Search tool, agent or reason",
                    leftSection=views.icon("tabler:search"),
                    w=300,
                    debounce=250,
                ),
                dmc.SegmentedControl(
                    id="decision",
                    value="ALL",
                    data=[{"value": "ALL", "label": "All"}]
                    + [{"value": d, "label": views.LABEL[d]} for d in views.VERDICTS],
                ),
                dmc.Select(id="agent", placeholder="All agents", clearable=True, data=[], w=180),
            ],
        ),
        grid("activity", ACTIVITY_COLUMNS),
        dmc.Text("Click a row to see why the broker decided what it did.", size="xs", c="dimmed"),
    ],
)

blocked_tab = dmc.Stack(
    gap="sm",
    children=[
        grid("blocked", BLOCKED_COLUMNS),
        dmc.Text("Click a row for its signals, rules, arguments and what to do instead.", size="xs", c="dimmed"),
    ],
)

chart = dmc.BarChart(
    id="chart",
    h=260,
    dataKey="minute",
    data=[],
    type="stacked",
    series=views.CHART_SERIES,
    withLegend=True,
    legendProps={"verticalAlign": "bottom"},
    gridAxis="y",
    tickLine="none",
)

main = dmc.Container(
    size="xl",
    py="lg",
    children=[
        dmc.Grid(
            gap="md",
            children=[
                dmc.GridCol(span={"base": 12, "lg": 5}, children=card("How calls were decided", dmc.Box(id="summary"))),
                dmc.GridCol(
                    span={"base": 12, "lg": 7},
                    children=card("Decisions per minute", chart),
                ),
            ],
        ),
        dmc.Grid(
            mt="md",
            gap="md",
            children=[
                dmc.GridCol(
                    span=12,
                    children=card(
                        "Agents", dmc.SimpleGrid(id="agents", cols={"base": 1, "sm": 2, "lg": 3}, spacing="xl")
                    ),
                ),
            ],
        ),
        dmc.Paper(
            withBorder=True,
            radius="md",
            p="md",
            mt="md",
            children=dmc.Tabs(
                value="activity",
                children=[
                    dmc.TabsList(
                        [
                            dmc.TabsTab("Activity", value="activity", leftSection=views.icon("tabler:list")),
                            dmc.TabsTab(
                                "Blocked",
                                value="blocked",
                                leftSection=views.icon("tabler:shield-x"),
                                rightSection=dmc.Badge(
                                    id="blocked-count", size="xs", color=views.DANGER, variant="light"
                                ),
                            ),
                            dmc.TabsTab("Policy", value="policy", leftSection=views.icon("tabler:file-settings")),
                        ]
                    ),
                    dmc.TabsPanel(activity_tab, value="activity", pt="md"),
                    dmc.TabsPanel(blocked_tab, value="blocked", pt="md"),
                    dmc.TabsPanel(dmc.Box(id="timeline", p="sm"), value="policy", pt="md"),
                ],
            ),
        ),
    ],
)

_dash_renderer._set_react_version("19.2.4")  # Mantine components 3 need React 19; Dash 4.5 defaults to 18
app = Dash(__name__, title="Security operations", update_title=None)
app.index_string = app.index_string.replace(
    "{%css%}",
    '{%css%}<link rel="icon" href="/assets/mark.svg" type="image/svg+xml">'
    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400..700&'
    'family=JetBrains+Mono:wght@400..600&display=swap">',
)
app.layout = dmc.MantineProvider(
    theme={
        "primaryColor": "brand",  # the logo's green, as a 10-shade scale (shade 6 is views.BRAND)
        "defaultRadius": "md",
        # A soft slate dark scale (text to page background), less harsh than black: page #101216, cards #1a1d23
        "colors": {
            "brand": [
                "#e6f5f0",
                "#c6e9de",
                "#a2dbc9",
                "#7dccb3",
                "#5cbf9f",
                "#4bb093",
                "#3f9e86",
                "#33826e",
                "#286656",
                "#1c4a3e",
            ],
            "dark": [
                "#d5d7dc",
                "#b1b5bf",
                "#8b919d",
                "#666d7a",
                "#3a3f4a",
                "#2c3039",
                "#22252d",
                "#1a1d23",
                "#15171c",
                "#101216",
            ],
        },
        "fontFamily": "Inter, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif",
        "fontFamilyMonospace": "'JetBrains Mono', ui-monospace, Consolas, monospace",
        "headings": {"fontFamily": "Inter, system-ui, sans-serif"},
        "components": {"Badge": {"styles": {"root": {"textTransform": "none", "fontWeight": 600}}}},
    },
    forceColorScheme="dark",
    children=[
        dcc.Interval(id="tick", interval=REFRESH_SECONDS * 1000),
        dmc.AppShell(
            header={"height": 64},
            padding=0,
            bg="dark.9",
            children=[dmc.AppShellHeader(header), dmc.AppShellMain(main)],
        ),
        dmc.Drawer(id="drawer", position="right", size=560, padding="lg", title="Call details", opened=False),
    ],
)


# ---- live updates ------------------------------------------------------------------------------------------------


@app.callback(
    Output("chain", "children"),
    Output("chain", "color"),
    Output("chain", "leftSection"),
    Output("chain-tip", "label"),
    Output("updated", "children"),
    Output("summary", "children"),
    Output("chart", "data"),
    Output("agents", "children"),
    Output("timeline", "children"),
    Output("blocked-count", "children"),
    Output("agent", "data"),
    Input("tick", "n_intervals"),
)
def refresh(_):
    """Header, summary, chart, agents and policy timeline, on every tick."""
    records = load()
    if LOG.is_file():
        badge = soc.integrity(LOG, find_key(None))
    else:
        badge = {"state": "missing", "text": f"No audit log at {LOG} yet: start the broker, or pass --log."}
    label, colour, icon_name = CHAIN.get(badge["state"], ("Chain not checked", views.WARN, "tabler:shield-question"))
    gauges = soc.agent_gauges(records)
    blocked = sum(1 for r in soc.calls(records) if r.get("decision") == "BLOCK")
    updated = f"Live · {len(records):,} records · every {REFRESH_SECONDS} s" if records else "Waiting for the audit log"
    return (
        label,
        colour,
        views.icon(icon_name),
        badge["text"],
        updated,
        views.summary(records),
        views.chart_rows(records),
        views.agent_rows(gauges),
        views.reload_timeline(soc.reloads(records)),
        f"{blocked:,}",
        sorted(gauges),
    )


@app.callback(
    Output("activity", "rowData"),
    Output("blocked", "rowData"),
    Input("tick", "n_intervals"),
    Input("search", "value"),
    Input("decision", "value"),
    Input("agent", "value"),
)
def tables(_, search, decision, agent):
    """The two tables, on every tick and whenever a filter changes."""
    records = load()
    decisions = None if decision in (None, "ALL") else {decision}
    activity = [{**r, "id": str(r["seq"])} for r in soc.feed_rows(records, decisions, agent, search or "", limit=1000)]
    blocked = [
        {
            "seq": c["seq"],
            "id": str(c["seq"]),  # AG Grid wants row ids as strings
            "time": str(c["ts"] or "")[11:19],
            "agent": c["agent"],
            "tool": c["tool"],
            "why": c["summary"],
            "rule": (c["rules"] or ["-"])[0],
            "risk": c["risk"],
        }
        for c in soc.blocked_cards(records, limit=1000)
    ]
    return activity, blocked


@app.callback(
    Output("drawer", "opened"),
    Output("drawer", "children"),
    Input("activity", "cellClicked"),
    Input("blocked", "cellClicked"),
    State("drawer", "opened"),
    prevent_initial_call=True,
)
def open_details(activity_click, blocked_click, _opened):
    """A clicked row opens its full record in the side drawer."""
    clicked = activity_click if ctx.triggered_id == "activity" else blocked_click
    if not clicked or clicked.get("rowId") is None:
        return no_update, no_update
    seq = int(clicked["rowId"])
    record = next((r for r in load() if r.get("seq") == seq), None)
    if record is None:
        return no_update, no_update
    return True, views.details(record)


def main_cli() -> None:
    global LOG, REFRESH_SECONDS
    parser = argparse.ArgumentParser(description="SOC dashboard for the broker's audit log")
    parser.add_argument("--log", type=Path, default=LOG, help="audit log to show (default: $AUDIT_DIR/audit.jsonl)")
    parser.add_argument("--port", type=int, default=8050)
    parser.add_argument("--refresh", type=int, default=REFRESH_SECONDS, help="seconds between updates")
    args = parser.parse_args()
    LOG, REFRESH_SECONDS = args.log, args.refresh
    app.layout.children[0].interval = REFRESH_SECONDS * 1000
    print(f"SOC dashboard: http://127.0.0.1:{args.port}  (log: {LOG})")
    app.run(host="127.0.0.1", port=args.port, debug=False)


if __name__ == "__main__":
    main_cli()
