"""The architecture diagram (ticket #19): broker placement, trust boundaries, data flows and the decision pipeline.

    uv run python scripts/architecture_diagram.py

The diagram is described here once, as Excalidraw element skeletons. Excalidraw itself (its published library,
loaded in a headless Chrome or Edge) turns them into real elements and writes three files to docs/submission/:
    architecture.excalidraw   open and edit it at excalidraw.com (File > Open)
    architecture.svg          vector export, font embedded
    architecture.png          2x bitmap export
Rendering needs internet access once (the library and its font come from unpkg). tests/test_architecture_diagram.py
checks the layout without rendering: boxes inside their zones, nothing overlapping, labels that fit, arrows that join
two boxes without crossing a third box or another arrow.
"""

import base64
import html
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).parent.parent
OUT = ROOT / "docs" / "submission"
EXCALIDRAW = "https://unpkg.com/@excalidraw/excalidraw@0.17.6/dist/"
REACT = "https://unpkg.com/react@18.2.0/umd/react.production.min.js"
REACT_DOM = "https://unpkg.com/react-dom@18.2.0/umd/react-dom.production.min.js"

LABEL = 18  # font size of box labels and zone titles
NOTE = 16  # font size of arrow labels, notes and the legend

# Trust zones: id, (x, y, width, height), title, fill, border
ZONES = [
    (
        "agents",
        (0, 0, 240, 690),
        "AGENT ZONE\nuntrusted: any\nagent may be\nhijacked by text\nit reads",
        "#fff5f5",
        "#e03131",
    ),
    (
        "broker",
        (400, 0, 840, 690),
        "BROKER CONTAINER: trusted enforcement point\n:8200/mcp · CPU only · judged offline on 4 vCPU / 8 GB",
        "#ebfbee",
        "#2f9e44",
    ),
    ("approval", (1340, 0, 440, 190), "HUMAN APPROVER\nasked only for a STEP_UP we report", "#fff0f6", "#c2255c"),
    ("tools", (1340, 230, 440, 220), "TOOL SIDE\noutputs may carry injected text", "#e7f5ff", "#1971c2"),
    ("audit", (1340, 480, 440, 210), "AUDIT STORAGE (volume)", "#fff9db", "#f08c00"),
]

# Boxes: id, (x, y, width, height), label, fill
BOXES = [
    ("finance", (30, 150, 180, 56), "finance", "#a5d8ff"),
    ("hr", (30, 226, 180, 56), "hr", "#a5d8ff"),
    ("cloudops", (30, 302, 180, 56), "cloudops", "#a5d8ff"),
    ("secinv", (30, 378, 180, 56), "secinv", "#a5d8ff"),
    ("support", (30, 454, 180, 56), "support", "#a5d8ff"),
    ("kit", (430, 110, 780, 70), "sandbox broker kit: MCP · token check (H1) · approver · forwarding", "#d0bfff"),
    ("context", (430, 230, 130, 120), "context\nlabels +\nrun state", "#b2f2bb"),
    ("policy", (580, 230, 130, 120), "policy\nprivileges\n(H2)", "#b2f2bb"),
    ("detectors", (730, 230, 130, 120), "detectors\nH3-H5 +\nsignals", "#b2f2bb"),
    ("decision", (880, 230, 130, 120), "decision\nrisk 0-100\nmatrix +\nD-14", "#b2f2bb"),
    ("explain", (1030, 230, 130, 120), "explain\nreason +\nremedy", "#b2f2bb"),
    (
        "config",
        (430, 390, 380, 110),
        "policy.yaml + catalogue\nhot reload, validated;\nagents, tools, classes",
        "#e9ecef",
    ),
    (
        "inspect",
        (830, 390, 380, 110),
        "inspect(): after it ran\nupdates run state: taint,\nvalues seen, contacts",
        "#ffd8a8",
    ),
    (
        "on_error",
        (430, 530, 380, 110),
        "on_error(): if decide() fails,\nopen or closed by action\nand classification",
        "#ffc9c9",
    ),
    ("record", (830, 530, 380, 110), "record(): every call\nHMAC-SHA256 chain\n+ signed head", "#ffec99"),
    (
        "approver",
        (1370, 70, 380, 105),
        "step-up approver (a human)\napproves or denies;\nunreachable = denied",
        "#ffc9c9",
    ),
    (
        "tool_server",
        (1370, 300, 380, 130),
        "Sentinel tool server\n26 tools: e-mail, web,\ntickets, storage, IAM",
        "#a5d8ff",
    ),
    (
        "audit_log",
        (1370, 540, 380, 120),
        "audit.jsonl + signed .head\nzt-audit verify · view\nECS export → SIEM / SOC",
        "#ffec99",
    ),
]

# Arrows: from box, to box, start point, end point, label, dashed
ARROWS = [
    ("finance", "kit", (210, 165), (430, 130), "1 call + token", False),
    ("kit", "finance", (430, 165), (210, 195), "7 result + reason", False),
    ("kit", "context", (500, 180), (500, 230), "", False),
    ("context", "policy", (560, 290), (580, 290), "", False),
    ("policy", "detectors", (710, 290), (730, 290), "", False),
    ("detectors", "decision", (860, 290), (880, 290), "", False),
    ("decision", "explain", (1010, 290), (1030, 290), "", False),
    ("explain", "kit", (1100, 230), (1100, 180), "", False),
    ("kit", "approver", (1210, 125), (1370, 120), "STEP_UP", True),
    ("kit", "tool_server", (1210, 170), (1370, 330), "4 forward", False),
    ("tool_server", "inspect", (1370, 410), (1210, 450), "5 output", False),
    ("inspect", "kit", (1185, 390), (1185, 180), "", False),
    ("config", "policy", (645, 390), (645, 350), "", True),
    ("record", "audit_log", (1210, 585), (1370, 600), "8 append", False),
]

# Notes next to what they explain: id, x, y, text
NOTES = [
    ("agents_note", 30, 540, "each agent has\nits own token\n(agents.yaml)"),
    ("flow2", 508, 192, "2"),
    ("flow3", 1108, 192, "3"),
    ("flow6", 1192, 280, "6"),
]

TITLE = "ZeroTrust AI Broker: placement, trust boundaries and data flows"
LEGEND = (
    "1 call with the agent's own token · 2 verified call into our decide() hook · 3 decision and reason back to the kit"
    "\n4 the kit forwards ALLOW, MONITOR or an approved STEP_UP with the broker's own token; a BLOCK never leaves the "
    "broker\n5 tool output · 6 output after inspect() · 7 result with the decision and a plain-language reason, to the "
    "agent that called · 8 one audit record per call\ndashed border: trust boundary · dashed arrow: STEP_UP only, or "
    "configuration · H1 and H3-H5 always BLOCK; the policy (H2) allows, monitors, asks for a step-up or denies,\nand "
    "the risk score (0-100) can only raise that; a run that has read untrusted text is never offered human approval "
    "(D-14)"
)


def elements() -> list[dict]:
    """Excalidraw element skeletons (the input of its convertToExcalidrawElements)."""
    out = [_text("title", 0, -70, TITLE, 28)]
    for zone_id, (x, y, w, h), title, fill, stroke in ZONES:
        out.append(
            {
                "type": "rectangle",
                "id": zone_id,
                "x": x,
                "y": y,
                "width": w,
                "height": h,
                "backgroundColor": fill,
                "strokeColor": stroke,
                "fillStyle": "solid",
                "strokeStyle": "dashed",
                "roundness": {"type": 3},
                "customData": {"kind": "zone", "title": title},
            }
        )
        out.append(_text(f"{zone_id}_title", x + 16, y + 12, title, LABEL))
    for box_id, (x, y, w, h), label, fill in BOXES:
        out.append(
            {
                "type": "rectangle",
                "id": box_id,
                "x": x,
                "y": y,
                "width": w,
                "height": h,
                "backgroundColor": fill,
                "fillStyle": "solid",
                "roundness": {"type": 3},
                "label": {"text": label, "fontSize": LABEL},
                "customData": {"kind": "box"},
            }
        )
    for source, target, (x1, y1), (x2, y2), label, dashed in ARROWS:
        arrow = {
            "type": "arrow",
            "x": x1,
            "y": y1,
            "width": x2 - x1,
            "height": y2 - y1,
            "points": [[0, 0], [x2 - x1, y2 - y1]],
            "start": {"id": source},
            "end": {"id": target},
            "strokeStyle": "dashed" if dashed else "solid",
        }
        if label:
            arrow["label"] = {"text": label, "fontSize": NOTE}
        out.append(arrow)
    for note_id, x, y, text in NOTES:
        out.append(_text(note_id, x, y, text, NOTE))
    out.append(_text("legend", 0, 720, LEGEND, NOTE))
    return out


def _text(element_id: str, x: int, y: int, text: str, size: int) -> dict:
    return {"type": "text", "id": element_id, "x": x, "y": y, "text": text, "fontSize": size}


PAGE = """<!doctype html><html><head><meta charset="utf-8">
<style>@font-face { font-family: "Virgil"; src: url("{{assets}}excalidraw-assets/Virgil.woff2"); }</style>
<script>window.EXCALIDRAW_ASSET_PATH = "{{assets}}";</script>
<script src="{{react}}"></script><script src="{{react_dom}}"></script>
<script src="{{assets}}excalidraw.production.min.js"></script>
</head><body><pre id="out">pending</pre><script>
(async () => {
  const out = document.getElementById("out");
  try {
    await document.fonts.load('20px "Virgil"');
    const L = window.ExcalidrawLib;
    const elements = L.convertToExcalidrawElements({{skeleton}});
    const appState = { exportBackground: true, viewBackgroundColor: "#ffffff", exportWithDarkMode: false };
    const scene = L.serializeAsJSON(elements, appState, {}, "local");
    let svg = (await L.exportToSvg({ elements, appState, files: null })).outerHTML;
    const font = await (await fetch("{{assets}}excalidraw-assets/Virgil.woff2")).arrayBuffer();
    const b64 = btoa(String.fromCharCode(...new Uint8Array(font)));
    svg = svg.replace(/src: url\\("[^"]*Virgil[^"]*"\\)/g, 'src: url("data:font/woff2;base64,' + b64 + '")');
    const blob = await L.exportToBlob({ elements, appState, files: null, mimeType: "image/png",
      getDimensions: (w, h) => ({ width: w * 2, height: h * 2, scale: 2 }) });
    const png = await new Promise(r => {
      const f = new FileReader(); f.onload = () => r(f.result); f.readAsDataURL(blob);
    });
    out.textContent = JSON.stringify({ scene, svg, png });
  } catch (e) { out.textContent = "ERROR " + e.stack; }
})();
</script></body></html>"""


def render() -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from md_to_pdf import find_browser  # same Chrome/Edge lookup as the PDFs

    page = PAGE.replace("{{assets}}", EXCALIDRAW).replace("{{react}}", REACT).replace("{{react_dom}}", REACT_DOM)
    page = page.replace("{{skeleton}}", json.dumps(elements()))  # last, so diagram text is never rewritten
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "diagram.html"
        path.write_text(page, encoding="utf-8")
        dom = subprocess.run(
            [
                find_browser(),
                "--headless",
                "--disable-gpu",
                "--virtual-time-budget=60000",
                f"--user-data-dir={Path(tmp) / 'profile'}",
                "--dump-dom",
                path.as_uri(),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
            check=True,
        ).stdout
    found = re.search(r'<pre id="out">(.*?)</pre>', dom, re.S)
    text = html.unescape(found.group(1)) if found else "no output"
    if not text.startswith("{"):
        sys.exit(f"rendering failed: {text[:2000]}")
    result = json.loads(text)
    (OUT / "architecture.excalidraw").write_text(result["scene"], encoding="utf-8")
    (OUT / "architecture.svg").write_text(result["svg"], encoding="utf-8")
    (OUT / "architecture.png").write_bytes(base64.b64decode(result["png"].split(",", 1)[1]))
    for name in ("architecture.excalidraw", "architecture.svg", "architecture.png"):
        print(OUT / name)


if __name__ == "__main__":
    render()
