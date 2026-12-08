"""The architecture diagram (ticket #19), checked on the Excalidraw elements scripts/architecture_diagram.py builds,
before any rendering: the picture must stay readable and truthful after an edit.
"""

import importlib.util
from itertools import combinations
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "scripts" / "architecture_diagram.py"


def load():
    spec = importlib.util.spec_from_file_location("architecture_diagram", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def elements():
    return load().elements()


def rect(e):
    return (e["x"], e["y"], e["x"] + e["width"], e["y"] + e["height"])


def inside(inner, outer):
    return outer[0] <= inner[0] and outer[1] <= inner[1] and inner[2] <= outer[2] and inner[3] <= outer[3]


def overlap(a, b):
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def zones():
    return [e for e in elements() if e.get("customData", {}).get("kind") == "zone"]


def boxes():
    return [e for e in elements() if e.get("customData", {}).get("kind") == "box"]


def arrows():
    return [e for e in elements() if e["type"] == "arrow"]


def test_the_four_trust_zones_are_drawn():
    titles = " ".join(z["customData"]["title"].lower() for z in zones())
    for zone in ("agent", "broker", "tool", "audit"):
        assert zone in titles


def test_every_box_sits_inside_exactly_one_zone():
    for box in boxes():
        holders = [z for z in zones() if inside(rect(box), rect(z))]
        assert len(holders) == 1, f"{box['id']} is inside {len(holders)} zones"


def test_no_two_boxes_or_zones_overlap():
    for a, b in combinations(boxes(), 2):
        assert not overlap(rect(a), rect(b)), f"{a['id']} overlaps {b['id']}"
    for a, b in combinations(zones(), 2):
        assert not overlap(rect(a), rect(b)), f"{a['id']} overlaps {b['id']}"


def test_every_arrow_joins_two_boxes():
    ids = {b["id"] for b in boxes()}
    for arrow in arrows():
        assert arrow["start"]["id"] in ids and arrow["end"]["id"] in ids, arrow.get("label")


CHAR_WIDTH = 0.62  # Virgil, the hand-drawn font: average glyph width as a share of the font size (generous)
LINE_HEIGHT = 1.25


def test_every_label_fits_its_box():
    for box in boxes():
        label = box["label"]
        lines = label["text"].split("\n")
        width = max(len(line) for line in lines) * label["fontSize"] * CHAR_WIDTH
        height = len(lines) * label["fontSize"] * LINE_HEIGHT
        assert width <= box["width"] - 12, f"{box['id']}: label {width:.0f}px wide in a {box['width']}px box"
        assert height <= box["height"] - 12, f"{box['id']}: label {height:.0f}px tall in a {box['height']}px box"


def test_zone_titles_fit_their_zone():
    by_id = {z["id"]: z for z in zones()}
    for text in elements():
        if text["type"] == "text" and text["id"].endswith("_title"):
            zone = by_id[text["id"].removesuffix("_title")]
            widest = max(len(line) for line in text["text"].split("\n")) * text["fontSize"] * CHAR_WIDTH
            assert text["x"] + widest <= zone["x"] + zone["width"], f"{zone['id']} title is wider than the zone"
            first_box = min(
                (b["y"] for b in boxes() if inside(rect(b), rect(zone))), default=zone["y"] + zone["height"]
            )
            title_bottom = text["y"] + len(text["text"].split("\n")) * text["fontSize"] * LINE_HEIGHT
            assert title_bottom <= first_box, f"{zone['id']} title runs into its first box"


def crosses(p, q, r):
    """Does the segment p-q pass through the inside of rectangle r? (Liang-Barsky clipping)"""
    (x1, y1), (x2, y2) = p, q
    dx, dy = x2 - x1, y2 - y1
    t0, t1 = 0.0, 1.0
    for edge_p, edge_q in ((-dx, x1 - r[0]), (dx, r[2] - x1), (-dy, y1 - r[1]), (dy, r[3] - y1)):
        if edge_p == 0:
            if edge_q <= 0:
                return False
            continue
        t = edge_q / edge_p
        if edge_p < 0:
            t0 = max(t0, t)
        else:
            t1 = min(t1, t)
    return t1 - t0 > 1e-6


def test_no_arrow_runs_through_a_box_it_does_not_join():
    for arrow in arrows():
        start, end = ends(arrow)
        for box in boxes():
            if box["id"] in (arrow["start"]["id"], arrow["end"]["id"]):
                continue
            assert not crosses(start, end, rect(box)), (
                f"arrow {arrow['start']['id']}->{arrow['end']['id']} crosses {box['id']}"
            )


def ends(arrow):
    return (arrow["x"], arrow["y"]), (arrow["x"] + arrow["width"], arrow["y"] + arrow["height"])


def segments_cross(a, b):
    """Proper crossing of two segments (touching at an end does not count)."""

    def side(p, q, r):
        return (q[0] - p[0]) * (r[1] - p[1]) - (q[1] - p[1]) * (r[0] - p[0])

    (p1, p2), (p3, p4) = a, b
    d1, d2, d3, d4 = side(p3, p4, p1), side(p3, p4, p2), side(p1, p2, p3), side(p1, p2, p4)
    return d1 * d2 < 0 and d3 * d4 < 0


def test_no_two_arrows_cross():
    for a, b in combinations(arrows(), 2):
        assert not segments_cross(ends(a), ends(b)), (
            f"{a['start']['id']}->{a['end']['id']} crosses {b['start']['id']}->{b['end']['id']}"
        )


def test_arrow_labels_leave_the_arrowheads_visible():
    for arrow in arrows():
        if "label" in arrow:
            (x1, y1), (x2, y2) = ends(arrow)
            length = ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5
            text = arrow["label"]["text"]
            needed = len(text) * arrow["label"]["fontSize"] * CHAR_WIDTH + 40
            assert length >= needed, f"label {text!r} needs {needed:.0f}px, arrow is {length:.0f}px"


def on_edge(point, r):
    x, y = point
    within_x, within_y = r[0] <= x <= r[2], r[1] <= y <= r[3]
    return (within_y and x in (r[0], r[2])) or (within_x and y in (r[1], r[3]))


def test_every_arrow_starts_and_ends_on_the_edges_of_its_boxes():
    by_id = {b["id"]: b for b in boxes()}
    for arrow in arrows():
        start, end = ends(arrow)
        source, target = by_id[arrow["start"]["id"]], by_id[arrow["end"]["id"]]
        assert on_edge(start, rect(source)), f"arrow from {source['id']} does not start on its edge"
        assert on_edge(end, rect(target)), f"arrow to {target['id']} does not end on its edge"


def test_the_approver_has_its_own_trust_zone():
    approver = next(b for b in boxes() if b["id"] == "approver")
    zone = next(z for z in zones() if inside(rect(approver), rect(z)))
    assert [b["id"] for b in boxes() if inside(rect(b), rect(zone))] == ["approver"]


def test_the_result_goes_back_to_the_agent_that_called():
    agents = {"finance", "hr", "cloudops", "secinv", "support"}
    callers = {a["start"]["id"] for a in arrows() if a["start"]["id"] in agents}
    answered = {a["end"]["id"] for a in arrows() if a["end"]["id"] in agents}
    assert callers and callers == answered


def test_the_kit_not_our_hooks_forwards_calls_and_asks_the_approver():
    into = {(a["start"]["id"], a["end"]["id"]) for a in arrows()}
    assert ("kit", "tool_server") in into and ("kit", "approver") in into
    assert ("inspect", "kit") in into, "the checked output goes back through the kit"
