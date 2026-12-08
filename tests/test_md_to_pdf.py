"""scripts/md_to_pdf.py renders the submission PDFs. The problem statement requires A4 and a minimum 11 pt font for
the proposal and the security evaluation report, so no text in the stylesheet may be set smaller (ticket #18).
"""

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "md_to_pdf.py"


def stylesheet() -> str:
    spec = importlib.util.spec_from_file_location("md_to_pdf", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.CSS


def test_page_is_a4():
    assert re.search(r"size:\s*A4", stylesheet())


def test_no_text_below_11pt():
    sizes = re.findall(r"font-size:\s*([\d.]+)(\w+)", stylesheet())
    assert sizes, "the stylesheet sets no font size"
    for value, unit in sizes:
        assert unit == "pt", f"font-size in {unit}: only pt can be checked against the 11 pt minimum"
        assert float(value) >= 11, f"font-size {value}pt is below the 11 pt minimum"


def test_submission_documents_set_no_font_size_of_their_own():
    # Raw HTML (the proposal's SVG diagram) is passed through, so a size set there would bypass the stylesheet.
    for document in (ROOT / "docs" / "submission").glob("*.md"):
        text = document.read_text(encoding="utf-8")
        assert not re.search(r"font-size|font:|style=", text), f"{document.name} sets its own font size"
