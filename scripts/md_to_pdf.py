"""Render a Markdown submission document to an A4 PDF (tickets #18, #20).

    uv run --with markdown python scripts/md_to_pdf.py docs/submission/proposal.md

Writes the PDF next to the Markdown file. Markdown -> HTML with Python-Markdown, then HTML -> PDF by printing it with
a headless Chrome or Edge (set CHROME=/path/to/browser if neither is found). The Markdown file stays the source.
The problem statement asks for A4 and a minimum 11 pt font, so no text below is set smaller (tests/test_md_to_pdf.py).
Raw HTML in the Markdown (e.g. an inline SVG diagram) is passed through.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# The smallest text size. 11.3pt, not 11pt: Chrome rounds sizes per font when it prints (Segoe UI at 11.1pt comes
# out as 10.94pt in the PDF); 11.3pt measures 11.13pt, safely above the 11pt minimum.
TEXT = "11.3pt"
# Layout helpers a document can use through raw HTML (md_in_html: add markdown="1" to process Markdown inside):
#   <div class="info">  a shaded box with a navy bar (links, key facts)
#   <div class="cols">  two columns side by side
#   <p class="caption"> a grey figure caption
CSS = """
@page { size: A4; margin: 13mm 14mm 13mm 14mm; }
body { font-family: "Segoe UI", Arial, sans-serif; font-size: TEXT; line-height: 1.32; color: #1f2328; }
h1 { font-size: 20pt; margin: 0 0 2pt; color: #0b2545; }
h2 { font-size: 14pt; margin: 12pt 0 5pt; padding-bottom: 2pt; color: #0b2545; border-bottom: 1.5px solid #5b9bd5; }
h3 { font-size: TEXT; margin: 8pt 0 3pt; color: #0b2545; }
p, li { margin: 3pt 0; }
ul, ol { padding-left: 15pt; margin: 3pt 0; }
strong { color: #0b2545; }
table { border-collapse: collapse; margin: 5pt 0 6pt; font-size: TEXT; width: 100%; }
tr { page-break-inside: avoid; }
th { background: #0b2545; color: #fff; font-weight: 600; text-align: left; padding: 2pt 5pt; }
td { border: 1px solid #c9d3df; padding: 2pt 5pt; text-align: left; vertical-align: top; }
tr:nth-child(even) td { background: #f5f8fc; }
code { font-family: Consolas, monospace; font-size: TEXT; background: #eef1f5; padding: 0 2px; border-radius: 3px; }
pre { background: #f6f8fa; border: 1px solid #dde3ea; border-radius: 4px; padding: 4pt 7pt; margin: 4pt 0;
      font-size: TEXT; white-space: pre-wrap; line-height: 1.25; }
pre code { background: none; padding: 0; }
blockquote { margin: 5pt 0; padding: 4pt 9pt; background: #fff6e5; border-left: 4px solid #e8a33d; }
.info { background: #eef4fb; border-left: 4px solid #0b2545; padding: 5pt 10pt; margin: 6pt 0 4pt; }
.cols { display: grid; grid-template-columns: 1fr 1fr; gap: 14pt; break-inside: avoid; }
pre, blockquote, .info, svg { break-inside: avoid; }
h2, h3 { break-after: avoid; }
pre, code { overflow-wrap: anywhere; }  /* a line wider than the page makes Chrome shrink the whole page */
.caption { color: #5b6472; margin: 2pt 0 8pt; }
svg { display: block; margin: 4pt auto 0; }
svg text { font-size: TEXT; }
""".replace("TEXT", TEXT)

BROWSERS = [
    "chrome",
    "google-chrome",
    "chromium",
    "msedge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_browser() -> str:
    candidates = [os.environ["CHROME"]] if "CHROME" in os.environ else BROWSERS
    for name in candidates:
        found = shutil.which(name) or (name if Path(name).is_file() else None)
        if found:
            return found
    sys.exit("no Chrome or Edge found; set CHROME=/path/to/browser")


def main(source: Path) -> None:
    import markdown  # only needed to render (uv run --with markdown); the tests read CSS without it

    body = markdown.markdown(source.read_text(encoding="utf-8"), extensions=["tables", "fenced_code", "md_in_html"])
    html = f'<!doctype html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>{body}</body></html>'
    target = source.with_suffix(".pdf").resolve()
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "page.html"
        page.write_text(html, encoding="utf-8")
        subprocess.run(
            [
                find_browser(),
                "--headless",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--user-data-dir={Path(tmp) / 'profile'}",
                f"--print-to-pdf={target}",
                page.as_uri(),
            ],
            check=True,
            capture_output=True,
        )
    print(target)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
