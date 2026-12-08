"""Render a Markdown submission document to an A4 PDF (ticket #20).

    uv run --with markdown python scripts/md_to_pdf.py docs/submission/security-evaluation.md

Writes the PDF next to the Markdown file. Markdown -> HTML with Python-Markdown, then HTML -> PDF by printing it with
a headless Chrome or Edge (set CHROME=/path/to/browser if neither is found). The Markdown file stays the source.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import markdown

CSS = """
@page { size: A4; margin: 14mm 14mm 14mm 14mm; }
body { font-family: "Segoe UI", Arial, sans-serif; font-size: 10pt; line-height: 1.35; color: #111; }
h1 { font-size: 17pt; margin: 0 0 4pt; }
h2 { font-size: 12.5pt; margin: 11pt 0 3pt; border-bottom: 1px solid #bbb; }
p, li { margin: 3pt 0; }
ul, ol { padding-left: 16pt; margin: 3pt 0; }
table { border-collapse: collapse; margin: 4pt 0 6pt; font-size: 8.5pt; width: 100%; page-break-inside: avoid; }
th, td { border: 1px solid #bbb; padding: 1.5pt 4pt; text-align: left; vertical-align: top; }
th { background: #eee; }
code { font-family: Consolas, monospace; font-size: 8.5pt; }
pre { background: #f4f4f4; padding: 4pt 6pt; font-size: 8.5pt; }
"""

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
    body = markdown.markdown(source.read_text(encoding="utf-8"), extensions=["tables", "fenced_code"])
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
