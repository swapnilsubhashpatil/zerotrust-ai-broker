"""Guards on the source itself: a stray control character (e.g. a backspace where a regex meant \b) silently
changes what a detector matches, and has happened twice while editing."""

from pathlib import Path

SOURCE = Path(__file__).parent.parent / "broker"


def test_no_control_characters_in_broker_source():
    bad = []
    for path in SOURCE.rglob("*.py"):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if any(ord(c) < 32 and c != "\t" for c in line):
                bad.append(f"{path.relative_to(SOURCE)}:{n}")
    assert bad == []
