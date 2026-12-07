"""Data lineage: sensitive values read earlier in the run, found again in a call's arguments (SPEC 4.4).

Matching lives here so every rule compares values the same way (H3 in flows.py, H4 in ticket #8). Ticket #8 adds
the observer that collects values from Confidential/Restricted outputs into RunState.seen_values.
"""

import re

MIN_VALUE_LENGTH = 4  # shorter values ("12", "yes") would match almost any text


def normalise(text: str) -> str:
    """Lower-case letters and digits only, so "GB29 NWBK-6016" and "gb29nwbk6016" compare equal."""
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def carried_values(args, seen_values: set[str]) -> list[str]:
    """The seen values that appear in any argument (nested lists and dicts included), sorted."""
    texts = [normalise(t) for t in strings(args)]
    found = set()
    for value in seen_values:
        needle = normalise(value)
        if len(needle) >= MIN_VALUE_LENGTH and any(needle in text for text in texts):
            found.add(value)
    return sorted(found)


def strings(value) -> list[str]:
    """Every scalar inside the arguments, each kept separate so a match cannot span two arguments."""
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list | tuple | set):
        return [s for v in value for s in strings(v)]
    return [] if value is None else [str(value)]
