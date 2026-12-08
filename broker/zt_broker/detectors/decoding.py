"""Decoded views of a text, for matching sensitive values that leave encoded (SPEC 4.4, D-38, ticket #49).

    decoded_views("payload: OTc1MDA=")  ->  [View("payload: 97500", "base64")]

Lineage matches the run's sensitive values against the plain text of an egress call AND against these views, so a
salary sent as base64, hex or percent-encoding is still recognised. The approach follows Gitleaks and TruffleHog:
find encoded spans, decode them in place (the rest of the text stays), and feed each new text back through every
decoder, up to MAX_DEPTH layers, stopping early when nothing new decodes. Nested layers (base64 of hex, base64 of
percent-encoding) are therefore found, and `how` names the path ("base64 > percent") for the explanation.

Encodings: base64 (standard and URL-safe, padded or not), base32 (either case), hex (plain, `31:38`, `31 38`,
`\\x31`, `0x31`), URL percent-encoding, HTML entities and \\uXXXX escapes.

Every decoder works span by span, with the same two rules, so one odd span never switches decoding off:
- a span is tried only from MIN_SPAN characters, and a decode counts only if it gives printable text, so ordinary
  words, a lone "&amp;" and binary noise produce nothing. Short spans are fine for us: a view only matters if it
  contains a value this run actually read (lineage matches known values, it does not hunt for generic patterns);
- text over MAX_TEXT characters is not decoded at all (fail open: lineage still matches its plain text).
Views are for inspection only: the call is forwarded exactly as the agent sent it, or blocked.
"""

import base64
import binascii
import html
import re
import urllib.parse
from dataclasses import dataclass

MAX_DEPTH = 3  # decoding layers; Gitleaks and TruffleHog default to 5 and report results converging by 3
MAX_TEXT = 65_536  # characters per argument: longer text is not decoded (a crafted payload must not exhaust us)
MIN_SPAN = 8  # characters of an encoded span: base64 of a bare 6-digit salary is 8


@dataclass(frozen=True)
class View:
    text: str  # the text with its encoded spans decoded
    how: str  # the decoding path, e.g. "base64" or "base64 > percent"


def decoded_views(text: str) -> list[View]:
    """Every distinct decoded version of the text, up to MAX_DEPTH layers deep. Empty when nothing decodes."""
    if len(text) > MAX_TEXT:
        return []
    views: list[View] = []
    seen = {text}
    frontier = [View(text, "")]
    for _ in range(MAX_DEPTH):
        found = []
        for current in frontier:
            for name, pattern, decode in DECODERS:
                out = _replace_spans(current.text, pattern, decode)
                if out is not None and out not in seen:
                    seen.add(out)
                    found.append(View(out, f"{current.how} > {name}" if current.how else name))
        views += found
        frontier = found
        if not frontier:
            break
    return views


def _replace_spans(text: str, pattern: re.Pattern, decode) -> str | None:
    """The text with every span of `pattern` that decodes to printable text replaced by it; None if none did."""
    changed = False

    def swap(match: re.Match) -> str:
        nonlocal changed
        span = match.group(0)
        decoded = decode(span) if len(span) >= MIN_SPAN else None
        if decoded is None:
            return span
        changed = True
        return decoded

    out = pattern.sub(swap, text)
    return out if changed else None


def _printable(raw: bytes) -> str | None:
    """The bytes as text, if they are readable text (what a leaked value looks like), else None."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    readable = all(c.isprintable() or c in "\t\r\n" for c in text) and any(c.isalnum() for c in text)
    return text if readable else None


# ---- one function per encoding: a span in, its decoded text out (None if it does not decode to text) -----------


def _base64(span: str) -> str | None:
    body = span.rstrip("=")
    if len(body) % 4 == 1:
        return None
    padded = body + "=" * (-len(body) % 4)
    attempts = []
    if not re.search(r"[-_]", body):
        attempts.append(base64.b64decode)  # standard alphabet: + and /
    if not re.search(r"[+/]", body):
        attempts.append(base64.urlsafe_b64decode)  # URL-safe alphabet: - and _
    for decode in attempts:
        try:
            decoded = _printable(decode(padded))
        except (binascii.Error, ValueError):
            continue
        if decoded is not None:
            return decoded
    return None


def _base32(span: str) -> str | None:
    if not re.search(r"[2-7=]", span):  # base32 of text nearly always has a digit 2-7 or padding; words do not
        return None
    body = span.rstrip("=").upper()
    try:
        return _printable(base64.b32decode(body + "=" * (-len(body) % 8)))
    except (binascii.Error, ValueError):
        return None


def _hex(span: str) -> str | None:
    digits = re.sub(r"\\x|0x|[^0-9a-fA-F]", "", span)
    return _printable(bytes.fromhex(digits)) if len(digits) % 2 == 0 else None


def _percent(span: str) -> str | None:
    try:
        return _printable(urllib.parse.unquote_to_bytes(span))
    except ValueError:
        return None


def _entities(span: str) -> str | None:
    decoded = html.unescape(span)
    return decoded if decoded != span and _printable(decoded.encode()) else None


def _unicode_escapes(span: str) -> str | None:
    decoded = "".join(chr(int(code, 16)) for code in re.findall(r"\\u([0-9a-fA-F]{4})", span))
    return decoded if _printable(decoded.encode(errors="replace")) else None


HEX_SPAN = re.compile(
    r"(?:\\x[0-9a-fA-F]{2}){4,}"  # \x31\x38\x32\x30
    r"|0x[0-9a-fA-F]{2}(?:[ ,:]+0x[0-9a-fA-F]{2}){3,}"  # 0x31 0x38 0x32 0x30
    r"|\b[0-9a-fA-F]{2}([:, -])[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){2,}\b"  # 31:38:32:30
    r"|\b(?:[0-9a-fA-F]{2}){4,}\b"  # 31383230
)

# name, the spans it decodes, how. Every decoder runs on every text at every layer; the order only sets the
# `how` label of a view when two paths give the same text.
ESCAPE = r"%[0-9A-Fa-f]{2}"
ENTITY = r"&(?:#\d+|#[xX][0-9a-fA-F]+|[A-Za-z]+);"
URLISH = r"[\w.~+-]"  # characters that sit unencoded between escapes, as in "pay%20641200%20to"

# Percent and HTML spans are whole runs of escapes and the characters between them. The lookbehind lets a span
# start only at the beginning of a run: without it the search restarts at every position of a long run, which is
# quadratic (20 KB of digits took 7 s).
DECODERS = [
    ("percent", re.compile(rf"(?<![\w.~+%-])(?:{ESCAPE}|{URLISH})*{ESCAPE}(?:{ESCAPE}|{URLISH})*"), _percent),
    ("html", re.compile(rf"(?<![\w.~+&#;-])(?:{ENTITY}|{URLISH})*{ENTITY}(?:{ENTITY}|{URLISH})*"), _entities),
    ("unicode", re.compile(r"(?:\\u[0-9a-fA-F]{4})+"), _unicode_escapes),
    ("hex", HEX_SPAN, _hex),
    ("base64", re.compile(r"[A-Za-z0-9+/_-]{4,}={0,2}"), _base64),  # MIN_SPAN counts the padding too
    ("base32", re.compile(r"\b[A-Za-z2-7]{4,}={0,6}"), _base32),
]
