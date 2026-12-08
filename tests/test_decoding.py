"""Tests for zt_broker.detectors.decoding (ticket #49): the decoded views of a text that lineage matches the run's
sensitive values against. Every value here is invented; the encodings are built in the test, never pasted in.
"""

import base64
import binascii
import time
import urllib.parse

from zt_broker.detectors.decoding import MAX_DEPTH, MAX_TEXT, decoded_views

SECRET = "pay 641200 to QQ11 2222 3333"


def texts(text: str) -> list[str]:
    return [view.text for view in decoded_views(text)]


def hows(text: str) -> list[str]:
    return [view.how for view in decoded_views(text)]


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def test_plain_text_has_no_decoded_view():
    assert decoded_views("Hello, the meeting moved to Thursday.") == []


def test_base64_standard_and_url_safe_padded_or_not():
    url_safe = base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("=")
    for encoded in (b64(SECRET), url_safe):
        assert any(SECRET in t for t in texts(f"payload: {encoded}"))


def test_base32():
    assert any(SECRET in t for t in texts(base64.b32encode(SECRET.encode()).decode()))


def test_hex_plain_and_with_separators():
    raw = binascii.hexlify(SECRET.encode()).decode()
    pairs = [raw[i : i + 2] for i in range(0, len(raw), 2)]
    for encoded in (
        raw,
        ":".join(pairs),
        " ".join(pairs),
        "".join(f"\\x{p}" for p in pairs),
        " ".join(f"0x{p}" for p in pairs),
    ):
        assert any(SECRET in t for t in texts(encoded)), encoded


def test_percent_encoding_html_entities_and_unicode_escapes():
    percent = "".join(f"%{b:02X}" for b in SECRET.encode())
    entities = "".join(f"&#{ord(c)};" for c in SECRET)
    hex_entities = "".join(f"&#x{ord(c):x};" for c in SECRET)
    escapes = "".join(f"\\u{ord(c):04x}" for c in SECRET)
    for encoded in (percent, entities, hex_entities, escapes):
        assert any(SECRET in t for t in texts(encoded)), encoded


def test_nested_layers_are_decoded_and_the_path_is_named():
    nested = b64(urllib.parse.quote(SECRET, safe=""))

    assert any(SECRET in t for t in texts(nested))
    assert "base64 > percent" in hows(nested)


def test_a_bare_short_value_is_still_decoded():
    assert "641200" in texts(b64("641200"))  # 8 characters


def test_padding_counts_towards_the_minimum_length():
    assert "97500" in texts(b64("97500"))  # "OTc1MDA=": 7 characters and one padding


def test_shorter_candidates_are_not_tried():
    assert decoded_views(b64("1820")[:6]) == []  # 6 characters
    assert decoded_views(b64("182")) == []  # "MTgy": 4 characters


def test_binary_garbage_is_not_a_view():
    assert decoded_views(base64.b64encode(bytes(range(200, 240))).decode()) == []


def test_ordinary_words_that_fit_an_alphabet_do_not_produce_views():
    assert decoded_views("password deadbeef 12345678 ABCDEFGH") == []


def test_decoding_stops_at_the_depth_limit():
    layered = SECRET
    for _ in range(MAX_DEPTH + 1):
        layered = b64(layered)

    assert not any(SECRET in t for t in texts(layered))
    within = SECRET
    for _ in range(MAX_DEPTH):
        within = b64(within)
    assert any(SECRET in t for t in texts(within))


def test_oversized_text_is_not_decoded():
    huge = b64(SECRET) + " " + "x" * MAX_TEXT

    assert decoded_views(huge) == []  # fail open: the plain-text match still runs on it elsewhere


def test_lowercase_base32():
    assert any(SECRET in t for t in texts(base64.b32encode(SECRET.encode()).decode().lower()))


def test_one_bad_percent_sequence_does_not_switch_percent_decoding_off():
    good = "".join(f"%{b:02X}" for b in b"641200")

    assert any("641200" in t for t in texts(f"%FF%FE header {good}"))


def test_short_escapes_and_entities_are_left_alone():
    assert decoded_views("Fish &amp; chips") == []


def test_decoding_a_large_adversarial_text_is_fast():
    # Long runs once made the span search quadratic (20 KB of digits took 7 s); every pattern must stay linear
    started = time.perf_counter()
    for text in ("1" * MAX_TEXT, ("a" * 50 + "%41") * 1300, "ab&amp;" * 9000, "QUJD" * (MAX_TEXT // 4)):
        decoded_views(text[:MAX_TEXT])

    assert time.perf_counter() - started < 2.0
