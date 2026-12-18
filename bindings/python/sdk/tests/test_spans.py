import base64

import pytest

import betterleaks_sdk as sdk

RULE = """[[rules]]
id = "span"
regex = 'key=(DEMO_[A-Z]+)'
"""


def test_utf8_byte_spans():
    start = len("🙂é\x00key=".encode())
    with sdk.Scanner(config_toml=RULE, redact=True) as scanner:
        text = "🙂é\x00key=DEMO_ONE key=DEMO_TWO"
        spans = scanner.scan_spans(text)
        assert spans[0] == sdk.Span(start, start + 8)
        assert [text.encode()[s.start : s.end] for s in spans] == [
            b"DEMO_ONE",
            b"DEMO_TWO",
        ]
        assert not scanner.scan_spans("key=DEMO_ONE # betterleaks:allow")
    with pytest.raises(sdk.BetterleaksError, match="closed"):
        scanner.scan_spans("")
    assert sdk.scan_spans("") == []


def test_bounds_and_prefilter():
    config = (
        """prefilter = 'attributes["path"] == "skip.env"'
"""
        + RULE
    )
    with sdk.create_scanner(
        config_toml=config, max_findings=1, max_input_bytes=100
    ) as s:
        assert not s.scan_spans("key=DEMO_ONE", {"path": "skip.env"})
        for text in ("key=DEMO_ONE key=DEMO_TWO", "x" * 101):
            with pytest.raises(sdk.BetterleaksError) as exc:
                s.scan_spans(text)
            assert exc.value.status == 4
        assert s.scan_spans("key=DEMO_ONE") == [sdk.Span(4, 12)]


def test_decoded_span_covers_source():
    text = base64.b64encode(b"prefix key=DEMO_VALUE suffix").decode()
    with sdk.create_scanner(config_toml=RULE, max_decode_depth=1) as s:
        assert s.scan_spans(text) == [sdk.Span(0, len(text))]
