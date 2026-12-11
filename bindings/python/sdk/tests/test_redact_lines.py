import pytest

import betterleaks_sdk as sdk

RULE = """[[rules]]
id = "custom"
regex = 'DEMO_[A-Z]+'
"""


def test_record_boundaries():
    text = "é🙂DEMO_ONE DEMO_TWO\r\n\nDEMO_TWO\nlast DEMO_ONE"
    with sdk.Redactor(config_toml=RULE, replacement="<{n}>") as r:
        expected = ["é🙂<1> <2>\r\n", "\n", "<1>\n", "last <1>"]
        assert list(r.redact_lines(iter(text))) == expected
        assert list(r.redact_lines([text])) == expected
        assert list(r.redact_lines([])) == []
    assert list(sdk.redact_lines(["plain\r", "\n"])) == ["plain\r\n"]


def test_limit_per_line_and_backpressure():
    def records():
        yield "DEMO_ONE\r"
        yield "\n"
        yield "é" * 5
        pytest.fail("read past the first oversized record")

    with sdk.Redactor(config_toml=RULE, max_input_bytes=8) as r:
        it = r.redact_lines(records())
        assert next(it) == "[REDACTED]\r\n"
        with pytest.raises(sdk.BetterleaksError) as exc:
            next(it)
        assert exc.value.status == 4
        assert list(r.redact_lines(["DEMO_ONE\n" * 2])) == ["[REDACTED]\n"] * 2
        with pytest.raises(TypeError):
            list(r.redact_lines([b"bytes"]))


def test_line_attributes_and_close():
    config = """prefilter = 'attributes["path"] == "skip.env"'
""" + RULE
    with sdk.Redactor(config_toml=config) as r:
        it = r.redact_lines(["DEMO_ONE\nDEMO_TWO"], attributes={"path": "skip.env"})
        assert next(it) == "DEMO_ONE\n"
    with pytest.raises(sdk.BetterleaksError, match="closed"):
        next(it)
