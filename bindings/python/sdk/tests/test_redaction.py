import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

import pytest

import betterleaks_sdk as sdk

CONFIG = """[[rules]]
id = "custom"
regex = 'INLINE_[A-Z]{6}'
"""
TOKEN = "INLINE_ABCDEF"


def test_redact_messages():
    token = "gh" + "p_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5"
    assert (
        sdk.redact_string(token + " # betterleaks:allow")
        == "[REDACTED] # betterleaks:allow"
    )
    curl_cred = "admin:" + "Hunter2Secret99"
    curl_bearer = "cfcabd11c7ed9a41" + "b1a3e063c32d5114"
    assert (
        sdk.redact_string(f"PASS={curl_cred} && curl -u {curl_cred} https://example.com")
        == "PASS=[REDACTED] && curl -u [REDACTED] https://example.com"
    )
    assert (
        sdk.redact_string(
            f'TOKEN={curl_bearer} && curl -H "Authorization: Bearer {curl_bearer}" https://example.com'
        )
        == 'TOKEN=[REDACTED] && curl -H "Authorization: Bearer [REDACTED]" https://example.com'
    )
    with sdk.create_redactor(config_toml=CONFIG, replacement="<{n}>") as redactor:
        assert (
            redactor.redact_string("é\0INLINE_ABCDEF INLINE_QWERTY INLINE_ABCDEF")
            == "é\0<1> <2> <1>"
        )
        assert redactor.redact_string("INLINE_QWERTY") == "<1>"
    with pytest.raises(sdk.BetterleaksError, match="closed"):
        redactor.redact_string(TOKEN)
    with sdk.Redactor(config_toml=CONFIG, replacement="") as redactor:
        assert redactor.redact_string(TOKEN) == ""
        assert redactor.redact_string("") == ""


def test_mask_before_serializing():
    with sdk.Scanner(config_toml=CONFIG, redact=True, max_input_bytes=32) as scanner:
        report = scanner.scan_string_report(TOKEN, {"example": TOKEN})
        assert TOKEN not in json.dumps(report)
        (finding,) = scanner.scan_string(TOKEN, {"example": "metadata"})
        assert finding.attributes == {"example": "metadata"}
        assert finding.secret == "REDACTED"
        assert finding.match.fingerprint
        with pytest.raises(sdk.BetterleaksError) as exc:
            scanner.scan_string("a" * 33)
        assert exc.value.status == 4


def test_close_during_concurrent_calls(monkeypatch):
    scanner = sdk.Scanner(config_toml=CONFIG)
    lib = scanner._backing._lib
    entered, resume = Barrier(3), Event()
    call = lib.call

    def wait_for_close(*args, **kwargs):
        entered.wait(timeout=10)
        assert resume.wait(10)
        return call(*args, **kwargs)

    monkeypatch.setattr(lib, "call", wait_for_close)
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(scanner.scan_string, TOKEN) for _ in range(2)]
        try:
            entered.wait(timeout=10)
            scanner.close()
            scanner.close()
            with pytest.raises(sdk.BetterleaksError, match="closed"):
                scanner.scan_string(TOKEN)
        finally:
            resume.set()
        assert all(job.result()[0].secret == TOKEN for job in jobs)
