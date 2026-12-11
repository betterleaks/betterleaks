import hashlib
import hmac

import pytest

import betterleaks_sdk as sdk

RULE = """[[rules]]
id = "custom"
regex = 'INLINE_[A-Z]{6}'
confidence = "medium"
"""
TOKEN = "INLINE_ABCDEF"


def test_controls(tmp_path):
    key = b"\x00\xfftest"
    expected = "hmac-sha256:" + hmac.digest(key, TOKEN.encode(), "sha256").hex()
    with sdk.create_scanner(
        config_toml=RULE,
        allow_signatures=[],
        minimum_confidence="medium",
        match_context="3L",
        fingerprint_key=key,
        redact=True,
    ) as s:
        (f,) = s.scan_string("before\n" + TOKEN + " # betterleaks:allow\nafter")
        assert f.match.fingerprint == expected
        assert "before" in f.match.context
        assert TOKEN not in f.match.context
    (tmp_path / "secret.env").write_text(TOKEN)
    with sdk.Scanner(
        config_toml=RULE, fingerprint_key=key, ignored_fingerprints=[expected]
    ) as s:
        assert not s.scan_directory(tmp_path)
    plain = hashlib.sha256(TOKEN.encode()).hexdigest()
    with sdk.Scanner(config_toml=RULE, ignored_fingerprints=[plain]) as s:
        assert not s.scan_string(TOKEN)
    with sdk.Scanner(config_toml=RULE, minimum_confidence="high") as s:
        assert not s.scan_string(TOKEN)
    with sdk.Scanner(config_toml=RULE, allow_signatures=["skip-this"]) as s:
        assert not s.scan_string(TOKEN + " skip-this")
        assert s.scan_string(TOKEN + " # betterleaks:allow")


@pytest.mark.parametrize(
    "options",
    [
        {"minimum_confidence": "maybe"},
        {"match_context": "oops"},
        {"fingerprint_key": b""},
        {"ignored_fingerprints": ["invalid"]},
        {"fingerprint_key": b"key", "ignored_fingerprints": ["0" * 64]},
        {"allow_signatures": [""]},
    ],
)
def test_bad_controls(options):
    with pytest.raises(sdk.BetterleaksError):
        sdk.Scanner(config_toml=RULE, **options)
