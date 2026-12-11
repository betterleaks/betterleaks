import json

import pytest

import betterleaks_sdk as sdk

RULE = """[[rules]]
id = "example"
regex = 'DEMO_[A-Z]+'
validate = '''
{
  "result": finding.secret endsWith "PASS" ? "valid" : "invalid",
  "metadata": {"kind": "training"},
  "analysis": {"label": "demo-user", "private": "internal-only"}
}
'''
analyze = '''
{
  "identity": {"username": validation.analysis.label, "account": {"name": "demo"}},
  "capabilities": analysis.capabilities({"read": true}),
  "metadata": {"echo": finding.secret}
}
'''
"""


def test_local_checks():
    with sdk.Scanner(config_toml=RULE) as scanner:
        (plain,) = scanner.scan_string("DEMO_PASS")
        assert plain.analysis is None
        assert "analysis" not in plain.raw
    with sdk.create_scanner(config_toml=RULE, local_checks="validate") as scanner:
        (validated,) = scanner.scan_string("DEMO_PASS")
        assert validated.analysis.status == "valid"
        assert validated.analysis.status_metadata == {"kind": "training"}
        assert validated.analysis.identity is None
        assert "internal-only" not in json.dumps(validated.raw)
    with sdk.Scanner(config_toml=RULE, local_checks="analyze", redact=True) as scanner:
        (accepted,) = scanner.scan_string("DEMO_PASS")
        (rejected,) = scanner.scan_string("DEMO_FAIL")
        assert isinstance(accepted.analysis, sdk.Analysis)
        assert accepted.analysis.identity.username == "demo-user"
        assert accepted.analysis.identity.account.name == "demo"
        assert accepted.analysis.capabilities == ["read"]
        assert accepted.analysis.severity == "medium"
        assert rejected.analysis.status == "invalid"
        assert rejected.analysis.identity is None
        for finding in (accepted, rejected):
            data = json.dumps(finding.to_dict())
            assert "internal-only" not in data
            assert "DEMO_" not in data


def test_local_stream(tmp_path):
    (tmp_path / "data.txt").write_text("DEMO_PASS")
    seen = []
    with sdk.Scanner(config_toml=RULE, local_checks="analyze", redact=True) as s:
        report = s.scan_directory_report(tmp_path, on_finding=seen.append)
        assert report["findings"] == []
        assert len(seen) == 1
        assert seen[0].analysis.identity.username == "demo-user"
        assert "DEMO_PASS" not in json.dumps(seen[0].raw)


def test_invalid_local_mode():
    with pytest.raises(sdk.BetterleaksError, match="local_checks"):
        sdk.Scanner(config_toml=RULE, local_checks="unsupported")
