import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import TCPServer
from threading import Thread

import pytest

import betterleaks_sdk as sdk

RULE = """[[rules]]
id = "fixture"
regex = 'DEMO_[A-Z]+'
validate = '''
let check = http.get("ORIGIN/validate", {"X-Fixture": finding.secret});
{
  "result": check.body,
  "metadata": {"kind": "fixture"},
  "analysis": {"label": "demo-user", "private": "internal-only"}
}
'''
analyze = '''
let account = http.get("ORIGIN/account", {"X-Fixture": finding.secret}).json;
{
  "identity": {"username": validation.analysis.label, "account": {"name": account.name}},
  "capabilities": analysis.capabilities({"read": account.read}),
  "metadata": {"echo": finding.secret}
}
'''
"""


class _LocalHTTPServer(HTTPServer):
    def server_bind(self):
        # Skip HTTPServer's socket.getfqdn() call, which stalls ~35s on macOS
        # CI runners waiting for reverse DNS on 127.0.0.1.
        TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


@pytest.fixture
def provider():
    credentials = {"DEMO_SAMPLE": "valid"}
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            value = self.headers.get("X-Fixture")
            requests.append((self.path, value))
            if self.path == "/validate":
                response = credentials.get(value, "unknown")
            elif self.path == "/account" and credentials.get(value) == "valid":
                response = json.dumps({"name": "demo", "read": True})
            else:
                self.send_error(403)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(response.encode())

    with _LocalHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            rule = RULE.replace("ORIGIN", f"http://127.0.0.1:{server.server_port}")
            yield rule, credentials, requests
        finally:
            server.shutdown()
            thread.join()


def test_validation_is_opt_in(provider):
    rule, _, requests = provider
    with sdk.Scanner(config_toml=rule) as scanner:
        (plain,) = scanner.scan_string("DEMO_SAMPLE")
        assert plain.analysis is None
        assert "analysis" not in plain.raw
    assert requests == []

    with sdk.create_scanner(config_toml=rule, validate=True) as scanner:
        (validated,) = scanner.scan_string("DEMO_SAMPLE")
        assert validated.analysis.status == "valid"
        assert validated.analysis.status_metadata == {"kind": "fixture"}
        assert validated.analysis.identity is None
        assert "internal-only" not in json.dumps(validated.raw)
    assert requests == [("/validate", "DEMO_SAMPLE")]


def test_analysis_revalidates_each_scan(provider):
    rule, credentials, requests = provider
    with sdk.Scanner(config_toml=rule, analyze=True, redact=True) as scanner:
        (accepted,) = scanner.scan_string("DEMO_SAMPLE")
        assert isinstance(accepted.analysis, sdk.Analysis)
        assert accepted.analysis.status == "valid"
        assert accepted.analysis.identity.username == "demo-user"
        assert accepted.analysis.identity.account.name == "demo"
        assert accepted.analysis.capabilities == ["read"]
        assert accepted.analysis.severity == "medium"
        credentials["DEMO_SAMPLE"] = "revoked"
        (revoked,) = scanner.scan_string("DEMO_SAMPLE")
        (unknown,) = scanner.scan_string("DEMO_OTHER")
        assert revoked.analysis.status == "revoked"
        assert unknown.analysis.status == "unknown"
        for finding in (revoked, unknown):
            assert finding.analysis.identity is None
            assert finding.analysis.capabilities == []
        for finding in (accepted, revoked, unknown):
            data = json.dumps(finding.to_dict())
            assert "internal-only" not in data
            assert "DEMO_" not in data
    assert requests == [
        ("/validate", "DEMO_SAMPLE"),
        ("/account", "DEMO_SAMPLE"),
        ("/validate", "DEMO_SAMPLE"),
        ("/validate", "DEMO_OTHER"),
    ]


def test_analysis_stream(provider, tmp_path):
    rule, _, _ = provider
    (tmp_path / "data.txt").write_text("DEMO_SAMPLE")
    seen = []
    with sdk.Scanner(config_toml=rule, validate=True, analyze=True, redact=True) as scanner:
        report = scanner.scan_directory_report(tmp_path, on_finding=seen.append)
        assert report["findings"] == []
        assert report["summary"]["findings"] == 1
        (finding,) = seen
        assert finding.analysis.identity.username == "demo-user"
        assert "DEMO_SAMPLE" not in json.dumps(finding.raw)
