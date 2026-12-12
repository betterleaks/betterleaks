"""Validate a synthetic fixture against a loopback server and read its analysis."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from betterleaks_sdk import Scanner


class DemoProvider(BaseHTTPRequestHandler):
    accounts = {"DEMO_ORANGE": {"user": "demo-reader", "read": True}}

    def do_GET(self):
        account = self.accounts.get(self.headers.get("X-Fixture"))
        reply = (
            {"result": "valid", "analysis": account}
            if account
            else {"result": "revoked"}
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(reply).encode())

    def log_message(self, *args):
        pass  # Keep the example output focused on findings.


def show_result(scanner):
    (finding,) = scanner.scan_string("DEMO_ORANGE")
    result = finding.analysis
    print(result.status)
    if result.identity:
        print(result.identity.username, *result.capabilities)


# Only this synthetic rule is loaded. The OS assigns the loopback port.
rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
validate = '''
http.get("http://127.0.0.1:PORT/check", {"X-Fixture": finding.secret}).json
'''
analyze = '''
{
  "identity": {"username": validation.analysis.user},
  "capabilities": analysis.capabilities({"read": validation.analysis.read})
}
'''
"""

with HTTPServer(("127.0.0.1", 0), DemoProvider) as server:
    thread = Thread(target=server.serve_forever)
    thread.start()
    try:
        config = rules.replace("PORT", str(server.server_port))
        # analyze=True includes validation. Only valid findings get an identity.
        with Scanner(config_toml=config, analyze=True, redact=True) as scanner:
            show_result(scanner)
            del DemoProvider.accounts["DEMO_ORANGE"]
            show_result(scanner)
    finally:
        server.shutdown()
        thread.join()
