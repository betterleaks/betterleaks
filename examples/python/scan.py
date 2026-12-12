"""Scan a synthetic message, or pass a file to use the built-in rules."""

import argparse

from betterleaks_sdk import BetterleaksError, Scanner

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("path", nargs="?", help="File to scan instead of the demo message")
args = parser.parse_args()

# Only the built-in sample needs a custom rule. Use the SDK defaults for files.
demo = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
"""

try:
    with Scanner(
        config_toml=demo if args.path is None else None, redact=True
    ) as scanner:
        if args.path is None:
            findings = scanner.scan_string("color=DEMO_ORANGE")
        else:
            findings = scanner.scan_file(args.path)
except BetterleaksError as error:
    parser.exit(1, f"Scan failed: {error}\n")

print("Findings", len(findings))
for finding in findings:
    print(finding.rule_id, finding.file or "<text>", finding.location.start_line)
