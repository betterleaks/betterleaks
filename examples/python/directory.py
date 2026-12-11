"""Count findings by rule while scanning a directory."""

import argparse
from collections import Counter

from betterleaks_sdk import Scanner

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory")
args = parser.parse_args()
counts = Counter()


def count(finding):
    counts[finding.rule_id] += 1


with Scanner(redact=True) as scanner:
    report = scanner.scan_directory_report(
        args.directory, timeout_ms=30_000, on_finding=count
    )

# Only publish counts once the whole scan succeeds.
for rule_id, total in sorted(counts.items()):
    print(rule_id, total)
print("Findings", report["summary"]["findings"])
