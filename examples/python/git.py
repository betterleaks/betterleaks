"""Scan the latest local commit or a revision range such as main..HEAD."""

import argparse

from betterleaks_sdk import Scanner

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("repo", nargs="?", default=".")
parser.add_argument("revision", nargs="?", help="Local revision or A..B range")
args = parser.parse_args()

with Scanner(redact=True) as scanner:
    report = scanner.scan_git_report(
        args.repo,
        revision=args.revision or "HEAD",
        max_commits=1 if args.revision is None else 0,
        timeout_ms=30_000,
    )
    for finding in report["findings"]:
        print(finding["rule_id"], finding["attributes"]["git.sha"])
    print("Findings", report["summary"]["findings"])
