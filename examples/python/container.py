"""Inspect an image archive or OCI layout without contacting a registry."""

import argparse

from betterleaks_sdk import Scanner

parser = argparse.ArgumentParser(description=__doc__)
target = parser.add_mutually_exclusive_group(required=True)
target.add_argument("--archive", help="Docker save or OCI archive")
target.add_argument("--oci-layout", help="OCI layout directory")
args = parser.parse_args()

with Scanner(redact=True) as scanner:
    findings = scanner.scan_container(archive=args.archive, oci_layout=args.oci_layout)
    for finding in findings:
        attrs = finding.attributes
        print(finding.rule_id, attrs.get("container.path_state", "metadata"))
    print("Findings", len(findings))
