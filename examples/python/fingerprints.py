"""Ignore a reviewed value when it appears in a different file."""

from secrets import token_bytes

from betterleaks_sdk import Scanner

rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
confidence = "high"
"""

# Generate a temporary key for this demo. To reuse a baseline across runs,
# load the same private key each time and store it separately from the hashes.
options = dict(
    config_toml=rules,
    fingerprint_key=token_bytes(32),
    minimum_confidence="high",
    redact=True,
)
with Scanner(**options) as scanner:
    (reviewed,) = scanner.scan_string("DEMO_ORANGE", {"path": "old.env"})
    baseline = [reviewed.match.fingerprint]

with Scanner(**options, ignored_fingerprints=baseline) as scanner:
    findings = scanner.scan_string("DEMO_ORANGE\nDEMO_PURPLE", {"path": "new.env"})
    for finding in findings:
        print(finding.rule_id, finding.file, finding.location.start_line)
