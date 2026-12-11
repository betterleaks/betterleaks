"""Apply a confidence threshold and replace the default inline ignore markers."""

from betterleaks_sdk import Scanner

rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
confidence = "high"

[[rules]]
id = "hint"
regex = 'HINT_[A-Z]{6}'
confidence = "low"
"""
text = """HINT_YELLOW
DEMO_ORANGE  # reviewed-example

[deployment]
DEMO_PURPLE
"""

with Scanner(
    config_toml=rules,
    minimum_confidence="high",
    allow_signatures=["reviewed-example"],
    match_context="3L",
    redact=True,
) as scanner:
    for finding in scanner.scan_string(text):
        # Context can include sensitive neighboring lines. Log only the classification.
        deployment = "[deployment]" in finding.match.context
        print(
            finding.rule_id,
            finding.location.start_line,
            "deploy" if deployment else "other",
        )
