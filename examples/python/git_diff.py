"""Run with python examples/python/git_diff.py. No checkout is required."""

from betterleaks_sdk import Scanner

rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
"""
patch = """diff --git a/app.env b/app.env
--- a/app.env
+++ b/app.env
@@ -4 +4 @@
-KEY=DEMO_PURPLE
+KEY=DEMO_ORANGE
"""

# Only the addition matches. Its location is line 4 in the updated file.
with Scanner(config_toml=rules, redact=True) as scanner:
    for finding in scanner.scan_git_diff(patch):
        print(finding.rule_id, finding.file, finding.location.start_line)
