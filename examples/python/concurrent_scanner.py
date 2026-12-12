"""Reuse one scanner across a small group of independent messages."""

from concurrent.futures import ThreadPoolExecutor

from betterleaks_sdk import Scanner

rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
"""
messages = ["start", "update DEMO_ORANGE", "DEMO_ORANGE to DEMO_PURPLE"]

# The native worker limit is shared by calls on this scanner.
with Scanner(config_toml=rules, workers=2, redact=True) as scanner:
    with ThreadPoolExecutor(max_workers=2) as pool:
        # map yields results in input order, even when scans finish out of order.
        for index, findings in enumerate(pool.map(scanner.scan_string, messages)):
            print("Message", index, "findings", len(findings))
