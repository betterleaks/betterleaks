"""Run with python examples/python/redact.py."""

from betterleaks_sdk import Redactor

rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
"""

# Numbering restarts for each message. Repeated values share a label.
with Redactor(config_toml=rules, replacement="[SECRET_{n}]") as redactor:
    print(redactor.redact_string("first DEMO_ORANGE, again DEMO_ORANGE"))
    print(redactor.redact_string("from DEMO_PURPLE to DEMO_ORANGE"))
