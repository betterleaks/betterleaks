"""Redact a stream even when a value or line ending spans two chunks."""

import sys

from betterleaks_sdk import Redactor

rules = """
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
"""
chunks = ["first DEMO_OR", "ANGE and DEMO_PURPLE\r", "\nnext DEMO_PURPLE\n"]

# Numbering starts over on each line. Keep the redactor open until iteration ends.
with Redactor(config_toml=rules, replacement="[color {n}]") as redactor:
    sys.stdout.writelines(redactor.redact_lines(chunks))
