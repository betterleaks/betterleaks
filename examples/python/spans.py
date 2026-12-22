"""Highlight captures in the original UTF-8 message without printing their values."""

from betterleaks_sdk import Scanner

rules = """
[[rules]]
id = "demo"
regex = 'color=(DEMO_[A-Z]{6})'
"""
text = "🎨 color=DEMO_ORANGE and color=DEMO_PURPLE"
masked = bytearray(text, "utf-8")

with Scanner(config_toml=rules) as scanner:
    for span in scanner.scan_spans(text):
        # Offsets are bytes. Keeping the length fixed also handles overlaps.
        masked[span.start : span.end] = b"*" * (span.end - span.start)

print(masked.decode("utf-8"))
