// Run with node examples/node/filters.mjs
import { createScanner } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
confidence = "high"

[[rules]]
id = "hint"
regex = 'HINT_[A-Z]{6}'
confidence = "low"
`;
const text = `HINT_YELLOW
DEMO_ORANGE  # reviewed-example

[deployment]
DEMO_PURPLE
`;

const scanner = await createScanner({
  configToml,
  minimumConfidence: "high",
  allowSignatures: ["reviewed-example"], // Replaces the default inline ignore markers.
  matchContext: "3L",
  redact: true,
});
try {
  const { findings } = await scanner.scanText(text);
  for (const { rule_id, location, match } of findings) {
    // Context can include sensitive neighboring lines. Log only the classification.
    const deployment = match.context.includes("[deployment]");
    console.log(rule_id, location.start_line, deployment ? "deploy" : "other");
  }
} finally {
  scanner.close();
}
