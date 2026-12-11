// Run with node examples/node/scan.mjs [file]
import { createScanner } from "@betterleaks/sdk";

const path = process.argv[2];
// Only the built-in sample needs a custom rule. Use the SDK defaults for files.
const demo = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
`;

const scanner = await createScanner({
  configToml: path === undefined ? demo : undefined,
  redact: true,
});
try {
  const report = path === undefined
    ? await scanner.scanText("color=DEMO_ORANGE")
    : await scanner.scanFile(path);
  console.log("Findings", report.summary.findings);
  for (const { rule_id, location } of report.findings) {
    console.log(rule_id, location.path ?? "<text>", location.start_line);
  }
} finally {
  scanner.close();
}
