// Run with node examples/node/directory.mjs <directory>
import { createScanner } from "@betterleaks/sdk";

const directory = process.argv[2];
if (!directory) throw new Error("Usage: node directory.mjs <directory>");
const counts = new Map();
const scanner = await createScanner({ redact: true });
try {
  const report = await scanner.scanDirectory(directory, {
    timeoutMs: 30_000,
    onFinding({ rule_id }) {
      counts.set(rule_id, (counts.get(rule_id) ?? 0) + 1);
    },
  });

  // Only publish counts once the whole scan succeeds.
  for (const [rule, total] of [...counts].sort()) console.log(rule, total);
  console.log("Findings", report.summary.findings);
} finally {
  scanner.close();
}
