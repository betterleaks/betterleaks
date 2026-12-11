// Run with node examples/node/concurrent_scanner.mjs
import { createScanner } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
`;
const messages = ["start", "update DEMO_ORANGE", "DEMO_ORANGE to DEMO_PURPLE"];

// The native worker limit is shared by calls on this scanner.
const scanner = await createScanner({ configToml, workers: 2, redact: true });
try {
  // Promise.all preserves input order. Keep the group small to bound queued work.
  const reports = await Promise.all(messages.map(text => scanner.scanText(text)));
  for (const [index, report] of reports.entries()) {
    console.log("Message", index, "findings", report.summary.findings);
  }
} finally {
  scanner.close();
}
