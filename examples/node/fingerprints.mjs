// Run with node examples/node/fingerprints.mjs
import { randomBytes } from "node:crypto";
import { createScanner } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
confidence = "high"
`;

// Generate a temporary key for this demo. To reuse a baseline across runs,
// load the same private key each time and store it separately from the hashes.
const options = {
  configToml, fingerprintKey: randomBytes(32), minimumConfidence: "high", redact: true,
};
const initial = await createScanner(options);
const ignoredFingerprints = [];
try {
  const { findings } = await initial.scanText("DEMO_ORANGE", { path: "old.env" });
  ignoredFingerprints.push(findings[0].match.fingerprint);
} finally {
  initial.close();
}

const scanner = await createScanner({ ...options, ignoredFingerprints });
try {
  const report = await scanner.scanText("DEMO_ORANGE\nDEMO_PURPLE", { path: "new.env" });
  for (const { rule_id, location } of report.findings) {
    console.log(rule_id, location.path, location.start_line);
  }
} finally {
  scanner.close();
}
