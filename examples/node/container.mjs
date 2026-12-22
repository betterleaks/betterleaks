// Run with node examples/node/container.mjs --archive image.tar
import { createScanner } from "@betterleaks/sdk";

const [mode, path, extra] = process.argv.slice(2);
if (!["--archive", "--oci-layout"].includes(mode) || !path || extra !== undefined) {
  throw new Error("Usage: node container.mjs (--archive FILE | --oci-layout DIR)");
}

// Both targets are local. Neither requires a registry or daemon.
const target = mode === "--archive" ? { archive: path } : { ociLayout: path };
const scanner = await createScanner({ redact: true });
try {
  const report = await scanner.scanContainer(target);
  for (const { rule_id, attributes } of report.findings) {
    console.log(rule_id, attributes?.["container.path_state"] ?? "metadata");
  }
  console.log("Findings", report.summary.findings);
} finally {
  scanner.close();
}
