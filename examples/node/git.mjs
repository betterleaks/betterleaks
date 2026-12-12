// Run with node examples/node/git.mjs [repo] [revision or A..B range]
import { createScanner } from "@betterleaks/sdk";

const [repo = ".", revision] = process.argv.slice(2);
const scanner = await createScanner({ redact: true });
try {
  const report = await scanner.scanGit(repo, {
    revision: revision ?? "HEAD",
    maxCommits: revision === undefined ? 1 : 0,
    timeoutMs: 30_000,
  });
  for (const finding of report.findings) {
    console.log(finding.rule_id, finding.attributes["git.sha"]);
  }
  console.log("Findings", report.summary.findings);
} finally {
  scanner.close();
}
