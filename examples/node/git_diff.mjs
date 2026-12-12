// Run with node examples/node/git_diff.mjs. No checkout is required.
import { createScanner } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
`;
const patch = `diff --git a/app.env b/app.env
--- a/app.env
+++ b/app.env
@@ -4 +4 @@
-KEY=DEMO_PURPLE
+KEY=DEMO_ORANGE
`;

// Only the addition matches. Its location is line 4 in the updated file.
const scanner = await createScanner({ configToml, redact: true });
try {
  const report = await scanner.scanGitDiff(patch);
  for (const { rule_id, location } of report.findings) {
    console.log(rule_id, location.path, location.start_line);
  }
} finally {
  scanner.close();
}
