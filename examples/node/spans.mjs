// Run with node examples/node/spans.mjs
import { createScanner } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'color=(DEMO_[A-Z]{6})'
`;
const text = "🎨 color=DEMO_ORANGE and color=DEMO_PURPLE";
const masked = Buffer.from(text, "utf8");

const scanner = await createScanner({ configToml });
try {
  for (const { start, end } of await scanner.scanSpans(text)) {
    // Offsets are bytes. Keeping the length fixed also handles overlaps.
    masked.fill("*", start, end);
  }
  console.log(masked.toString("utf8"));
} finally {
  scanner.close();
}
