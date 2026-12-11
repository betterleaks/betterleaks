// Run with node examples/node/redact_lines.mjs
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createRedactor } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
`;
// Both a value and the CRLF line ending cross chunk boundaries.
const chunks = ["first DEMO_OR", "ANGE and DEMO_PURPLE\r", "\nnext DEMO_PURPLE\n"];

const redactor = await createRedactor({ configToml, replacement: "[color {n}]" });
try {
  // Numbering starts over on each line.
  await pipeline(Readable.from(chunks), redactor.createTransform(), process.stdout);
} finally {
  redactor.close();
}
