// Run with node examples/node/redact.mjs
import { createRedactor } from "@betterleaks/sdk";

const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
`;

// Numbering restarts for each message. Repeated values share a label.
const redactor = await createRedactor({ configToml, replacement: "[SECRET_{n}]" });
try {
  console.log(await redactor.redactText("first DEMO_ORANGE, again DEMO_ORANGE"));
  console.log(await redactor.redactText("from DEMO_PURPLE to DEMO_ORANGE"));
} finally {
  redactor.close();
}
