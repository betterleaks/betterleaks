// Run with node examples/node/analysis.mjs
import { once } from "node:events";
import { createServer } from "node:http";
import { createScanner } from "@betterleaks/sdk";

const accounts = new Map([["DEMO_ORANGE", { user: "demo-reader", read: true }]]);
const server = createServer((request, response) => {
  const account = accounts.get(request.headers["x-fixture"]);
  const reply = account ? { result: "valid", analysis: account } : { result: "revoked" };
  response.setHeader("Content-Type", "application/json");
  response.end(JSON.stringify(reply));
});

async function showResult(scanner) {
  const { findings } = await scanner.scanText("DEMO_ORANGE");
  const result = findings[0].analysis;
  console.log(result.status);
  if (result.identity) console.log(result.identity.username, ...result.capabilities);
}

// Only this synthetic rule is loaded. The OS assigns the loopback port.
server.listen(0, "127.0.0.1");
await once(server, "listening");
try {
  const configToml = `
[[rules]]
id = "demo"
regex = 'DEMO_[A-Z]{6}'
validate = '''
http.get("http://127.0.0.1:${server.address().port}/check", {"X-Fixture": finding.secret}).json
'''
analyze = '''
{
  "identity": {"username": validation.analysis.user},
  "capabilities": analysis.capabilities({"read": validation.analysis.read})
}
'''
`;
  // analyze includes validation. Only valid findings get an identity.
  const scanner = await createScanner({ configToml, analyze: true, redact: true });
  try {
    await showResult(scanner);
    accounts.delete("DEMO_ORANGE");
    await showResult(scanner);
  } finally {
    scanner.close();
  }
} finally {
  server.close();
}
