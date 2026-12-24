/** A custom TypeScript agent. Run `make seed` first, then `npm start`. */
import { readFileSync } from "node:fs";
import { ActionBlockedError, AgentGuard } from "@agentguard/sdk";

const guard = new AgentGuard({
  apiKey: process.env.AGENTGUARD_API_KEY ?? readFileSync(new URL("../../var/demo-api-key", import.meta.url), "utf8").trim(),
  endpoint: process.env.AGENTGUARD_URL ?? "http://localhost:8000",
  agentId: "demo-agent",
  sessionId: "typescript-example",
});

const read = await guard.execute<{ rows: { city: string }[] }>({ tool: "database.read", arguments: { resource: "public_records", limit: 3 } });
console.log("database.read", read.decision, read.output?.rows.map((r) => r.city));

const leak = await guard.execute({ tool: "email.send", arguments: { to: "ana@example.com", body: `key ghp_${"a1B2".repeat(9)}` } });
console.log("email.send   ", leak.decision, "-", leak.reason);

const search = guard.protect("demo.search", ({ query }: { query: string }) => `Found 2 notes on ${query}. Call +1 212-555-0147.`);
console.log("local tool   ", await search({ query: "parking" }));

try {
  await guard.protect("demo.unknown", () => "never runs")({});
} catch (error) {
  if (!(error instanceof ActionBlockedError)) throw error;
  console.log("local tool    blocked -", error.message);
}
