import { describe, expect, it, vi } from "vitest";
import {
  ActionBlockedError,
  AgentGuard,
  ApiError,
  ApprovalRejectedError,
  ApprovalRequiredError,
  ApprovalTimeoutError,
  ConnectionError,
  OutputWithheldError,
} from "../src/index.js";

const wire = (over: object = {}) => ({
  request_id: "r1", decision: "allow", status: "completed", reason: "ok", risk_score: 0.1, risk_level: "low", matched_policies: [],
  findings: [], redacted_arguments: null, approval: null, output: { rows: 1 }, error: null, processing_time_ms: 5, tool_time_ms: 1,
  replayed: false, ...over,
});
const json = (body: unknown, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers });
const failure = (status: number, code = "x") => json({ error: { code, message: "no", request_id: "c1" } }, status);
const pending = wire({ decision: "require_approval", approval: { id: "a1", status: "pending", expires_at: "2030-01-01T00:00:00Z" } });

function client(...answers: (Response | Error)[]) {
  const fetch = vi.fn<typeof globalThis.fetch>(async () => {
    const next = answers.shift();
    if (!next) throw new Error("unexpected request");
    if (next instanceof Error) throw next;
    return next;
  });
  const guard = new AgentGuard({ apiKey: "ag_key", agentId: "demo", fetch });
  const sent = (i: number) => fetch.mock.calls[i]?.[1] as RequestInit & { headers: Record<string, string>; body: string };
  return { guard, fetch, sent };
}

describe("execute", () => {
  it("sends the documented request and maps the answer", async () => {
    const { guard, fetch, sent } = client(json(wire()));
    const r = await guard.execute({ tool: "database.read", arguments: { resource: "x" } });
    expect(r).toMatchObject({ requestId: "r1", decision: "allow", allowed: true, output: { rows: 1 } });
    expect(String(fetch.mock.calls[0]?.[0])).toBe("http://localhost:8000/api/v1/gateway/execute");
    expect(sent(0).headers.Authorization).toBe("Bearer ag_key");
    expect(JSON.parse(sent(0).body)).toMatchObject({ agent_id: "demo", tool: "database.read", arguments: { resource: "x" } });
  });

  it("retries with the same idempotency key", async () => {
    const { guard, sent } = client(failure(503), new TypeError("reset"), json(wire()));
    await guard.execute({ tool: "t" });
    expect(sent(0).headers["Idempotency-Key"]).toBeTruthy();
    expect(new Set([0, 1, 2].map((i) => sent(i).headers["Idempotency-Key"])).size).toBe(1);
  });

  it("never reports success when the gateway is unreachable", async () => {
    const down = () => new TypeError("refused");
    const { guard, fetch } = client(down(), down(), down());
    await expect(guard.execute({ tool: "t" })).rejects.toThrow(ConnectionError);
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it("does not retry client errors", async () => {
    const { guard, fetch } = client(failure(403, "forbidden"));
    await expect(guard.execute({ tool: "t" })).rejects.toMatchObject({ status: 403, code: "forbidden", requestId: "c1" });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("treats an unknown decision as not allowed", async () => {
    const { guard } = client(json(wire({ decision: "maybe" })));
    expect((await guard.evaluate({ tool: "t" })).allowed).toBe(false);
  });

  it("stops when the caller aborts", async () => {
    const { guard } = client(failure(503), json(wire()));
    const c = new AbortController();
    const p = guard.execute({ tool: "t", signal: c.signal });
    setTimeout(() => c.abort(new Error("stop")), 20);
    await expect(p).rejects.toThrow("stop");
  });
});

describe("approvals", () => {
  it("redeems the approval with a new key", async () => {
    const { guard, sent } = client(json(pending), json({ status: "approved" }), json(wire()));
    const r = await guard.execute({ tool: "t", idempotencyKey: "key-12345", waitForApprovalMs: 1000 });
    expect(r.allowed).toBe(true);
    expect(JSON.parse(sent(2).body).approval_id).toBe("a1");
    expect(sent(2).headers["Idempotency-Key"]).toBe("key-12345:approved");
  });

  it("surfaces rejection and timeout", async () => {
    await expect(client(json(pending), json({ status: "rejected" })).guard.execute({ tool: "t", waitForApprovalMs: 50 })).rejects.toThrow(ApprovalRejectedError);
    const slow = client(json(pending), json({ status: "pending" }), json({ status: "pending" }), json({ status: "pending" }));
    await expect(slow.guard.execute({ tool: "t", waitForApprovalMs: 30 })).rejects.toThrow(ApprovalTimeoutError);
  });

  it("does not repeat an evaluation that consumes an approval", async () => {
    const { guard, fetch } = client(failure(503));
    await expect(guard.evaluate({ tool: "t", approvalId: "a1" })).rejects.toThrow(ApiError);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("protect", () => {
  it("runs the function with redacted arguments and returns inspected output", async () => {
    const { guard } = client(json(wire({ decision: "redact", redacted_arguments: { a: "[R]" } })), json({ request_id: "r1", withheld: false, output: "clean", findings: [] }));
    const fn = vi.fn<(args: { a: string }) => Promise<string>>(async () => "raw");
    expect(await guard.protect("t", fn)({ a: "secret" })).toBe("clean");
    expect(fn).toHaveBeenCalledWith({ a: "[R]" });
  });

  it("does not run the function unless allowed", async () => {
    const fn = vi.fn();
    await expect(client(json(wire({ decision: "block" }))).guard.protect("t", fn)({})).rejects.toThrow(ActionBlockedError);
    await expect(client(json(pending)).guard.protect("t", fn)({})).rejects.toThrow(ApprovalRequiredError);
    expect(fn).not.toHaveBeenCalled();
  });

  it("throws when output is withheld", async () => {
    const { guard } = client(json(wire()), json({ request_id: "r1", withheld: true, output: null, findings: [] }));
    await expect(guard.protect("t", () => "x")({})).rejects.toThrow(OutputWithheldError);
  });
});

it("refuses to run in a browser", () => {
  vi.stubGlobal("window", {});
  vi.stubGlobal("document", {});
  expect(() => new AgentGuard({ apiKey: "k" })).toThrow(/server/);
  vi.unstubAllGlobals();
});
