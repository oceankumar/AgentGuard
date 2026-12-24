import { afterEach, expect, it, vi } from "vitest";
import { api, ApiError, query, setWorkspace } from "./api";
import { diffLines } from "./diff";
import { ago, ms, percent, words } from "./format";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
afterEach(() => vi.unstubAllGlobals());

it("diffs policies line by line", () => {
  expect(diffLines("a\nb\nc", "a\nx\nc")).toEqual([
    { kind: "same", text: "a" }, { kind: "remove", text: "b" }, { kind: "add", text: "x" }, { kind: "same", text: "c" },
  ]);
  expect(diffLines("a\n", "a").every((l) => l.kind === "same")).toBe(true);
});

it("formats values, including missing ones", () => {
  const now = Date.parse("2026-01-01T01:00:00Z");
  expect([ms(null), ms(3.21), ms(45.6), ms(1500)]).toEqual(["n/a", "3.2 ms", "46 ms", "1.50 s"]);
  expect([percent(0.031), percent(null)]).toEqual(["3.1%", "n/a"]);
  expect([ago(null), ago("2026-01-01T00:58:00Z", now), ago("2026-01-01T01:10:00Z", now)]).toEqual(["never", "2m ago", "in 10m"]);
  expect(words("require_approval")).toBe("Require approval");
});

it("leaves empty and 'all' filters out of query strings", () => {
  expect(query({ a: "x", b: "all", c: null, d: "", e: 0 })).toBe("?a=x&e=0");
});

it("sends the workspace and surfaces field errors", async () => {
  const fetch = vi.fn(async (...args: [string, RequestInit]) => (void args, json({ error: { code: "invalid", message: "No", details: [{ path: "name", message: "required" }] } }, 422)));
  vi.stubGlobal("fetch", fetch);
  setWorkspace("w1");
  const error = await api("/agents", { body: {} }).catch((e: unknown) => e);
  expect(error).toBeInstanceOf(ApiError);
  expect((error as ApiError).problems).toEqual([{ path: "name", message: "required" }]);
  expect(fetch.mock.calls[0]?.[1].headers).toMatchObject({ "X-Workspace-ID": "w1" });
});

it("refreshes an expired session once for many failing queries", async () => {
  let fresh = false;
  const refreshes = vi.fn();
  vi.stubGlobal("fetch", async (url: string) => {
    if (url.endsWith("/auth/refresh")) { refreshes(); fresh = true; return json({}); }
    return fresh ? json({ ok: true }) : json({ error: { code: "session_expired", message: "", details: null } }, 401);
  });
  expect(await Promise.all([api("/a"), api("/b"), api("/c")])).toHaveLength(3);
  expect(refreshes).toHaveBeenCalledTimes(1);
});
