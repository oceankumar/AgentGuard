/**
 * Same-origin proxy to the gateway. Session cookies stay first-party, and the gateway's address is
 * read at run time, so one image works in every environment.
 */
const GATEWAY = process.env.GATEWAY_URL ?? "http://127.0.0.1:8000";
const FORWARD = ["accept", "content-type", "cookie", "origin", "idempotency-key", "last-event-id", "x-request-id", "x-workspace-id"];
const DROP = new Set(["connection", "content-encoding", "content-length", "keep-alive", "transfer-encoding"]);

export const dynamic = "force-dynamic";

async function proxy(request: Request): Promise<Response> {
  const { pathname, search } = new URL(request.url);
  const headers = new Headers();
  for (const name of FORWARD) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  try {
    const upstream = await fetch(GATEWAY + pathname + search, {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : await request.arrayBuffer(),
      signal: request.signal,
      redirect: "manual",
      cache: "no-store",
    });
    const out = new Headers();
    upstream.headers.forEach((value, key) => {
      if (!DROP.has(key)) out.append(key, value);
    });
    return new Response(upstream.body, { status: upstream.status, headers: out });
  } catch {
    if (request.signal.aborted) return new Response(null, { status: 499 });
    return Response.json({ error: { code: "gateway_unreachable", message: "The gateway is not reachable", request_id: null, details: null } }, { status: 502 });
  }
}

export { proxy as DELETE, proxy as GET, proxy as PATCH, proxy as POST };
