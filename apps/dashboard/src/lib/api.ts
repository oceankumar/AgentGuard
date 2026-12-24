import type { Schemas } from "@agentguard/shared-types";

export type S = Schemas;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: unknown,
  ) {
    super(message);
  }
  /** Field-level problems, when the server reported any. */
  get problems(): { path: string; message: string }[] {
    return Array.isArray(this.details) ? (this.details as { path: string; message: string }[]) : [];
  }
}

let workspaceId: string | null = null;
export const setWorkspace = (id: string | null) => {
  workspaceId = id;
};

let refreshing: Promise<boolean> | null = null;
/** Many queries can fail at once; refresh tokens are single-use, so they must share one attempt. */
function refresh(): Promise<boolean> {
  refreshing ??= fetch("/api/v1/auth/refresh", { method: "POST" })
    .then((r) => r.ok)
    .catch(() => false)
    .finally(() => {
      refreshing = null;
    });
  return refreshing;
}

export async function api<T>(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}, retry = true): Promise<T> {
  const response = await fetch(`/api/v1${path}`, {
    method: init.method ?? (init.body === undefined ? "GET" : "POST"),
    headers: {
      ...(init.body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(workspaceId ? { "X-Workspace-ID": workspaceId } : {}),
      ...init.headers,
    },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  if (response.status === 401 && retry && !path.startsWith("/auth/login") && (await refresh())) return api<T>(path, init, false);
  if (!response.ok) {
    const error = await response
      .json()
      .then((b: { error: { code: string; message: string; details: unknown } }) => b.error)
      .catch(() => ({ code: "http_error", message: `Unexpected response (${response.status})`, details: null }));
    throw new ApiError(response.status, error.code, error.message, error.details);
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

/** Fetch with the workspace header, then hand the result to the browser as a file. */
export async function download(path: string, filename: string): Promise<void> {
  const r = await fetch(`/api/v1${path}`, { headers: workspaceId ? { "X-Workspace-ID": workspaceId } : {} });
  if (!r.ok) throw new ApiError(r.status, "download_failed", "The file could not be downloaded", null);
  const url = URL.createObjectURL(await r.blob());
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  a.click();
  URL.revokeObjectURL(url);
}

export function query(params: Record<string, string | number | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined && v !== "" && v !== "all") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}
