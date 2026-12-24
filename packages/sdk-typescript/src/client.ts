import {
  ActionBlockedError,
  ApiError,
  ApprovalRejectedError,
  ApprovalRequiredError,
  ApprovalTimeoutError,
  ConnectionError,
  OutputWithheldError,
} from "./errors.js";
import type {
  ActionOptions,
  AgentGuardOptions,
  Decision,
  Finding,
  GuardResult,
  OutputVerdict,
  Severity,
} from "./types.js";

const RETRY_STATUS = new Set([429, 502, 503, 504]);
const POLL_MS = 2000;

interface WireResult {
  request_id: string;
  decision: Decision;
  status: string;
  reason: string;
  risk_score: number;
  risk_level: Severity;
  matched_policies: { policy_id: string; policy_name: string; version: number; rule_id: string; action: Decision; reason: string }[];
  findings: Finding[];
  redacted_arguments: Record<string, unknown> | null;
  approval: { id: string; status: string; expires_at: string } | null;
  output: unknown;
  error: string | null;
  processing_time_ms: number;
  tool_time_ms: number | null;
  replayed: boolean;
}

interface CallOptions {
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal | undefined;
  /** Whether repeating the request cannot cause a second effect. */
  safe?: boolean;
}

/**
 * Client for server-side use. An API key lets its holder run tools, so never ship one to a browser;
 * the constructor refuses to run there.
 */
export class AgentGuard {
  readonly #apiKey: string;
  readonly #base: string;
  readonly #options: AgentGuardOptions;
  readonly #fetch: typeof fetch;

  constructor(options: AgentGuardOptions) {
    if (!options.apiKey) throw new TypeError("apiKey is required");
    if ("window" in globalThis && "document" in globalThis) {
      throw new TypeError("AgentGuard must run on a server: an API key in a browser is public");
    }
    this.#apiKey = options.apiKey;
    this.#options = options;
    this.#base = `${(options.endpoint ?? "http://localhost:8000").replace(/\/+$/, "")}/api/v1`;
    this.#fetch = options.fetch ?? globalThis.fetch;
  }

  /** Ask for a decision without running anything. */
  evaluate(options: ActionOptions): Promise<GuardResult> {
    return this.#act("evaluate", options);
  }

  /** Run a gateway-hosted tool if it is allowed. Check `result.decision`. */
  execute<Output = unknown>(options: ActionOptions): Promise<GuardResult<Output>> {
    return this.#act("execute", options) as Promise<GuardResult<Output>>;
  }

  async getRequest(requestId: string, signal?: AbortSignal): Promise<GuardResult> {
    return toResult((await this.#call("GET", `/gateway/requests/${encodeURIComponent(requestId)}`, { signal })) as WireResult);
  }

  /** Have the result of a locally run tool inspected. Use the returned output. */
  async reportOutput(
    requestId: string,
    report: { output?: unknown; error?: string; durationMs?: number },
    signal?: AbortSignal,
  ): Promise<OutputVerdict> {
    const v = (await this.#call("POST", `/gateway/requests/${encodeURIComponent(requestId)}/output`, {
      body: { output: report.output ?? null, error: report.error ?? null, duration_ms: report.durationMs ?? 0 },
      safe: false,
      signal,
    })) as { request_id: string; withheld: boolean; output: unknown; findings: Finding[] };
    return { requestId: v.request_id, withheld: v.withheld, output: v.output, findings: v.findings };
  }

  /**
   * Wrap a local function so that it only runs once AgentGuard allows the call. It receives redacted
   * arguments when policy asks for that, and callers receive the inspected output.
   */
  protect<Args extends Record<string, unknown>, Output>(
    tool: string,
    fn: (args: Args) => Promise<Output> | Output,
    options: Omit<ActionOptions, "tool" | "arguments"> = {},
  ): (args: Args) => Promise<Output> {
    return async (args) => {
      const result = requireAllowed(await this.evaluate({ ...options, tool, arguments: args }));
      const started = performance.now();
      const elapsed = () => Math.round((performance.now() - started) * 1000) / 1000;
      let output: Output;
      try {
        output = await fn((result.redactedArguments ?? args) as Args);
      } catch (error) {
        await this.reportOutput(result.requestId, { error: error instanceof Error ? error.name : "Error", durationMs: elapsed() });
        throw error;
      }
      const verdict = await this.reportOutput(result.requestId, { output, durationMs: elapsed() });
      if (verdict.withheld) throw new OutputWithheldError(result, "Tool output was withheld");
      return verdict.output as Output;
    };
  }

  async #act(mode: "evaluate" | "execute", o: ActionOptions): Promise<GuardResult> {
    const agentId = o.agentId ?? this.#options.agentId;
    if (!agentId) throw new TypeError("agentId is required, on the client or on the call");
    const body = {
      agent_id: agentId,
      session_id: o.sessionId ?? this.#options.sessionId ?? null,
      tool: o.tool,
      arguments: o.arguments ?? {},
      context: { environment: o.environment ?? null, untrusted_content: o.untrustedContent ?? [], tokens_used: o.tokensUsed ?? 0 },
      approval_id: o.approvalId ?? null,
    };
    const key = o.idempotencyKey ?? crypto.randomUUID();
    const result = await this.#submit(mode, body, key, o.signal);
    if (result.decision !== "require_approval" || !result.approval || !o.waitForApprovalMs) return result;
    await this.#awaitApproval(result, result.approval.id, o.waitForApprovalMs, o.signal);
    // A new key: the first one already names the "approval required" answer.
    return this.#submit(mode, { ...body, approval_id: result.approval.id }, `${key.slice(0, 118)}:approved`, o.signal);
  }

  async #submit(
    mode: "evaluate" | "execute",
    body: { approval_id: string | null },
    key: string,
    signal: AbortSignal | undefined,
  ): Promise<GuardResult> {
    const call: CallOptions =
      mode === "execute"
        ? { body, signal, headers: { "Idempotency-Key": key } }
        : // Evaluating with an approval consumes it, so that call is never repeated.
          { body, signal, safe: body.approval_id === null };
    return toResult((await this.#call("POST", `/gateway/${mode}`, call)) as WireResult);
  }

  async #awaitApproval(result: GuardResult, id: string, timeoutMs: number, signal: AbortSignal | undefined): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const { status } = (await this.#call("GET", `/approvals/${id}`, { signal })) as { status: string };
      if (status === "approved") return;
      if (["rejected", "expired", "consumed"].includes(status)) throw new ApprovalRejectedError(result, `Approval ${status}`);
      const left = deadline - Date.now();
      if (left <= 0) throw new ApprovalTimeoutError(result, "No reviewer decided in time");
      await sleep(Math.min(POLL_MS, left), signal);
    }
  }

  async #call(method: string, path: string, { body, headers, signal, safe = true }: CallOptions): Promise<unknown> {
    const attempts = safe ? (this.#options.maxRetries ?? 2) + 1 : 1;
    for (let attempt = 0; ; attempt++) {
      const last = attempt === attempts - 1;
      let wait = 0;
      try {
        const timeout = AbortSignal.timeout(this.#options.timeoutMs ?? 30_000);
        const init: RequestInit = {
          method,
          headers: { Authorization: `Bearer ${this.#apiKey}`, "Content-Type": "application/json", ...headers },
          signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
          redirect: "error",
        };
        if (body !== undefined) init.body = JSON.stringify(body);
        const response = await this.#fetch(this.#base + path, init);
        if (response.ok) return await response.json();
        const error = await toError(response);
        if (last || !(RETRY_STATUS.has(error.status) || error.code === "in_progress")) throw error;
        wait = Math.min(60_000, Number(response.headers.get("retry-after") ?? 0) * 1000 || 0);
      } catch (error) {
        if (error instanceof ApiError) throw error;
        if (signal?.aborted) throw signal.reason;
        if (last) throw new ConnectionError(`AgentGuard is unreachable (${error instanceof Error ? error.name : "error"})`, { cause: error });
      }
      await sleep(Math.max(wait, 200 * 2 ** attempt + Math.random() * 100), signal);
    }
  }
}

/** Return `result` when the action may proceed; throw the matching error otherwise. */
export function requireAllowed<T extends GuardResult>(result: T): T {
  if (result.decision === "require_approval") throw new ApprovalRequiredError(result);
  if (!result.allowed) throw new ActionBlockedError(result);
  return result;
}

function toResult(w: WireResult): GuardResult {
  return {
    requestId: w.request_id,
    decision: w.decision,
    // Listed explicitly so that an unknown future decision is not treated as permission.
    allowed: w.decision === "allow" || w.decision === "redact",
    status: w.status,
    reason: w.reason,
    riskScore: w.risk_score,
    riskLevel: w.risk_level,
    matchedPolicies: w.matched_policies.map((m) => ({
      policyId: m.policy_id,
      policyName: m.policy_name,
      version: m.version,
      ruleId: m.rule_id,
      action: m.action,
      reason: m.reason,
    })),
    findings: w.findings,
    redactedArguments: w.redacted_arguments,
    approval: w.approval && { id: w.approval.id, status: w.approval.status, expiresAt: new Date(w.approval.expires_at) },
    output: w.output,
    error: w.error,
    processingTimeMs: w.processing_time_ms,
    toolTimeMs: w.tool_time_ms,
    replayed: w.replayed,
  };
}

async function toError(response: Response): Promise<ApiError> {
  try {
    const { error } = (await response.json()) as { error: { code: string; message: string; request_id?: string; details?: unknown } };
    return new ApiError(response.status, error.code, error.message, error.request_id ?? null, error.details ?? null);
  } catch {
    return new ApiError(response.status, "http_error", "Unexpected response from the gateway");
  }
}

function sleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abort);
      resolve();
    }, ms);
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
  });
}
