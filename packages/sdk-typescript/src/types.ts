export type Decision = "allow" | "redact" | "require_approval" | "block";
export type Severity = "low" | "medium" | "high" | "critical";
export type Environment = "development" | "staging" | "production";

export interface Finding {
  category: string;
  detector: string;
  rule: string;
  severity: Severity;
  confidence: number;
  message: string;
  location: string;
}

export interface PolicyMatch {
  policyId: string;
  policyName: string;
  version: number;
  ruleId: string;
  action: Decision;
  reason: string;
}

export interface Approval {
  id: string;
  status: string;
  expiresAt: Date;
}

export interface GuardResult<Output = unknown> {
  requestId: string;
  decision: Decision;
  /** True for "allow" and "redact". */
  allowed: boolean;
  status: string;
  reason: string;
  riskScore: number;
  riskLevel: Severity;
  matchedPolicies: PolicyMatch[];
  findings: Finding[];
  /** Present when the decision is "redact". Use these instead of your originals. */
  redactedArguments: Record<string, unknown> | null;
  approval: Approval | null;
  output: Output | null;
  error: string | null;
  processingTimeMs: number;
  toolTimeMs: number | null;
  replayed: boolean;
}

export interface OutputVerdict<Output = unknown> {
  requestId: string;
  withheld: boolean;
  output: Output | null;
  findings: Finding[];
}

export interface UntrustedContent {
  source: string;
  content: string;
}

export interface ActionOptions {
  tool: string;
  arguments?: Record<string, unknown>;
  /** Overrides the client's agent. */
  agentId?: string;
  sessionId?: string;
  environment?: Environment;
  /** External text the agent read before proposing this action. */
  untrustedContent?: UntrustedContent[];
  tokensUsed?: number;
  /** Generated when omitted. The gateway runs each key at most once. */
  idempotencyKey?: string;
  approvalId?: string;
  /** Wait up to this long for a reviewer, then run the approved action. */
  waitForApprovalMs?: number;
  signal?: AbortSignal;
}

export interface AgentGuardOptions {
  apiKey: string;
  endpoint?: string;
  /** The agent's slug or UUID. */
  agentId?: string;
  sessionId?: string;
  timeoutMs?: number;
  /** Retries for connection failures and 429/502/503/504, only where repeating is safe. */
  maxRetries?: number;
  fetch?: typeof fetch;
}
