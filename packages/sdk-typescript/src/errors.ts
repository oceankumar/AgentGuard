import type { GuardResult } from "./types.js";

/** Base class. Every failure throws; no error is ever turned into permission to proceed. */
export class AgentGuardError extends Error {
  override name = "AgentGuardError";
}

/** The gateway could not be reached. Treat the action as denied. */
export class ConnectionError extends AgentGuardError {
  override name = "ConnectionError";
}

/** The gateway answered with an error. */
export class ApiError extends AgentGuardError {
  override name = "ApiError";
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly requestId: string | null = null,
    readonly details: unknown = null,
  ) {
    super(message);
  }
}

export class DecisionError extends AgentGuardError {
  override name = "DecisionError";
  constructor(
    readonly result: GuardResult,
    message = result.reason,
  ) {
    super(message);
  }
}

/** Policy or a detector denied the action. */
export class ActionBlockedError extends DecisionError {
  override name = "ActionBlockedError";
}

/** A reviewer has to approve first; see `result.approval`. */
export class ApprovalRequiredError extends DecisionError {
  override name = "ApprovalRequiredError";
}

/** The approval was rejected, expired, or already used. */
export class ApprovalRejectedError extends DecisionError {
  override name = "ApprovalRejectedError";
}

/** Nobody decided within `waitForApprovalMs`. */
export class ApprovalTimeoutError extends DecisionError {
  override name = "ApprovalTimeoutError";
}

/** The tool ran, but its output looked like an injection attempt. */
export class OutputWithheldError extends DecisionError {
  override name = "OutputWithheldError";
}
