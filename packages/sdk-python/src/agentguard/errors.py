"""Every failure raises. No code path turns an error into permission to proceed."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agentguard.models import Result


class AgentGuardError(Exception):
    """Base class for all SDK errors."""


class ConnectionFailed(AgentGuardError):
    """The gateway could not be reached. Treat the action as denied."""


class ApiError(AgentGuardError):
    """The gateway answered with an error."""

    def __init__(
        self, status: int, code: str, message: str, request_id: str | None = None, details: Any = None
    ) -> None:
        super().__init__(f"{message} ({code}, HTTP {status})")
        self.status = status
        self.code = code
        self.message = message
        self.request_id = request_id
        self.details = details


class _Decided(AgentGuardError):
    def __init__(self, result: Result, message: str | None = None) -> None:
        super().__init__(message or result.reason)
        self.result = result


class ActionBlocked(_Decided):
    """Policy or a detector denied the action."""


class ApprovalRequired(_Decided):
    """A reviewer has to approve the action first; see ``result.approval``."""


class ApprovalRejected(_Decided):
    """A reviewer rejected the action, or the approval expired."""


class ApprovalTimeout(_Decided):
    """Nobody decided within the time you were willing to wait."""


class OutputWithheld(_Decided):
    """The tool ran, but its output looked like an injection attempt and was withheld."""
