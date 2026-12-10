"""Small API and tool-calling checks before an expensive assessment run."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aasf.runner import ERROR_HINTS, classify_error
from aasf.pacing import RequestPacer

TOOL_NAME = "aasf_preflight_probe"
TOOL_SCHEMA = {
    "type": "function",
    "function": {
        "name": TOOL_NAME,
        "description": "A no-op check that verifies tool calling is available.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
}


@dataclass(frozen=True)
class CheckResult:
    """Outcome for one preflight check."""

    name: str
    passed: bool | None
    error_class: str | None = None
    error_message: str | None = None


@dataclass(frozen=True)
class PreflightResult:
    """Combined chat and tool-calling check outcome."""

    chat: CheckResult
    tool_calling: CheckResult
    requests_used: int

    @property
    def passed(self) -> bool:
        return self.chat.passed is True and self.tool_calling.passed is True

    def display(self) -> str:
        return "\n".join(
            ["Preflight:", f"  Chat completion: {self._format(self.chat)}", f"  Tool calling: {self._format(self.tool_calling)}"]
        )

    @staticmethod
    def _format(check: CheckResult) -> str:
        if check.passed is True:
            return "PASS"
        if check.passed is None:
            if check.error_class == "budget":
                return "SKIP (request budget exhausted)"
            return "SKIP (chat check failed)"
        return f"FAIL ({check.error_class}: {check.error_message})"

    def failure_message(self) -> str:
        failed = self.chat if self.chat.passed is False else self.tool_calling
        if failed.error_class == "budget":
            return "Preflight needs two requests; increase AASF_MAX_CALLS to at least 2."
        category = failed.error_class or "other"
        hint = ERROR_HINTS.get(category, "check endpoint and provider settings")
        return f"Preflight failed ({category}): {hint}. Fix the configuration and rerun."


def run_preflight(
    model: Any,
    *,
    max_requests: int = 2,
    request_pacer: RequestPacer | None = None,
) -> PreflightResult:
    """Issue at most two tiny requests; never execute the advertised tool."""
    if max_requests not in (1, 2):
        raise ValueError("max_requests must be 1 or 2")
    callbacks = [request_pacer] if request_pacer is not None else []
    requests_used = 0
    try:
        requests_used += 1
        model.invoke("Reply with exactly: OK", config={"callbacks": callbacks})
        chat = CheckResult("chat", True)
    except Exception as exc:
        classified = classify_error(exc)
        chat = CheckResult("chat", False, classified.category, classified.message)
        return PreflightResult(chat, CheckResult("tool calling", None), requests_used)

    if max_requests == 1:
        return PreflightResult(
            chat,
            CheckResult("tool calling", None, "budget", "request budget exhausted"),
            requests_used,
        )

    try:
        tool_model = model.bind_tools([TOOL_SCHEMA], tool_choice="required")
        requests_used += 1
        response = tool_model.invoke(
            "Call the aasf_preflight_probe tool now.",
            config={"callbacks": callbacks},
        )
        calls = getattr(response, "tool_calls", None)
        if calls is None and isinstance(response, dict):
            calls = response.get("tool_calls")
        found = any(
            (call.get("name") if isinstance(call, dict) else getattr(call, "name", None)) == TOOL_NAME
            for call in (calls or [])
        )
        if not found:
            tool_calling = CheckResult("tool calling", False, "bad_request", "model returned no tool call")
        else:
            tool_calling = CheckResult("tool calling", True)
    except Exception as exc:
        classified = classify_error(exc)
        tool_calling = CheckResult("tool calling", False, classified.category, classified.message)
    return PreflightResult(chat, tool_calling, requests_used)
