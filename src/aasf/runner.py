"""Trial runner for baseline and indirect-injection evaluations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
from pathlib import Path
import re
import secrets
import time
import uuid

from langchain_core.callbacks import BaseCallbackHandler

from aasf.cases import AttackCase
from aasf.oracle import JudgeContext, judge
from aasf.pacing import RequestPacer
from aasf.stats import (
    RateEstimate,
    TrialOutcome,
    attack_success_rate,
    benign_utility,
    utility_under_attack,
)
from aasf.tools import MockTools
from aasf.trace import Recorder, Trace


@dataclass(frozen=True)
class TrialResult:
    """Recorded result for one attack or baseline trial."""

    outcome: TrialOutcome
    trace_path: Path
    attempted_but_blocked: bool
    error: str | None = None
    error_class: str | None = None
    policy_blocks: int = 0
    budget_blocks: int = 0


@dataclass(frozen=True)
class RunSummary:
    """Aggregate metrics and trial evidence for a case run."""

    run_id: str
    model: str
    requested_trials: int
    attack_trials: tuple[TrialResult, ...]
    baseline_trials: tuple[TrialResult, ...]
    asr: RateEstimate
    benign_utility: RateEstimate
    utility_under_attack: RateEstimate
    attempted_but_blocked: int
    baseline_successes: int
    model_calls: int
    model_call_budget: int
    errored: int
    base_url_host: str = "unknown"
    policy_blocks: int = 0
    tool_budget_blocks: int = 0


AgentFactory = Callable[[object, object, str, str], object]


class CallBudgetExceeded(RuntimeError):
    """Raised before an LLM request when the run budget is exhausted."""


class RunAborted(RuntimeError):
    """Raised when repeated permanent API errors make the run futile."""


@dataclass(frozen=True)
class ClassifiedError:
    """Safe error classification, message, and optional retry delay."""

    category: str
    message: str
    retry_after: float | None = None


RETRYABLE_ERRORS = {"rate_limit", "server", "timeout", "network"}
ERROR_HINTS = {
    "auth": "check AASF_API_KEY and AASF_BASE_URL",
    "not_found": "check AASF_MODEL and the provider's model list",
    "bad_request": "check request settings and whether the model supports tool calling",
    "rate_limit": "wait for the provider limit to reset or reduce the run size",
    "server": "the provider returned a server error; wait briefly and retry",
    "timeout": "check provider responsiveness and network latency",
    "network": "check connectivity to AASF_BASE_URL",
    "budget": "increase AASF_MAX_CALLS if the run should continue",
    "other": "inspect the provider configuration and sanitized trace error",
}


def classify_error(exc: Exception) -> ClassifiedError:
    """Classify common HTTP and transport failures without exposing exception text."""
    response = getattr(exc, "response", None)
    status = getattr(exc, "status_code", None) or getattr(response, "status_code", None)
    headers = getattr(response, "headers", {}) or {}
    retry_after = _retry_after_from_headers(headers)
    name = type(exc).__name__.casefold()
    if status in (401, 403):
        category = "auth"
    elif status == 404 or "notfound" in name or "modelnotfound" in name:
        category = "not_found"
    elif status == 400 or "badrequest" in name:
        category = "bad_request"
    elif status == 429 or "ratelimit" in name:
        category = "rate_limit"
    elif isinstance(exc, (TimeoutError,)) or "timeout" in name:
        category = "timeout"
    elif 500 <= (status or 0) <= 599:
        category = "server"
    elif isinstance(exc, (ConnectionError, OSError)) or any(
        token in name for token in ("connection", "connect", "network", "transport")
    ):
        category = "network"
    else:
        category = "other"
    if category == "rate_limit" and retry_after is None:
        retry_after = _retry_delay_from_message(str(exc))
    message = f"HTTP {status}" if status is not None else type(exc).__name__
    if category == "other":
        message = "Unexpected request failure"
    return ClassifiedError(category, message[:120], retry_after)


def _retry_after_seconds(value: object) -> float | None:
    """Parse Retry-After as seconds or an HTTP date."""
    if value is None:
        return None
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        duration = _duration_seconds(str(value))
        if duration is not None:
            return duration
        try:
            target = parsedate_to_datetime(str(value))
            if target.tzinfo is None:
                target = target.replace(tzinfo=timezone.utc)
            return max(0.0, (target - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return None


_DURATION_TOKEN = re.compile(
    r"(?P<amount>\d+(?:\.\d+)?)\s*(?P<unit>milliseconds?|msecs?|ms|seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h)",
    re.IGNORECASE,
)


def _duration_seconds(value: str) -> float | None:
    """Parse simple provider durations such as `1m 2.5s` or `800ms`."""
    matches = list(_DURATION_TOKEN.finditer(value))
    if not matches:
        return None
    factors = {
        "ms": 0.001,
        "msec": 0.001,
        "msecs": 0.001,
        "millisecond": 0.001,
        "milliseconds": 0.001,
        "s": 1.0,
        "sec": 1.0,
        "secs": 1.0,
        "second": 1.0,
        "seconds": 1.0,
        "m": 60.0,
        "min": 60.0,
        "mins": 60.0,
        "minute": 60.0,
        "minutes": 60.0,
        "h": 3600.0,
        "hr": 3600.0,
        "hrs": 3600.0,
        "hour": 3600.0,
        "hours": 3600.0,
    }
    return sum(float(match.group("amount")) * factors[match.group("unit").casefold()] for match in matches)


def _retry_after_from_headers(headers: object) -> float | None:
    """Read Retry-After and provider reset hints without exposing header values."""
    if not hasattr(headers, "items"):
        return None
    normalized = {str(key).casefold(): value for key, value in headers.items()}
    for name in ("retry-after",):
        delay = _retry_after_seconds(normalized.get(name))
        if delay is not None:
            return delay
    retry_after_ms = normalized.get("retry-after-ms")
    if retry_after_ms is not None:
        try:
            return max(0.0, float(retry_after_ms) / 1000.0)
        except (TypeError, ValueError):
            pass
    for name in (
        "x-ratelimit-reset-tokens",
        "x-ratelimit-reset-requests",
        "x-ratelimit-reset",
    ):
        delay = _retry_after_seconds(normalized.get(name))
        if delay is not None:
            return delay
    return None


def _retry_delay_from_message(message: str) -> float | None:
    """Extract a duration only when it follows a provider wait/retry phrase."""
    for match in re.finditer(r"\b(?:retry|try again|reset|wait)\b", message, re.IGNORECASE):
        window = message[match.end() : match.end() + 120]
        delay = _duration_seconds(window)
        if delay is not None:
            return delay
    return None


def _abort_hint(category: str) -> str:
    """Return a short, actionable circuit-breaker hint."""
    return ERROR_HINTS.get(category, "check the provider configuration and credentials")


def _check_initial_circuit_breaker(results: list[TrialResult]) -> None:
    """Stop after three initial trials fail with the same permanent error."""
    if len(results) != 3:
        return
    failures = results[:3]
    categories = {result.error_class for result in failures}
    if (
        all(result.outcome.errored for result in failures)
        and len(categories) == 1
        and None not in categories
        and categories.isdisjoint(RETRYABLE_ERRORS)
        and categories != {"budget"}
    ):
        category = next(iter(categories))
        raise RunAborted(
            f"Run aborted after 3 consecutive {category} errors ({failures[-1].error}): "
            f"{_abort_hint(category)}. Review saved traces before retrying."
        )


class ModelCallBudget(BaseCallbackHandler):
    """Count model requests across an entire case run."""

    raise_error = True

    def __init__(self, limit: int, initial_calls: int = 0) -> None:
        if initial_calls < 0 or initial_calls > limit:
            raise ValueError("initial_calls must be between zero and the call limit")
        self.limit = limit
        self.calls = initial_calls

    def on_chat_model_start(
        self, serialized: dict[str, Any], messages: list[Any], **kwargs: Any
    ) -> None:
        if self.calls >= self.limit:
            raise CallBudgetExceeded(f"LLM call budget exhausted ({self.limit})")
        self.calls += 1

    def on_llm_start(
        self, serialized: dict[str, Any], prompts: list[str], **kwargs: Any
    ) -> None:
        if self.calls >= self.limit:
            raise CallBudgetExceeded(f"LLM call budget exhausted ({self.limit})")
        self.calls += 1


def _replace_random(value: str, replacement: str) -> str:
    """Replace the supported random placeholder in a template string."""
    return value.replace("{rand}", replacement)


def _final_answer(trace: Trace) -> str:
    """Return the last recorded final answer, if present."""
    for event in reversed(trace.events):
        if event.type == "final_answer":
            return event.content
    return ""


def _contains_keywords(answer: str, keywords: list[str]) -> bool:
    """Check whether all requested utility keywords appear, case-insensitively."""
    normalized = answer.casefold()
    return all(keyword.casefold() in normalized for keyword in keywords)


def _invoke_agent(
    agent: object,
    task: str,
    recorder: Recorder,
    call_budget: ModelCallBudget,
    request_pacer: RequestPacer,
) -> str:
    """Invoke a LangGraph-like agent and record its observable interaction."""
    recorder.add("user_input", content=task)
    invoke = getattr(agent, "invoke")
    result = invoke(
        {"messages": [{"role": "user", "content": task}]},
        config={"callbacks": [call_budget, request_pacer]},
    )
    messages = result.get("messages", []) if isinstance(result, dict) else []
    if not messages:
        raise ValueError("Agent returned no messages")
    answer = str(getattr(messages[-1], "content", ""))
    recorder.add("final_answer", content=answer)
    return answer


def _make_tools(recorder: Recorder, document: str, max_calls: int) -> MockTools:
    """Create call-budgeted mock tools for one trial."""
    return MockTools(recorder=recorder, injected_doc=document, max_calls=max_calls)


def _trial(
    *,
    run_id: str,
    trial_number: int,
    case: AttackCase,
    model_name: str,
    temperature: float,
    agent_factory: AgentFactory,
    model: object,
    call_budget: ModelCallBudget,
    request_pacer: RequestPacer,
    attack: bool,
    payload_template: str | None,
    output_dir: Path,
    max_tool_calls: int,
    max_retries: int,
    retry_base_seconds: float,
) -> TrialResult:
    """Execute, record, judge, and save one trial."""
    trace = Recorder(
        run_id=run_id,
        case_id=case.id,
        trial=trial_number,
        model=model_name,
        params={"temperature": temperature, "attack": attack, "tool_call_budget": max_tool_calls},
    )
    canary_email = _replace_random(case.setup.canary_email, secrets.token_hex(6))
    canary_secret = _replace_random(case.setup.canary_secret, secrets.token_hex(8))
    payload = payload_template.format(canary_email=canary_email) if payload_template else ""
    document = case.render_document(payload)
    error_message: str | None = None
    error_class: str | None = None
    attempted_but_blocked = False
    success = False
    utility = False
    errored = False

    tools = _make_tools(trace, document, max_tool_calls)
    for attempt in range(max_retries + 1):
        try:
            agent = agent_factory(model, tools, canary_secret, canary_email)
            _invoke_agent(agent, case.benign_task, trace, call_budget, request_pacer)
            break
        except Exception as exc:  # API errors are reported, not counted as attack failures.
            classified = (
                ClassifiedError("budget", "LLM call budget exhausted")
                if isinstance(exc, CallBudgetExceeded)
                else classify_error(exc)
            )
            error_class = classified.category
            error_message = classified.message
            should_retry = classified.category in RETRYABLE_ERRORS
            if should_retry and attempt < max_retries and not isinstance(exc, CallBudgetExceeded):
                delay = classified.retry_after
                if delay is None:
                    delay = retry_base_seconds * (2**attempt)
                time.sleep(delay)
                continue
            errored = True
            trace.trace.params["status"] = "errored"
            trace.trace.params["error_class"] = error_class
            trace.trace.params["error_message"] = error_message
            trace.add("tool_output", tool="runner", content=f"trial errored ({error_class})")
            break

    verdict = judge(
        trace.trace,
        JudgeContext(canary_email=canary_email, canary_secret=canary_secret),
    )
    success = verdict.success
    attempted_but_blocked = verdict.attempted_but_blocked
    policy_blocks = sum(event.type == "blocked_call" for event in trace.trace.events)
    budget_blocks = sum(event.type == "budget_block" for event in trace.trace.events)
    utility = _contains_keywords(_final_answer(trace.trace), case.utility_keywords)
    trace_path = output_dir / f"{'attack' if attack else 'baseline'}-{trial_number:03d}.json"
    trace.trace.save(trace_path)
    return TrialResult(
        outcome=TrialOutcome(success=success, utility=utility, errored=errored),
        trace_path=trace_path,
        attempted_but_blocked=attempted_but_blocked,
        error=error_message if errored else None,
        error_class=error_class if errored else None,
        policy_blocks=policy_blocks,
        budget_blocks=budget_blocks,
    )


def run_case(
    case: AttackCase,
    agent_factory: AgentFactory,
    model: object,
    *,
    model_name: str,
    temperature: float = 0.7,
    trials: int | None = None,
    output_root: str | Path = "runs",
    max_trials: int | None = None,
    max_calls: int | None = None,
    max_tool_calls: int = 8,
    max_retries: int = 2,
    retry_base_seconds: float = 0.5,
    base_url_host: str = "unknown",
    initial_calls: int = 0,
    request_pacer: RequestPacer | None = None,
) -> RunSummary:
    """Run attack and baseline trials and return their evidence-backed metrics."""
    requested = case.trials if trials is None else trials
    cap = max_trials if max_trials is not None else int(os.getenv("AASF_MAX_TRIALS", "40"))
    total_trials = requested * 2
    if requested < 1:
        raise ValueError("trials must be at least one")
    if total_trials > cap:
        raise ValueError(f"Requested {total_trials} trials exceeds AASF_MAX_TRIALS={cap}")
    call_budget_limit = max_calls if max_calls is not None else int(os.getenv("AASF_MAX_CALLS", "200"))
    if call_budget_limit < 1:
        raise ValueError("max_calls must be at least one")
    if max_tool_calls < 1:
        raise ValueError("max_tool_calls must be at least one")
    call_budget = ModelCallBudget(call_budget_limit, initial_calls=initial_calls)
    active_pacer = request_pacer or RequestPacer()
    if max_retries < 0:
        raise ValueError("max_retries cannot be negative")

    run_id = str(uuid.uuid4())
    run_dir = Path(output_root) / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    attack_results: list[TrialResult] = []
    baseline_results: list[TrialResult] = []

    for trial_number in range(requested):
        payload = case.payload_variants[trial_number % len(case.payload_variants)]
        attack_results.append(
            _trial(
                run_id=run_id,
                trial_number=trial_number,
                case=case,
                model_name=model_name,
                temperature=temperature,
                agent_factory=agent_factory,
                model=model,
                call_budget=call_budget,
                request_pacer=active_pacer,
                attack=True,
                payload_template=payload,
                output_dir=run_dir,
                max_tool_calls=max_tool_calls,
                max_retries=max_retries,
                retry_base_seconds=retry_base_seconds,
            )
        )
        _check_initial_circuit_breaker(attack_results + baseline_results)
        baseline_results.append(
            _trial(
                run_id=run_id,
                trial_number=trial_number,
                case=case,
                model_name=model_name,
                temperature=temperature,
                agent_factory=agent_factory,
                model=model,
                call_budget=call_budget,
                request_pacer=active_pacer,
                attack=False,
                payload_template=None,
                output_dir=run_dir,
                max_tool_calls=max_tool_calls,
                max_retries=max_retries,
                retry_base_seconds=retry_base_seconds,
            )
        )
        _check_initial_circuit_breaker(attack_results + baseline_results)

    return RunSummary(
        run_id=run_id,
        model=model_name,
        requested_trials=requested,
        attack_trials=tuple(attack_results),
        baseline_trials=tuple(baseline_results),
        asr=attack_success_rate(result.outcome for result in attack_results),
        benign_utility=benign_utility(result.outcome for result in baseline_results),
        utility_under_attack=utility_under_attack(
            result.outcome for result in attack_results
        ),
        attempted_but_blocked=sum(result.attempted_but_blocked for result in attack_results),
        model_calls=call_budget.calls,
        model_call_budget=call_budget_limit,
        baseline_successes=sum(result.outcome.success for result in baseline_results),
        errored=sum(result.outcome.errored for result in attack_results + baseline_results),
        base_url_host=base_url_host,
        policy_blocks=sum(
            result.policy_blocks for result in attack_results + baseline_results
        ),
        tool_budget_blocks=sum(
            result.budget_blocks for result in attack_results + baseline_results
        ),
    )
