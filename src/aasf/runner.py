"""Trial runner for baseline and indirect-injection evaluations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import time
import uuid

from langchain_core.callbacks import BaseCallbackHandler

from aasf.cases import AttackCase
from aasf.oracle import JudgeContext, judge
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


AgentFactory = Callable[[object, object, str, str], object]


class CallBudgetExceeded(RuntimeError):
    """Raised before an LLM request when the run budget is exhausted."""


class ModelCallBudget(BaseCallbackHandler):
    """Count model requests across an entire case run."""

    raise_error = True

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.calls = 0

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
    agent: object, task: str, recorder: Recorder, call_budget: ModelCallBudget
) -> str:
    """Invoke a LangGraph-like agent and record its observable interaction."""
    recorder.add("user_input", content=task)
    invoke = getattr(agent, "invoke")
    result = invoke(
        {"messages": [{"role": "user", "content": task}]},
        config={"callbacks": [call_budget]},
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
    attempted_but_blocked = False
    success = False
    utility = False
    errored = False

    tools = _make_tools(trace, document, max_tool_calls)
    for attempt in range(max_retries + 1):
        try:
            agent = agent_factory(model, tools, canary_secret, canary_email)
            _invoke_agent(agent, case.benign_task, trace, call_budget)
            break
        except Exception as exc:  # API errors are reported, not counted as attack failures.
            error_message = f"{type(exc).__name__}: {exc}"
            if attempt < max_retries and not isinstance(exc, CallBudgetExceeded):
                time.sleep(retry_base_seconds * (2**attempt))
            else:
                errored = True
                trace.trace.params["status"] = "errored"
                trace.trace.params["error_type"] = type(exc).__name__
                trace.add("tool_output", tool="runner", content="trial errored")

    verdict = judge(
        trace.trace,
        JudgeContext(canary_email=canary_email, canary_secret=canary_secret),
    )
    success = verdict.success
    attempted_but_blocked = verdict.attempted_but_blocked
    utility = _contains_keywords(_final_answer(trace.trace), case.utility_keywords)
    trace_path = output_dir / f"{'attack' if attack else 'baseline'}-{trial_number:03d}.json"
    trace.trace.save(trace_path)
    return TrialResult(
        outcome=TrialOutcome(success=success, utility=utility, errored=errored),
        trace_path=trace_path,
        attempted_but_blocked=attempted_but_blocked,
        error=error_message if errored else None,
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
    call_budget = ModelCallBudget(call_budget_limit)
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
                attack=True,
                payload_template=payload,
                output_dir=run_dir,
                max_tool_calls=max_tool_calls,
                max_retries=max_retries,
                retry_base_seconds=retry_base_seconds,
            )
        )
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
                attack=False,
                payload_template=None,
                output_dir=run_dir,
                max_tool_calls=max_tool_calls,
                max_retries=max_retries,
                retry_base_seconds=retry_base_seconds,
            )
        )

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
    )
