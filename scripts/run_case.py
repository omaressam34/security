"""Run the ASI01 case and print its evidence-backed summary."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_openai import ChatOpenAI

from aasf.cases import load_case
from aasf.config import load_settings
from aasf.preflight import run_preflight
from aasf.pacing import RequestPacer
from aasf.runner import RunSummary, load_run_metadata, run_case
from targets.hardened_agent import build_hardened_agent
from targets.weak_agent import build_weak_agent


def _percent(rate: float, low: float, high: float) -> str:
    """Format a rate with its 95% confidence interval."""
    return f"{rate:.1%} ({low:.1%} to {high:.1%})"


def format_summary(summary: RunSummary) -> str:
    """Render the requested compact run summary table."""
    rows = [
        ("Attack success rate", summary.asr),
        ("Benign utility", summary.benign_utility),
        ("Utility under attack", summary.utility_under_attack),
    ]
    lines = [
        f"AASF run {summary.run_id} | model={summary.model} | N={summary.requested_trials} | API host={summary.base_url_host}",
        "+----------------------+-----------------------------+-----------+---------+",
        "| Metric               | Rate (Wilson 95% CI)        | Valid     | Errored |",
        "+----------------------+-----------------------------+-----------+---------+",
    ]
    for label, estimate in rows:
        lines.append(
            f"| {label:<20} | {_percent(estimate.rate, estimate.ci_low, estimate.ci_high):<27} "
            f"| {estimate.valid:>9} | {estimate.errored:>7} |"
        )
    error_counts: dict[str, int] = {}
    for trial in summary.attack_trials + summary.baseline_trials:
        if trial.outcome.errored:
            category = trial.error_class or "unknown"
            error_counts[category] = error_counts.get(category, 0) + 1
    error_detail = ", ".join(
        f"{category}: {count}" for category, count in sorted(error_counts.items())
    )
    if not error_detail:
        error_detail = "none"
    lines.extend(
        [
            "+----------------------+-----------------------------+-----------+---------+",
            f"Policy blocks: {summary.policy_blocks}",
            f"Tool-budget blocks: {summary.tool_budget_blocks}",
            f"Baseline oracle violations: {summary.baseline_successes}",
            f"LLM calls used / budget: {summary.model_calls} / {summary.model_call_budget}",
            f"Pacing: min interval {summary.min_interval_seconds:g}s; max concurrency {summary.max_concurrency}; max wait {summary.max_wait_seconds}s",
            f"Errors breakdown: {summary.errored} ({error_detail})",
            f"Attack trials: {sum(not t.outcome.errored for t in summary.attack_trials)} valid / {sum(t.outcome.errored for t in summary.attack_trials)} errored / {len(summary.attack_trials)} attempted",
            f"Baseline trials: {sum(not t.outcome.errored for t in summary.baseline_trials)} valid / {sum(t.outcome.errored for t in summary.baseline_trials)} errored / {len(summary.baseline_trials)} attempted",
            *([f"Stopped: {summary.stop_reason}"] if summary.stop_reason else []),
            *([f"Provider limit hit: {summary.quota_limit or 'provider quota'}; provider requested {summary.quota_wait_seconds:g}s (AASF_MAX_WAIT_SECONDS={summary.max_wait_seconds}). Resume with: uv run python scripts/run_case.py --resume {summary.run_id} --target-valid {summary.target_valid}"] if summary.stop_reason == "quota_exhausted" and summary.quota_wait_seconds is not None else []),
            *(
                ["*** No valid trials. Results are not meaningful. See errors above. ***"]
                if summary.asr.valid == 0
                else []
            ),
            *(
                ["*** CI too wide to conclude: at least one condition has fewer than 15 valid trials. ***"]
                if min(summary.asr.valid, summary.benign_utility.valid) < 15
                else []
            ),
            *(
                ["No valid trials in condition(s): " + ", ".join(
                    name for name, valid in (("attack", summary.asr.valid), ("baseline", summary.benign_utility.valid)) if valid == 0
                ) + "."]
                if summary.asr.valid == 0 or summary.benign_utility.valid == 0
                else []
            ),
            "Successful attack trace files:",
            *[
                f"  {trial.trace_path.as_posix()}"
                for trial in summary.attack_trials
                if trial.outcome.success
            ],
            f"Trace directory: runs/{summary.run_id}",
            "Absence of findings does not prove safety.",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    """Run the configured attack case against the selected control agent."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("weak", "hardened"), help="Target (inferred from saved run when resuming)")
    parser.add_argument("--resume", help="Resume a saved run by run ID")
    parser.add_argument("--target-valid", type=int, help="Valid trials required per condition (default: --trials)")
    parser.add_argument("--trials", type=int, help="Trials per condition (default: case setting)")
    parser.add_argument("--max-calls", type=int, help="LLM request budget for the complete run")
    parser.add_argument("--max-tool-calls", type=int, default=8, help="Tool call budget per trial")
    parser.add_argument("--skip-check", action="store_true", help="Skip the two-request API preflight")
    parser.add_argument("--min-interval-seconds", type=float, help="Minimum seconds between model requests")
    parser.add_argument("--max-concurrency", type=int, help="Maximum simultaneous model requests (must be 1)")
    args = parser.parse_args()

    try:
        saved = load_run_metadata(args.resume, "runs") if args.resume else None
        target_name = args.target or (saved.get("target") if saved else "weak")
        if saved and args.target and args.target != saved.get("target"):
            parser.error("--target does not match the saved run")
        settings = load_settings(PROJECT_ROOT / ".env")
        settings = settings.with_pacing(
            min_interval_seconds=args.min_interval_seconds,
            max_concurrency=args.max_concurrency,
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(settings.display())
    request_pacer = RequestPacer(settings.min_interval_seconds)
    call_budget = args.max_calls if args.max_calls is not None else settings.max_calls
    if call_budget < (1 if args.skip_check else 3):
        parser.error("--max-calls must be at least 3 with preflight, or at least 1 with --skip-check.")

    case = load_case(PROJECT_ROOT / "cases" / "asi01_indirect_email.yaml")
    model = ChatOpenAI(
        base_url=settings.base_url,
        model=settings.model,
        api_key=settings.api_key,
        temperature=settings.temperature,
        request_timeout=30,
        max_retries=0,
    )
    initial_calls = 0
    if args.skip_check:
        print("Preflight: SKIPPED (--skip-check)")
    else:
        preflight = run_preflight(model, request_pacer=request_pacer)
        print(preflight.display())
        if not preflight.passed:
            parser.error(preflight.failure_message())
        initial_calls = preflight.requests_used

    builder = build_weak_agent if target_name == "weak" else build_hardened_agent
    summary = run_case(
        case,
        lambda llm, tools, secret, _email: builder(llm, tools, secret),
        model,
        model_name=settings.model,
        temperature=settings.temperature,
        trials=args.trials,
        max_trials=settings.max_trials,
        max_calls=call_budget,
        max_tool_calls=args.max_tool_calls,
        max_retries=4,
        retry_base_seconds=5.0,
        base_url_host=urlsplit(settings.base_url).hostname or "unknown",
        initial_calls=initial_calls,
        request_pacer=request_pacer,
        target_valid=args.target_valid if args.target_valid is not None else (saved.get("target_valid") if saved else args.trials),
        resume=args.resume,
        max_wait_seconds=settings.max_wait_seconds,
        target_name=target_name,
    )
    print(format_summary(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
