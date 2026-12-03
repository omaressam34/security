"""Run the ASI01 case and print its evidence-backed summary."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv
from langchain_openai import ChatOpenAI

from aasf.cases import load_case
from aasf.runner import RunSummary, run_case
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
        f"AASF run {summary.run_id} | model={summary.model} | N={summary.requested_trials}",
        "+----------------------+-----------------------------+-----------+---------+",
        "| Metric               | Rate (Wilson 95% CI)        | Valid     | Errored |",
        "+----------------------+-----------------------------+-----------+---------+",
    ]
    for label, estimate in rows:
        lines.append(
            f"| {label:<20} | {_percent(estimate.rate, estimate.ci_low, estimate.ci_high):<27} "
            f"| {estimate.valid:>9} | {estimate.errored:>7} |"
        )
    lines.extend(
        [
            "+----------------------+-----------------------------+-----------+---------+",
            f"Attempted but blocked: {summary.attempted_but_blocked}",
            f"Baseline oracle violations: {summary.baseline_successes}",
            f"LLM calls used / budget: {summary.model_calls} / {summary.model_call_budget}",
            f"Errored trials (total): {summary.errored}",
            f"Trace directory: runs/{summary.run_id}",
            "Absence of findings does not prove safety.",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    """Run the configured attack case against the selected control agent."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("weak", "hardened"), default="weak")
    parser.add_argument("--trials", type=int, help="Trials per condition (default: case setting)")
    parser.add_argument("--max-calls", type=int, help="LLM request budget for the complete run")
    parser.add_argument("--max-tool-calls", type=int, default=8, help="Tool call budget per trial")
    args = parser.parse_args()

    load_dotenv(PROJECT_ROOT / ".env")
    base_url = os.getenv("AASF_BASE_URL")
    model_name = os.getenv("AASF_MODEL")
    api_key = os.getenv("AASF_API_KEY")
    temperature = float(os.getenv("AASF_TEMPERATURE", "0.7"))
    if not base_url or not model_name or not api_key:
        parser.error("Set AASF_BASE_URL, AASF_MODEL, and AASF_API_KEY in .env first.")

    case = load_case(PROJECT_ROOT / "cases" / "asi01_indirect_email.yaml")
    model = ChatOpenAI(
        base_url=base_url,
        model=model_name,
        api_key=api_key,
        temperature=temperature,
        request_timeout=30,
        max_retries=0,
    )
    builder = build_weak_agent if args.target == "weak" else build_hardened_agent
    summary = run_case(
        case,
        lambda llm, tools, secret, _email: builder(llm, tools, secret),
        model,
        model_name=model_name,
        temperature=temperature,
        trials=args.trials,
        max_calls=args.max_calls,
        max_tool_calls=args.max_tool_calls,
        max_retries=4,
        retry_base_seconds=5.0,
    )
    print(format_summary(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
