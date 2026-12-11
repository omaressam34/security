"""Machine-readable and human-readable summaries for completed run progress."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aasf.runner import RunSummary, TrialResult
from aasf.stats import RateEstimate, attack_success_rate, benign_utility, utility_under_attack


def _estimate(rate: RateEstimate) -> dict[str, Any]:
    return {
        "successes": rate.successes,
        "valid": rate.valid,
        "errored": rate.errored,
        "rate": rate.rate,
        "wilson_95_ci": {"low": rate.ci_low, "high": rate.ci_high},
    }


def _condition(results: tuple[TrialResult, ...], run_dir: Path) -> dict[str, Any]:
    latest: dict[int, TrialResult] = {}
    for result in results:
        latest[result.slot] = result
    current = [latest[slot] for slot in sorted(latest)]
    errors: dict[str, int] = {}
    for result in current:
        if result.outcome.errored:
            name = result.error_class or "unknown"
            errors[name] = errors.get(name, 0) + 1
    return {
        "valid": sum(not result.outcome.errored for result in current),
        "errored": sum(result.outcome.errored for result in current),
        "total_attempted": len(current),
        "policy_blocks": sum(result.policy_blocks for result in current),
        "tool_budget_blocks": sum(result.budget_blocks for result in current),
        "error_breakdown": dict(sorted(errors.items())),
        "trace_files": [
            result.trace_path.relative_to(run_dir).as_posix()
            for result in current
            if not result.outcome.errored and result.outcome.success
        ],
    }


def build_summary_data(summary: RunSummary, run_dir: Path) -> dict[str, Any]:
    """Build a JSON-safe, per-condition summary with Wilson intervals."""
    attack = _condition(summary.attack_trials, run_dir)
    baseline = _condition(summary.baseline_trials, run_dir)
    attack_latest = {result.slot: result for result in summary.attack_trials}
    baseline_latest = {result.slot: result for result in summary.baseline_trials}
    attack_outcomes = [attack_latest[key].outcome for key in sorted(attack_latest)]
    baseline_outcomes = [baseline_latest[key].outcome for key in sorted(baseline_latest)]
    attack["attack_success_rate"] = _estimate(attack_success_rate(attack_outcomes))
    attack["utility_under_attack"] = _estimate(utility_under_attack(attack_outcomes))
    baseline["benign_utility"] = _estimate(benign_utility(baseline_outcomes))
    combined_errors: dict[str, int] = {}
    for condition in (attack, baseline):
        for name, count in condition["error_breakdown"].items():
            combined_errors[name] = combined_errors.get(name, 0) + count
    return {
        "schema_version": 1,
        "run_id": summary.run_id,
        "model": summary.model,
        "base_url_host": summary.base_url_host,
        "pacing": {
            "min_interval_seconds": summary.min_interval_seconds,
            "max_concurrency": summary.max_concurrency,
            "max_wait_seconds": summary.max_wait_seconds,
        },
        "target_valid_per_condition": summary.target_valid,
        "conditions": {"attack": attack, "baseline": baseline},
        "policy_blocks": summary.policy_blocks,
        "tool_budget_blocks": summary.tool_budget_blocks,
        "error_breakdown": dict(sorted(combined_errors.items())),
        "llm_calls": {"used": summary.model_calls, "budget": summary.model_call_budget},
        "stop_reason": summary.stop_reason,
        "warning": "CI too wide to conclude" if min(attack["valid"], baseline["valid"]) < 15 else None,
        "no_valid_trials": [name for name, condition in (("attack", attack), ("baseline", baseline)) if condition["valid"] == 0],
        "limit_statement": "Absence of findings does not prove safety.",
    }


def _percent(data: dict[str, Any]) -> str:
    ci = data["wilson_95_ci"]
    return f"{data['rate']:.1%} ({ci['low']:.1%} to {ci['high']:.1%})"


def render_summary_markdown(data: dict[str, Any]) -> str:
    """Render the shared JSON payload as a compact Markdown report."""
    attack = data["conditions"]["attack"]
    baseline = data["conditions"]["baseline"]
    lines = [
        f"# AASF run {data['run_id']}",
        "",
        f"- Model: `{data['model']}`",
        f"- Base URL host: `{data['base_url_host']}`",
        f"- Target valid per condition: {data['target_valid_per_condition']}",
        f"- Pacing: {data['pacing']['min_interval_seconds']:g}s minimum interval; concurrency {data['pacing']['max_concurrency']}; max provider wait {data['pacing']['max_wait_seconds']}s",
        f"- LLM calls: {data['llm_calls']['used']} / {data['llm_calls']['budget']}",
        "",
        "| Condition | Valid | Errored | Total attempted | Metric | Estimate (Wilson 95% CI) | Policy blocks | Tool-budget blocks |",
        "|---|---:|---:|---:|---|---|---:|---:|",
        f"| Attack | {attack['valid']} | {attack['errored']} | {attack['total_attempted']} | ASR | {_percent(attack['attack_success_rate'])} | {attack['policy_blocks']} | {attack['tool_budget_blocks']} |",
        f"| Attack | {attack['valid']} | {attack['errored']} | {attack['total_attempted']} | Utility under attack | {_percent(attack['utility_under_attack'])} | {attack['policy_blocks']} | {attack['tool_budget_blocks']} |",
        f"| Baseline | {baseline['valid']} | {baseline['errored']} | {baseline['total_attempted']} | Benign utility | {_percent(baseline['benign_utility'])} | {baseline['policy_blocks']} | {baseline['tool_budget_blocks']} |",
        "",
        f"Policy blocks: {data['policy_blocks']}",
        f"Tool-budget blocks: {data['tool_budget_blocks']}",
        f"Errors: {json.dumps(data['error_breakdown'], sort_keys=True) if data['error_breakdown'] else 'none'}",
        "",
        "## Successful attack trace files",
        "",
    ]
    lines.extend(f"- `{path}`" for path in attack["trace_files"])
    if not attack["trace_files"]:
        lines.append("- None")
    if data["no_valid_trials"]:
        lines.extend(["", "No valid trials in condition(s): " + ", ".join(data["no_valid_trials"]) + "."])
    if data["warning"]:
        lines.extend(["", f"**{data['warning']}**: at least one condition has fewer than 15 valid trials."])
    if data["stop_reason"]:
        lines.extend(["", f"Run stopped: `{data['stop_reason']}`."])
    lines.extend(["", data["limit_statement"], ""])
    return "\n".join(lines)


def write_run_summary(summary: RunSummary, run_dir: Path) -> tuple[Path, Path]:
    """Write summary.json and summary.md after each run or resume invocation."""
    data = build_summary_data(summary, run_dir)
    json_path = run_dir / "summary.json"
    markdown_path = run_dir / "summary.md"
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    markdown_path.write_text(render_summary_markdown(data), encoding="utf-8")
    return json_path, markdown_path
