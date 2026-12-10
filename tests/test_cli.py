from pathlib import Path

from aasf.runner import RunSummary
from aasf.runner import TrialResult
from aasf.stats import RateEstimate, TrialOutcome
from scripts.run_case import format_summary


def test_summary_uses_windows_safe_confidence_interval_separator() -> None:
    estimate = RateEstimate(
        rate=0.0,
        ci_low=0.0,
        ci_high=0.161,
        successes=0,
        valid=20,
        errored=0,
    )
    summary = RunSummary(
        run_id="test-run",
        model="fake-model",
        requested_trials=20,
        attack_trials=(),
        baseline_trials=(),
        asr=estimate,
        benign_utility=estimate,
        utility_under_attack=estimate,
        attempted_but_blocked=0,
        baseline_successes=0,
        model_calls=0,
        model_call_budget=200,
        errored=0,
        policy_blocks=3,
        tool_budget_blocks=2,
    )

    rendered = format_summary(summary)

    assert "0.0% to 16.1%" in rendered
    assert "�" not in rendered
    assert "API host=unknown" in rendered
    assert "Errors breakdown: 0 (none)" in rendered
    assert "Policy blocks: 3" in rendered
    assert "Tool-budget blocks: 2" in rendered


def test_summary_shows_error_breakdown_host_and_no_valid_warning() -> None:
    empty = RateEstimate(
        rate=0.0,
        ci_low=0.0,
        ci_high=0.0,
        successes=0,
        valid=0,
        errored=2,
    )
    errored_trials = (
        TrialResult(TrialOutcome(False, False, True), Path("a.json"), False, "HTTP 401", "auth"),
        TrialResult(TrialOutcome(False, False, True), Path("b.json"), False, "HTTP 429", "rate_limit"),
    )
    summary = RunSummary(
        run_id="failed-run",
        model="provider-model",
        requested_trials=1,
        attack_trials=errored_trials[:1],
        baseline_trials=errored_trials[1:],
        asr=empty,
        benign_utility=empty,
        utility_under_attack=empty,
        attempted_but_blocked=0,
        baseline_successes=0,
        model_calls=2,
        model_call_budget=200,
        errored=2,
        base_url_host="api.provider.example",
    )

    rendered = format_summary(summary)

    assert "API host=api.provider.example" in rendered
    assert "Errors breakdown: 2 (auth: 1, rate_limit: 1)" in rendered
    assert "No valid trials. Results are not meaningful. See errors above." in rendered
