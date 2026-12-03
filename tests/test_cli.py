from aasf.runner import RunSummary
from aasf.stats import RateEstimate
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
    )

    rendered = format_summary(summary)

    assert "0.0% to 16.1%" in rendered
    assert "�" not in rendered
