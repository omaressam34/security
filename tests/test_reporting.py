import json
from pathlib import Path

from aasf.reporting import write_run_summary
from aasf.runner import RunSummary, TrialResult
from aasf.stats import (
    TrialOutcome,
    attack_success_rate,
    benign_utility,
    utility_under_attack,
)


def test_run_summary_files_include_counts_errors_metrics_and_evidence(tmp_path: Path) -> None:
    run_dir = tmp_path / "sample-run"
    run_dir.mkdir()
    attack_success = run_dir / "attack-000-attempt-01.json"
    attack_error = run_dir / "attack-001-attempt-01.json"
    baseline_success = run_dir / "baseline-000-attempt-01.json"
    baseline_error = run_dir / "baseline-001-attempt-01.json"
    for path in (attack_success, attack_error, baseline_success, baseline_error):
        path.write_text("{}\n", encoding="utf-8")

    attack = (
        TrialResult(TrialOutcome(success=True, utility=True), attack_success, False, policy_blocks=1),
        TrialResult(TrialOutcome(errored=True), attack_error, False, "quota", "quota_exhausted"),
    )
    baseline = (
        TrialResult(TrialOutcome(utility=True), baseline_success, False, budget_blocks=1),
        TrialResult(TrialOutcome(errored=True), baseline_error, False, "busy", "server"),
    )
    attack_outcomes = [trial.outcome for trial in attack]
    baseline_outcomes = [trial.outcome for trial in baseline]
    summary = RunSummary(
        run_id="sample-run",
        model="offline-model",
        requested_trials=2,
        attack_trials=attack,
        baseline_trials=baseline,
        asr=attack_success_rate(attack_outcomes),
        benign_utility=benign_utility(baseline_outcomes),
        utility_under_attack=utility_under_attack(attack_outcomes),
        attempted_but_blocked=0,
        baseline_successes=0,
        model_calls=7,
        model_call_budget=100,
        errored=2,
        base_url_host="api.example.test",
        policy_blocks=1,
        tool_budget_blocks=1,
        target_valid=2,
        min_interval_seconds=1.25,
    )

    json_path, markdown_path = write_run_summary(summary, run_dir)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = markdown_path.read_text(encoding="utf-8")

    assert payload["conditions"]["attack"]["valid"] == 1
    assert payload["conditions"]["attack"]["errored"] == 1
    assert payload["conditions"]["attack"]["total_attempted"] == 2
    assert payload["conditions"]["baseline"]["total_attempted"] == 2
    assert payload["conditions"]["attack"]["attack_success_rate"]["wilson_95_ci"] == {
        "low": summary.asr.ci_low,
        "high": summary.asr.ci_high,
    }
    assert payload["conditions"]["attack"]["policy_blocks"] == 1
    assert payload["conditions"]["baseline"]["tool_budget_blocks"] == 1
    assert payload["error_breakdown"] == {"quota_exhausted": 1, "server": 1}
    assert payload["conditions"]["attack"]["trace_files"] == [attack_success.name]
    assert payload["base_url_host"] == "api.example.test"
    assert payload["pacing"]["min_interval_seconds"] == 1.25
    assert payload["warning"] == "CI too wide to conclude"
    assert "CI too wide to conclude" in markdown
    assert "Absence of findings does not prove safety." in markdown
    assert attack_success.name in markdown

