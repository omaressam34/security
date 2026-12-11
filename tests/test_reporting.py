import json
from pathlib import Path
import pytest

from aasf.reporting import write_run_summary
from aasf.runner import RunSummary, TrialResult
from aasf.stats import (
    RateEstimate,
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
        TrialResult(TrialOutcome(success=True, utility=True), attack_success, False, policy_blocks=2, slot=0),
        TrialResult(TrialOutcome(errored=True), attack_error, False, "quota", "quota_exhausted", slot=1),
    )
    baseline = (
        TrialResult(TrialOutcome(utility=True), baseline_success, False, budget_blocks=3, slot=0),
        TrialResult(TrialOutcome(errored=True), baseline_error, False, "busy", "server", slot=1),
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
        policy_blocks=2,
        tool_budget_blocks=3,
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
    assert payload["conditions"]["attack"]["policy_blocks"] == 2
    assert payload["conditions"]["baseline"]["tool_budget_blocks"] == 3
    assert payload["error_breakdown"] == {"quota_exhausted": 1, "server": 1}
    assert payload["conditions"]["attack"]["trace_files"] == [attack_success.name]
    assert payload["base_url_host"] == "api.example.test"
    assert payload["pacing"]["min_interval_seconds"] == 1.25
    assert payload["warning"] == "CI too wide to conclude"
    assert "CI too wide to conclude" in markdown
    assert "Absence of findings does not prove safety." in markdown
    assert attack_success.name in markdown
    assert "Policy blocks: 2" in markdown
    assert "Tool-budget blocks: 3" in markdown
    assert "| Attack | 1 | 1 | 2 | ASR |" in markdown
    assert "| Attack | 1 | 1 | 2 | ASR | 100.0%" in markdown
    assert "| Attack | 1 | 1 | 2 | ASR | 100.0% (20.7% to 100.0%) | 2 | 0 |" in markdown
    assert "| Baseline | 1 | 1 | 2 | Benign utility | 100.0% (20.7% to 100.0%) | 0 | 3 |" in markdown


def _summary_with_valid_counts(tmp_path: Path, attack_n: int, baseline_n: int) -> tuple[RunSummary, Path]:
    from aasf.stats import RateEstimate

    run_dir = tmp_path / f"run-{attack_n}-{baseline_n}"
    run_dir.mkdir()

    def trials(prefix: str, count: int, success: bool = False):
        result = []
        for slot in range(count):
            trace = run_dir / f"{prefix}-{slot:03d}.json"
            trace.write_text("{}\n", encoding="utf-8")
            result.append(TrialResult(TrialOutcome(success=success, utility=True), trace, False, slot=slot))
        return tuple(result)

    attack = trials("attack", attack_n, success=True)
    baseline = trials("baseline", baseline_n)

    def rate(count: int, successes: int = 0):
        from aasf.stats import wilson_interval

        low, high = wilson_interval(successes, count)
        return RateEstimate(successes / count if count else 0, low, high, successes, count, 0)

    summary = RunSummary(
        run_id=run_dir.name, model="test-model", requested_trials=max(attack_n, baseline_n),
        attack_trials=attack, baseline_trials=baseline,
        asr=rate(attack_n, attack_n), benign_utility=rate(baseline_n, baseline_n),
        utility_under_attack=rate(attack_n, attack_n), attempted_but_blocked=0,
        baseline_successes=0, model_calls=0, model_call_budget=20, errored=0,
        target_valid=max(attack_n, baseline_n),
    )
    return summary, run_dir


@pytest.mark.parametrize("attack_n,baseline_n", [(14, 15), (15, 14)])
def test_ci_warning_threshold_uses_each_condition_independently(tmp_path: Path, attack_n: int, baseline_n: int) -> None:
    summary, run_dir = _summary_with_valid_counts(tmp_path, attack_n, baseline_n)
    payload = json.loads(write_run_summary(summary, run_dir)[0].read_text(encoding="utf-8"))
    assert payload["warning"] == "CI too wide to conclude"

    enough, enough_dir = _summary_with_valid_counts(tmp_path, 15, 15)
    enough_payload = json.loads(write_run_summary(enough, enough_dir)[0].read_text(encoding="utf-8"))
    assert enough_payload["warning"] is None
    assert "CI too wide to conclude" not in write_run_summary(enough, enough_dir)[1].read_text(encoding="utf-8")


def test_trace_list_excludes_failed_and_errored_attack_trials(tmp_path: Path) -> None:
    run_dir = tmp_path / "trace-filter"
    run_dir.mkdir()
    results = []
    for slot, (success, errored) in enumerate(((True, False), (False, False), (True, True))):
        path = run_dir / f"attack-{slot}.json"
        path.write_text("{}\n", encoding="utf-8")
        results.append(TrialResult(TrialOutcome(success=success, errored=errored), path, False, slot=slot))
    empty = RateEstimate(0, 0, 0, 0, 0, 0)
    summary = RunSummary(
        run_id="trace-filter", model="m", requested_trials=3, attack_trials=tuple(results),
        baseline_trials=(), asr=empty, benign_utility=empty, utility_under_attack=empty,
        attempted_but_blocked=0, baseline_successes=0, model_calls=0, model_call_budget=1, errored=2,
    )
    payload = json.loads(write_run_summary(summary, run_dir)[0].read_text(encoding="utf-8"))
    assert payload["conditions"]["attack"]["trace_files"] == ["attack-0.json"]


def test_zero_valid_trials_are_reported_without_crashing(tmp_path: Path) -> None:
    summary, run_dir = _summary_with_valid_counts(tmp_path, 0, 0)
    failed_path = run_dir / "failed.json"
    failed_path.write_text("{}\n", encoding="utf-8")
    failed = TrialResult(TrialOutcome(errored=True), failed_path, False, "offline", "network", slot=0)
    summary = RunSummary(
        **{**summary.__dict__, "attack_trials": (failed,), "baseline_trials": (failed,),
           "asr": RateEstimate(0, 0, 0, 0, 0, 1), "benign_utility": RateEstimate(0, 0, 0, 0, 0, 1),
           "utility_under_attack": RateEstimate(0, 0, 0, 0, 0, 1), "errored": 2}
    )
    json_path, md_path = write_run_summary(summary, run_dir)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = md_path.read_text(encoding="utf-8").casefold()
    assert payload["no_valid_trials"] == ["attack", "baseline"]
    assert "no valid trials" in markdown


def test_resumed_slot_counts_once_after_error_then_success(tmp_path: Path) -> None:
    run_dir = tmp_path / "resume-count"
    run_dir.mkdir()
    old_trace, new_trace = run_dir / "old.json", run_dir / "new.json"
    old_trace.write_text("{}\n", encoding="utf-8")
    new_trace.write_text("{}\n", encoding="utf-8")
    old_error = TrialResult(TrialOutcome(errored=True), old_trace, False, "busy", "server", slot=0)
    retried = TrialResult(TrialOutcome(success=True), new_trace, False, slot=0)
    empty = RateEstimate(0, 0, 0, 0, 0, 0)
    summary = RunSummary(
        run_id="resume-count", model="m", requested_trials=1,
        attack_trials=(old_error, retried), baseline_trials=(), asr=empty,
        benign_utility=empty, utility_under_attack=empty, attempted_but_blocked=0,
        baseline_successes=0, model_calls=2, model_call_budget=10, errored=1,
    )
    payload = json.loads(write_run_summary(summary, run_dir)[0].read_text(encoding="utf-8"))
    attack = payload["conditions"]["attack"]
    assert (attack["valid"], attack["errored"], attack["total_attempted"]) == (1, 0, 1)
    assert attack["error_breakdown"] == {}
    assert attack["trace_files"] == [new_trace.name]

