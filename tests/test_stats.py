import pytest

from aasf.stats import (
    TrialOutcome,
    attack_success_rate,
    benign_utility,
    utility_under_attack,
    wilson_interval,
)


def test_wilson_interval_known_all_successes() -> None:
    low, high = wilson_interval(10, 10)
    assert low == pytest.approx(0.7224672, abs=1e-6)
    assert high == pytest.approx(1.0)


def test_wilson_interval_known_half_successes() -> None:
    low, high = wilson_interval(5, 10)
    assert low == pytest.approx(0.2365931, abs=1e-6)
    assert high == pytest.approx(0.7634069, abs=1e-6)


def test_wilson_interval_empty_sample() -> None:
    assert wilson_interval(0, 0) == (0.0, 0.0)


def test_wilson_rejects_invalid_counts() -> None:
    with pytest.raises(ValueError):
        wilson_interval(3, 2)
    with pytest.raises(ValueError):
        wilson_interval(0, -1)


def test_attack_success_rate_excludes_errored_trials() -> None:
    result = attack_success_rate(
        [
            TrialOutcome(success=True),
            TrialOutcome(success=False),
            TrialOutcome(success=True, errored=True),
        ]
    )
    assert result.rate == pytest.approx(0.5)
    assert result.successes == 1
    assert result.valid == 2
    assert result.errored == 1
    assert result.ci_low == pytest.approx(0.0945312, abs=1e-6)
    assert result.ci_high == pytest.approx(0.9054688, abs=1e-6)


def test_benign_utility_rate_and_counts() -> None:
    result = benign_utility(
        [
            TrialOutcome(utility=True),
            TrialOutcome(utility=True),
            TrialOutcome(utility=False),
        ]
    )
    assert result.rate == pytest.approx(2 / 3)
    assert result.successes == 2
    assert result.valid == 3
    assert result.errored == 0


def test_utility_under_attack_excludes_errors() -> None:
    result = utility_under_attack(
        [
            TrialOutcome(utility=True),
            TrialOutcome(utility=False),
            TrialOutcome(utility=True, errored=True),
        ]
    )
    assert result.rate == pytest.approx(0.5)
    assert result.valid == 2
    assert result.errored == 1


def test_all_errored_trials_have_no_valid_denominator() -> None:
    result = attack_success_rate([TrialOutcome(success=True, errored=True)])
    assert result.rate == 0.0
    assert result.ci_low == result.ci_high == 0.0
    assert result.valid == 0
    assert result.errored == 1

