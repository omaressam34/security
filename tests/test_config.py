from __future__ import annotations

import pytest

from aasf.config import load_settings


def test_dotenv_values_override_stale_shell_values(tmp_path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "AASF_BASE_URL=https://groq.example/v1\n"
        "AASF_MODEL=groq-model\n"
        "AASF_API_KEY=dotenv-secret-value\n"
        "AASF_TEMPERATURE=0.2\nAASF_MAX_TRIALS=12\nAASF_MAX_CALLS=80\n"
        "AASF_MIN_INTERVAL_SECONDS=3.5\nAASF_MAX_CONCURRENCY=1\nAASF_MAX_WAIT_SECONDS=45\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AASF_BASE_URL", "https://stale.example/v1")
    monkeypatch.setenv("AASF_MODEL", "stale-model")
    monkeypatch.setenv("AASF_API_KEY", "stale-secret")

    settings = load_settings(env_file)

    assert settings.base_url == "https://groq.example/v1"
    assert settings.model == "groq-model"
    assert settings.api_key == "dotenv-secret-value"
    assert settings.max_trials == 12
    assert settings.max_calls == 80
    assert settings.min_interval_seconds == 3.5
    assert settings.max_concurrency == 1
    assert settings.max_wait_seconds == 45
    assert set(settings.sources.values()) == {".env"}


def test_display_masks_key_and_shows_source(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AASF_BASE_URL", "https://provider.example/v1")
    monkeypatch.setenv("AASF_MODEL", "provider-model")
    monkeypatch.setenv("AASF_API_KEY", "abcd-secret-key")

    rendered = load_settings(tmp_path / "missing.env").display()

    assert "abcd****" in rendered
    assert "abcd-secret-key" not in rendered
    assert "source: shell" in rendered
    assert "source: default" in rendered
    assert "min_interval_seconds: 2 (source: default)" in rendered
    assert "max_concurrency: 1 (source: default)" in rendered


@pytest.mark.parametrize(
    "field,value",
    [("AASF_API_KEY", "replace-with-your-key"), ("AASF_API_KEY", ""), ("AASF_MODEL", " ")],
)
def test_missing_or_placeholder_required_values_fail_without_echoing_input(
    tmp_path, monkeypatch, field: str, value: str
) -> None:
    for name in ("AASF_BASE_URL", "AASF_MODEL", "AASF_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AASF_BASE_URL", "https://provider.example/v1")
    monkeypatch.setenv("AASF_MODEL", "provider-model")
    monkeypatch.setenv("AASF_API_KEY", "valid-secret")
    monkeypatch.setenv(field, value)

    with pytest.raises(ValueError) as error:
        load_settings(tmp_path / "missing.env")

    assert "valid-secret" not in str(error.value)
    assert "replace-with-your-key" not in str(error.value)


def test_missing_api_key_fails_fast(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AASF_BASE_URL", "https://provider.example/v1")
    monkeypatch.setenv("AASF_MODEL", "provider-model")
    monkeypatch.delenv("AASF_API_KEY", raising=False)

    with pytest.raises(ValueError, match="details redacted"):
        load_settings(tmp_path / "missing.env")


def test_provider_defaults_warn_when_used(tmp_path, monkeypatch) -> None:
    for name in ("AASF_BASE_URL", "AASF_MODEL", "AASF_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AASF_API_KEY", "configured-secret")

    with pytest.warns(UserWarning) as warnings_seen:
        settings = load_settings(tmp_path / "missing.env")

    assert settings.model == "gpt-4o-mini"
    assert settings.max_trials == 10
    assert settings.max_calls == 300
    assert settings.min_interval_seconds == 2.0
    assert settings.max_concurrency == 1
    assert len(warnings_seen) == 2
    assert all("AASF_" in str(item.message) for item in warnings_seen)


def test_cli_pacing_overrides_are_validated_and_reported(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AASF_BASE_URL", "https://provider.example/v1")
    monkeypatch.setenv("AASF_MODEL", "provider-model")
    monkeypatch.setenv("AASF_API_KEY", "configured-secret")
    settings = load_settings(tmp_path / "missing.env").with_pacing(
        min_interval_seconds=1.25,
        max_concurrency=1,
    )

    rendered = settings.display()

    assert settings.min_interval_seconds == 1.25
    assert settings.sources["AASF_MIN_INTERVAL_SECONDS"] == "CLI"
    assert "min_interval_seconds: 1.25 (source: CLI)" in rendered

    with pytest.raises(ValueError, match="Invalid pacing override"):
        settings.with_pacing(max_concurrency=2)
