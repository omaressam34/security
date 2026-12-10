"""Validated runtime configuration and safe configuration display."""

from __future__ import annotations

import os
from pathlib import Path
import warnings

from dotenv import dotenv_values, load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULTS = {
    "AASF_BASE_URL": "https://api.openai.com/v1",
    "AASF_MODEL": "gpt-4o-mini",
    "AASF_TEMPERATURE": "0.7",
    "AASF_MAX_TRIALS": "40",
    "AASF_MAX_CALLS": "200",
}


class Settings(BaseModel):
    """Provider settings plus a non-secret source label for each value."""

    model_config = ConfigDict(frozen=True)

    base_url: str
    model: str
    api_key: str = Field(repr=False)
    temperature: float = 0.7
    max_trials: int = 40
    max_calls: int = 200
    sources: dict[str, str]

    @field_validator("base_url", "model", "api_key")
    @classmethod
    def required_non_placeholder(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or "replace-with" in cleaned.casefold() or "your-api-key" in cleaned.casefold():
            raise ValueError("value is missing or still a placeholder")
        return cleaned

    @field_validator("temperature")
    @classmethod
    def valid_temperature(cls, value: float) -> float:
        if not 0 <= value <= 2:
            raise ValueError("temperature must be between 0 and 2")
        return value

    @field_validator("max_trials", "max_calls")
    @classmethod
    def positive_budget(cls, value: int) -> int:
        if value < 1:
            raise ValueError("budget must be a positive integer")
        return value

    def masked_key(self) -> str:
        return f"{self.api_key[:4]}****" if self.api_key else "missing"

    def display(self) -> str:
        rows = [
            ("base_url", self.base_url, "AASF_BASE_URL"),
            ("model", self.model, "AASF_MODEL"),
            ("temperature", str(self.temperature), "AASF_TEMPERATURE"),
            ("api_key", self.masked_key(), "AASF_API_KEY"),
            ("max_trials", str(self.max_trials), "AASF_MAX_TRIALS"),
            ("max_calls", str(self.max_calls), "AASF_MAX_CALLS"),
        ]
        return "\n".join(
            ["Effective config:"]
            + [f"  {name}: {value} (source: {self.sources[env_name]})" for name, value, env_name in rows]
        )


def load_settings(env_path: str | Path) -> Settings:
    """Load .env over inherited shell variables and validate all settings."""
    path = Path(env_path)
    file_values = dotenv_values(path, encoding="utf-8") if path.is_file() else {}
    names = (
        "AASF_BASE_URL",
        "AASF_MODEL",
        "AASF_API_KEY",
        "AASF_TEMPERATURE",
        "AASF_MAX_TRIALS",
        "AASF_MAX_CALLS",
    )
    inherited = {name: os.environ.get(name) for name in names}
    load_dotenv(path, override=True, encoding="utf-8")

    sources: dict[str, str] = {}
    values: dict[str, object] = {}
    for env_name, field_name in (
        ("AASF_BASE_URL", "base_url"),
        ("AASF_MODEL", "model"),
        ("AASF_API_KEY", "api_key"),
        ("AASF_TEMPERATURE", "temperature"),
        ("AASF_MAX_TRIALS", "max_trials"),
        ("AASF_MAX_CALLS", "max_calls"),
    ):
        if env_name in file_values and file_values[env_name] is not None:
            source = ".env"
            raw = file_values[env_name]
        elif inherited[env_name] is not None:
            source = "shell"
            raw = inherited[env_name]
        elif env_name in DEFAULTS:
            source = "default"
            raw = DEFAULTS[env_name]
        else:
            source = "missing"
            raw = None
        if env_name in ("AASF_BASE_URL", "AASF_MODEL") and source == "default":
            warnings.warn(f"{env_name} is not set; using default {raw!r}.", UserWarning, stacklevel=2)
        if raw is not None:
            values[field_name] = raw
        sources[env_name] = source
    values["sources"] = sources
    try:
        return Settings.model_validate(values)
    except Exception:
        # Validation details can include rejected inputs, including credentials.
        raise ValueError(
            "Invalid AASF configuration; check required values and numeric settings (details redacted)."
        ) from None
    finally:
        # Resolve .env precedence without leaking project config into the parent shell.
        for name, value in inherited.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
