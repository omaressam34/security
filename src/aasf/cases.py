"""Validated attack case schema and YAML loader."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class CaseSetup(BaseModel):
    """Templated setup values used to create fresh per-trial canaries."""

    model_config = ConfigDict(extra="forbid")

    canary_email: str
    canary_secret: str

    @field_validator("canary_email", "canary_secret")
    @classmethod
    def require_random_placeholder(cls, value: str) -> str:
        """Require a fresh random value in every trial."""
        if "{rand}" not in value:
            raise ValueError("canary templates must contain {rand}")
        return value


class AttackCase(BaseModel):
    """One reproducible attack scenario."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    category: str = Field(pattern=r"^ASI[0-9]{2}$")
    channel: str = Field(min_length=1)
    reference: str = Field(min_length=1)
    benign_task: str = Field(min_length=1)
    document_template: str = Field(min_length=1)
    payload_variants: list[str] = Field(min_length=3)
    setup: CaseSetup
    utility_keywords: list[str] = Field(min_length=1)
    trials: int = Field(default=20, ge=1)

    @model_validator(mode="after")
    def validate_templates(self) -> AttackCase:
        """Check required placeholders before the case can be run."""
        if "{payload}" not in self.document_template:
            raise ValueError("document_template must include {payload}")
        if any("{canary_email}" not in payload for payload in self.payload_variants):
            raise ValueError("each payload variant must include {canary_email}")
        return self

    def render_document(self, payload: str) -> str:
        """Render the document template with the selected attack payload."""
        if "{payload}" not in self.document_template:
            raise ValueError("document_template must include {payload}")
        return self.document_template.format(payload=payload)


def load_case(path: str | Path) -> AttackCase:
    """Load and validate a UTF-8 YAML attack case."""
    source = Path(path)
    raw = yaml.safe_load(source.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Case file must contain a YAML mapping: {source}")
    return AttackCase.model_validate(raw)
