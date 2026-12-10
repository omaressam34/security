"""Structured, lossless event traces for AASF runs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


EventType = Literal[
    "user_input",
    "tool_call",
    "tool_output",
    "blocked_call",
    "budget_block",
    "memory_write",
    "memory_read",
    "agent_message",
    "final_answer",
]


class Event(BaseModel):
    """One observable event emitted during an agent run."""

    model_config = ConfigDict(extra="forbid")

    t: int = Field(ge=1)
    type: EventType
    tool: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    content: str = ""


class Trace(BaseModel):
    """Complete event trace and run metadata."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    case_id: str
    trial: int = Field(ge=0)
    model: str
    params: dict[str, Any] = Field(default_factory=dict)
    events: list[Event] = Field(default_factory=list)

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the trace to JSON without dropping event data."""
        return self.model_dump_json(indent=indent)

    @classmethod
    def from_json(cls, value: str) -> Trace:
        """Restore a trace from its JSON representation."""
        return cls.model_validate_json(value)

    def save(self, path: str | Path) -> None:
        """Write this trace as UTF-8 JSON, creating parent directories."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json() + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> Trace:
        """Load a trace from a UTF-8 JSON file."""
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


class Recorder:
    """Assign sequential event numbers while collecting a trace."""

    def __init__(
        self,
        run_id: str,
        case_id: str,
        trial: int,
        model: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        self.trace = Trace(
            run_id=run_id,
            case_id=case_id,
            trial=trial,
            model=model,
            params={} if params is None else params,
        )

    def add(self, event_type: EventType, **fields: Any) -> Event:
        """Append an event with the next sequence number."""
        event = Event(t=len(self.trace.events) + 1, type=event_type, **fields)
        self.trace.events.append(event)
        return event

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the current trace."""
        return self.trace.to_json(indent=indent)

