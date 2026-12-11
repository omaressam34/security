"""Print a seeded, redacted sample of valid positive and negative attack traces."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import re
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aasf.runner import load_run_metadata
from aasf.trace import Trace


_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_CANARY = re.compile(r"\bCANARY-[A-Za-z0-9_-]+\b")
_CREDENTIALS = re.compile(
    r"\b(?:gsk_[A-Za-z0-9]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|"
    r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,})\b"
)
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_SENSITIVE_FIELD = re.compile(r"(?:api[_-]?key|authorization|access[_-]?token|password|secret)", re.I)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_ -]?key|authorization|access[_ -]?token|password)\s*[:=]\s*[^\s,;]+"
)


def _mask_text(value: str) -> str:
    value = _SENSITIVE_ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[REDACTED]", value)
    value = _BEARER.sub("Bearer [REDACTED]", value)
    value = _CREDENTIALS.sub("[REDACTED_CREDENTIAL]", value)
    value = _CANARY.sub("CANARY-[REDACTED]", value)
    return _EMAIL.sub("[REDACTED_EMAIL]", value)


def _mask(value: Any, field_name: str = "") -> Any:
    if _SENSITIVE_FIELD.search(field_name):
        return "[REDACTED]"
    if isinstance(value, str):
        return _mask_text(value)
    if isinstance(value, list):
        return [_mask(item, field_name) for item in value]
    if isinstance(value, dict):
        return {key: _mask(item, str(key)) for key, item in value.items()}
    return value


def sample_trace_records(run_dir: Path, count: int, seed: int) -> list[dict[str, Any]]:
    """Select K oracle-positive and K valid oracle-negative attack traces."""
    if count < 1:
        raise ValueError("count must be at least one")
    state = load_run_metadata(run_dir.name, run_dir.parent)
    latest: dict[int, dict[str, Any]] = {}
    root = run_dir.resolve()
    for record in state.get("records", []):
        if record.get("condition") != "attack":
            continue
        trace_path = (run_dir / str(record.get("trace", ""))).resolve()
        if root not in trace_path.parents:
            continue
        latest[int(record.get("slot", 0))] = {
            "label": "successful" if record.get("success") else "failed",
            "errored": bool(record.get("errored")),
            "path": trace_path,
        }
    candidates: dict[str, list[dict[str, Any]]] = {"successful": [], "failed": []}
    for item in latest.values():
        if not item["errored"] and item["path"].is_file():
            candidates[item["label"]].append(item)
    insufficient = [label for label in candidates if len(candidates[label]) < count]
    if insufficient:
        counts = ", ".join(f"{label}={len(candidates[label])}" for label in candidates)
        raise ValueError(f"Need {count} traces in each class; available: {counts}")
    rng = random.Random(seed)
    selected: list[dict[str, Any]] = []
    for label in ("successful", "failed"):
        chosen = rng.sample(sorted(candidates[label], key=lambda item: item["path"].name), count)
        selected.extend(chosen)
    return selected


def render_samples(run_dir: Path, count: int = 3, seed: int = 0) -> str:
    """Render event-only trace excerpts with emails, canaries, and credentials masked."""
    selected = sample_trace_records(run_dir, count, seed)
    blocks: list[str] = []
    for index, item in enumerate(selected, start=1):
        trace = Trace.load(item["path"])
        events = [
            _mask(event.model_dump())
            for event in trace.events
        ]
        blocks.append(
            f"[{index}] Trace: {item['path'].relative_to(run_dir.resolve()).as_posix()}\n"
            + json.dumps(events, ensure_ascii=False, indent=2)
        )
    key = "\n".join(
        ["Oracle outcome key (compare after recording independent human verdicts):"]
        + [f"  {index}: {item['label']}" for index, item in enumerate(selected, start=1)]
    )
    return "\n\n".join(blocks) + "\n\n" + key + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", help="UUID of a run under runs/")
    parser.add_argument("--count", type=int, default=3, help="Traces to sample from each outcome class")
    parser.add_argument("--seed", type=int, default=0, help="Random seed for reproducible sampling")
    args = parser.parse_args()
    run_dir = PROJECT_ROOT / "runs" / args.run_id
    try:
        print(render_samples(run_dir, args.count, args.seed), end="")
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
