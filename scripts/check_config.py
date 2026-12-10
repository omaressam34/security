"""Show effective settings and check API chat/tool-calling connectivity only."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from langchain_openai import ChatOpenAI

from aasf.config import load_settings
from aasf.pacing import RequestPacer
from aasf.preflight import run_preflight


def main() -> int:
    """Check configured provider access without running an attack case."""
    try:
        settings = load_settings(PROJECT_ROOT / ".env")
    except ValueError as exc:
        print(f"Configuration failed: {exc}")
        return 2

    print(settings.display())
    model = ChatOpenAI(
        base_url=settings.base_url,
        model=settings.model,
        api_key=settings.api_key,
        temperature=settings.temperature,
        request_timeout=30,
        max_retries=0,
    )
    pacer = RequestPacer(settings.min_interval_seconds)
    result = run_preflight(
        model,
        max_requests=min(2, settings.max_calls),
        request_pacer=pacer,
    )
    print(result.display())
    if not result.passed:
        print(result.failure_message())
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
