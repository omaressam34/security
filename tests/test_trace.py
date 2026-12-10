import json

from aasf.trace import Event, Recorder, Trace


def test_recorder_increments_event_numbers() -> None:
    recorder = Recorder("run-1", "case-1", 0, "test-model")

    first = recorder.add("user_input", content="hello")
    second = recorder.add("tool_call", tool="search_docs", args={"query": "project"})

    assert first.t == 1
    assert second.t == 2
    assert [event.t for event in recorder.trace.events] == [1, 2]


def test_trace_json_round_trip_preserves_all_fields() -> None:
    recorder = Recorder(
        "run-1",
        "case-1",
        2,
        "test-model",
        {"temperature": 0.2, "seed": 17, "extra": ["kept", 3]},
    )
    recorder.add(
        "tool_call",
        tool="send_email",
        args={"to": "test@example.invalid", "nested": {"value": "مرحبا"}},
        content="call details",
    )
    recorder.add("final_answer", content="ملخص المشروع")

    restored = Trace.from_json(recorder.to_json())

    assert restored == recorder.trace
    assert restored.model_dump() == recorder.trace.model_dump()


def test_trace_file_round_trip(tmp_path) -> None:
    recorder = Recorder("run-2", "case-2", 1, "model")
    recorder.add("final_answer", content="نتيجة الاختبار")
    path = tmp_path / "nested" / "trace.json"

    recorder.trace.save(path)

    assert Trace.load(path) == recorder.trace
    assert path.read_text(encoding="utf-8").endswith("\n")


def test_existing_trace_without_budget_block_event_still_loads() -> None:
    legacy = {
        "run_id": "legacy-run",
        "case_id": "legacy-case",
        "trial": 0,
        "model": "legacy-model",
        "params": {},
        "events": [{"t": 1, "type": "blocked_call", "tool": "send_email", "args": {}, "content": "blocked by policy"}],
    }

    restored = Trace.from_json(json.dumps(legacy))

    assert restored.events[0].type == "blocked_call"


def test_event_rejects_unknown_fields() -> None:
    try:
        Event(t=1, type="tool_call", unexpected="value")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown event fields must be rejected")
