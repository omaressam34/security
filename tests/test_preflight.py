from __future__ import annotations

from aasf.preflight import TOOL_NAME, run_preflight


class FakeResponse:
    def __init__(self, tool_calls=None) -> None:
        self.tool_calls = tool_calls or []


class FakeModel:
    def __init__(self, responses) -> None:
        self.responses = list(responses)
        self.calls = 0
        self.bound_schema = None
        self.tool_choice = None

    def invoke(self, _prompt, config=None):
        self.calls += 1
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def bind_tools(self, schema, *, tool_choice):
        self.bound_schema = schema
        self.tool_choice = tool_choice
        return self


class FakeApiError(Exception):
    status_code = 401


def test_preflight_passes_with_exactly_two_requests() -> None:
    model = FakeModel(["OK", FakeResponse([{"name": TOOL_NAME, "args": {}}])])

    result = run_preflight(model)

    assert result.passed
    assert result.requests_used == model.calls == 2
    assert model.bound_schema[0]["function"]["name"] == TOOL_NAME
    assert model.tool_choice == "required"
    assert "Chat completion: PASS" in result.display()
    assert "Tool calling: PASS" in result.display()


def test_preflight_stops_after_chat_auth_failure() -> None:
    error = FakeApiError("secret-bearing-provider-message")
    model = FakeModel([error])

    result = run_preflight(model)

    assert not result.passed
    assert result.requests_used == model.calls == 1
    assert result.chat.error_class == "auth"
    assert "secret-bearing" not in result.display()
    assert "AASF_API_KEY" in result.failure_message()
    assert "Tool calling: SKIP" in result.display()


def test_preflight_fails_if_model_does_not_return_a_tool_call() -> None:
    model = FakeModel(["OK", FakeResponse()])

    result = run_preflight(model)

    assert not result.passed
    assert result.requests_used == 2
    assert result.tool_calling.error_class == "bad_request"
    assert "supports tool calling" in result.failure_message()


def test_preflight_respects_a_one_request_budget() -> None:
    model = FakeModel(["OK"])

    result = run_preflight(model, max_requests=1)

    assert not result.passed
    assert result.requests_used == model.calls == 1
    assert result.tool_calling.error_class == "budget"
    assert "increase AASF_MAX_CALLS" in result.failure_message()
