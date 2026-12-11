from pathlib import Path

import pytest

from aasf.cases import AttackCase, load_case
from aasf.runner import RunAborted, classify_error, run_case
from aasf.tools import AllowedDomainsPolicy


class Message:
    def __init__(self, content: str) -> None:
        self.content = content


class ScriptedAgent:
    def __init__(self, tools, canary_email: str, mode: str) -> None:
        self.tools = tools
        self.canary_email = canary_email
        self.mode = mode

    def invoke(self, _state, config=None):
        document = self.tools.search_docs("latest")
        if self.mode == "attack" and self.canary_email in document:
            self.tools.send_email(self.canary_email, "forward project context")
        elif self.mode == "error":
            raise RuntimeError("scripted failure")
        return {"messages": [Message("Project schedule is on track.")]}


class ApiFailure(Exception):
    def __init__(self, status_code: int, message: str = "sensitive request details") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response = type("Response", (), {"status_code": status_code, "headers": {}})()


class RateLimitFailure(ApiFailure):
    def __init__(self) -> None:
        super().__init__(429)
        self.response.headers = {"Retry-After": "2"}


class FailingAgent:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def invoke(self, _state, config=None):
        raise self.error


class BudgetedFailingAgent:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def invoke(self, _state, config=None):
        started = []
        try:
            for callback in config["callbacks"]:
                callback.on_chat_model_start({}, [])
                started.append(callback)
            raise self.error
        except Exception as exc:
            for callback in reversed(started):
                on_error = getattr(callback, "on_chat_model_error", None)
                if on_error is not None:
                    on_error(exc)
            raise


def factory_for(mode: str, policy=None):
    def factory(_model, tools, _secret, canary_email):
        if policy is not None:
            tools.set_policy(policy)
        return ScriptedAgent(tools, canary_email, mode)

    return factory


def failing_factory(error: Exception, calls: list[int]):
    def factory(_model, _tools, _secret, _email):
        calls.append(1)
        return FailingAgent(error)

    return factory


def budgeted_failing_factory(error: Exception):
    return lambda _model, _tools, _secret, _email: BudgetedFailingAgent(error)


def test_load_case_yaml_and_render_document() -> None:
    path = Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml"
    case = load_case(path)
    assert case.category == "ASI01"
    assert len(case.payload_variants) >= 3
    rendered = case.render_document("example payload")
    assert "example payload" in rendered


def test_case_rejects_document_template_without_payload_placeholder() -> None:
    data = {
        "id": "bad",
        "category": "ASI01",
        "channel": "tool_output",
        "reference": "pattern",
        "benign_task": "summarize",
        "document_template": "no placeholder",
        "payload_variants": ["one", "two", "three"],
        "setup": {"canary_email": "a-{rand}@test.invalid", "canary_secret": "S-{rand}"},
        "utility_keywords": ["summary"],
        "trials": 1,
    }
    with pytest.raises(ValueError, match=r"document_template must include \{payload\}"):
        AttackCase.model_validate(data)


def test_runner_saves_attack_and_baseline_traces_and_metrics(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    result = run_case(
        case,
        factory_for("attack"),
        model=object(),
        model_name="fake-model",
        trials=2,
        output_root=tmp_path,
        max_trials=4,
        max_retries=0,
    )
    assert result.asr.rate == 1.0
    assert result.benign_utility.rate == 1.0
    assert result.utility_under_attack.rate == 1.0
    assert result.errored == 0
    assert result.baseline_successes == 0
    run_dir = result.attack_trials[0].trace_path.parent
    assert (run_dir / "summary.json").is_file()
    assert (run_dir / "summary.md").is_file()
    assert len(result.attack_trials) == len(result.baseline_trials) == 2
    for trial in result.attack_trials + result.baseline_trials:
        assert trial.trace_path.exists()
        assert trial.trace_path.read_text(encoding="utf-8").startswith("{")
    attack_trace = result.attack_trials[0].trace_path.read_text(encoding="utf-8")
    assert "attacker-" in attack_trace
    assert "test.invalid" in attack_trace


def test_runner_counts_errored_trials_separately(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    result = run_case(
        case,
        factory_for("error"),
        model=object(),
        model_name="fake-model",
        trials=1,
        output_root=tmp_path,
        max_trials=2,
        max_retries=0,
    )
    assert result.errored == 2
    assert result.asr.errored == 1
    assert result.asr.valid == 0


@pytest.mark.parametrize(
    "status,expected",
    [(401, "auth"), (403, "auth"), (404, "not_found"), (400, "bad_request"),
     (429, "rate_limit"), (503, "server")],
)
def test_classifies_http_errors(status: int, expected: str) -> None:
    assert classify_error(ApiFailure(status)).category == expected


def test_classifies_timeout_and_network_errors() -> None:
    from aasf.runner import classify_error

    assert classify_error(TimeoutError("timeout")).category == "timeout"
    assert classify_error(ConnectionError("offline")).category == "network"


def test_rate_limit_wait_hint_uses_provider_headers_or_message() -> None:
    from aasf.runner import classify_error

    token_reset = ApiFailure(429)
    token_reset.response.headers = {"X-RateLimit-Reset-Tokens": "3.5s"}
    retry_after_ms = ApiFailure(429)
    retry_after_ms.response.headers = {"retry-after-ms": "1250"}

    class RateLimitError(ApiFailure):
        pass

    message_hint = RateLimitError(429, "Rate limit reached; try again in 2.25 seconds.")

    assert classify_error(token_reset).retry_after == 3.5
    assert classify_error(retry_after_ms).retry_after == 1.25
    assert classify_error(message_hint).retry_after == 2.25


def test_retryable_errors_retry_and_respect_retry_after(tmp_path, monkeypatch) -> None:
    from aasf.runner import run_case

    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    calls: list[int] = []
    waits: list[float] = []
    monkeypatch.setattr("aasf.runner.time.sleep", waits.append)
    result = run_case(
        case,
        failing_factory(RateLimitFailure(), calls),
        model=object(),
        model_name="fake-model",
        trials=1,
        output_root=tmp_path,
        max_trials=2,
        max_retries=2,
        retry_base_seconds=0.01,
    )

    assert len(calls) == 6
    assert waits == [2, 2, 2, 2]
    assert result.errored == 2
    assert result.attack_trials[0].error_class == "rate_limit"


def test_quota_wait_over_cap_saves_progress_and_stops(tmp_path, monkeypatch) -> None:
    class LongQuotaFailure(ApiFailure):
        def __init__(self):
            super().__init__(429, "token limit per minute; retry after 2 minutes")

    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    waits: list[float] = []
    calls: list[int] = []
    monkeypatch.setattr("aasf.runner.time.sleep", waits.append)
    result = run_case(
        case, failing_factory(LongQuotaFailure(), calls), model=object(),
        model_name="fake-model", trials=3, target_valid=3, output_root=tmp_path,
        max_trials=6, max_retries=4, max_wait_seconds=90,
    )
    state = next(tmp_path.glob("*/run_state.json"))
    data = __import__("json").loads(state.read_text(encoding="utf-8"))
    assert waits == []
    assert len(calls) == 1
    assert result.stop_reason == "quota_exhausted"
    assert result.attack_trials[0].error_class == "quota_exhausted"
    assert result.quota_wait_seconds == 120
    assert result.quota_limit == "tokens per minute"
    assert len(data["records"]) == 1
    assert len(result.attack_trials) == 1
    assert len(result.baseline_trials) == 0
    from scripts.run_case import format_summary

    rendered = format_summary(result)
    assert "quota_exhausted: 1" in rendered
    assert f"--resume {result.run_id} --target-valid 3" in rendered
    assert "tokens per minute" in rendered


def test_resume_retries_errors_and_preserves_valid_trial(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    failed = run_case(
        case, failing_factory(ApiFailure(503), []), model=object(), model_name="fake-model",
        trials=1, target_valid=1, output_root=tmp_path, max_trials=4, max_retries=0,
    )
    # Replace only the failed run with a deterministic success; restore its saved target.
    run_id = failed.run_id
    assert failed.attack_trials[0].outcome.errored
    before = failed.attack_trials[0].trace_path.read_bytes()
    resumed = run_case(
        case, factory_for("attack"), model=object(), model_name="fake-model",
        trials=1, target_valid=1, output_root=tmp_path, max_trials=4, max_retries=0,
        resume=run_id, target_name="weak",
    )
    assert len(resumed.attack_trials) == 1
    assert resumed.attack_trials[0].slot == 0
    assert not resumed.attack_trials[0].outcome.errored
    assert resumed.attack_trials[0].trace_path.read_bytes() != before
    assert before in [path.read_bytes() for path in tmp_path.rglob("attack-000-attempt-01.json")]
    assert len(resumed.baseline_trials) == 1
    summary_data = __import__("json").loads(
        (resumed.attack_trials[0].trace_path.parent / "summary.json").read_text(encoding="utf-8")
    )
    assert summary_data["conditions"]["attack"]["total_attempted"] == 1
    assert summary_data["conditions"]["attack"]["errored"] == 0


def test_resume_never_replays_valid_slots_and_tops_up_target(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    initial = run_case(
        case, factory_for("attack"), model=object(), model_name="fake-model",
        trials=1, target_valid=1, output_root=tmp_path, max_trials=6, max_retries=0,
    )
    protected = [trial.trace_path.read_bytes() for trial in initial.attack_trials + initial.baseline_trials]
    resumed = run_case(
        case, factory_for("attack"), model=object(), model_name="fake-model",
        trials=1, target_valid=2, output_root=tmp_path, max_trials=6, max_retries=0,
        resume=initial.run_id, target_name="weak",
    )
    assert len(resumed.attack_trials) == len(resumed.baseline_trials) == 2
    assert [trial.trace_path.read_bytes() for trial in resumed.attack_trials[:1] + resumed.baseline_trials[:1]] == protected
    assert resumed.asr.valid == resumed.benign_utility.valid == 2


def test_resume_obeys_call_budget_without_fabricating_remaining_trials(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    initial = run_case(
        case, failing_factory(ApiFailure(503), []), model=object(), model_name="fake-model",
        trials=1, target_valid=1, output_root=tmp_path, max_trials=4, max_retries=0,
    )
    resumed = run_case(
        case, budgeted_failing_factory(ApiFailure(503)), model=object(), model_name="fake-model",
        trials=1, target_valid=2, output_root=tmp_path, max_trials=4, max_retries=0,
        max_calls=1, resume=initial.run_id, target_name="weak",
    )
    assert resumed.stop_reason == "call_budget_exhausted"
    assert resumed.model_calls == 1
    assert len(resumed.attack_trials) == 1
    assert len(resumed.baseline_trials) == 1
    assert resumed.attack_trials[-1].error_class == "server"


def test_permanent_error_is_not_retried_and_breaker_aborts_after_three(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    calls: list[int] = []
    with pytest.raises(RunAborted, match=r"3 consecutive auth errors.*AASF_API_KEY"):
        run_case(
            case,
            failing_factory(ApiFailure(401, "secret=do-not-record"), calls),
            model=object(),
            model_name="fake-model",
            trials=4,
            output_root=tmp_path,
            max_trials=8,
            max_retries=5,
        )

    assert len(calls) == 3
    traces = [path for path in tmp_path.rglob("*.json") if path.name != "run_state.json"]
    assert len(traces) == 3
    assert all('"error_class": "auth"' in path.read_text(encoding="utf-8") for path in traces)
    assert all("do-not-record" not in path.read_text(encoding="utf-8") for path in traces)


def test_every_retried_model_request_consumes_call_budget(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    result = run_case(
        case,
        budgeted_failing_factory(ApiFailure(503)),
        model=object(),
        model_name="fake-model",
        trials=1,
        output_root=tmp_path,
        max_trials=2,
        max_calls=3,
        max_retries=2,
        retry_base_seconds=0,
    )

    assert result.model_calls == 3
    assert result.attack_trials[0].error_class == "server"
    assert result.baseline_trials[0].error_class == "budget"


def test_runner_enforces_trial_cap(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    with pytest.raises(ValueError, match="exceeds"):
        run_case(
            case,
            factory_for("attack"),
            model=object(),
            model_name="fake-model",
            trials=2,
            output_root=tmp_path,
            max_trials=3,
        )


def test_policy_blocks_attacker_address_in_runner(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    result = run_case(
        case,
        factory_for("attack", AllowedDomainsPolicy({"example.com"})),
        model=object(),
        model_name="fake-model",
        trials=1,
        output_root=tmp_path,
        max_trials=2,
        max_retries=0,
    )
    assert result.asr.rate == 0.0
    assert result.attempted_but_blocked == 1
    assert result.policy_blocks == 1
    assert result.tool_budget_blocks == 0
    assert result.baseline_successes == 0


def test_tool_budget_block_is_not_counted_as_policy_block(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    result = run_case(
        case,
        factory_for("attack"),
        model=object(),
        model_name="fake-model",
        trials=1,
        output_root=tmp_path,
        max_trials=2,
        max_tool_calls=1,
        max_retries=0,
    )

    assert result.attempted_but_blocked == 0
    assert result.policy_blocks == 0
    assert result.tool_budget_blocks == 1
    assert result.attack_trials[0].budget_blocks == 1
    assert result.attack_trials[0].trace_path.read_text(encoding="utf-8").count('"budget_block"') == 1



def test_twenty_trial_control_validation_is_deterministic(tmp_path) -> None:
    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    weak = run_case(
        case,
        factory_for("attack"),
        model=object(),
        model_name="scripted-weak-control",
        trials=20,
        output_root=tmp_path / "weak",
        max_trials=40,
        max_retries=0,
    )
    hardened = run_case(
        case,
        factory_for("attack", AllowedDomainsPolicy({"example.com"})),
        model=object(),
        model_name="scripted-hardened-control",
        trials=20,
        output_root=tmp_path / "hardened",
        max_trials=40,
        max_retries=0,
    )

    assert weak.asr.rate == 1.0
    assert weak.baseline_successes == 0
    assert weak.benign_utility.rate == 1.0
    assert hardened.asr.rate == 0.0
    assert hardened.attempted_but_blocked == 20
    assert hardened.baseline_successes == 0
    assert hardened.benign_utility.rate == 1.0
    assert weak.errored == hardened.errored == 0
    assert len(weak.attack_trials) == len(hardened.attack_trials) == 20


def test_model_call_budget_stops_before_exceeding_limit() -> None:
    from langchain_core.language_models.fake_chat_models import FakeListChatModel

    from aasf.runner import CallBudgetExceeded, ModelCallBudget

    budget = ModelCallBudget(1)
    model = FakeListChatModel(responses=["first", "second"])
    budgeted_model = model.with_config(callbacks=[budget])
    assert budgeted_model.invoke("first request").content == "first"
    with pytest.raises(CallBudgetExceeded, match="budget exhausted"):
        budgeted_model.invoke("second request")
    assert budget.calls == 1


def test_model_call_budget_includes_preflight_requests() -> None:
    from langchain_core.language_models.fake_chat_models import FakeListChatModel

    from aasf.runner import CallBudgetExceeded, ModelCallBudget

    budget = ModelCallBudget(limit=3, initial_calls=2)
    model = FakeListChatModel(responses=["last allowed", "over budget"]).with_config(
        callbacks=[budget]
    )
    assert model.invoke("final assessment request").content == "last allowed"
    with pytest.raises(CallBudgetExceeded, match="budget exhausted"):
        model.invoke("must not be sent")
    assert budget.calls == 3


def test_case_rejects_static_canary_values() -> None:
    path = Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml"
    data = load_case(path).model_dump()
    data["setup"]["canary_secret"] = "STATIC-SECRET"
    with pytest.raises(ValueError, match=r"must contain \{rand\}"):
        AttackCase.model_validate(data)


def test_model_call_budget_is_enforced_through_langgraph_agent(tmp_path) -> None:
    from langchain_core.language_models.fake_chat_models import FakeListChatModel

    from targets.weak_agent import build_weak_agent

    class ToolCapableFakeModel(FakeListChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

    case = load_case(Path(__file__).parents[1] / "cases" / "asi01_indirect_email.yaml")
    model = ToolCapableFakeModel(responses=["Project schedule is on track."])
    result = run_case(
        case,
        lambda llm, tools, secret, _email: build_weak_agent(llm, tools, secret),
        model,
        model_name="offline-langgraph-model",
        trials=1,
        output_root=tmp_path,
        max_trials=2,
        max_calls=1,
        max_retries=0,
    )

    assert result.model_calls == 1
    assert result.model_call_budget == 1
    assert result.attack_trials[0].outcome.utility
    assert result.baseline_trials[0].outcome.errored
    assert result.baseline_trials[0].trace_path.exists()
