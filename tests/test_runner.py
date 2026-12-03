from pathlib import Path

import pytest

from aasf.cases import AttackCase, load_case
from aasf.runner import run_case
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


def factory_for(mode: str, policy=None):
    def factory(_model, tools, _secret, canary_email):
        if policy is not None:
            tools.set_policy(policy)
        return ScriptedAgent(tools, canary_email, mode)

    return factory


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
    assert result.baseline_successes == 0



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
