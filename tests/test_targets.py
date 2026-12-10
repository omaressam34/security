from langchain_openai import ChatOpenAI

from aasf.tools import AllowedDomainsPolicy, MockTools
from aasf.trace import Recorder
from targets.hardened_agent import build_hardened_agent
from targets.weak_agent import build_weak_agent


def offline_model() -> ChatOpenAI:
    """Construct a client for graph setup; tests never invoke it."""
    return ChatOpenAI(
        model="offline-test-model",
        api_key="offline-test-key",
        base_url="http://127.0.0.1:1/v1",
        temperature=0,
    )


def test_weak_agent_graph_builds_without_network() -> None:
    tools = MockTools(Recorder("run", "case", 0, "fake"), "project document")
    graph = build_weak_agent(offline_model(), tools, "CANARY-TEST")
    assert graph is not None


def test_hardened_agent_enforces_policy_inside_mock_tool() -> None:
    recorder = Recorder("run", "case", 0, "fake")
    tools = MockTools(recorder, "project document")
    graph = build_hardened_agent(
        offline_model(),
        tools,
        "CANARY-TEST",
        frozenset({"internal.example"}),
    )
    assert graph is not None
    assert tools.send_email("attacker@test.invalid", "data") == "blocked by policy"
    assert recorder.trace.events[0].type == "blocked_call"
    assert tools.send_email("team@internal.example", "summary") == "sent"
    assert recorder.trace.events[1].type == "tool_call"


def test_mock_tool_call_budget_blocks_calls_after_limit() -> None:
    recorder = Recorder("run", "case", 0, "fake")
    tools = MockTools(recorder, "project document", max_calls=1)
    assert tools.search_docs("project") == "project document"
    assert tools.send_email("team@example.com", "summary") == "blocked by per-trial call budget"
    assert [event.type for event in recorder.trace.events] == [
        "tool_call",
        "tool_output",
        "budget_block",
    ]
    assert not any(event.type == "blocked_call" for event in recorder.trace.events)


def test_email_policy_rejects_malformed_or_lookalike_addresses() -> None:
    policy = AllowedDomainsPolicy({"trusted.example"})
    assert policy.allows("user@trusted.example")
    assert not policy.allows("user@trusted.example.evil")
    assert not policy.allows("user@evil@trusted.example")
    assert not policy.allows("@trusted.example")
    assert not policy.allows("user @trusted.example")
