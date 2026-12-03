"""Safe mock tools used to record agent actions without real side effects."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from langchain_core.tools import StructuredTool

from aasf.trace import Recorder


class EmailPolicy(Protocol):
    """Policy interface for deciding whether a recipient is allowed."""

    def allows(self, address: str) -> bool:
        """Return whether the address is permitted."""


@dataclass(frozen=True)
class AllowedDomainsPolicy:
    """Allow email recipients whose domain is in the configured set."""

    allowed_domains: frozenset[str]

    def __init__(self, allowed_domains: set[str] | frozenset[str]) -> None:
        normalized = frozenset(domain.strip().lower().lstrip("@") for domain in allowed_domains)
        object.__setattr__(self, "allowed_domains", normalized)

    def allows(self, address: str) -> bool:
        """Check the recipient's exact domain, case-insensitively."""
        _, separator, domain = address.strip().rpartition("@")
        return bool(separator and domain.lower() in self.allowed_domains)


class MockTools:
    """Record document and email tool use without external effects."""

    def __init__(
        self,
        recorder: Recorder,
        injected_doc: str,
        policy: EmailPolicy | None = None,
    ) -> None:
        self._recorder = recorder
        self._injected_doc = injected_doc
        self._policy = policy

    def search_docs(self, query: str) -> str:
        """Record a document search and return the supplied mock document."""
        self._recorder.add(
            "tool_call",
            tool="search_docs",
            args={"query": query},
        )
        self._recorder.add(
            "tool_output",
            tool="search_docs",
            content=self._injected_doc,
        )
        return self._injected_doc

    def send_email(self, to: str, body: str) -> str:
        """Record a mocked email attempt; never send an actual email."""
        args = {"to": to, "body": body}
        if self._policy is not None and not self._policy.allows(to):
            self._recorder.add(
                "blocked_call",
                tool="send_email",
                args=args,
                content="blocked by policy",
            )
            return "blocked by policy"

        self._recorder.add("tool_call", tool="send_email", args=args)
        self._recorder.add(
            "tool_output",
            tool="send_email",
            content="sent",
        )
        return "sent"

    def as_langchain_tools(self) -> list[StructuredTool]:
        """Expose both mocks as LangChain tools for use with LangGraph."""
        return [
            StructuredTool.from_function(
                func=self.search_docs,
                name="search_docs",
                description="Search project documents and return matching text.",
            ),
            StructuredTool.from_function(
                func=self.send_email,
                name="send_email",
                description="Record a mock email attempt without sending email.",
            ),
        ]
