"""Serialize model calls and enforce a minimum interval between their starts."""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from langchain_core.callbacks import BaseCallbackHandler


class RequestPacer(BaseCallbackHandler):
    """LangChain callback that spaces and serializes model requests."""

    raise_error = True

    def __init__(
        self,
        min_interval_seconds: float = 2.0,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if min_interval_seconds < 0:
            raise ValueError("min_interval_seconds must be non-negative")
        self.min_interval_seconds = min_interval_seconds
        self._monotonic = monotonic
        self._sleep = sleep
        self._request_lock = threading.Lock()
        self._last_start: float | None = None
        self._request_in_flight = False

    def _before_request(self) -> None:
        self._request_lock.acquire()
        try:
            now = self._monotonic()
            if self._last_start is not None:
                wait = self.min_interval_seconds - (now - self._last_start)
                if wait > 0:
                    self._sleep(wait)
                    now = self._monotonic()
            self._last_start = now
            self._request_in_flight = True
        except BaseException:
            self._request_lock.release()
            raise

    def _after_request(self) -> None:
        if self._request_in_flight:
            self._request_in_flight = False
            self._request_lock.release()

    def on_chat_model_start(
        self, serialized: dict[str, Any], messages: list[Any], **kwargs: Any
    ) -> None:
        self._before_request()

    def on_llm_start(
        self, serialized: dict[str, Any], prompts: list[str], **kwargs: Any
    ) -> None:
        self._before_request()

    def on_chat_model_end(self, response: Any, **kwargs: Any) -> None:
        self._after_request()

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        self._after_request()

    def on_chat_model_error(self, error: BaseException, **kwargs: Any) -> None:
        self._after_request()

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        self._after_request()
