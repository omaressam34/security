from __future__ import annotations

from aasf.pacing import RequestPacer


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        self.now += delay


def test_request_pacer_enforces_minimum_interval_between_requests() -> None:
    clock = FakeClock()
    pacer = RequestPacer(2.0, monotonic=clock.monotonic, sleep=clock.sleep)
    starts: list[float] = []

    for _ in range(4):
        pacer.on_chat_model_start({}, [])
        starts.append(clock.monotonic())
        clock.now += 0.25  # Simulate a fast request.
        pacer.on_chat_model_end(None)

    assert all(later - earlier >= 2.0 for earlier, later in zip(starts, starts[1:]))
    assert starts == [0.0, 2.0, 4.0, 6.0]
    assert clock.sleeps == [1.75, 1.75, 1.75]


def test_request_pacer_keeps_concurrency_serial_when_interval_is_zero() -> None:
    import threading

    pacer = RequestPacer(0.0)
    started_second = threading.Event()

    def second_request() -> None:
        pacer.on_chat_model_start({}, [])
        started_second.set()
        pacer.on_chat_model_end(None)

    pacer.on_chat_model_start({}, [])
    worker = threading.Thread(target=second_request)
    worker.start()
    assert not started_second.wait(timeout=0.05)
    pacer.on_chat_model_end(None)
    assert started_second.wait(timeout=1.0)
    worker.join(timeout=1.0)
    assert not worker.is_alive()
