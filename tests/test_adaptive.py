from __future__ import annotations

import pytest

from polyglot.adaptive import AdaptiveMTEngine, InteractiveUseError, RateLimiter, dataset_for
from polyglot.engines import ADAPTIVE, EchoEngine, EngineRequest


class FakeClock:
    def __init__(self):
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.now += s


def test_rate_limiter_paces_to_one_request_per_second():
    clock = FakeClock()
    lim = RateLimiter(1.0, clock=clock, sleep=clock.sleep)
    for _ in range(4):
        lim.acquire()
    assert clock.sleeps == [1.0, 1.0, 1.0]
    clock.now += 5
    assert lim.acquire() == 0.0


def test_adaptive_wrapper_enforces_pacing_size_and_interactive_guard():
    clock = FakeClock()
    eng = AdaptiveMTEngine(EchoEngine(ADAPTIVE), RateLimiter(1.0, clock=clock, sleep=clock.sleep))
    req = EngineRequest("Suspicious login from ⟦P1⟧", "en", "ja")
    eng.translate(req)
    eng.translate(req)
    assert pytest.approx(sum(clock.sleeps)) == 1.0
    with pytest.raises(InteractiveUseError):
        eng.translate(req, interactive=True)
    with pytest.raises(ValueError):
        eng.translate(EngineRequest("x" * 600, "en", "ja"))


def test_dataset_naming():
    assert dataset_for("pt-BR") == "soc-en-pt-br"
    assert dataset_for("ar") == "soc-en-ar"
