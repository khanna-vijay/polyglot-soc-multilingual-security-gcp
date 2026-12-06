"""Rate-limit-aware Adaptive MT wrapper (design §8.1, risk R1).

Adaptive MT is designed for 1 request/s per project. In production the router reaches it
only through the Cloud Tasks queue ``pg-adaptive-q`` (``max_dispatches_per_second = 1``);
this wrapper enforces the same pacing in-process for batch jobs and tests, and refuses
interactive use outright.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable

from .engines import ADAPTIVE, PLANNING_COST, Engine, EngineRequest

ADAPTIVE_QUEUE = "pg-adaptive-q"
ADAPTIVE_MAX_CHARS = 512  # keeps titles and UI strings short; long text goes elsewhere


class InteractiveUseError(RuntimeError):
    """Adaptive MT must never sit on an interactive path."""


class RateLimiter:
    """Minimum-interval limiter with an injectable clock (deterministic in tests)."""

    def __init__(self, rate_per_s: float = 1.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        if rate_per_s <= 0:
            raise ValueError("rate must be positive")
        self.interval = 1.0 / rate_per_s
        self.clock, self.sleep = clock, sleep
        self._next = 0.0
        self._lock = threading.Lock()
        self.waited = 0.0

    def acquire(self) -> float:
        """Block until a slot is free; returns seconds waited."""
        with self._lock:
            now = self.clock()
            wait = max(0.0, self._next - now)
            if wait:
                self.sleep(wait)
                self.waited += wait
            self._next = max(now, self._next) + self.interval
            return wait


def dataset_for(tgt: str) -> str:
    """Adaptive MT dataset naming: ``soc-en-<lang>`` (200 example pairs each)."""
    return f"soc-en-{tgt.lower()}"


class AdaptiveMTEngine:
    """Wraps an Adaptive MT backend with pacing, a size guard and an interactive guard."""

    name = ADAPTIVE

    def __init__(self, backend: Engine, limiter: RateLimiter | None = None, max_chars: int = ADAPTIVE_MAX_CHARS):
        self.backend = backend
        self.limiter = limiter or RateLimiter(1.0)
        self.max_chars = max_chars
        self.cost_per_mchar = getattr(backend, "cost_per_mchar", PLANNING_COST[ADAPTIVE])
        self.latency_ms = getattr(backend, "latency_ms", 1000.0)

    def translate(self, req: EngineRequest, *, interactive: bool = False) -> str:
        if interactive:
            raise InteractiveUseError(f"{ADAPTIVE} is queued via {ADAPTIVE_QUEUE}; use another engine interactively")
        if len(req.text) > self.max_chars:
            raise ValueError(f"{ADAPTIVE} input is {len(req.text)} chars; limit {self.max_chars}")
        self.limiter.acquire()
        return self.backend.translate(req)
