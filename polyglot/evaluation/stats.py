"""Paired bootstrap, Wilson interval and rule-of-three bound (design §10.3)."""
from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Interval:
    mean: float
    low: float
    high: float


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return float("nan")
    k = (len(sorted_vals) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def paired_bootstrap(scores: Mapping[str, Sequence[float]], higher_is_better: bool, n_boot: int = 1000,
                     seed: int = 7, alpha: float = 0.05) -> tuple[str, dict[str, Interval], dict[str, Interval]]:
    """Resample segments jointly for all engines.

    Returns (best engine, mean CI per engine, CI of Δ per engine), where Δ is how much worse
    the engine is than the best in metric units (positive = worse; 0 for the best itself).
    """
    names = list(scores)
    n = len(scores[names[0]])
    if n == 0 or any(len(v) != n for v in scores.values()):
        raise ValueError("score lists must be non-empty and aligned by segment")
    sign = 1.0 if higher_is_better else -1.0
    means = {k: sum(v) / n for k, v in scores.items()}
    best = max(names, key=lambda k: sign * means[k])
    rng = random.Random(seed)
    boot_means: dict[str, list[float]] = {k: [] for k in names}
    boot_delta: dict[str, list[float]] = {k: [] for k in names}
    for _ in range(n_boot):
        idx = [rng.randrange(n) for _ in range(n)]
        m = {k: sum(scores[k][i] for i in idx) / n for k in names}
        for k in names:
            boot_means[k].append(m[k])
            boot_delta[k].append(sign * (m[best] - m[k]))
    lo_q, hi_q = alpha / 2, 1 - alpha / 2
    mean_ci, delta_ci = {}, {}
    for k in names:
        bm, bd = sorted(boot_means[k]), sorted(boot_delta[k])
        mean_ci[k] = Interval(means[k], _pct(bm, lo_q), _pct(bm, hi_q))
        delta_ci[k] = Interval(sign * (means[best] - means[k]), _pct(bd, lo_q), _pct(bd, hi_q))
    return best, mean_ci, delta_ci


def wilson(successes: int, n: int, z: float = 1.959964) -> Interval:
    if n == 0:
        return Interval(float("nan"), 0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return Interval(p, max(0.0, centre - half), min(1.0, centre + half))


def rule_of_three(n: int) -> float:
    """95% upper bound on a failure rate after n trials with zero failures."""
    return 3.0 / n if n else 1.0
