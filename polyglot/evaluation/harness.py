"""Evaluation harness and routing rule (design §8.8, §10.4).

Each engine runs on the chosen split in two conditions: *raw* (engine sees the source as
is) and *routed* (mask → engine → restore → verify, without the router's fallback, so
failures stay visible). Routing is decided per direction; titles are one pooled rule over
en → X. Rule: eligible = 100% token integrity (routed) and, where the glossary covers the
direction, adherence ≥ 98%; among eligible engines pick the cheapest whose Δ to the best
engine has a 95% CI upper bound below the metric's margin; ties go to lower p95 latency.
"""
from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from ..engines import ADAPTIVE, CUSTOM_TLLM, Engine, EngineRequest
from ..glossary import AdherenceReport, Glossary, adherence
from ..protect import check_integrity, mask, restore, scan
from .corpus import Segment
from .metrics import Metric
from .stats import Interval, paired_bootstrap, wilson

ADHERENCE_MIN = 0.98
TITLE_POOL = "title:en-*"


@dataclass
class EngineRun:
    engine: str
    condition: str
    segment_ids: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    tokens_ok: list[bool] = field(default_factory=list)
    adherence: AdherenceReport = field(default_factory=AdherenceReport)
    scores: list[float] = field(default_factory=list)

    @property
    def token_integrity(self) -> float:
        return sum(self.tokens_ok) / len(self.tokens_ok) if self.tokens_ok else 1.0


@dataclass
class EngineRow:
    engine: str
    mean: Interval
    delta: Interval
    token_integrity: float
    adherence: Interval
    cost_per_mchar: float
    p95_latency_ms: float
    eligible: bool
    non_inferior: bool
    note: str = ""


@dataclass
class Decision:
    direction: str
    n_segments: int
    glossary_covered: bool
    best: str
    chosen: str | None
    rows: list[EngineRow]


def applies(engine: str, seg: Segment) -> bool:
    if engine == ADAPTIVE:
        return seg.domain == "title" and seg.src == "en"
    if engine == CUSTOM_TLLM:
        return seg.src == "en"  # training data exists only for en → X
    return True


def masked_reference(seg: Segment) -> str:
    """Reference with protected tokens replaced by the *source's* placeholder numbers."""
    m = mask(seg.source)
    free: dict[str, list[int]] = {}
    for i, tok in enumerate(m.tokens, 1):
        free.setdefault(tok.value, []).append(i)
    out, cursor = [], 0
    for tok in scan(seg.reference):
        if free.get(tok.value):
            out.append(seg.reference[cursor:tok.start] + f"⟦P{free[tok.value].pop(0)}⟧")
            cursor = tok.end
    out.append(seg.reference[cursor:])
    return "".join(out)


def oracle_references(segs: Sequence[Segment]) -> dict[str, str]:
    """Keys used by ``OracleNoiseEngine``: ``<id>|routed`` (masked) and ``<id>|raw``."""
    refs = {}
    for s in segs:
        refs[f"{s.segment_id}|routed"] = masked_reference(s)
        refs[f"{s.segment_id}|raw"] = s.reference
    return refs


def run_engine(engine: Engine, segs: Sequence[Segment], glossary: Glossary | None, condition: str) -> EngineRun:
    run = EngineRun(engine.name, condition)
    for seg in segs:
        gid = glossary.glossary_id if glossary and glossary.covers(seg.src, seg.tgt) else None
        key = f"{seg.segment_id}|{condition}"
        if condition == "routed":
            m = mask(seg.source)
            out_masked = engine.translate(EngineRequest(m.text, seg.src, seg.tgt, gid, key))
            out = restore(out_masked, m.tokens)
            ok = check_integrity(m.tokens, out, out_masked).ok
        else:
            out = engine.translate(EngineRequest(seg.source, seg.src, seg.tgt, gid, key))
            ok = check_integrity(scan(seg.source), out).ok
        run.segment_ids.append(seg.segment_id)
        run.outputs.append(out)
        run.tokens_ok.append(ok)
        if glossary:
            run.adherence += adherence(glossary, seg.source, out, seg.src, seg.tgt)
    return run


def decide(runs: Mapping[str, EngineRun], engines: Mapping[str, Engine], metric: Metric, covered: bool,
           n_boot: int = 1000, seed: int = 7) -> tuple[str, str | None, list[EngineRow]]:
    best, mean_ci, delta_ci = paired_bootstrap({k: r.scores for k, r in runs.items()}, metric.higher_is_better,
                                               n_boot=n_boot, seed=seed)
    rows = []
    for name, run in runs.items():
        adh = run.adherence
        adh_ci = wilson(adh.hits, adh.expected)
        notes = []
        if run.token_integrity < 1.0:
            notes.append(f"token integrity {run.token_integrity:.0%}")
        if covered and adh.expected and adh.rate < ADHERENCE_MIN:
            notes.append(f"glossary {adh.rate:.0%}")
        eligible = not notes
        non_inf = delta_ci[name].high < metric.margin
        if eligible and not non_inf:
            notes.append(f"Δ upper {delta_ci[name].high:.2f} ≥ {metric.margin}")
        eng = engines[name]
        rows.append(EngineRow(name, mean_ci[name], delta_ci[name], run.token_integrity, adh_ci, eng.cost_per_mchar,
                              eng.latency_ms, eligible, non_inf, "; ".join(notes)))
    ok = [r for r in rows if r.eligible and r.non_inferior]
    chosen = min(ok, key=lambda r: (r.cost_per_mchar, r.p95_latency_ms)).engine if ok else None
    return best, chosen, rows


def evaluate(segs: Sequence[Segment], engines: Mapping[str, Engine], metric: Metric, glossary: Glossary | None = None,
             split: str = "dev", n_boot: int = 1000, seed: int = 7) -> list[Decision]:
    """Routed-condition decisions per direction plus the pooled title rule."""
    pool: dict[str, list[Segment]] = {}
    for s in segs:
        if s.split != split:
            continue
        key = TITLE_POOL if (s.domain == "title" and s.src == "en") else s.direction
        pool.setdefault(key, []).append(s)
    decisions = []
    for key in sorted(pool):
        group = pool[key]
        names = [n for n in engines if all(applies(n, s) for s in group)]
        if not names:
            continue
        runs = {}
        for n in names:
            run = run_engine(engines[n], group, glossary, "routed")
            run.scores = metric.score([s.source for s in group], run.outputs, [s.reference for s in group])
            runs[n] = run
        covered = bool(glossary) and all(glossary.covers(s.src, s.tgt) for s in group)
        best, chosen, rows = decide(runs, engines, metric, covered, n_boot, seed)
        decisions.append(Decision(key, len(group), covered, best, chosen, rows))
    return decisions


def _fmt(x: float, nd: int = 1) -> str:
    return "?" if math.isnan(x) else f"{x:.{nd}f}"


def format_report(decisions: Sequence[Decision], metric: Metric) -> str:
    lines = []
    for d in decisions:
        cov = "glossary" if d.glossary_covered else "no glossary"
        route = d.chosen or "NONE (keep default)"
        lines.append(f"{d.direction}  (n={d.n_segments}, {cov})  best={d.best}  route → {route}")
        lines.append(f"  {'engine':16} {metric.name:>8} {'95% CI':>15} {'Δ hi':>6} {'tokens':>7} {'gloss':>6} "
                     f"{'$/1M':>5}  note")
        for r in sorted(d.rows, key=lambda r: r.engine):
            mark = "*" if r.engine == d.chosen else " "
            gloss = "n/a" if math.isnan(r.adherence.mean) else f"{r.adherence.mean:.0%}"
            lines.append(f" {mark}{r.engine:16} {_fmt(r.mean.mean):>8} [{_fmt(r.mean.low)}, {_fmt(r.mean.high)}]"
                         f"{_fmt(r.delta.high, 2):>7} {r.token_integrity:>7.0%} {gloss:>6}"
                         f" {r.cost_per_mchar:>5.0f}  {r.note}")
    return "\n".join(lines)


def routing_rows(decisions: Sequence[Decision]) -> list[tuple[str, str, str]]:
    """(content_type, direction, engine) rows for ``RoutingTable``; undecided directions are omitted."""
    out = []
    for d in decisions:
        if d.chosen:
            out.append(("title", "en-*", d.chosen) if d.direction == TITLE_POOL else ("prose", d.direction, d.chosen))
    return out
