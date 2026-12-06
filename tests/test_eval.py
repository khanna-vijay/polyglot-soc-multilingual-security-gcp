from __future__ import annotations

import math

import pytest

from polyglot.cli import eval_engines
from polyglot.engines import ADAPTIVE, GEMINI, NMT, TLLM, EchoEngine
from polyglot.evaluation.corpus import Segment, load_corpus
from polyglot.evaluation.harness import (
    TITLE_POOL,
    EngineRun,
    decide,
    evaluate,
    format_report,
    masked_reference,
    routing_rows,
)
from polyglot.evaluation.metrics import ChrF, MetricX24, chrf
from polyglot.evaluation.stats import paired_bootstrap, rule_of_three, wilson


def test_chrf_bounds_and_ordering():
    ref = "Laterale Bewegung von WS-FIN-0042 beobachtet"
    assert chrf(ref, ref) == pytest.approx(100.0)
    assert chrf("", ref) == 0.0
    close, far = chrf("Laterale Bewegung von WS-FIN-0042 gesehen", ref), chrf("Völlig anderer Satz", ref)
    assert 0 < far < close < 100


def test_wilson_and_rule_of_three():
    iv = wilson(98, 100)
    assert iv.low < 0.98 < iv.high and iv.high <= 1.0
    assert wilson(0, 0).low == 0.0 and math.isnan(wilson(0, 0).mean)
    assert rule_of_three(839) == pytest.approx(0.003575, rel=1e-3)


def test_paired_bootstrap_is_deterministic_and_oriented():
    a = [90.0, 92, 88, 95, 91, 89]
    b = [x - 5 for x in a]
    best, means, deltas = paired_bootstrap({"a": a, "b": b}, higher_is_better=True, n_boot=500, seed=3)
    assert best == "a" and deltas["a"].mean == 0
    assert deltas["b"].low == pytest.approx(5.0) and deltas["b"].high == pytest.approx(5.0)
    assert paired_bootstrap({"a": a, "b": b}, True, n_boot=500, seed=3)[1] == means
    best_low, _, d_low = paired_bootstrap({"a": a, "b": b}, higher_is_better=False, n_boot=200)
    assert best_low == "b" and d_low["a"].mean == pytest.approx(5.0)


def test_corpus_validation_catches_missing_token(tmp_path):
    p = tmp_path / "c.jsonl"
    p.write_text('{"segment_id":"x","direction":"en-de","domain":"case","source":"IP 192.0.2.1",'
                 '"reference":"IP fehlt","protected_tokens":["192.0.2.1"]}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="missing from reference"):
        load_corpus(p)


def test_masked_reference_uses_source_numbering():
    seg = Segment("s", "en-de", "case", "short", "From 192.0.2.1 to T1059", "Nach T1059 von 192.0.2.1",
                  ["192.0.2.1", "T1059"])
    assert masked_reference(seg) == "Nach ⟦P2⟧ von ⟦P1⟧"


class Fixed:
    name, higher_is_better, margin = "fixed", True, 2.0


def _run(name, scores, ok=None):
    r = EngineRun(name, "routed", scores=scores, tokens_ok=ok or [True] * len(scores))
    return r


def test_routing_rule_picks_cheapest_non_inferior_and_excludes_token_failures():
    engines = {NMT: EchoEngine(NMT, cost_per_mchar=20, latency_ms=100),
               TLLM: EchoEngine(TLLM, cost_per_mchar=20, latency_ms=700),
               GEMINI: EchoEngine(GEMINI, cost_per_mchar=5, latency_ms=900)}
    runs = {NMT: _run(NMT, [90.0] * 8), TLLM: _run(TLLM, [90.5] * 8),
            GEMINI: _run(GEMINI, [99.0] * 8, [True] * 7 + [False])}
    best, chosen, rows = decide(runs, engines, Fixed(), covered=False, n_boot=200)
    assert best == GEMINI and chosen is None  # best is ineligible; others are > margin behind
    runs[GEMINI].scores = [90.6] * 8
    best, chosen, rows = decide(runs, engines, Fixed(), covered=False, n_boot=200)
    assert chosen == NMT  # NMT and TLLM tie on cost; NMT wins on latency; Gemini still ineligible
    assert next(r for r in rows if r.engine == GEMINI).note.startswith("token integrity")


def test_evaluate_sample_corpus_end_to_end(corpus, glossary):
    metric = ChrF()
    decisions = evaluate(corpus, eval_engines(corpus, glossary), metric, glossary, n_boot=300)
    by = {d.direction: d for d in decisions}
    assert set(by) == {"en-ar", "en-de", "en-es", "ru-en", TITLE_POOL}
    assert not by["ru-en"].glossary_covered and by["en-ar"].glossary_covered
    assert all(r.engine != ADAPTIVE for d in decisions if d.direction != TITLE_POOL for r in d.rows)
    assert ADAPTIVE in {r.engine for r in by[TITLE_POOL].rows}
    for d in decisions:  # the routed choice must always satisfy the eligibility rule
        if d.chosen:
            row = next(r for r in d.rows if r.engine == d.chosen)
            assert row.token_integrity == 1.0 and row.delta.high < metric.margin
    assert "route →" in format_report(decisions, metric)
    assert all(ct in ("prose", "title") for ct, _, _ in routing_rows(decisions))


def test_metricx_adapter_shapes_jsonl_and_parses_predictions():
    seen = {}

    def runner(argv):
        import json
        from pathlib import Path

        seen["argv"] = argv
        rows = [json.loads(x) for x in Path(argv[argv.index("--input_file") + 1]).read_text().splitlines()]
        seen["rows"] = rows
        out = Path(argv[argv.index("--output_file") + 1])
        out.write_text("".join(json.dumps({**r, "prediction": 1.5 * i}) + "\n" for i, r in enumerate(rows)))

    m = MetricX24(qe=True, runner=runner)
    assert m.score(["s1", "s2"], ["h1", "h2"], ["r1", "r2"]) == [0.0, 1.5]
    assert "--qe" in seen["argv"] and seen["rows"][0]["reference"] == "" and not m.higher_is_better
