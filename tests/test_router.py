from __future__ import annotations

import json

import pytest

from polyglot.adaptive import AdaptiveMTEngine, RateLimiter
from polyglot.engines import ADAPTIVE, GEMINI, NMT, TLLM, CorruptingEngine, EchoEngine, GlossaryFakeEngine
from polyglot.router import CHUNK_CHARS, LogRow, Router, RoutingTable, chunk

REPORT = "Block 198.51.100.23 and hxxp://c2.bad.example/p now; lateral movement via T1021.002."


def make_router(glossary, **extra):
    engines = {NMT: GlossaryFakeEngine(glossary, name=NMT), TLLM: GlossaryFakeEngine(glossary, name=TLLM)}
    engines.update(extra)
    return Router(engines, glossary)


def test_routing_defaults_and_overrides():
    t = RoutingTable()
    assert t.engine_for("prose", "en", "ar") == TLLM
    assert t.engine_for("bulk", "en", "ar") == NMT
    assert t.engine_for("title", "en", "de") == ADAPTIVE
    t.set_direction("ru", "en", GEMINI)
    assert t.engine_for("prose", "ru", "en") == GEMINI
    with pytest.raises(ValueError):
        t.engine_for("poetry", "en", "de")


def test_uncovered_tllm_direction_falls_back_to_nmt():
    t = RoutingTable(tllm_languages=frozenset({"en", "de"}))
    assert t.engine_for("prose", "en", "de") == TLLM
    assert t.engine_for("prose", "en", "ko") == NMT


def test_routing_table_json_round_trip():
    t = RoutingTable()
    t.set_direction("en", "ja", NMT)
    again = RoutingTable.from_json(t.to_json())
    assert again.engine_for("prose", "en", "ja") == NMT
    assert json.loads(t.to_json())["defaults"]["title"] == ADAPTIVE


def test_translate_masks_restores_and_applies_glossary(glossary):
    router = make_router(glossary)
    res = router.translate(REPORT, "en", "de")
    assert res.translated and res.tokens_ok and res.engine == TLLM
    for tok in ("198.51.100.23", "hxxp://c2.bad.example/p", "T1021.002"):
        assert tok in res.text
    assert "laterale Bewegung" in res.text
    assert (res.glossary_hits, res.glossary_expected) == (1, 1)
    sent = router.engines[TLLM].calls[0]
    assert "198.51.100.23" not in sent.text and sent.glossary_id == "security_terms_v1"


def test_no_glossary_for_uncovered_direction(glossary):
    router = make_router(glossary)
    res = router.translate("Сервер 192.0.2.1", "ru", "en")
    assert res.glossary_version is None and router.engines[TLLM].calls[0].glossary_id is None


def test_corrupting_engine_triggers_nmt_retry(glossary):
    router = make_router(glossary, **{GEMINI: CorruptingEngine("drop")})
    res = router.translate(REPORT, "en", "de", engine=GEMINI)
    assert res.translated and res.fallback and res.engine == NMT
    assert [r.engine for r in router.log_rows] == [GEMINI, NMT]
    assert [r.tokens_ok for r in router.log_rows] == [False, True]


@pytest.mark.parametrize("mode", ["drop", "duplicate", "unbracket", "inject"])
def test_fails_closed_when_every_engine_corrupts(glossary, mode):
    router = Router({NMT: CorruptingEngine(mode, name=NMT), TLLM: CorruptingEngine(mode, name=TLLM)}, glossary)
    res = router.translate(REPORT, "en", "de")
    assert not res.translated and not res.tokens_ok
    assert res.text == REPORT
    assert res.reason


def test_cache_stores_masked_text_and_restores_current_tokens(glossary):
    router = make_router(glossary)
    a = router.translate("Isolate 192.0.2.10", "en", "es")
    b = router.translate("Isolate 192.0.2.10", "en", "es")
    assert not a.cache_hit and b.cache_hit and a.text == b.text
    assert len(router.engines[TLLM].calls) == 1
    assert all("192.0.2.10" not in v for v in router.cache.rows.values())
    c = router.translate("Isolate 192.0.2.99", "en", "es")  # same masked text, new token
    assert c.cache_hit and "192.0.2.99" in c.text and "192.0.2.10" not in c.text


def test_masking_error_returns_source_untranslated(glossary):
    res = make_router(glossary).translate("odd ⟦P1⟧ input", "en", "de")
    assert not res.translated and res.text == "odd ⟦P1⟧ input"


def test_title_goes_to_adaptive_but_never_interactively(glossary):
    clock = [0.0]
    waits = []
    limiter = RateLimiter(1.0, clock=lambda: clock[0], sleep=waits.append)
    adaptive = AdaptiveMTEngine(EchoEngine(ADAPTIVE), limiter)
    router = make_router(glossary, **{ADAPTIVE: adaptive})
    assert router.translate("Ransomware alert on WS-FIN-0042", "en", "de", "title").engine == ADAPTIVE
    res = router.translate("Ransomware alert on WS-FIN-0043", "en", "de", "title", interactive=True)
    assert res.engine == TLLM
    assert len(adaptive.backend.calls) == 1


def test_long_text_is_chunked_without_splitting_placeholders(glossary):
    para = "Host 192.0.2.10 contacted c2.bad.example. " * 400
    router = make_router(glossary)
    res = router.translate(para, "en", "de", "bulk")
    assert res.tokens_ok and len(router.engines[NMT].calls) > 1
    assert all(len(c.text) <= CHUNK_CHARS for c in router.engines[NMT].calls)
    pieces = chunk("x" * (CHUNK_CHARS - 3) + "⟦P12⟧ tail")
    assert "".join(pieces).count("⟦P12⟧") == 1 and all("⟦P12⟧" in p or "⟦" not in p for p in pieces)


def test_log_rows_have_translation_log_shape(glossary):
    router = make_router(glossary)
    router.translate(REPORT, "en", "ar")
    row = router.log_rows[0]
    assert isinstance(row, LogRow) and row.chars_in == len(REPORT) and row.tokens_ok


def test_router_requires_nmt_fallback(glossary):
    with pytest.raises(ValueError):
        Router({TLLM: EchoEngine(TLLM)}, glossary)
