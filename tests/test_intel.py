from __future__ import annotations

import pytest

from polyglot.cli import SAMPLE_ACTORS, SAMPLE_MALWARE, offline_engines
from polyglot.intel import (
    IntelExtraction,
    IntelPipeline,
    Ioc,
    RegexExtractor,
    TenantRequired,
    detect_language,
    indicator_id,
    normalize_indicator,
    validate_extraction,
)
from polyglot.router import Router


@pytest.fixture
def pipeline(glossary):
    return IntelPipeline(RegexExtractor(SAMPLE_ACTORS, SAMPLE_MALWARE), Router(offline_engines(glossary), glossary))


@pytest.mark.parametrize("text,lang", [
    ("Группа атакует", "ru"), ("مجموعة تهاجم", "ar"), ("گروه پیشرفته حمله می‌کند", "fa"),
    ("攻撃者はフィッシングを使う", "ja"), ("攻击者使用钓鱼", "zh"), ("समूह हमला करता है", "hi"), ("The group", "en"),
])
def test_detect_language(text, lang):
    assert detect_language(text) == lang


def test_hallucination_guard_drops_non_verbatim_entities():
    original = "Сервер 198.51.100.23 и T1566.001"
    ex = IntelExtraction(actor_aliases=["GHOST"], iocs=[Ioc("ip", "198.51.100.23", 7, 20), Ioc("ip", "198.51.100.99"),
                                                        Ioc("sha256", "198.51.100.23")],
                         attack_techniques=["T1566.001", "T1059"], cves=["CVE-2099-0001"])
    clean, dropped = validate_extraction(ex, original)
    assert [i.value for i in clean.iocs] == ["198.51.100.23"]
    assert clean.attack_techniques == ["T1566.001"] and clean.actor_aliases == [] and clean.cves == []
    assert dropped == 5


def test_validate_repairs_wrong_offsets_for_verbatim_values():
    clean, dropped = validate_extraction(IntelExtraction(iocs=[Ioc("domain", "bad.example", 0, 3)]), "see bad.example")
    assert dropped == 0 and (clean.iocs[0].start, clean.iocs[0].end) == (4, 15)


def test_normalize_refangs_and_lowercases():
    assert normalize_indicator("ip", "203.0.113[.]45") == "203.0.113.45"
    assert normalize_indicator("domain", "CDN.Update-Check[.]Example") == "cdn.update-check.example"
    assert normalize_indicator("url", "hXXps://Host.example/Path") == "https://Host.example/Path"
    assert len(indicator_id("ip", "203.0.113.45")) == 64


def test_pipeline_extracts_in_source_language_and_pivots(pipeline, advisory):
    rec = pipeline.process(advisory, "gs://bucket/advisory_ru.txt", lang="ru")
    ex = rec.extraction
    assert rec.source_lang == "ru" and not rec.ma_lang_tested and rec.dropped == 0
    assert ex.actor_aliases == ["STEPPE LYNX"] and ex.malware == ["QuillDrop"]
    assert ex.attack_techniques == ["T1566.001", "T1059.001"] and ex.cves == ["CVE-2099-10001"]
    assert {i.type for i in ex.iocs} == {"ip", "url", "sha256", "domain"}
    assert rec.pivot_translated and "Initial access" in rec.pivot_en and "203.0.113[.]45" in rec.pivot_en


def test_graph_rows_are_idempotent_and_tenant_bound(pipeline, advisory):
    rec = pipeline.process(advisory, "gs://bucket/a.txt", generation="7", lang="ru")
    pipeline.process(advisory, "gs://bucket/a.txt", generation="7", lang="ru")  # replayed event
    g = pipeline.graph
    assert len(g.tables["IntelItems"]) == 1 and len(g.records) == 1
    iid = indicator_id("ip", "198.51.100.23")
    g.link_sighting(iid, "t-0087", "case-0001")
    ctx = g.case_threat_context("t-0087", "case-0001")
    assert {r["technique"] for r in ctx} == {"T1566.001", "T1059.001"} and ctx[0]["source_lang"] == "ru"
    assert g.case_threat_context("t-0042", "case-0001") == []
    with pytest.raises(TenantRequired):
        g.case_threat_context("", "case-0001")
    assert rec.intel_id in {r["IntelId"] for r in g.mutations()["IntelItems"]}


def test_quarantined_intel_is_excluded_from_agent_context(pipeline, advisory):
    pipeline.process(advisory, "gs://bucket/q.txt", lang="ru", ma_verdict="MATCH_FOUND")
    g = pipeline.graph
    g.link_sighting(indicator_id("ip", "198.51.100.23"), "t-0087", "case-0002")
    assert g.case_threat_context("t-0087", "case-0002") == []


def test_technique_prefix_is_not_accepted_as_verbatim():
    clean, dropped = validate_extraction(IntelExtraction(attack_techniques=["T1566"]), "seen T1566.001 today")
    assert clean.attack_techniques == [] and dropped == 1
