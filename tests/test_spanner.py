from __future__ import annotations

import re
from pathlib import Path

import pytest

from polyglot.cli import SAMPLE_ACTORS, SAMPLE_MALWARE, offline_engines
from polyglot.intel import IntelPipeline, RegexExtractor, indicator_id
from polyglot.router import Router

SPANNER = Path(__file__).resolve().parent.parent / "spanner"


def ddl_tables() -> dict[str, set[str]]:
    text = (SPANNER / "ddl.sql").read_text(encoding="utf-8")
    out = {}
    for name, body in re.findall(r"CREATE TABLE (\w+)\s*\((.*?)\)\s*PRIMARY KEY", text, re.S):
        cols = set()
        for part in re.split(r",\s*(?![^()]*\))", body):
            part = re.sub(r"--.*", "", part).strip()
            if part:
                cols.add(part.split()[0])
        out[name] = cols
    return out


def test_ddl_has_design_tables_and_graph():
    tables = ddl_tables()
    for t in ("Tenants", "Cases", "CaseTranslations", "AnalystPrefs", "TranslationCache", "IntelItems",
              "Indicators", "ThreatActors", "Malware", "Techniques", "IndicatorSeenInCase"):
        assert t in tables
    text = (SPANNER / "ddl.sql").read_text(encoding="utf-8")
    assert "CREATE PROPERTY GRAPH ThreatGraph" in text
    assert "PRIMARY KEY (TenantId, CaseId, Lang)" in text
    assert "PRIMARY KEY (SourceHash, TargetLang, Engine, GlossaryVersion)" in text
    assert "GRANT UPDATE(UiLang, Rtl, ShowOriginal) ON TABLE AnalystPrefs TO ROLE pg_console" in text


def test_graph_mutation_columns_match_ddl(glossary):
    tables = ddl_tables()
    pipe = IntelPipeline(RegexExtractor(SAMPLE_ACTORS, SAMPLE_MALWARE), Router(offline_engines(glossary), glossary))
    text = (SPANNER.parent / "data" / "samples" / "advisory_ru.txt").read_text(encoding="utf-8")
    pipe.process(text, "gs://b/a.txt", lang="ru")
    pipe.graph.link_sighting(indicator_id("ip", "198.51.100.23"), "t-0087", "case-0001")
    for table, rows in pipe.graph.mutations().items():
        for row in rows:
            assert set(row) <= tables[table], (table, set(row) - tables[table])


@pytest.mark.parametrize("path", sorted((SPANNER / "queries").glob("*.gql")), ids=lambda p: p.name)
def test_queries_are_parameterized_and_tenant_bound(path):
    q = path.read_text(encoding="utf-8")
    assert q.lstrip().startswith("--") and "GRAPH ThreatGraph" in q
    assert "@" in q and "'" + "t-" not in q  # no literal tenant ids
    if "TenantCase" in q:
        assert "c.TenantId = @tenant_id" in q
