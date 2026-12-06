from __future__ import annotations

import pytest

from polyglot.glossary import adherence, load_glossary, terms_in


def test_sample_glossary_shape(glossary):
    assert glossary.languages == ["en", "ar", "ja", "de", "es", "pt-BR", "hi"]
    assert 38 <= len(glossary.entries) <= 60
    assert all(e.term("en") for e in glossary.entries)


def test_dnt_rows_and_blank_cells(glossary):
    dnt = {e.term("en") for e in glossary.entries if e.dnt}
    assert {"Spanner", "Model Armor", "src_ip", "user_agent"} <= dnt
    beacon = next(e for e in glossary.entries if e.term("en") == "beaconing")
    assert beacon.term("hi") == "" and not beacon.dnt
    assert ("beaconing", "Beaconing") in glossary.pairs("en", "de")
    assert all(s != "beaconing" for s, _ in glossary.pairs("en", "hi"))


def test_coverage_and_pt_alias(glossary):
    assert glossary.covers("en", "ar") and glossary.covers("pt", "en")
    assert not glossary.covers("ru", "en") and not glossary.covers("en", "zh")


def test_longest_term_claims_span_first(glossary):
    found = terms_in("Spearphishing attachment then phishing", glossary.pairs("en", "de"))
    assert [s for s, _ in found] == ["spearphishing attachment", "phishing"]


def test_adherence_counts_hits_and_misses(glossary):
    src = "Lateral movement detected; start containment on the endpoint. src_ip logged."
    good = "Laterale Bewegung erkannt; Eindämmung am Endpunkt starten. src_ip protokolliert."
    bad = "Seitliche Bewegung erkannt; Isolierung am Endpunkt starten. Quell-IP protokolliert."
    assert adherence(glossary, src, good, "en", "de").rate == 1.0
    rep = adherence(glossary, src, bad, "en", "de")
    assert (rep.hits, rep.expected) == (1, 4)
    assert ("containment", "Eindämmung") in rep.misses


def test_adherence_in_non_latin_target(glossary):
    rep = adherence(glossary, "Triage of the alert", "フラグのトリアージとアラート", "en", "ja")
    assert rep.rate == 1.0


def test_uncovered_direction_reports_nothing(glossary):
    assert adherence(glossary, "фишинг", "phishing", "ru", "en").expected == 0


def test_loader_rejects_bad_rows(tmp_path):
    p = tmp_path / "g.csv"
    p.write_text("en,de\nlateral movement\n", encoding="utf-8")
    with pytest.raises(ValueError, match="at least two"):
        load_glossary(p)
    p.write_text("en,de,de\na,b,c\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_glossary(p)
