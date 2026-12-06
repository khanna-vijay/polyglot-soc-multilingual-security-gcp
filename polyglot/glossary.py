"""Equivalent-term-set glossary (design §8.2) and glossary-adherence checking (§10.3).

CSV format follows Cloud Translation's equivalent term set: the header row holds BCP-47
codes (``en,ar,ja,de,es,pt-BR,hi``), optionally plus ``pos`` and ``description``
columns, which are ignored here. Blank cells mean "no established rendering". Rows with
the same value in every filled column are do-not-translate (DNT) entries.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

GLOSSARY_ID = "security_terms_v1"
GLOSSARY_LOCATION = "us-central1"  # glossaries must live in us-central1
_META_COLUMNS = {"pos", "description"}
# Source languages served by another column (Brazilian Portuguese sources use pt-BR).
LANG_ALIASES = {"pt": "pt-BR"}
_SPACED_SCRIPT = re.compile(r"^[\w\s&'’./-]+$", re.ASCII)


def canonical_lang(lang: str) -> str:
    return LANG_ALIASES.get(lang, lang)


@dataclass(frozen=True)
class Entry:
    terms: dict[str, str]

    def term(self, lang: str) -> str:
        return self.terms.get(canonical_lang(lang), "")

    @property
    def dnt(self) -> bool:
        values = {v for v in self.terms.values() if v}
        return len(values) == 1 and len(self.terms) > 1


@dataclass
class Glossary:
    glossary_id: str
    languages: list[str]
    entries: list[Entry]

    def covers(self, src: str, tgt: str) -> bool:
        return canonical_lang(src) in self.languages and canonical_lang(tgt) in self.languages

    def pairs(self, src: str, tgt: str) -> list[tuple[str, str]]:
        """(source term, target term) pairs with both sides filled."""
        out = [(e.term(src), e.term(tgt)) for e in self.entries]
        return [(s, t) for s, t in out if s and t]


@dataclass
class AdherenceReport:
    expected: int = 0
    hits: int = 0
    misses: list[tuple[str, str]] = field(default_factory=list)

    @property
    def rate(self) -> float:
        return 1.0 if self.expected == 0 else self.hits / self.expected

    def __add__(self, other: AdherenceReport) -> AdherenceReport:
        return AdherenceReport(self.expected + other.expected, self.hits + other.hits, self.misses + other.misses)


def load_glossary(path: str | Path, glossary_id: str = GLOSSARY_ID) -> Glossary:
    with open(path, encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    if not rows:
        raise ValueError(f"empty glossary: {path}")
    header = [h.strip() for h in rows[0]]
    langs = [h for h in header if h and h not in _META_COLUMNS]
    if len(set(langs)) != len(langs):
        raise ValueError(f"duplicate language column in {path}")
    entries = []
    for lineno, row in enumerate(rows[1:], 2):
        if not any(c.strip() for c in row):
            continue
        if len(row) > len(header):
            raise ValueError(f"{path}:{lineno}: {len(row)} cells, header has {len(header)}")
        cells = dict(zip(header, (c.strip() for c in row), strict=False))
        terms = {lang: cells.get(lang, "") for lang in langs}
        if sum(1 for v in terms.values() if v) < 2:
            raise ValueError(f"{path}:{lineno}: an equivalent term set needs at least two languages")
        entries.append(Entry(terms))
    return Glossary(glossary_id, langs, entries)


def find_term(term: str, text: str) -> list[tuple[int, int]]:
    """Case-insensitive occurrences; Latin-script terms must sit on word boundaries."""
    flags = re.IGNORECASE
    if _SPACED_SCRIPT.match(term):
        rx = re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", flags)
    else:
        rx = re.compile(re.escape(term), flags)
    return [m.span() for m in rx.finditer(text)]


def terms_in(text: str, pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Glossary pairs whose source term occurs in ``text``; longest terms claim spans first."""
    taken: list[tuple[int, int]] = []
    found: list[tuple[str, str]] = []
    for src, tgt in sorted(pairs, key=lambda p: -len(p[0])):
        for start, end in find_term(src, text):
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            if (src, tgt) not in found:
                found.append((src, tgt))
    return found


def adherence(glossary: Glossary, source: str, output: str, src: str, tgt: str) -> AdherenceReport:
    """Share of source glossary terms rendered with their glossary target (DNT: unchanged)."""
    report = AdherenceReport()
    if not glossary.covers(src, tgt):
        return report
    for s, t in terms_in(source, glossary.pairs(src, tgt)):
        report.expected += 1
        if find_term(t, output):
            report.hits += 1
        else:
            report.misses.append((s, t))
    return report
