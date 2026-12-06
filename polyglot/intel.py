"""Threat-intel pipeline logic (design §8.3, §9.1.2), offline.

Extract entities from the *source-language* original, drop anything that is not verbatim
in the source (hallucination guard), pivot the text to English through the router, and
map the result onto ``ThreatGraph`` rows whose columns match ``spanner/ddl.sql``.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol

from .protect import PATTERNS, refang, scan

if TYPE_CHECKING:
    from .router import Router

_NS = uuid.UUID("6f1c3a52-6a0e-4c55-9d7e-2b8f6c0e9a11")
# Model Armor prompt-injection/jailbreak filters are tested on these languages (§10.5).
MA_TESTED_LANGS = frozenset({"zh", "en", "fr", "de", "it", "ja", "ko", "pt", "es"})
_KIND_TO_TYPE = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "sha256": "sha256",
                 "sha1": "sha1", "md5": "md5", "email": "email"}
_TYPE_KINDS = {"ip": ("ipv4", "ipv6"), "domain": ("domain",), "url": ("url",), "sha256": ("sha256",),
               "sha1": ("sha1",), "md5": ("md5",), "email": ("email",)}
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_TECH = re.compile(r"T\d{4}(?:\.\d{3})?")


@dataclass
class Ioc:
    type: str   # ip | domain | url | sha256 | sha1 | md5 | email
    value: str
    start: int = -1
    end: int = -1


@dataclass
class IntelExtraction:
    actor_aliases: list[str] = field(default_factory=list)
    malware: list[str] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    attack_techniques: list[str] = field(default_factory=list)
    targeted_sectors: list[str] = field(default_factory=list)
    summary_en: str = ""


class EntityExtractor(Protocol):
    def extract(self, text: str, lang: str) -> IntelExtraction: ...


def detect_language(text: str) -> str:
    """Script-based stand-in for ``detectLanguage``; good enough for offline fixtures."""
    counts = {"ru": 0, "ar": 0, "fa": 0, "ja": 0, "zh": 0, "hi": 0}
    for ch in text:
        o = ord(ch)
        if 0x0400 <= o <= 0x04FF:
            counts["ru"] += 1
        elif ch in "پچژگی":
            counts["fa"] += 3
        elif 0x0600 <= o <= 0x06FF:
            counts["ar"] += 1
        elif 0x3040 <= o <= 0x30FF:
            counts["ja"] += 3
        elif 0x4E00 <= o <= 0x9FFF:
            counts["zh"] += 1
        elif 0x0900 <= o <= 0x097F:
            counts["hi"] += 1
    if counts["fa"] and counts["ar"]:
        counts["fa"] += counts.pop("ar")
    lang, n = max(counts.items(), key=lambda kv: kv[1])
    return lang if n else "en"


class RegexExtractor:
    """Offline extractor: IOCs and IDs by regex, actors and malware from known alias lists."""

    def __init__(self, actor_aliases: list[str] | None = None, malware: list[str] | None = None):
        self.actor_aliases = actor_aliases or []
        self.malware = malware or []

    def extract(self, text: str, lang: str) -> IntelExtraction:
        iocs, cves, techs = [], [], []
        for tok in scan(text):
            if tok.kind in _KIND_TO_TYPE:
                iocs.append(Ioc(_KIND_TO_TYPE[tok.kind], tok.value, tok.start, tok.end))
            elif tok.kind == "cve":
                cves.append(tok.value.upper())
            elif tok.kind == "attack" and _TECH.fullmatch(tok.value):
                techs.append(tok.value)
        folded = text.casefold()
        return IntelExtraction(
            actor_aliases=[a for a in self.actor_aliases if a.casefold() in folded],
            malware=[m for m in self.malware if m.casefold() in folded],
            iocs=iocs, cves=list(dict.fromkeys(cves)), attack_techniques=list(dict.fromkeys(techs)),
        )


def _type_ok(ioc: Ioc) -> bool:
    kinds = _TYPE_KINDS.get(ioc.type, ())
    return any(k == kind and rx.fullmatch(ioc.value) for kind, rx, _ in PATTERNS for k in kinds)


def validate_extraction(ex: IntelExtraction, original: str) -> tuple[IntelExtraction, int]:
    """Keep only entities that occur verbatim in ``original``; returns (clean, dropped)."""
    dropped = 0
    iocs = []
    for ioc in ex.iocs:
        at_offset = 0 <= ioc.start < ioc.end <= len(original) and original[ioc.start:ioc.end] == ioc.value
        if not at_offset and ioc.value in original:
            ioc = Ioc(ioc.type, ioc.value, original.index(ioc.value), original.index(ioc.value) + len(ioc.value))
            at_offset = True
        if at_offset and _type_ok(ioc):
            iocs.append(ioc)
        else:
            dropped += 1
    ids = {t.value.upper() for t in scan(original) if t.kind in ("cve", "attack")}
    cves = [c for c in ex.cves if _CVE.fullmatch(c) and c.upper() in ids]
    techs = [t for t in ex.attack_techniques if _TECH.fullmatch(t) and t in ids]
    actors = [a for a in ex.actor_aliases if a in original]
    malware = [m for m in ex.malware if m in original]
    dropped += (len(ex.cves) - len(cves)) + (len(ex.attack_techniques) - len(techs))
    dropped += (len(ex.actor_aliases) - len(actors)) + (len(ex.malware) - len(malware))
    clean = IntelExtraction(actors, malware, iocs, cves, techs, list(ex.targeted_sectors), ex.summary_en)
    return clean, dropped


def normalize_indicator(ioc_type: str, value: str) -> str:
    v = refang(value.strip())
    if ioc_type in ("domain", "sha256", "sha1", "md5", "email", "ip"):
        return v.lower()
    if ioc_type == "url":
        scheme, sep, rest = v.partition("://")
        return f"{scheme.lower()}{sep}{rest}"
    return v


def indicator_id(ioc_type: str, value_norm: str) -> str:
    return hashlib.sha256(f"{ioc_type}|{value_norm}".encode()).hexdigest()


def stable_id(kind: str, name: str) -> str:
    return str(uuid.uuid5(_NS, f"{kind}:{name.casefold()}"))


@dataclass
class IntelRecord:
    intel_id: str
    source_uri: str
    source_lang: str
    original: str
    pivot_en: str
    pivot_translated: bool
    ma_verdict: str
    ma_lang_tested: bool
    extraction: IntelExtraction
    dropped: int

    @property
    def quarantined(self) -> bool:
        return self.ma_verdict == "MATCH_FOUND"


class TenantRequired(PermissionError):
    pass


class ThreatGraph:
    """In-memory mirror of the Spanner ``ThreatGraph`` node and edge tables."""

    def __init__(self) -> None:
        self.tables: dict[str, dict[tuple, dict]] = {t: {} for t in (
            "IntelItems", "Indicators", "ThreatActors", "Malware", "Techniques", "IntelMentionsIoc",
            "IntelMentionsActor", "ActorUsesMalware", "ActorUsesTechnique", "IndicatorIndicates",
            "IndicatorSeenInCase")}
        self.records: dict[str, IntelRecord] = {}

    def _put(self, table: str, key: tuple, row: dict) -> None:
        self.tables[table].setdefault(key, row)

    def add(self, rec: IntelRecord, now: datetime | None = None) -> None:
        """Idempotent on ``IntelId`` (the object+generation key), like the single RW transaction."""
        if rec.intel_id in self.records:
            return
        now = now or datetime.now(UTC)
        self.records[rec.intel_id] = rec
        ex = rec.extraction
        self._put("IntelItems", (rec.intel_id,), {
            "IntelId": rec.intel_id, "SourceUri": rec.source_uri, "SourceLang": rec.source_lang,
            "Original": rec.original, "PivotEn": rec.pivot_en, "MaVerdict": rec.ma_verdict,
            "MaLangTested": rec.ma_lang_tested, "Confidence": None})
        for ioc in ex.iocs:
            norm = normalize_indicator(ioc.type, ioc.value)
            iid = indicator_id(ioc.type, norm)
            self._put("Indicators", (iid,), {"IndicatorId": iid, "Type": ioc.type, "ValueNorm": norm, "FirstSeen": now})
            self._put("IntelMentionsIoc", (rec.intel_id, iid),
                      {"IntelId": rec.intel_id, "IndicatorId": iid, "SpanStart": ioc.start, "SpanEnd": ioc.end})
        malware_ids = []
        for fam in ex.malware:
            mid = stable_id("malware", fam)
            malware_ids.append(mid)
            self._put("Malware", (mid,), {"MalwareId": mid, "Family": fam, "Aliases": [fam]})
        for tid in ex.attack_techniques:
            self._put("Techniques", (tid,), {"TechniqueId": tid, "NameEn": None, "Tactic": None})
        for alias in ex.actor_aliases:
            aid = stable_id("actor", alias)
            self._put("ThreatActors", (aid,), {"ActorId": aid, "Aliases": [alias]})
            self._put("IntelMentionsActor", (rec.intel_id, aid), {"IntelId": rec.intel_id, "ActorId": aid})
            # Co-mention heuristic: the report attributes its malware and techniques to the actor.
            for mid in malware_ids:
                self._put("ActorUsesMalware", (aid, mid), {"ActorId": aid, "MalwareId": mid})
            for tid in ex.attack_techniques:
                self._put("ActorUsesTechnique", (aid, tid), {"ActorId": aid, "TechniqueId": tid})

    def link_sighting(self, indicator: str, tenant_id: str, case_id: str, seen_at: datetime | None = None) -> None:
        if not tenant_id:
            raise TenantRequired("tenant_id is mandatory")
        if indicator not in {k[0] for k in self.tables["Indicators"]}:
            raise KeyError(indicator)
        self._put("IndicatorSeenInCase", (indicator, tenant_id, case_id), {
            "IndicatorId": indicator, "TenantId": tenant_id, "CaseId": case_id, "SeenAt": seen_at or datetime.now(UTC)})

    def case_threat_context(self, tenant_id: str, case_id: str, limit: int = 50) -> list[dict]:
        """Python twin of ``spanner/queries/case_threat_context.gql`` (tenant-bound)."""
        if not tenant_id:
            raise TenantRequired("tenant_id is mandatory")
        t = self.tables
        out = []
        for (ind, ten, cid), _ in t["IndicatorSeenInCase"].items():
            if ten != tenant_id or cid != case_id:
                continue
            for (intel, ind2), _ in t["IntelMentionsIoc"].items():
                if ind2 != ind or self.records[intel].quarantined:
                    continue
                for (intel2, actor), _ in t["IntelMentionsActor"].items():
                    if intel2 != intel:
                        continue
                    for (actor2, tech), _ in t["ActorUsesTechnique"].items():
                        if actor2 == actor:
                            out.append({"actor": actor, "technique": tech,
                                        "source_lang": self.records[intel].source_lang,
                                        "indicator": t["Indicators"][(ind,)]["ValueNorm"]})
        return out[:limit]

    def mutations(self) -> dict[str, list[dict]]:
        return {name: list(rows.values()) for name, rows in self.tables.items() if rows}


class IntelPipeline:
    """normalize → detect → (screen verdict) → extract → validate → pivot → persist."""

    def __init__(self, extractor: EntityExtractor, router: Router, graph: ThreatGraph | None = None):
        self.extractor, self.router = extractor, router
        self.graph = graph if graph is not None else ThreatGraph()

    def process(self, text: str, source_uri: str, generation: str = "1", lang: str | None = None,
                ma_verdict: str = "NO_MATCH_FOUND") -> IntelRecord:
        original = unicodedata.normalize("NFC", text)
        lang = lang or detect_language(original)
        clean, dropped = validate_extraction(self.extractor.extract(original, lang), original)
        if lang == "en":
            pivot, ok = original, True
        else:
            res = self.router.translate(original, lang, "en", "prose", segment_key=source_uri)
            pivot, ok = res.text, res.translated
        rec = IntelRecord(stable_id("intel", f"{source_uri}#{generation}"), source_uri, lang, original, pivot, ok,
                          ma_verdict, lang.split("-")[0] in MA_TESTED_LANGS, clean, dropped)
        self.graph.add(rec)
        return rec
