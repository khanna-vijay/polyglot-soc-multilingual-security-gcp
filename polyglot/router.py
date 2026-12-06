"""Glossary-safe translation router ``pg-translate`` (design §8.1).

mask → route → translate → restore → verify → cache → log. On a failed token check the
router retries once with NMT + glossary; if that also fails it returns the source text
with ``translated=False``. Nothing that changed a protected token is ever returned.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .adaptive import AdaptiveMTEngine, InteractiveUseError
from .engines import ADAPTIVE, NMT, TLLM, Engine, EngineRequest
from .glossary import Glossary, adherence
from .protect import PLACEHOLDER_RX, MaskingError, check_integrity, mask, restore

ROUTER_VERSION = "0.1.0"
CHUNK_CHARS = 5_000
CONTENT_TYPES = ("prose", "bulk", "title")
DEFAULT_ROUTES = {"prose": TLLM, "bulk": NMT, "title": ADAPTIVE}
# Translation LLM coverage must be confirmed per language before W2 (§4.5, §19.4); any
# direction outside this set falls back to NMT + glossary.
TLLM_LANGUAGES = frozenset({"en", "ar", "ja", "de", "es", "pt", "pt-BR", "hi", "ru", "zh", "fa"})


@dataclass
class RoutingTable:
    """Engine per (content type, source, target), with per-type defaults.

    Per-direction entries come from the evaluation (§10.4); the title stratum is a single
    pooled rule, so ``title`` entries are normally only the default.
    """

    defaults: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_ROUTES))
    overrides: dict[tuple[str, str, str], str] = field(default_factory=dict)
    tllm_languages: frozenset[str] = TLLM_LANGUAGES

    def engine_for(self, content_type: str, src: str, tgt: str) -> str:
        if content_type not in CONTENT_TYPES:
            raise ValueError(f"unknown content type {content_type!r}")
        engine = self.overrides.get((content_type, src, tgt), self.defaults[content_type])
        if engine == TLLM and not {src, tgt} <= self.tllm_languages:
            return NMT
        return engine

    def set_direction(self, src: str, tgt: str, engine: str, content_type: str = "prose") -> None:
        self.overrides[(content_type, src, tgt)] = engine

    def to_json(self) -> str:
        rows = [{"content_type": c, "src": s, "tgt": t, "engine": e} for (c, s, t), e in sorted(self.overrides.items())]
        return json.dumps({"defaults": self.defaults, "directions": rows}, indent=2, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> RoutingTable:
        data = json.loads(text)
        table = cls(defaults={**DEFAULT_ROUTES, **data.get("defaults", {})})
        for row in data.get("directions", []):
            table.set_direction(row["src"], row["tgt"], row["engine"], row.get("content_type", "prose"))
        return table


@dataclass
class TranslationResult:
    text: str
    engine: str
    translated: bool
    tokens_ok: bool
    glossary_version: str | None
    glossary_hits: int = 0
    glossary_expected: int = 0
    cache_hit: bool = False
    fallback: bool = False
    reason: str = ""


@dataclass
class LogRow:
    """Shape of a BigQuery ``translation_log`` row."""

    ts: float
    engine: str
    src: str
    tgt: str
    chars_in: int
    chars_out: int
    latency_ms: float
    tokens_ok: bool
    glossary_hits: int
    cache_hit: bool


class MemoryCache:
    """In-process stand-in for the Spanner ``TranslationCache`` table (masked text only)."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, str, str, str], str] = {}

    @staticmethod
    def key(masked: str, tgt: str, engine: str, glossary_version: str) -> tuple[str, str, str, str]:
        return hashlib.sha256(masked.encode("utf-8")).hexdigest(), tgt, engine, glossary_version

    def get(self, key: tuple[str, str, str, str]) -> str | None:
        return self.rows.get(key)

    def put(self, key: tuple[str, str, str, str], text: str) -> None:
        self.rows[key] = text


def chunk(masked: str, limit: int = CHUNK_CHARS) -> list[str]:
    """Split on paragraph/sentence/space boundaries without cutting a placeholder."""
    if len(masked) <= limit:
        return [masked]
    out, rest = [], masked
    while len(rest) > limit:
        window = rest[:limit]
        cut = max(window.rfind("\n"), window.rfind(". "), window.rfind("。"))
        if cut <= 0:
            cut = window.rfind(" ")
        if cut <= 0:
            cut = limit - 1
        for m in PLACEHOLDER_RX.finditer(rest[: cut + 16]):
            if m.start() <= cut < m.end() - 1:
                cut = m.start() - 1 if m.start() > 0 else m.end() - 1
        out.append(rest[: cut + 1])
        rest = rest[cut + 1:]
    out.append(rest)
    return [c for c in out if c]


class Router:
    def __init__(self, engines: dict[str, Engine], glossary: Glossary | None = None,
                 table: RoutingTable | None = None, cache: MemoryCache | None = None,
                 log: Callable[[LogRow], None] | None = None, clock: Callable[[], float] = time.perf_counter):
        if NMT not in engines:
            raise ValueError("an NMT engine is required: it is the fallback path")
        self.engines = engines
        self.glossary = glossary
        self.table = table or RoutingTable()
        self.cache = cache if cache is not None else MemoryCache()
        self.log_rows: list[LogRow] = []
        self._log = log or self.log_rows.append
        self._clock = clock

    def _pick(self, content_type: str, src: str, tgt: str, override: str | None, interactive: bool) -> str:
        engine = override or self.table.engine_for(content_type, src, tgt)
        if engine == ADAPTIVE and interactive:
            engine = TLLM if {src, tgt} <= self.table.tllm_languages else NMT
        if engine not in self.engines:
            engine = NMT
        return engine

    def _glossary_id(self, src: str, tgt: str) -> str | None:
        if self.glossary and self.glossary.covers(src, tgt):
            return self.glossary.glossary_id
        return None

    def _attempt(self, engine_name: str, masked: str, src: str, tgt: str, segment_key: str,
                 interactive: bool) -> tuple[str, bool]:
        gid = self._glossary_id(src, tgt)
        version = gid or "none"
        key = self.cache.key(masked, tgt, engine_name, version)
        cached = self.cache.get(key)
        if cached is not None:
            return cached, True
        engine = self.engines[engine_name]
        parts = []
        for i, piece in enumerate(chunk(masked)):
            req = EngineRequest(piece, src, tgt, gid, f"{segment_key}#{i}" if i else segment_key)
            if isinstance(engine, AdaptiveMTEngine):
                parts.append(engine.translate(req, interactive=interactive))
            else:
                parts.append(engine.translate(req))
        return "".join(parts), False

    def translate(self, text: str, src: str, tgt: str, content_type: str = "prose", *,
                  engine: str | None = None, interactive: bool = False, segment_key: str = "") -> TranslationResult:
        gid = self._glossary_id(src, tgt)
        if src == tgt:
            return TranslationResult(text, "none", False, True, gid, reason="same language")
        try:
            m = mask(text)
        except MaskingError as exc:
            return TranslationResult(text, "none", False, False, gid, reason=str(exc))

        first = self._pick(content_type, src, tgt, engine, interactive)
        attempts = [first] if first == NMT else [first, NMT]
        reason = ""
        for n, name in enumerate(attempts):
            t0 = self._clock()
            try:
                out_masked, hit = self._attempt(name, m.text, src, tgt, segment_key, interactive)
            except (InteractiveUseError, ValueError) as exc:
                reason = f"{name}: {exc}"
                continue
            restored = restore(out_masked, m.tokens)
            report = check_integrity(m.tokens, restored, out_masked)
            gl = adherence(self.glossary, text, restored, src, tgt) if self.glossary else None
            self._log(LogRow(time.time(), name, src, tgt, len(text), len(restored),
                             (self._clock() - t0) * 1000, report.ok, gl.hits if gl else 0, hit))
            if report.ok:
                if not hit:
                    self.cache.put(self.cache.key(m.text, tgt, name, gid or "none"), out_masked)
                return TranslationResult(restored, name, True, True, gid, gl.hits if gl else 0,
                                         gl.expected if gl else 0, hit, fallback=n > 0)
            reason = f"{name}: {report.reason}"
        return TranslationResult(text, "none", False, False, gid, fallback=True, reason=reason or "no engine")


def save_table(table: RoutingTable, path: str | Path) -> None:
    Path(path).write_text(table.to_json() + "\n", encoding="utf-8")
