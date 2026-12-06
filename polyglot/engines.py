"""Engine interface and deterministic offline engines.

Engines receive *masked* text and must return it with every ``⟦Pn⟧`` placeholder intact.
The router never trusts that; it verifies (``protect.check_integrity``). Live engines are
in ``polyglot.cloud``; everything here runs offline and is deterministic.
"""
from __future__ import annotations

import json
import random
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from .glossary import Glossary, find_term
from .protect import PLACEHOLDER_RX

# Engine IDs as stored in translation_log, TranslationCache.Engine and the routing table.
NMT = "nmt"                 # E1 NMT + glossary
TLLM = "translation-llm"    # E2 Translation LLM + glossary
ADAPTIVE = "adaptive-mt"    # E3 Adaptive MT (titles, queued)
CUSTOM_TLLM = "custom-tllm"  # E4 Custom Translation LLM (Preview, candidate only)
GEMINI = "gemini-flash"     # E5 Gemini prompted with glossary terms

# Planning rates in USD per 1M source characters (input + output), §12.1. Assumptions;
# check the pricing page before relying on them. Gemini is token-priced; the figure here is
# a placeholder conversion and must be recomputed from the model's token rates.
PLANNING_COST = {NMT: 20.0, TLLM: 20.0, ADAPTIVE: 50.0, CUSTOM_TLLM: 20.0, GEMINI: 25.0}


@dataclass(frozen=True)
class EngineRequest:
    text: str            # masked
    src: str
    tgt: str
    glossary_id: str | None = None
    segment_key: str = ""  # stable key for deterministic fakes; ignored by live engines


@runtime_checkable
class Engine(Protocol):
    name: str
    cost_per_mchar: float
    latency_ms: float

    def translate(self, req: EngineRequest) -> str: ...


class EchoEngine:
    """Returns the input tagged with the direction: handy for wiring tests."""

    def __init__(self, name: str = NMT, cost_per_mchar: float | None = None, latency_ms: float = 50.0):
        self.name = name
        self.cost_per_mchar = PLANNING_COST.get(name, 20.0) if cost_per_mchar is None else cost_per_mchar
        self.latency_ms = latency_ms
        self.calls: list[EngineRequest] = []

    def translate(self, req: EngineRequest) -> str:
        self.calls.append(req)
        return f"[{req.src}>{req.tgt}] {req.text}"


class GlossaryFakeEngine(EchoEngine):
    """Echo plus literal glossary substitution, so adherence checks have something to see."""

    def __init__(self, glossary: Glossary, name: str = TLLM, **kw):
        super().__init__(name, **kw)
        self.glossary = glossary

    def translate(self, req: EngineRequest) -> str:
        self.calls.append(req)
        out = req.text
        if req.glossary_id:
            for s, t in sorted(self.glossary.pairs(req.src, req.tgt), key=lambda p: -len(p[0])):
                for start, end in reversed(find_term(s, out)):
                    out = out[:start] + t + out[end:]
        return f"[{req.tgt}] {out}"


class CorruptingEngine(EchoEngine):
    """Simulates an engine that damages placeholders: drop, duplicate or unbracket."""

    def __init__(self, mode: str = "drop", name: str = GEMINI, **kw):
        super().__init__(name, **kw)
        if mode not in ("drop", "duplicate", "unbracket", "inject"):
            raise ValueError(mode)
        self.mode = mode

    def translate(self, req: EngineRequest) -> str:
        self.calls.append(req)
        m = PLACEHOLDER_RX.search(req.text)
        if self.mode == "inject":
            return req.text + " see 192.0.2.250"
        if not m:
            return req.text
        a, b = m.span()
        if self.mode == "drop":
            return req.text[:a] + req.text[b:]
        if self.mode == "duplicate":
            return req.text[:b] + " " + m.group(0) + req.text[b:]
        return req.text[:a] + f"P{m.group(1)}" + req.text[b:]


class PhrasebookEngine(EchoEngine):
    """Line-by-line lookup in a phrasebook; unknown lines fall back to the echo tag.

    Phrasebook keys and values write placeholders as ``{0}``, ``{1}``… in order of
    appearance within the line, so entries are independent of document position.
    """

    def __init__(self, phrasebook: dict[str, dict[str, str]], name: str = TLLM, **kw):
        super().__init__(name, **kw)
        self.phrasebook = phrasebook  # {"ru>en": {masked_line_template: translation_template}}

    @classmethod
    def from_file(cls, path: str | Path, **kw) -> PhrasebookEngine:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")), **kw)

    def translate(self, req: EngineRequest) -> str:
        self.calls.append(req)
        table = self.phrasebook.get(f"{req.src}>{req.tgt}", {})
        out = []
        for line in req.text.split("\n"):
            found = [m.group(0) for m in PLACEHOLDER_RX.finditer(line)]
            it = iter(range(len(found)))
            key = PLACEHOLDER_RX.sub(lambda _m, it=it: "{" + str(next(it)) + "}", line).strip()
            if not key:
                out.append(line)
            elif key in table:
                out.append(table[key].format(*found))
            else:
                out.append(f"[{req.tgt}] {line}")
        return "\n".join(out)


class OracleNoiseEngine(EchoEngine):
    """Evaluation fake: returns the reference with deterministic, engine-specific noise.

    ``noise`` is the share of ordinary words that get garbled; glossary target terms and
    placeholders are left alone unless ``glossary_noise``/``token_noise`` say otherwise.
    Output depends only on (engine name, segment key), so runs are reproducible.
    """

    def __init__(self, name: str, references: dict[str, str], noise: float, glossary: Glossary | None = None,
                 glossary_noise: float = 0.0, token_noise: float = 0.0, **kw):
        super().__init__(name, **kw)
        self.references = references  # segment_key -> reference (masked or raw, matching the request)
        self.noise, self.glossary_noise, self.token_noise = noise, glossary_noise, token_noise
        self.glossary = glossary

    def translate(self, req: EngineRequest) -> str:
        self.calls.append(req)
        ref = self.references.get(req.segment_key)
        if ref is None:
            return f"[{req.tgt}] {req.text}"
        rng = random.Random(f"{self.name}|{req.segment_key}")
        keep: list[tuple[int, int]] = []
        if self.glossary is not None and rng.random() >= self.glossary_noise:
            for _, t in self.glossary.pairs(req.src, req.tgt):
                keep.extend(find_term(t, ref))
        out, cursor = [], 0
        for m in re.finditer(r"\S+", ref):
            a, b = m.span()
            word = m.group(0)
            out.append(ref[cursor:a])
            protected = "⟦" in word or any(a < e and s < b for s, e in keep)
            if not protected and len(word) > 3 and rng.random() < self.noise:
                word = word[::-1]
            out.append(word)
            cursor = b
        out.append(ref[cursor:])
        text = "".join(out)
        if self.token_noise and rng.random() < self.token_noise:
            text = PLACEHOLDER_RX.sub(lambda m: f"P{m.group(1)}", text, count=1)
        return text
