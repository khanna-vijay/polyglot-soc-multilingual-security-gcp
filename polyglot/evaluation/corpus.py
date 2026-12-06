"""Evaluation segment corpus (design §10.2; BigQuery ``eval_segments`` shape), JSONL on disk."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..protect import scan

DOMAINS = ("case", "intel", "playbook", "title")
SPLITS = ("dev", "test")


@dataclass(frozen=True)
class Segment:
    segment_id: str
    direction: str          # "en-ar", "ru-en", "en-pt-BR"
    domain: str
    length_bucket: str
    source: str
    reference: str
    protected_tokens: list[str] = field(default_factory=list)
    split: str = "dev"

    @property
    def src(self) -> str:
        return self.direction.split("-", 1)[0]

    @property
    def tgt(self) -> str:
        return self.direction.split("-", 1)[1]


def length_bucket(text: str) -> str:
    n = len(text)
    return "short" if n <= 120 else "medium" if n <= 400 else "long"


def validate(seg: Segment) -> list[str]:
    errors = []
    if seg.domain not in DOMAINS:
        errors.append(f"{seg.segment_id}: unknown domain {seg.domain}")
    if seg.split not in SPLITS:
        errors.append(f"{seg.segment_id}: unknown split {seg.split}")
    if "-" not in seg.direction:
        errors.append(f"{seg.segment_id}: direction must be src-tgt")
    found = sorted(t.value for t in scan(seg.source))
    if sorted(seg.protected_tokens) != found:
        errors.append(f"{seg.segment_id}: protected_tokens {sorted(seg.protected_tokens)} != scanned {found}")
    for tok in seg.protected_tokens:
        if tok not in seg.reference:
            errors.append(f"{seg.segment_id}: token {tok} missing from reference")
    return errors


def load_corpus(path: str | Path, strict: bool = True) -> list[Segment]:
    segs, errors, seen = [], [], set()
    for lineno, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        row.setdefault("length_bucket", length_bucket(row["source"]))
        seg = Segment(**row)
        if seg.segment_id in seen:
            errors.append(f"line {lineno}: duplicate segment_id {seg.segment_id}")
        seen.add(seg.segment_id)
        errors.extend(validate(seg))
        segs.append(seg)
    if strict and errors:
        raise ValueError("invalid corpus:\n" + "\n".join(errors))
    return segs


def dump_corpus(segs: list[Segment], path: str | Path) -> None:
    Path(path).write_text("".join(json.dumps(asdict(s), ensure_ascii=False) + "\n" for s in segs), encoding="utf-8")
