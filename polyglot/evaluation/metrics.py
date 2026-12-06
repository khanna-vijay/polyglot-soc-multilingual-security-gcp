"""Metric plug-ins (design §10.3).

``ChrF`` runs offline and is what the sample run uses. ``MetricX24`` and ``Comet`` are
adapters for the real metrics; they need the model checkpoints (and in practice a GPU) and
are never exercised by the offline tests beyond request shaping.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Protocol


class Metric(Protocol):
    name: str
    higher_is_better: bool
    margin: float  # non-inferiority margin in metric units (§10.4)

    def score(self, sources: Sequence[str], hyps: Sequence[str], refs: Sequence[str]) -> list[float]: ...


def _ngrams(text: str, n: int) -> Counter[str]:
    return Counter(text[i:i + n] for i in range(len(text) - n + 1))


def chrf(hyp: str, ref: str, order: int = 6, beta: float = 2.0) -> float:
    """Sentence chrF (character n-grams 1..order, whitespace removed), 0-100."""
    h, r = "".join(hyp.split()), "".join(ref.split())
    if not h or not r:
        return 100.0 if h == r else 0.0
    precs, recs = [], []
    for n in range(1, order + 1):
        hc, rc = _ngrams(h, n), _ngrams(r, n)
        if not hc or not rc:
            continue
        match = sum((hc & rc).values())
        precs.append(match / sum(hc.values()))
        recs.append(match / sum(rc.values()))
    if not precs:
        return 0.0
    p, rr = sum(precs) / len(precs), sum(recs) / len(recs)
    if p + rr == 0:
        return 0.0
    b2 = beta * beta
    return 100.0 * (1 + b2) * p * rr / (b2 * p + rr)


class ChrF:
    name = "chrF"
    higher_is_better = True

    def __init__(self, margin: float = 2.0):
        self.margin = margin

    def score(self, sources: Sequence[str], hyps: Sequence[str], refs: Sequence[str]) -> list[float]:
        return [chrf(h, r) for h, r in zip(hyps, refs, strict=True)]


class MetricX24:
    """MetricX-24 via the google-research/metricx ``predict`` module (0-25, lower is better).

    ``runner`` receives the argv and must produce the output JSONL; it defaults to a
    subprocess call and can be replaced for testing.
    """

    name = "MetricX-24"
    higher_is_better = False

    def __init__(self, checkpoint: str = "google/metricx-24-hybrid-xl-v2p6-bfloat16", qe: bool = False,
                 margin: float = 1.0, runner: Callable[[list[str]], None] | None = None):
        self.checkpoint, self.qe, self.margin = checkpoint, qe, margin
        self.runner = runner or (lambda argv: subprocess.run(argv, check=True))
        if qe:
            self.name = "MetricX-24-QE"

    def score(self, sources: Sequence[str], hyps: Sequence[str], refs: Sequence[str]) -> list[float]:
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp, "in.jsonl"), Path(tmp, "out.jsonl")
            rows = [{"source": s, "hypothesis": h, "reference": "" if self.qe else r}
                    for s, h, r in zip(sources, hyps, refs, strict=True)]
            src.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
            argv = ["python", "-m", "metricx24.predict", "--tokenizer", "google/mt5-xl",
                    "--model_name_or_path", self.checkpoint, "--max_input_length", "1536", "--batch_size", "1",
                    "--input_file", str(src), "--output_file", str(out)]
            if self.qe:
                argv.append("--qe")
            self.runner(argv)
            return [float(json.loads(line)["prediction"]) for line in out.read_text(encoding="utf-8").splitlines()]


class Comet:
    """COMET wmt22-comet-da (Apache-2.0). CometKiwi is CC BY-NC-SA and deliberately not offered."""

    name = "COMET"
    higher_is_better = True

    def __init__(self, model: str = "Unbabel/wmt22-comet-da", margin: float = 0.01, gpus: int = 1):
        self.model_name, self.margin, self.gpus = model, margin, gpus

    def score(self, sources: Sequence[str], hyps: Sequence[str], refs: Sequence[str]) -> list[float]:
        from comet import download_model, load_from_checkpoint  # optional dependency

        model = load_from_checkpoint(download_model(self.model_name))
        data = [{"src": s, "mt": h, "ref": r} for s, h, r in zip(sources, hyps, refs, strict=True)]
        return list(model.predict(data, batch_size=16, gpus=self.gpus).scores)
