"""Command line: ``polyglot {mask,translate,intel,eval,demo}``. Offline unless ``--live``."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .adaptive import AdaptiveMTEngine, RateLimiter
from .engines import ADAPTIVE, GEMINI, NMT, TLLM, Engine, GlossaryFakeEngine, OracleNoiseEngine, PhrasebookEngine
from .evaluation.corpus import Segment, load_corpus
from .evaluation.harness import evaluate, format_report, oracle_references, routing_rows
from .evaluation.metrics import ChrF
from .glossary import Glossary, load_glossary
from .intel import IntelPipeline, RegexExtractor, indicator_id, normalize_indicator
from .protect import mask
from .router import Router, RoutingTable

KIT = Path(__file__).resolve().parent.parent
GLOSSARY_CSV = KIT / "glossary" / "security_terms_v1.csv"
SAMPLE_REPORT = KIT / "data" / "samples" / "advisory_ru.txt"
SAMPLE_PHRASEBOOK = KIT / "data" / "samples" / "advisory_ru.phrasebook.json"
SAMPLE_CORPUS = KIT / "data" / "eval" / "sample_corpus.jsonl"
SAMPLE_ACTORS = ["STEPPE LYNX"]
SAMPLE_MALWARE = ["QuillDrop"]


def offline_engines(glossary: Glossary, phrasebook: Path = SAMPLE_PHRASEBOOK) -> dict[str, Engine]:
    return {
        NMT: GlossaryFakeEngine(glossary, name=NMT, latency_ms=150),
        TLLM: PhrasebookEngine.from_file(phrasebook, name=TLLM, latency_ms=700),
        ADAPTIVE: AdaptiveMTEngine(GlossaryFakeEngine(glossary, name=ADAPTIVE), RateLimiter(1.0)),
    }


def eval_engines(segs: list[Segment], glossary: Glossary) -> dict[str, Engine]:
    """Deterministic stand-ins with different noise profiles (not a statement about real engines)."""
    refs = oracle_references(segs)
    return {
        NMT: OracleNoiseEngine(NMT, refs, noise=0.30, glossary=glossary, glossary_noise=0.25, latency_ms=150),
        TLLM: OracleNoiseEngine(TLLM, refs, noise=0.06, glossary=glossary, latency_ms=700),
        ADAPTIVE: OracleNoiseEngine(ADAPTIVE, refs, noise=0.04, glossary=glossary, latency_ms=1000),
        GEMINI: OracleNoiseEngine(GEMINI, refs, noise=0.04, glossary=glossary, token_noise=0.3, latency_ms=1500),
    }


def _engines(args: argparse.Namespace, glossary: Glossary) -> dict[str, Engine]:
    if getattr(args, "live", False):
        from .cloud import live_engines

        engines = live_engines(glossary)
        if not engines:
            sys.exit("--live needs POLYGLOT_LIVE=1 and PROJECT_ID set (see .env.example)")
        return engines
    return offline_engines(glossary)


def cmd_mask(args: argparse.Namespace) -> None:
    m = mask(Path(args.file).read_text(encoding="utf-8"))
    print(m.text)
    for i, t in enumerate(m.tokens, 1):
        print(f"  ⟦P{i}⟧  {t.kind:8} {t.value}")


def cmd_translate(args: argparse.Namespace) -> None:
    glossary = load_glossary(args.glossary)
    router = Router(_engines(args, glossary), glossary)
    res = router.translate(Path(args.file).read_text(encoding="utf-8"), args.src, args.tgt, args.content_type,
                           engine=args.engine)
    print(res.text)
    print(f"-- engine={res.engine} translated={res.translated} tokens_ok={res.tokens_ok} "
          f"glossary={res.glossary_version} hits={res.glossary_hits}/{res.glossary_expected}"
          f"{' fallback' if res.fallback else ''}{' reason=' + res.reason if res.reason else ''}")


def cmd_intel(args: argparse.Namespace) -> None:
    glossary = load_glossary(args.glossary)
    pipe = IntelPipeline(RegexExtractor(SAMPLE_ACTORS, SAMPLE_MALWARE), Router(offline_engines(glossary), glossary))
    rec = pipe.process(Path(args.file).read_text(encoding="utf-8"), f"gs://${{PROJECT_ID}}-pg-landing/{Path(args.file).name}",
                       lang=args.lang)
    ex = rec.extraction
    print(f"lang={rec.source_lang} ma_lang_tested={rec.ma_lang_tested} dropped={rec.dropped}")
    print(f"actors={ex.actor_aliases} malware={ex.malware} cves={ex.cves} techniques={ex.attack_techniques}")
    for ioc in ex.iocs:
        print(f"  {ioc.type:7} {ioc.value}")
    print(f"pivot (translated={rec.pivot_translated}):\n{rec.pivot_en}")
    for table, rows in pipe.graph.mutations().items():
        print(f"  {table:20} {len(rows)} row(s)")


def cmd_eval(args: argparse.Namespace) -> None:
    glossary = load_glossary(args.glossary)
    segs = load_corpus(args.corpus)
    metric = ChrF(margin=args.margin)
    decisions = evaluate(segs, eval_engines(segs, glossary), metric, glossary, split=args.split, n_boot=args.n_boot)
    print("# offline fixture engines with fixed noise profiles: numbers describe the fixtures, not real engines")
    print(format_report(decisions, metric))
    table = RoutingTable()
    for content_type, direction, engine in routing_rows(decisions):
        if content_type == "prose":
            src, tgt = direction.split("-", 1)
            table.set_direction(src, tgt, engine)
    print("\nrouting table (prose overrides; title uses the pooled rule):")
    print(table.to_json())


def cmd_demo(args: argparse.Namespace) -> None:
    glossary = load_glossary(GLOSSARY_CSV)
    text = SAMPLE_REPORT.read_text(encoding="utf-8")
    print("== 1. mask (ru original)")
    cmd_mask(argparse.Namespace(file=SAMPLE_REPORT))
    router = Router(offline_engines(glossary), glossary)
    print("\n== 2. pivot ru → en (prose)")
    pivot = router.translate(text, "ru", "en", "prose")
    print(pivot.text)
    print(f"-- engine={pivot.engine} tokens_ok={pivot.tokens_ok} glossary={pivot.glossary_version}")
    print("\n== 3. localize en → ar (prose, glossary-covered)")
    ar = router.translate(pivot.text, "en", "ar", "prose")
    print(ar.text)
    print(f"-- engine={ar.engine} tokens_ok={ar.tokens_ok} glossary hits={ar.glossary_hits}/{ar.glossary_expected}")
    print("\n== 4. intel → ThreatGraph, sighting at tenant t-0087")
    pipe = IntelPipeline(RegexExtractor(SAMPLE_ACTORS, SAMPLE_MALWARE), router)
    rec = pipe.process(text, "gs://${PROJECT_ID}-pg-landing/advisory_ru.txt", lang="ru")
    for table, rows in pipe.graph.mutations().items():
        print(f"  {table:20} {len(rows)} row(s)")
    iid = indicator_id("ip", normalize_indicator("ip", "198.51.100.23"))
    pipe.graph.link_sighting(iid, "t-0087", "case-0001")
    for row in pipe.graph.case_threat_context("t-0087", "case-0001"):
        print(f"  case-0001 ← {row['indicator']} ← intel({row['source_lang']}) → actor → {row['technique']}")
    print(f"  dropped (not verbatim): {rec.dropped}")
    print("\n== 5. evaluation on the sample corpus (dev split, chrF, paired bootstrap)")
    cmd_eval(argparse.Namespace(glossary=GLOSSARY_CSV, corpus=SAMPLE_CORPUS, split="dev", margin=2.0, n_boot=1000))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="polyglot", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("mask", help="mask protected tokens in a file")
    s.add_argument("file")
    s.set_defaults(func=cmd_mask)
    s = sub.add_parser("translate", help="route a file through the glossary-safe router")
    s.add_argument("file")
    s.add_argument("--src", required=True)
    s.add_argument("--tgt", required=True)
    s.add_argument("--content-type", default="prose", choices=["prose", "bulk", "title"])
    s.add_argument("--engine", help="override the routing table (evaluation only)")
    s.add_argument("--glossary", default=GLOSSARY_CSV)
    s.add_argument("--live", action="store_true", help="use Cloud Translation / Gemini (needs POLYGLOT_LIVE=1)")
    s.set_defaults(func=cmd_translate)
    s = sub.add_parser("intel", help="extract, validate and pivot a threat report; print graph rows")
    s.add_argument("file")
    s.add_argument("--lang")
    s.add_argument("--glossary", default=GLOSSARY_CSV)
    s.set_defaults(func=cmd_intel)
    s = sub.add_parser("eval", help="run the evaluation harness and print the routing table")
    s.add_argument("--corpus", default=SAMPLE_CORPUS)
    s.add_argument("--split", default="dev", choices=["dev", "test"])
    s.add_argument("--margin", type=float, default=2.0, help="non-inferiority margin in chrF points")
    s.add_argument("--n-boot", type=int, default=1000)
    s.add_argument("--glossary", default=GLOSSARY_CSV)
    s.set_defaults(func=cmd_eval)
    s = sub.add_parser("demo", help="offline end-to-end demo")
    s.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
