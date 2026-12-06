# Polyglot SOC: reference code kit

This kit holds the reference code for the Polyglot SOC solution design
(`docs/solution-design.md`). It covers the glossary-safe translation
router, the `security_terms_v1` glossary format, the engine evaluation harness with its
routing rule, threat-intel pivot logic onto `ThreatGraph`, the Spanner schema and queries,
and IAP-based tenant binding.

Everything runs offline with deterministic fake engines. The kit creates no cloud
resources, and the tests cannot open network sockets. All data is synthetic: indicators use
documentation ranges (RFC 5737 IPs, `.example` domains), and actor and malware names are
fictional.

## Quick start

```bash
cd polyglot-soc-multilingual-security-gcp
uv sync                 # Python 3.12+, installs pyjwt[crypto] plus pytest and ruff
make test               # uv run pytest
make lint               # uv run ruff check .
make demo               # uv run polyglot demo
```

Individual commands:

```bash
uv run polyglot mask data/samples/advisory_ru.txt
uv run polyglot translate data/samples/advisory_ru.txt --src ru --tgt en
uv run polyglot intel data/samples/advisory_ru.txt --lang ru
uv run polyglot eval --split dev --margin 2.0
```

`demo` masks a synthetic Russian advisory and pivots it to English. It then localizes the
English text to Arabic with glossary adherence and writes the extracted entities to an
in-memory `ThreatGraph`. Next it links a sighting for tenant `t-0087` and runs the
tenant-bound case context query. It finishes by running the evaluation on the sample
corpus and printing the per-direction routing table.

## Layout

```text
polyglot-soc-multilingual-security-gcp/
  polyglot/
    protect.py           mask / restore / check_integrity (⟦Pn⟧ placeholders, fail closed)
    glossary.py          equivalent-term-set CSV loader, adherence checker
    engines.py           Engine protocol, engine IDs, planning rates, offline fakes
    adaptive.py          Adaptive MT wrapper: 1 req/s limiter, size guard, no interactive use
    router.py            RoutingTable, Router (mask → route → translate → restore → verify → cache → log)
    cloud.py             live Cloud Translation v3 / Adaptive MT / Gemini engines and extractor
    intel.py             language detection stub, extraction interface, hallucination guard, ThreatGraph rows
    tenancy.py           IAP JWT verification, analyst → tenant-set binding, bound query params
    evaluation/
      corpus.py          eval_segments JSONL format and validation
      metrics.py         chrF (offline), MetricX-24 and COMET adapters
      stats.py           paired bootstrap 95% CI, Wilson interval, rule of three
      harness.py         raw/routed runs, routing rule, report
    cli.py               polyglot {mask,translate,intel,eval,demo}
  glossary/security_terms_v1.csv     42 synthetic entries, en ar ja de es pt-BR hi
  data/samples/                      synthetic advisory (ru) + phrasebook for the offline engine
  data/eval/sample_corpus.jsonl      37 segments: en→ar/de/es, ru→en, pooled titles
  spanner/ddl.sql                    case store, TranslationCache, ThreatGraph, database roles
  spanner/queries/*.gql              tenant-bound and shared-intel graph queries
  tests/
```

## Offline vs. needs Google Cloud

| Piece | Offline (tested) | Needs Google Cloud |
|---|---|---|
| Masking, restore, token-set check | yes | – |
| Glossary loading and adherence | yes | Creating the glossary resource in `us-central1` |
| Router, routing table, cache, NMT fallback, log rows | yes, with fake engines | Real engines via `polyglot translate --live` |
| Cloud Translation request shaping (`contextual_translation_enabled`, glossary path, model paths) | yes, through `build_request` | `translateText` / `adaptiveMtTranslate` calls |
| Gemini engine and extractor | prompt shaping only | `google-genai` on the `global` endpoint |
| Evaluation harness, bootstrap, routing decision | yes, using chrF | MetricX-24 / COMET checkpoints (GPU) |
| Intel extraction, validation, pivot, graph rows | yes, with the regex extractor | Gemini extraction, Model Armor screening, Spanner writes |
| Spanner DDL and GQL | parsed and checked against the row model | Applying the DDL and running the queries |
| IAP JWT verification | yes, with a locally generated ES256 key | JWKS from `gstatic.com` (`jwks_key_resolver`) |

Live mode is opt-in and never used by tests:

```bash
uv sync --extra gcp
export PROJECT_ID=<your project> POLYGLOT_LIVE=1     # see .env.example
uv run polyglot translate data/samples/advisory_ru.txt --src ru --tgt en --live
```

Before any live run, create the glossary `security_terms_v1` in `us-central1` and the
Adaptive MT datasets `soc-en-<lang>`. This kit does not create them.

## Module ↔ design section

| Module | Design section |
|---|---|
| `protect.py` | §8.1 Mask / Restore / Verify; ADR PG-01; §14 unit tests |
| `glossary.py`, `glossary/` | §8.2 glossary `security_terms_v1`; §10.3 glossary adherence |
| `router.py` | §8.1 Route / Cache / Log; §4.5 constraints (5,000-char chunks, Translation LLM coverage); §9.1.1 `TranslationCache` key |
| `adaptive.py` | §8.1 Adaptive MT via `pg-adaptive-q` (1 request/s); risk R1 |
| `engines.py`, `cloud.py` | §10.1 engines E1–E5; §12.1 planning rates; §8.3 extraction schema |
| `evaluation/` | §8.8 harness; §10.2 corpus; §10.3 metrics and CIs; §10.4 routing rule |
| `intel.py` | §8.3 `pg-extract` steps 1–7; §9.1.2 `ThreatGraph`; §10.5 `ma_lang_tested` |
| `tenancy.py` | §8.6 tenant binding (IAP JWT, `AnalystPrefs`); §11.1 cross-tenant control; ADR PG-07 |
| `spanner/` | §9.1.1–9.1.3 |

## Behaviour worth knowing

- **Fail closed.** The router compares the engine's placeholder multiset with the input,
  then re-scans the restored text and compares token multisets. Any extra, missing or
  altered token triggers one retry with NMT + glossary. If the retry also fails, the
  router returns the source text with `translated=False`.
- **Cache entries are masked.** The cache stores the masked translation. Each cache hit is
  restored with the tokens of the current request.
- **Routing rule (§10.4).** An engine is eligible with 100% token integrity in the routed
  condition and, in glossary-covered directions, glossary adherence of at least 98%. Among
  eligible engines, the router picks the cheapest one whose Δ to the best engine has a 95%
  CI upper bound below the margin. Ties go to the lower p95 latency. Routing is decided per
  direction, with one pooled rule for en → X titles.
- **Sample evaluation numbers are fixture output.** `OracleNoiseEngine` builds each
  engine's output by adding fixed, engine-specific noise to the reference. The table shows
  how the harness and the rule behave. It says nothing about real engines. The offline
  metric is chrF with a margin of 2.0 points; with MetricX-24 the design margin is 1.0
  point (lower is better).

## Limitations

- Glossary adherence is an exact, case-insensitive match. Inflected forms count as misses
  (German `Dienstkontos` does not match `Dienstkonto`), so native reviewers should check
  the misses.
- `detect_language` only looks at the script. It stands in for `detectLanguage` in
  fixtures.
- The extractor and the actor–technique edges are heuristics for offline use (techniques
  are attributed to every actor mentioned in the same report).
- The GQL queries are written to the design but have not run against Spanner.
- Planning rates in `engines.PLANNING_COST` are assumptions. The Gemini figure is a
  placeholder conversion from token pricing.

## Residency caveats (summary of §11.5)

- Case data and analytics can stay in-region with regional Spanner instances per geography.
- Glossaries, the Translation LLM and Adaptive MT run in `us-central1` only. Only
  pre-trained NMT is offered on the EU and US regional endpoints.
- The Gemini `global` endpoint gives no residency guarantee. Model Armor is not offered in
  the KSA region.
- Production needs de-identification before translation, an in-region fallback path, or
  legal acceptance per market. Legal review is required before any real-data pilot.

## License

Apache-2.0
