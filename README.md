# Polyglot SOC: Multilingual Security Operations with Translation LLM, Spanner and Gemini

![License](https://img.shields.io/badge/license-Apache%202.0-blue) ![Status](https://img.shields.io/badge/status-design%20v1.1%20%2B%20reference%20code-6f42c1) ![Cloud](https://img.shields.io/badge/Google%20Cloud-reference%20architecture-4285F4) ![Data](https://img.shields.io/badge/data-100%25%20synthetic-2ea44f)

> Translate security content without breaking it: technique IDs, hashes and hostnames survive every hop, and engines are chosen by measurement, not assumption.

<p align="center"><img src="docs/diagrams/F2_solution_architecture.png" width="640" alt="Polyglot SOC solution architecture"></p>

## Why this exists

Threat intelligence appears first in many languages, MSSP analysts sit in many countries, and customers expect case updates in their own language. Generic machine translation helps, but it also breaks what security depends on: it rewrites ATT&CK technique IDs, mangles hashes and hostnames, and "localizes" product and field names. Every hop is also constrained by data-residency rules that differ by market. Polyglot SOC is a reference design for doing this safely on Google Cloud.

## What the design does

- **Glossary-safe translation router**: IOCs, hashes, CVE and ATT&CK IDs and code spans are masked deterministically before translation and restored after; output with a changed token set is rejected. The default engine is the **Cloud Translation LLM** with a security glossary; **Adaptive MT** handles short, style-critical text.
- **Engines evaluated, not assumed**: NMT, Translation LLM, Adaptive MT, Custom Translation LLM (Preview) and Gemini are compared on a 1,200-segment security corpus in 11 language directions, using MetricX-24 and COMET with paired-bootstrap 95% CIs, glossary adherence, token integrity and blind human MQM review.
- **Foreign-language threat intel**: Cloud Storage → Eventarc → Workflows → Model Armor screening → Gemini entity extraction in the source language → a **Spanner Graph** of actors, malware, indicators and techniques linked to cases.
- **Federated MSSP case store** in Spanner, with tenant-prefixed keys, interleaved per-language translations and verified tenant binding.
- **Analyst experience**: an App Engine console with a language switch (including right-to-left Arabic, original text side by side) and a Gemini Enterprise agent that answers in the analyst's language with technique IDs intact.
- **Honest residency position per market**, including which Translation features run only in specific regions.

## Targets the POC is designed to prove

- Translation router preserves 100% of protected tokens (IOCs, hashes, IDs) or rejects the output
- Glossary adherence measured across the directions the glossary supports
- Engine routing decided per language direction from MetricX/COMET with 95% confidence intervals
- Blind human review by native-speaking SOC analysts on a sampled subset
- POC cloud budget cap of $900 (estimate about $564–629)

## Google Cloud services

| Service | Role in Polyglot SOC |
|---------|--------------------|
| Cloud Translation (Translation LLM, Adaptive MT, NMT, glossaries) | Glossary-safe translation engines behind one router |
| Cloud Run + Cloud Tasks | Translation router and rate-limited Adaptive MT calls |
| Cloud Storage + Eventarc + Workflows | Foreign-language threat-intel intake pipeline |
| Model Armor | Prompt-injection screening of untrusted foreign-language text |
| Gemini (Agent Platform) | Entity extraction, candidate engine, multilingual answers |
| Spanner (Graph, interleaved tables) | Threat graph and federated multi-tenant case store |
| BigQuery | Evaluation results, metrics and confidence intervals |
| App Engine Standard + IAP | Multilingual analyst console |
| Agent Runtime + ADK, Gemini Enterprise | Analyst agent in the analyst's language |

## Key design decisions

1. **Mask, translate, restore, verify**: protected tokens never reach an engine, and any changed token set fails closed.
2. **One router, many engines**: the engine per language direction is chosen by measured quality, and can change as engines improve.
3. **Extract entities in the source language** before pivoting to English, so nothing is lost in translation.
4. **Residency stated per market**, not assumed; production needs de-identification, an in-region path or legal acceptance.
5. **Reusable layer**: the router, glossary and evaluation harness also serve the sibling UEBA and agent-security designs.

## Quick start (offline, no Google Cloud project needed)

```bash
uv sync                     # or: pip install -e '.[dev]'
make test                   # unit tests, no cloud access
make demo                   # synthetic end-to-end run with deterministic fakes
```

See [`docs/code.md`](docs/code.md) for the module layout and how each module maps to the design.

## Documents

| Document | Format |
|----------|--------|
| **Solution design** (19 sections: context, architecture, components, data model, security, cost, evaluation, risks, plan, demo) | [Markdown](docs/solution-design.md) · [Word (DOCX)](docs/Polyglot_SOC_Solution_Design.docx) · [PDF](docs/Polyglot_SOC_Solution_Design.pdf) |
| Verification log: every API fact and syntax check, with official sources | [Markdown](docs/verification-log.md) |
| Shared platform figure (all sibling designs share one platform) | [PNG](docs/diagrams/S1_platform_architecture.png) · [draw.io](docs/diagrams/S1_platform_architecture.drawio) |

## Figures (A4 portrait, editable)

<table><tr><td width="50%" align="center"><img src="docs/diagrams/F3_end_to_end_flow.png" width="100%" alt="End-to-end flow"><br><sub>Figure 5.3 · End-to-end flow</sub></td> <td width="50%" align="center"><img src="docs/diagrams/F4_sequence.png" width="100%" alt="Sequence: foreign-language report to analyst case"><br><sub>Figure 5.4 · Sequence: foreign-language report to analyst case</sub></td></tr></table>

| # | Figure | Source |
|---|--------|--------|
| Figure 5.1 | [Context & value map](docs/diagrams/F1_context_value_map.png) | [`.drawio`](docs/diagrams/F1_context_value_map.drawio) · [`.svg`](docs/diagrams/F1_context_value_map.svg) |
| Figure 5.2 | [Solution architecture (logical)](docs/diagrams/F2_solution_architecture.png) | [`.drawio`](docs/diagrams/F2_solution_architecture.drawio) · [`.svg`](docs/diagrams/F2_solution_architecture.svg) |
| Figure 5.3 | [End-to-end flow](docs/diagrams/F3_end_to_end_flow.png) | [`.drawio`](docs/diagrams/F3_end_to_end_flow.drawio) · [`.svg`](docs/diagrams/F3_end_to_end_flow.svg) |
| Figure 5.4 | [Sequence: foreign-language report to analyst case](docs/diagrams/F4_sequence.png) | [`.drawio`](docs/diagrams/F4_sequence.drawio) · [`.svg`](docs/diagrams/F4_sequence.svg) |
| Figure 5.5 | [Data model](docs/diagrams/F5_data_model.png) | [`.drawio`](docs/diagrams/F5_data_model.drawio) · [`.svg`](docs/diagrams/F5_data_model.svg) |
| Figure 5.6 | [Deployment, security & residency](docs/diagrams/F6_deployment_security.png) | [`.drawio`](docs/diagrams/F6_deployment_security.drawio) · [`.svg`](docs/diagrams/F6_deployment_security.svg) |
| Figure 5.7 | [Approach & delivery plan](docs/diagrams/F7_approach_delivery_plan.png) | [`.drawio`](docs/diagrams/F7_approach_delivery_plan.drawio) · [`.svg`](docs/diagrams/F7_approach_delivery_plan.svg) |
| Figure 5.8 | [Demo storyline](docs/diagrams/F8_demo_storyline.png) | [`.drawio`](docs/diagrams/F8_demo_storyline.drawio) · [`.svg`](docs/diagrams/F8_demo_storyline.svg) |

## Repository layout

```
polyglot-soc-multilingual-security-gcp/
├── README.md
├── docs/
│   ├── solution-design.md          # master design (Markdown)
│   ├── Polyglot_SOC_Solution_Design.docx
│   ├── Polyglot_SOC_Solution_Design.pdf
│   ├── verification-log.md
│   ├── code.md                     # code guide: modules ↔ design sections
│   └── diagrams/                   # F1–F8 + S1 as .drawio / .svg / .png
├── data/
├── glossary/
├── polyglot/
├── spanner/
├── tests/
├── Makefile  pyproject.toml  .env.example
├── CHANGELOG.md  CITATION.cff  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
└── LICENSE
```

## Status

**Design complete (v1.1), independently reviewed, plus an offline-tested reference implementation.** The code covers the deterministic core of the design: synthetic data generation, the scoring and gating logic, evaluation metrics, and the schema and query files for Google Cloud. Model calls sit behind interfaces with deterministic fakes, so the test suite runs without a Google Cloud project. The cloud adapters and deployment are **not yet exercised against a live project**; treat them as a starting point and validate them before relying on them.

## Sibling designs

- **[Waypoint](https://github.com/khanna-vijay/waypoint-siem-migration-copilot-gcp)**: proof-carrying SIEM migration copilot
- **[Constellation](https://github.com/khanna-vijay/constellation-ueba-behavior-graph-gcp)**: real-time behavior graph for UEBA
- **[Overwatch](https://github.com/khanna-vijay/overwatch-agent-behavior-analytics-gcp)**: behavior analytics and containment for AI agents
- **[Pulse](https://github.com/khanna-vijay/pulse-ingest-forecasting-cogs-gcp)**: forecast-driven ingest and COGS intelligence
- **[Foundry](https://github.com/khanna-vijay/foundry-agentic-detection-factory-gcp)**: agentic parser and detection factory with verifiable lineage
- **[Compass](https://github.com/khanna-vijay/compass-customer-success-intelligence-gcp)**: customer-success intelligence with explainable renewal risk

All seven designs share one platform (Figure S.1): Spanner Enterprise, Bigtable, BigQuery, Cloud Storage, Agent Runtime and Gemini Enterprise.

## Verify before you build

This is a **design**, written against Google Cloud documentation as of 2026-12-05. Several capabilities it relies on are new or in **Preview** (they are labelled in the design). Before implementing, re-check each item in the design's *verify before build* appendix and in [`docs/verification-log.md`](docs/verification-log.md), which records every API fact and syntax check with its official source.

## Editing the figures

Every figure is an **A4-portrait draw.io file** (`docs/diagrams/*.drawio`). Open it in [app.diagrams.net](https://app.diagrams.net) or draw.io Desktop, edit it, then re-export SVG and PNG:

```bash
drawio -x -f svg -o docs/diagrams/F2_solution_architecture.svg docs/diagrams/F2_solution_architecture.drawio
drawio -x -f png -s 2 -o docs/diagrams/F2_solution_architecture.png docs/diagrams/F2_solution_architecture.drawio
```

Colour encodes layer: blue = ingest, green = data, yellow = AI/ML, purple = agents, red = experience, grey = security.

## Disclaimer

- This is a personal reference architecture by a Google Cloud Customer Engineer. It is **not an official Google product**, and it is not supported by Google.
- It describes no specific customer and implies no endorsement by, or affiliation with, any third party. All organisations, people, logs and metrics are **synthetic**. KPIs are design targets until they are measured.
- Prices and quotas change; cost figures are planning estimates only.

## Author

**Vijay Khanna**, Customer Engineer & lead architect, Google Cloud.
Questions and corrections are welcome via [issues](../../issues).

## License

[Apache License 2.0](LICENSE). Diagrams and documents are under the same license.
