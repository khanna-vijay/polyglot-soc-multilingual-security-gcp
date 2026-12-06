from __future__ import annotations

from types import SimpleNamespace

import pytest

from polyglot import cli
from polyglot.cloud import CloudAdaptiveBackend, CloudTranslationEngine, GeminiEngine, live_engines
from polyglot.engines import CUSTOM_TLLM, NMT, TLLM, EngineRequest

PID = "pg-demo-project"


def test_cli_translate_sample_report(capsys):
    cli.main(["translate", str(cli.SAMPLE_REPORT), "--src", "ru", "--tgt", "en"])
    out = capsys.readouterr().out
    assert "tokens_ok=True" in out and "hxxps://cdn.update-check.example/load.ps1" in out


def test_cli_mask_and_eval(capsys):
    cli.main(["mask", str(cli.SAMPLE_REPORT)])
    assert "⟦P11⟧" in capsys.readouterr().out
    cli.main(["eval", "--n-boot", "200"])
    out = capsys.readouterr().out
    assert "title:en-*" in out and '"directions"' in out


def test_cli_live_requires_env(capsys):
    with pytest.raises(SystemExit):
        cli.main(["translate", str(cli.SAMPLE_REPORT), "--src", "ru", "--tgt", "en", "--live"])


def test_live_engines_are_off_without_env(monkeypatch):
    assert live_engines() == {}
    monkeypatch.setenv("PROJECT_ID", "${PROJECT_ID}")
    monkeypatch.setenv("POLYGLOT_LIVE", "1")
    assert live_engines() == {}


def test_translation_llm_request_uses_contextual_glossary_in_us_central1():
    req = EngineRequest("⟦P1⟧ beacon", "en", "ja", "security_terms_v1")
    body = CloudTranslationEngine(PID, TLLM).build_request(req)
    parent = f"projects/{PID}/locations/us-central1"
    assert body["model"] == f"{parent}/models/general/translation-llm"
    assert body["glossary_config"] == {"glossary": f"{parent}/glossaries/security_terms_v1",
                                       "contextual_translation_enabled": True}
    assert body["mime_type"] == "text/plain"
    nmt = CloudTranslationEngine(PID, NMT).build_request(EngineRequest("x", "en", "de", "security_terms_v1"))
    assert "contextual_translation_enabled" not in nmt["glossary_config"]
    with pytest.raises(ValueError):
        CloudTranslationEngine(PID, CUSTOM_TLLM).model_path()


def test_cloud_engine_reads_glossary_translations_with_fake_client():
    class Client:
        def translate_text(self, request):
            return SimpleNamespace(translations=[SimpleNamespace(translated_text="plain")],
                                   glossary_translations=[SimpleNamespace(translated_text="glossary")])

    eng = CloudTranslationEngine(PID, TLLM, client=Client())
    assert eng.translate(EngineRequest("x", "en", "de", "security_terms_v1")) == "glossary"
    assert eng.translate(EngineRequest("x", "ru", "en", None)) == "plain"


def test_adaptive_and_gemini_request_shapes(glossary):
    body = CloudAdaptiveBackend(PID).build_request(EngineRequest("Alert", "en", "ar", "security_terms_v1"))
    assert body["dataset"].endswith("/adaptiveMtDatasets/soc-en-ar") and "glossary_config" not in body
    system, contents = GeminiEngine(PID, glossary).prompt(EngineRequest("⟦P1⟧ containment", "en", "de", "g"))
    assert "containment => Eindämmung" in system and "⟦Pn⟧" in system and "<src>" in contents
