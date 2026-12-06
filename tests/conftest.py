from __future__ import annotations

import socket
from pathlib import Path

import pytest

from polyglot.evaluation.corpus import load_corpus
from polyglot.glossary import load_glossary

KIT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Tests never reach Google Cloud: live mode off, outbound sockets refused."""
    monkeypatch.delenv("POLYGLOT_LIVE", raising=False)
    monkeypatch.delenv("PROJECT_ID", raising=False)

    def refuse(*_a, **_k):
        raise OSError("network disabled in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture(scope="session")
def glossary():
    return load_glossary(KIT / "glossary" / "security_terms_v1.csv")


@pytest.fixture(scope="session")
def corpus():
    return load_corpus(KIT / "data" / "eval" / "sample_corpus.jsonl")


@pytest.fixture(scope="session")
def advisory() -> str:
    return (KIT / "data" / "samples" / "advisory_ru.txt").read_text(encoding="utf-8")
