from __future__ import annotations

import random

import pytest

from polyglot.protect import MaskingError, check_integrity, mask, refang, restore, scan

SAMPLE = (
    "Actor used 198.51.100.23 and 203.0.113[.]45, hxxps://cdn.update-check.example/load.ps1, "
    "CVE-2099-10001, T1566.001 and TA0008 on WS-FIN-0042; mail ops@mail.example; "
    "C:\\Users\\Public\\run.dll; /tmp/stage/x.sh; `whoami /all`; 2001:db8::1; "
    "d41d8cd98f00b204e9800998ecf8427e da39a3ee5e6b4b0d3255bfef95601890afd80709 "
    + "ab" * 32
)


def kinds(text: str) -> dict[str, str]:
    return {t.value: t.kind for t in scan(text)}


def test_every_protected_class_is_detected():
    k = kinds(SAMPLE)
    assert k["198.51.100.23"] == "ipv4"
    assert k["203.0.113[.]45"] == "ipv4"
    assert k["hxxps://cdn.update-check.example/load.ps1"] == "url"
    assert k["CVE-2099-10001"] == "cve"
    assert k["T1566.001"] == "attack" and k["TA0008"] == "attack"
    assert k["WS-FIN-0042"] == "hostname"
    assert k["ops@mail.example"] == "email"
    assert k["C:\\Users\\Public\\run.dll"] == "path"
    assert k["/tmp/stage/x.sh"] == "path"
    assert k["`whoami /all`"] == "code"
    assert k["2001:db8::1"] == "ipv6"
    assert k["d41d8cd98f00b204e9800998ecf8427e"] == "md5"
    assert k["da39a3ee5e6b4b0d3255bfef95601890afd80709"] == "sha1"
    assert k["ab" * 32] == "sha256"


def test_url_wins_over_inner_domain_and_trailing_punctuation_is_excluded():
    toks = scan("Payload at hxxp://a.bad.example/x.bin. Also bad.example, done.")
    assert [t.value for t in toks] == ["hxxp://a.bad.example/x.bin", "bad.example"]


@pytest.mark.parametrize("text", [
    "Version 1.2.3 released", "Meeting at 12:30:45", "SHA-256 and MD5 are hashes", "999.1.1.1 is not an IP",
    "Order 12345678901234567890123456789012 shipped", "use std::vector here",
])
def test_no_false_positives_on_ordinary_text(text):
    assert scan(text) == []


def test_tokens_adjacent_to_non_latin_scripts():
    text = "接続先は198.51.100.23から evil.example로 и WS-HR-0107узел"
    assert [t.value for t in scan(text)] == ["198.51.100.23", "evil.example", "WS-HR-0107"]


def test_mask_numbers_placeholders_in_document_order():
    m = mask("A 192.0.2.1 B T1059 C 192.0.2.1")
    assert m.text == "A ⟦P1⟧ B ⟦P2⟧ C ⟦P3⟧"
    assert m.values == ["192.0.2.1", "T1059", "192.0.2.1"]


def test_mask_refuses_text_with_placeholder_brackets():
    with pytest.raises(MaskingError):
        mask("look ⟦P1⟧ here")


def test_restore_tolerates_spacing_inside_placeholders():
    m = mask("Block 192.0.2.10 now")
    assert restore("Bloquear ⟦ P1 ⟧ ahora", m.tokens) == "Bloquear 192.0.2.10 ahora"


def test_integrity_fails_closed_on_dropped_duplicated_or_injected_tokens():
    m = mask("Hosts 192.0.2.10 and 192.0.2.11 talk to T1071")
    good = "Hôtes ⟦P1⟧ et ⟦P2⟧ parlent à ⟦P3⟧"
    assert check_integrity(m.tokens, restore(good, m.tokens), good).ok
    dropped = "Hôtes ⟦P1⟧ parlent à ⟦P3⟧"
    assert not check_integrity(m.tokens, restore(dropped, m.tokens), dropped).ok
    dup = "⟦P1⟧ ⟦P1⟧ ⟦P2⟧ ⟦P3⟧"
    assert not check_integrity(m.tokens, restore(dup, m.tokens), dup).ok
    injected = good + " 198.51.100.99"
    report = check_integrity(m.tokens, restore(injected, m.tokens))
    assert not report.ok and report.extra == ["198.51.100.99"]


def test_integrity_detects_engine_rewriting_a_token():
    m = mask("Technique T1059.001 observed")
    report = check_integrity(m.tokens, "Technik T1059,001 beobachtet")
    assert not report.ok and report.missing == ["T1059.001"]


def test_integrity_flags_unrestored_placeholder():
    m = mask("IP 192.0.2.5")
    report = check_integrity(m.tokens, restore("IP ⟦P1⟧ ⟦P7⟧", m.tokens))
    assert not report.ok and report.leftover_placeholders == 1


def test_refang():
    assert refang("hxxps://a[.]example/x") == "https://a.example/x"
    assert refang("ops[@]mail[.]example") == "ops@mail.example"


# Property-style: random documents built from token and filler pools must round-trip.
TOKENS = ["198.51.100.7", "203.0.113[.]9", "2001:db8::42", "CVE-2099-0042", "T1003.001", "TA0011",
          "hxxp://drop.bad-site.example/a?b=1", "c2.relay.example", "ops@mail.example", "WS-OPS-0099",
          "`net user /domain`", "C:\\Windows\\Temp\\a.exe", "/var/tmp/.x/run", "0" * 31 + "a", "f" * 40, "e" * 64]
FILLER = ["the", "actor", "использует", "مؤشر", "攻撃者は", "und", "ataque", "—", "(", ")", ",", ";", "\n", "がった"]


@pytest.mark.parametrize("seed", range(40))
def test_mask_restore_round_trip_property(seed):
    rng = random.Random(seed)
    words = [rng.choice(TOKENS) if rng.random() < 0.35 else rng.choice(FILLER) for _ in range(rng.randint(1, 40))]
    text = " ".join(words)
    m = mask(text)
    assert "⟦" not in "".join(m.values)
    assert restore(m.text, m.tokens) == text
    assert check_integrity(m.tokens, restore(m.text, m.tokens), m.text).ok
    expected = [w for w in words if w in TOKENS]
    assert m.values == expected


@pytest.mark.parametrize("seed", range(20))
def test_any_placeholder_loss_is_detected_property(seed):
    rng = random.Random(1000 + seed)
    text = " and ".join(rng.sample(TOKENS, rng.randint(2, 6)))
    m = mask(text)
    victim = rng.randint(1, len(m.tokens))
    damaged = m.text.replace(f"⟦P{victim}⟧", "", 1)
    assert not check_integrity(m.tokens, restore(damaged, m.tokens), damaged).ok
