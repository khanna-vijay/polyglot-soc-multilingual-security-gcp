"""Deterministic masking of protected tokens (design §8.1, ADR PG-01).

Protected tokens (IOCs, hashes, CVE and ATT&CK IDs, code spans, paths, hostnames,
e-mail addresses) are replaced with opaque ``⟦Pn⟧`` placeholders before any engine
sees the text and restored afterwards. ``check_integrity`` re-scans the restored
output and compares token multisets; any difference fails closed.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field

OPEN, CLOSE = "⟦", "⟧"
PLACEHOLDER_RX = re.compile(r"⟦\s*P\s*(\d+)\s*⟧")  # tolerant of spacing engines sometimes insert
_STRAY_RX = re.compile(r"[⟦⟧]")
_TRAILING = ".,;:!?)]}>'\"»”"

_TLDS = (
    "example|test|invalid|local|localhost|internal|corp|lan|onion|"
    "com|net|org|io|info|biz|xyz|top|ru|cn|ir|su|br|de|jp|sa|in|uk|co"
)
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
_DOT = r"(?:\.|\[\.\]|\(\.\))"  # defanged dots stay defanged
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

# ASCII-only word boundaries: in CJK, Arabic or Cyrillic text a token is often directly
# followed by a letter (``198.51.100.23から``), where ``\b`` would not match.
_B = r"(?<![A-Za-z0-9_])"
_E = r"(?![A-Za-z0-9_])"
_NOT_HOSTS = "(?:SHA|MD|AES|RSA|TLS|UTF)"  # algorithm names look like hostnames (SHA-256)

# (kind, pattern, priority). On overlapping candidates the earliest start wins, then the
# longest span, then the lowest priority number.
PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("code", re.compile(r"`[^`\n]+`"), 0),
    ("url", re.compile(rf"{_B}(?:h(?:xx|tt)ps?|fxp|ftp)(?::|\[:\])//[^\s<>\"'`⟦⟧]+", re.I), 1),
    ("email", re.compile(rf"{_B}[A-Za-z0-9._+-]+(?:@|\[@\]){_LABEL}(?:{_DOT}{_LABEL})*{_DOT}[a-zA-Z]{{2,}}{_E}"), 2),
    ("cve", re.compile(rf"{_B}CVE-\d{{4}}-\d{{4,7}}{_E}", re.I), 3),
    ("attack", re.compile(rf"{_B}T(?:A\d{{4}}|\d{{4}}(?:\.\d{{3}})?){_E}"), 3),
    ("sha256", re.compile(rf"{_B}[a-fA-F0-9]{{64}}{_E}"), 4),
    ("sha1", re.compile(rf"{_B}[a-fA-F0-9]{{40}}{_E}"), 4),
    ("md5", re.compile(rf"{_B}[a-fA-F0-9]{{32}}{_E}"), 4),
    ("ipv4", re.compile(rf"(?<![\d.])(?:{_OCTET}{_DOT}){{3}}{_OCTET}(?:/\d{{1,2}})?(?![\d.]*\d)"), 5),
    ("ipv6", re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?(?![0-9a-fA-F:])"), 5),
    ("path", re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:\\|\\\\|HK(?:LM|CU|CR|U|EY_[A-Z_]+)\\)[^\s\"'<>|`⟦⟧]+"), 6),
    ("path", re.compile(r"(?<![\w/:.])/(?:[\w.-]+/)+[\w.-]+"), 6),
    ("domain", re.compile(rf"{_B}(?:{_LABEL}{_DOT})+(?:{_TLDS}){_E}(?![-.][A-Za-z0-9])", re.I), 7),
    ("hostname", re.compile(rf"{_B}(?!{_NOT_HOSTS}-)[A-Z]{{2,}}(?:-[A-Z0-9]+)*-[A-Z]*\d+[A-Z0-9]*{_E}"), 8),
]


class MaskingError(ValueError):
    """Input cannot be masked safely (e.g. it already contains placeholder brackets)."""


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    start: int
    end: int


@dataclass(frozen=True)
class Masked:
    text: str
    tokens: tuple[Token, ...]

    @property
    def values(self) -> list[str]:
        return [t.value for t in self.tokens]


@dataclass
class IntegrityReport:
    ok: bool
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    leftover_placeholders: int = 0
    reason: str = ""


def _valid(kind: str, value: str) -> bool:
    if kind == "ipv6":
        try:
            ipaddress.ip_network(value, strict=False) if "/" in value else ipaddress.IPv6Address(value)
        except ValueError:
            return False
        return value.count(":") >= 2
    if kind == "md5" or kind == "sha1" or kind == "sha256":
        return not value.isdigit()  # long decimal numbers are not hashes
    return True


def scan(text: str) -> list[Token]:
    """Return non-overlapping protected tokens in document order."""
    cands: list[tuple[int, int, int, str]] = []
    for kind, rx, prio in PATTERNS:
        for m in rx.finditer(text):
            start, end = m.span()
            if kind in ("url", "path", "domain", "email"):
                while end > start and text[end - 1] in _TRAILING:
                    end -= 1
            value = text[start:end]
            if value and _valid(kind, value):
                cands.append((start, -(end - start), prio, kind))
    cands.sort()
    out: list[Token] = []
    cursor = 0
    for start, neg_len, _prio, kind in cands:
        if start < cursor:
            continue
        end = start - neg_len
        out.append(Token(kind, text[start:end], start, end))
        cursor = end
    return out


def mask(text: str) -> Masked:
    """Replace each protected token occurrence with ``⟦Pn⟧`` (1-based, document order)."""
    if _STRAY_RX.search(text):
        raise MaskingError("input already contains placeholder brackets")
    tokens = scan(text)
    parts, cursor = [], 0
    for i, tok in enumerate(tokens, 1):
        parts.append(text[cursor:tok.start])
        parts.append(f"{OPEN}P{i}{CLOSE}")
        cursor = tok.end
    parts.append(text[cursor:])
    return Masked("".join(parts), tuple(tokens))


def restore(text: str, tokens: tuple[Token, ...] | list[Token]) -> str:
    """Replace placeholders with their originals. Unknown indices are left in place."""
    def _sub(m: re.Match[str]) -> str:
        i = int(m.group(1))
        return tokens[i - 1].value if 1 <= i <= len(tokens) else m.group(0)

    return PLACEHOLDER_RX.sub(_sub, text)


def placeholder_counts(text: str) -> Counter[int]:
    return Counter(int(m.group(1)) for m in PLACEHOLDER_RX.finditer(text))


def check_integrity(tokens: tuple[Token, ...] | list[Token], restored: str,
                    translated_masked: str | None = None) -> IntegrityReport:
    """Fail closed unless the restored text carries exactly the source token multiset.

    When ``translated_masked`` is given, each placeholder must also appear exactly once in
    the engine output (catches duplicated or swapped placeholders before restore hides them).
    """
    if translated_masked is not None:
        counts = placeholder_counts(translated_masked)
        expected = Counter(range(1, len(tokens) + 1))
        if counts != expected:
            return IntegrityReport(False, reason=f"placeholder set changed: {dict(counts)} != {dict(expected)}")
    leftover = len(PLACEHOLDER_RX.findall(restored)) + len(_STRAY_RX.findall(PLACEHOLDER_RX.sub("", restored)))
    want = Counter(t.value for t in tokens)
    got = Counter(t.value for t in scan(PLACEHOLDER_RX.sub(" ", restored)))
    missing = sorted((want - got).elements())
    extra = sorted((got - want).elements())
    ok = not missing and not extra and leftover == 0
    reason = "" if ok else "token multiset changed" if (missing or extra) else "leftover placeholders"
    return IntegrityReport(ok, missing, extra, leftover, reason)


def refang(value: str) -> str:
    """Canonical form for matching: ``hxxp`` → ``http``, ``[.]`` → ``.``, ``[@]`` → ``@``."""
    v = re.sub(r"^h[x]{2}p", "http", value, flags=re.I)
    v = re.sub(r"^fxp", "ftp", v, flags=re.I)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")
