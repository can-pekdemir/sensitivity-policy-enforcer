# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Personal-data detection.

Stage 1 is a set of pattern detectors. Where a format has a checksum
(IBAN mod-97, Luhn, the Dutch BSN eleven-test, the Turkish T.C. identity
number), a match counts only if the checksum passes. National identity
numbers additionally require a context keyword nearby by default,
because many random digit strings pass these checksums.

Stage 2, named-entity recognition for person names and places, is
optional and uses Microsoft Presidio if it is installed and enabled.

Detection is best effort. It misses things and it produces false
positives. Callers must treat its output as an estimate.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Mapping, Sequence

from .labels import BOTTOM, Label

CATEGORIES = (
    "identity",
    "contact",
    "financial",
    "location",
    "online_identifier",
)
SPECIAL_CATEGORIES = (
    "racial_or_ethnic_origin",
    "political_opinions",
    "religious_or_philosophical_beliefs",
    "trade_union_membership",
    "genetic",
    "biometric",
    "health",
    "sex_life_or_sexual_orientation",
    "criminal_offences",  # GDPR Article 10, kept alongside for convenience
)


@dataclass(frozen=True)
class Finding:
    kind: str          # e.g. "email", "iban"
    category: str      # one of CATEGORIES, or "special:<name>"
    value: str         # the matched text; NEVER persist this
    start: int
    end: int


@dataclass
class Classification:
    findings: list[Finding] = field(default_factory=list)
    special_categories: list[str] = field(default_factory=list)
    text_chars: int = 0
    unclassified_bytes: int = 0
    detectors: tuple[str, ...] = ()
    ner: bool = False

    @property
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            if f.category in CATEGORIES:
                out[f.category] = out.get(f.category, 0) + 1
        return dict(sorted(out.items()))

    @property
    def kinds(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.kind] = out.get(f.kind, 0) + 1
        return dict(sorted(out.items()))

    def distinct_values(self) -> int:
        """Number of distinct normalised identifiers in this payload.

        Used as a per-payload estimate of the number of data subjects.
        It counts identifiers, not people: one person with an e-mail
        address and a phone number counts twice.
        """
        return len({(f.kind, _normalise(f.kind, f.value)) for f in self.findings})

    def label(self, mapping: Mapping[str, Mapping[str, Any]] | None = None) -> Label:
        """Label implied by what was found (see DEFAULT_CATEGORY_LABELS)."""
        mapping = mapping or DEFAULT_CATEGORY_LABELS
        out = BOTTOM
        for f in self.findings:
            key = f.kind if f.kind in mapping else f.category
            if key in mapping:
                out = out.join(Label.from_dict(mapping[key]))
        if self.special_categories and "special" in mapping:
            out = out.join(Label.from_dict(mapping["special"]))
        return out


# Default mapping from findings to labels. Deployers can override it.
DEFAULT_CATEGORY_LABELS: dict[str, dict[str, Any]] = {
    "contact": {"level": "low", "private": True},
    "location": {"level": "low", "private": True},
    "online_identifier": {"level": "low", "private": True},
    "identity": {"level": "low", "private": True},
    "financial": {"level": "medium", "private": True},
    "bsn": {"level": "medium", "private": True},
    "tckn": {"level": "medium", "private": True},
    "special": {"level": "high", "private": True},
}


# ---------------------------------------------------------------------------
# Checksums
# ---------------------------------------------------------------------------

def iban_valid(s: str) -> bool:
    s = re.sub(r"\s", "", s).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    expected = _IBAN_LENGTHS.get(s[:2])
    if expected is not None and len(s) != expected:
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


# Lengths for common countries; others are accepted between 15 and 34.
_IBAN_LENGTHS = {
    "NL": 18, "BE": 16, "DE": 22, "FR": 27, "GB": 22, "TR": 26, "ES": 24,
    "IT": 27, "AT": 20, "CH": 21, "LU": 20, "IE": 22, "PT": 25, "PL": 28,
    "DK": 18, "SE": 24, "NO": 15, "FI": 18,
}


def luhn_valid(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) < 13 or len(d) > 19:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def bsn_valid(digits: str) -> bool:
    """Dutch citizen service number eleven-test."""
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) == 8:
        d = [0] + d
    if len(d) != 9 or all(x == 0 for x in d):
        return False
    s = sum(w * x for w, x in zip(range(9, 1, -1), d[:8])) - d[8]
    return s % 11 == 0


def tckn_valid(digits: str) -> bool:
    """Turkish T.C. identity number (11 digits) checksum."""
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) != 11 or d[0] == 0:
        return False
    d10 = ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10
    d11 = sum(d[:10]) % 10
    return d[9] == d10 and d[10] == d11


def _normalise(kind: str, value: str) -> str:
    if kind == "email":
        return value.strip().lower()
    return re.sub(r"[^0-9A-Za-z]", "", value).upper()


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------

_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_BSN = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{9}|\d{4}\.\d{2}\.\d{3})(?!\d)(?!\.\d)")
_TCKN = re.compile(r"(?<!\d)[1-9]\d{10}(?!\d)")
_PHONE = re.compile(
    r"(?<![\w+])(?:\+|00)\d{1,3}[ .-]?(?:\(0\)[ .-]?)?\d{1,4}(?:[ .-]?\d{2,4}){2,4}(?!\d)"
    r"|(?<![\w+])0[1-9]\d{0,2}[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?!\d)"
    r"|(?<![\w+])06[ -]?\d{8}(?!\d)"
)
_IPV4 = re.compile(r"(?<!\d)(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)(?!\.\d)")
_NL_POSTCODE = re.compile(r"\b[1-9]\d{3} ?(?!SA|SD|SS)[A-Z]{2}\b")

_CONTEXT_BSN = re.compile(r"\b(?:bsn|burgerservicenummer|sofinummer|citizen service number)\b", re.I)
_CONTEXT_TCKN = re.compile(r"\b(?:tckn|t\.?c\.? kimlik|kimlik no|kimlik numaras[ıi])", re.I)

ALL_DETECTORS = ("email", "iban", "card", "bsn", "tckn", "phone", "ipv4", "nl_postcode")


def _context_near(text: str, start: int, end: int, pattern: re.Pattern, window: int = 40) -> bool:
    lo = max(0, start - window)
    hi = min(len(text), end + window)
    return bool(pattern.search(text, lo, hi))


def _candidates(text: str, options: Mapping[str, Any]) -> Iterator[Finding]:
    enabled = set(options.get("detectors", ALL_DETECTORS))
    require_ctx = options.get("national_id_requires_context", True)

    if "iban" in enabled:
        for m in _IBAN.finditer(text):
            if iban_valid(m.group()):
                yield Finding("iban", "financial", m.group(), m.start(), m.end())
    if "card" in enabled:
        for m in _CARD.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if digits[0] in "3456" and luhn_valid(digits):
                yield Finding("card", "financial", m.group(), m.start(), m.end())
    if "email" in enabled:
        for m in _EMAIL.finditer(text):
            yield Finding("email", "contact", m.group(), m.start(), m.end())
    if "bsn" in enabled:
        for m in _BSN.finditer(text):
            if bsn_valid(m.group()) and (
                not require_ctx or "." in m.group() or _context_near(text, m.start(), m.end(), _CONTEXT_BSN)
            ):
                yield Finding("bsn", "identity", m.group(), m.start(), m.end())
    if "tckn" in enabled:
        for m in _TCKN.finditer(text):
            if tckn_valid(m.group()) and (
                not require_ctx or _context_near(text, m.start(), m.end(), _CONTEXT_TCKN)
            ):
                yield Finding("tckn", "identity", m.group(), m.start(), m.end())
    if "phone" in enabled:
        for m in _PHONE.finditer(text):
            n = len(re.sub(r"\D", "", m.group()))
            if 9 <= n <= 15:
                yield Finding("phone", "contact", m.group(), m.start(), m.end())
    if "ipv4" in enabled:
        for m in _IPV4.finditer(text):
            if not m.group().startswith(("127.", "0.")):
                yield Finding("ipv4", "online_identifier", m.group(), m.start(), m.end())
    if "nl_postcode" in enabled:
        for m in _NL_POSTCODE.finditer(text):
            yield Finding("nl_postcode", "location", m.group(), m.start(), m.end())


def _drop_overlaps(findings: Iterable[Finding]) -> list[Finding]:
    """Keep the first finding for any overlapping span (detector order = priority)."""
    taken: list[tuple[int, int]] = []
    out: list[Finding] = []
    for f in findings:
        if any(f.start < e and s < f.end for s, e in taken):
            continue
        taken.append((f.start, f.end))
        out.append(f)
    return sorted(out, key=lambda f: f.start)


def _special_keywords(text: str, keywords: Mapping[str, Sequence[str]]) -> list[str]:
    found = []
    low = text.lower()
    for cat, words in keywords.items():
        for w in words:
            if re.search(r"(?<!\w)" + re.escape(w.lower()) + r"(?!\w)", low):
                found.append(cat)
                break
    return sorted(set(found))


def _presidio_findings(text: str) -> list[Finding]:  # pragma: no cover - optional
    try:
        from presidio_analyzer import AnalyzerEngine  # type: ignore
    except ImportError:
        return []
    global _ANALYZER
    try:
        _ANALYZER
    except NameError:
        _ANALYZER = AnalyzerEngine()
    out = []
    for r in _ANALYZER.analyze(text=text, language="en", entities=["PERSON", "LOCATION"]):
        cat = "identity" if r.entity_type == "PERSON" else "location"
        kind = "person" if r.entity_type == "PERSON" else "place"
        out.append(Finding(kind, cat, text[r.start:r.end], r.start, r.end))
    return out


def classify_text(text: str, options: Mapping[str, Any] | None = None) -> Classification:
    options = options or {}
    found = list(_candidates(text, options))
    ner = False
    if options.get("ner") == "presidio":
        found.extend(_presidio_findings(text))
        ner = True
    findings = _drop_overlaps(found)
    special = _special_keywords(text, options.get("special_category_keywords") or {})
    return Classification(
        findings=findings,
        special_categories=special,
        text_chars=len(text),
        detectors=tuple(d for d in ALL_DETECTORS if d in set(options.get("detectors", ALL_DETECTORS))),
        ner=ner,
    )


# ---------------------------------------------------------------------------
# Structured payloads (tool inputs and responses)
# ---------------------------------------------------------------------------

_BINARY_KEYS = {"data", "blob", "image", "base64"}


def iter_text(obj: Any, _key: str | None = None) -> Iterator[tuple[str, bool]]:
    """Yield (string, is_binary) for every string leaf in a JSON-like value.

    Strings under keys that usually carry base64 content (``data``, ``blob``)
    are reported as binary so that callers can count them as unclassified.
    """
    if isinstance(obj, str):
        yield obj, (_key in _BINARY_KEYS and len(obj) > 256)
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            yield from iter_text(v, str(k))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from iter_text(v, _key)


def classify(payload: Any, options: Mapping[str, Any] | None = None) -> Classification:
    """Classify a tool input or response (string or JSON-like structure)."""
    texts: list[str] = []
    unclassified = 0
    for s, binary in iter_text(payload):
        if binary:
            unclassified += len(s.encode("utf-8"))
        else:
            texts.append(s)
    # Classify each leaf separately so spans never cross field boundaries.
    total = Classification(detectors=(), ner=False)
    for t in texts:
        c = classify_text(t, options)
        total.findings.extend(c.findings)
        total.special_categories = sorted(set(total.special_categories) | set(c.special_categories))
        total.text_chars += c.text_chars
        total.detectors = c.detectors
        total.ner = total.ner or c.ner
    if not texts:
        total.detectors = classify_text("", options).detectors
    total.unclassified_bytes = unclassified
    return total
