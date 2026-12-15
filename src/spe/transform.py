# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Redaction, pseudonymisation and restoration of tool payloads.

All functions preserve the shape of the payload (only string leaves change),
because Claude Code requires a replacement tool output to have the same
shape as the original.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from mcp_privacy_core.detect import classify_text
from mcp_privacy_core.hookio import map_strings
from mcp_privacy_core.labels import Label

from .state import SessionState

TOKEN_RE = re.compile(r"\[\[([A-Z_]+_\d+)\]\]")
_KIND_PREFIX = {
    "email": "EMAIL", "phone": "PHONE", "iban": "IBAN", "card": "CARD", "bsn": "BSN",
    "tckn": "TCKN", "ipv4": "IP", "nl_postcode": "POSTCODE", "person": "PERSON", "place": "PLACE",
}


def _norm(kind: str, value: str) -> str:
    return value.strip().lower() if kind == "email" else re.sub(r"[^0-9A-Za-z]", "", value).upper()


def _replace(text: str, findings, sub) -> str:
    out, pos = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        out.append(text[pos:f.start])
        out.append(sub(f))
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


def redact(payload: Any, options: Mapping | None = None) -> Any:
    def fn(s: str) -> str:
        c = classify_text(s, options)
        if c.special_categories:
            return f"[SPE: text withheld, special-category data detected ({', '.join(c.special_categories)})]"
        return _replace(s, c.findings, lambda f: f"[REDACTED:{_KIND_PREFIX.get(f.kind, f.kind.upper())}]")
    return map_strings(payload, fn)


def pseudonymise(payload: Any, state: SessionState, label: Label, options: Mapping | None = None) -> Any:
    def token_for(kind: str, value: str) -> str:
        key = f"{kind}\x00{_norm(kind, value)}"
        tok = state.tokens.get(key)
        if tok is None:
            prefix = _KIND_PREFIX.get(kind, kind.upper())
            n = int(state.counters.get(prefix, 0)) + 1
            state.counters[prefix] = n
            tok = f"{prefix}_{n}"
            state.tokens[key] = tok
            state.values[tok] = value
            state.token_labels[tok] = label.to_dict()
        return f"[[{tok}]]"

    def fn(s: str) -> str:
        c = classify_text(s, options)
        return _replace(s, c.findings, lambda f: token_for(f.kind, f.value))
    return map_strings(payload, fn)


def find_tokens(payload: Any) -> set[str]:
    found: set[str] = set()

    def fn(s: str) -> str:
        found.update(m.group(1) for m in TOKEN_RE.finditer(s))
        return s
    map_strings(payload, fn)
    return found


def restore(payload: Any, state: SessionState) -> Any:
    def fn(s: str) -> str:
        return TOKEN_RE.sub(lambda m: state.values.get(m.group(1), m.group(0)), s)
    return map_strings(payload, fn)
