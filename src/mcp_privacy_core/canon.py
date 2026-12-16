# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Canonical JSON for hashing.

For the records written by these tools (objects with ASCII keys whose
values are strings, integers, booleans, null, lists and objects; no
floating-point numbers), this produces the same bytes as the JSON
Canonicalization Scheme (RFC 8785). It is NOT a general RFC 8785
implementation: floats and non-ASCII keys are rejected rather than
serialised differently.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _check(obj: Any) -> None:
    if isinstance(obj, float):
        raise TypeError("floats are not allowed in canonical records")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not k.isascii():
                raise TypeError(f"non-ASCII or non-string key: {k!r}")
            _check(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check(v)


def canonical_json(obj: Any) -> bytes:
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
