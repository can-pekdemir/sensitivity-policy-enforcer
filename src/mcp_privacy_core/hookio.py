# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Helpers for Claude Code command hooks (JSON on stdin, JSON on stdout)."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable


def read_input(stream=None) -> dict:
    stream = stream or sys.stdin
    raw = stream.read()
    if not raw.strip():
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("hook input is not a JSON object")
    return data


def write_output(obj: dict, stream=None) -> None:
    stream = stream or sys.stdout
    stream.write(json.dumps(obj, ensure_ascii=False))
    stream.write("\n")
    stream.flush()


def map_strings(obj: Any, fn: Callable[[str], str], _key: str | None = None) -> Any:
    """Return a copy of ``obj`` with ``fn`` applied to every string leaf.

    The shape (dicts, lists, non-string values, keys) is preserved, which
    is what Claude Code requires of a replacement tool output.
    """
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, dict):
        return {k: map_strings(v, fn, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [map_strings(v, fn, _key) for v in obj]
    return obj
