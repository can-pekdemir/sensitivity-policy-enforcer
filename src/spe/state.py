# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Per-session state: the taint and the pseudonym table.

Claude Code starts a new process for every hook event, so state that must
survive between events is kept in a file. The pseudonym table contains the
original values, so the file is created with owner-only permissions, lives
under the plugin's data directory, and is deleted when the session ends
(SessionEnd hook) or with ``python -m spe purge``.
"""

from __future__ import annotations

import hashlib
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from mcp_privacy_core.labels import BOTTOM, Label

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore


def state_root() -> Path:
    base = os.environ.get("SPE_STATE_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
    root = Path(base) / "sessions" if base else Path.home() / ".spe" / "sessions"
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def session_path(session_id: str) -> Path:
    key = hashlib.sha256((session_id or "no-session").encode("utf-8")).hexdigest()[:32]
    return state_root() / f"{key}.json"


@dataclass
class SessionState:
    taint: Label = BOTTOM
    tokens: dict = field(default_factory=dict)    # "kind\x00normalised value" -> token
    values: dict = field(default_factory=dict)    # token -> original value
    token_labels: dict = field(default_factory=dict)  # token -> label dict
    counters: dict = field(default_factory=dict)  # kind -> last number used

    def to_dict(self) -> dict:
        return {"taint": self.taint.to_dict(), "tokens": self.tokens, "values": self.values,
                "token_labels": self.token_labels, "counters": self.counters}

    @classmethod
    def from_dict(cls, d: dict) -> "SessionState":
        return cls(Label.from_dict(d.get("taint")), dict(d.get("tokens", {})), dict(d.get("values", {})),
                   dict(d.get("token_labels", {})), dict(d.get("counters", {})))


@contextmanager
def open_state(session_id: str) -> Iterator[SessionState]:
    """Load, lock, yield and save the session state."""
    path = session_path(session_id)
    lock_fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        st = SessionState.from_dict(json.loads(path.read_text())) if path.exists() else SessionState()
        yield st
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(st.to_dict(), f, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        if fcntl is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def delete_state(session_id: str) -> None:
    path = session_path(session_id)
    for p in (path, Path(str(path) + ".lock"), path.with_suffix(".tmp")):
        try:
            p.unlink()
        except FileNotFoundError:
            pass


def purge_all() -> int:
    n = 0
    for p in state_root().glob("*"):
        p.unlink()
        n += 1
    return n
