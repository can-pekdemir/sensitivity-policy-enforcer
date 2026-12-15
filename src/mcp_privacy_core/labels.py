# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""The label lattice: sensitivity level x private x untrusted.

A label is a triple (level, private, untrusted). Labels are ordered
componentwise and combined with ``join`` (least upper bound). Joining is
the only way labels are combined anywhere in these projects, which is
what makes the rule "a server hint can raise a label but never lower it"
hold by construction.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

LEVELS = ("none", "low", "medium", "high")
_LEVEL_INDEX = {name: i for i, name in enumerate(LEVELS)}


def level_index(value: Any) -> int:
    """Accept a level name or an integer 0..3 and return the integer."""
    if isinstance(value, bool):
        raise ValueError("level must be a name or an integer, not a boolean")
    if isinstance(value, int):
        if 0 <= value < len(LEVELS):
            return value
        raise ValueError(f"level out of range: {value}")
    if isinstance(value, str) and value.lower() in _LEVEL_INDEX:
        return _LEVEL_INDEX[value.lower()]
    raise ValueError(f"unknown level: {value!r}; expected one of {LEVELS}")


@dataclass(frozen=True)
class Label:
    level: int = 0
    private: bool = False
    untrusted: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "level", level_index(self.level))
        object.__setattr__(self, "private", bool(self.private))
        object.__setattr__(self, "untrusted", bool(self.untrusted))

    # Lattice operations -------------------------------------------------
    def join(self, other: "Label") -> "Label":
        return Label(
            max(self.level, other.level),
            self.private or other.private,
            self.untrusted or other.untrusted,
        )

    __or__ = join

    def leq(self, other: "Label") -> bool:
        return (
            self.level <= other.level
            and (not self.private or other.private)
            and (not self.untrusted or other.untrusted)
        )

    # Conversion ---------------------------------------------------------
    @property
    def level_name(self) -> str:
        return LEVELS[self.level]

    def to_dict(self) -> dict:
        return {"level": self.level_name, "private": self.private, "untrusted": self.untrusted}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "Label":
        if not data:
            return BOTTOM
        unknown = set(data) - {"level", "private", "untrusted"}
        if unknown:
            raise ValueError(f"unknown label keys: {sorted(unknown)}")
        return cls(
            level_index(data.get("level", 0)),
            bool(data.get("private", False)),
            bool(data.get("untrusted", False)),
        )

    @classmethod
    def from_hints(cls, hints: Mapping[str, Any] | None) -> "Label":
        """Map server-supplied annotations to a label.

        Accepts the field names of the original SEP-1913 draft
        (``sensitiveHint``, ``privateHint``) and of its later narrowed form
        (``sensitive``, ``untrusted``). Unrecognised or malformed values are
        ignored, which can only lead to a lower hint label; because hints are
        always joined with the registry and classifier labels, ignoring a
        hint never weakens protection below the deployer's floor.
        """
        if not isinstance(hints, Mapping):
            return BOTTOM
        level = 0
        private = False
        untrusted = False
        s = hints.get("sensitiveHint")
        if isinstance(s, str) and s.lower() in _LEVEL_INDEX:
            level = max(level, _LEVEL_INDEX[s.lower()])
        if hints.get("privateHint") is True:
            private = True
        if hints.get("sensitive") is True:
            level = max(level, _LEVEL_INDEX["medium"])
            private = True
        if hints.get("untrusted") is True:
            untrusted = True
        return cls(level, private, untrusted)


BOTTOM = Label(0, False, False)
TOP = Label(3, True, True)


def join_all(labels: Iterable[Label]) -> Label:
    out = BOTTOM
    for lab in labels:
        out = out.join(lab)
    return out


def all_labels() -> list[Label]:
    """Every element of the (finite) lattice; used in tests."""
    return [Label(l, p, u) for l in range(4) for p in (False, True) for u in (False, True)]
