# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""The connector registry.

The registry is a file kept by the deployer. For every MCP server it says
who operates it (processor), in which region, under which agreement, what
label its results get at minimum, and what its tools can do (reach parties
outside the organisation, send content out, change state).

Lookups never lower anything: when several tool patterns match, their
labels are joined and their attributes are OR-ed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from .config import load_structured
from .labels import BOTTOM, Label

_ATTRS = ("open_world", "sends_external", "writes")
_SERVER_KEYS = {"processor", "role", "region", "dpa", "label", "tools", "open_world", "sends_external", "writes"}
_TOOL_KEYS = {"label", "open_world", "sends_external", "writes"}


def split_tool_name(name: str) -> tuple[str | None, str]:
    """``mcp__<server>__<tool>`` -> (server, tool). Built-in tools -> (None, name)."""
    if name.startswith("mcp__"):
        rest = name[len("mcp__"):]
        if "__" in rest:
            server, tool = rest.split("__", 1)
            return server, tool
        return rest, ""
    return None, name


@dataclass
class ToolInfo:
    name: str
    server: str | None
    tool: str
    known: bool
    label: Label = BOTTOM
    open_world: bool = False
    sends_external: bool = False
    writes: bool = False
    processor: str | None = None
    role: str | None = None
    region: str | None = None
    dpa: str | None = None

    def attrs(self) -> dict[str, bool]:
        return {a: getattr(self, a) for a in _ATTRS}


@dataclass
class Registry:
    servers: dict[str, dict] = field(default_factory=dict)
    builtin: dict[str, dict] = field(default_factory=dict)
    model_provider: dict = field(default_factory=dict)
    unknown: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "Registry":
        data = dict(data or {})
        unknown_top = set(data) - {"servers", "builtin", "model_provider", "unknown", "version", "$comment"}
        if unknown_top:
            raise ValueError(f"unknown registry keys: {sorted(unknown_top)}")
        reg = cls(
            servers=dict(data.get("servers") or {}),
            builtin=dict(data.get("builtin") or {}),
            model_provider=dict(data.get("model_provider") or {}),
            unknown=dict(data.get("unknown") or {}),
        )
        reg.validate()
        return reg

    @classmethod
    def load(cls, path) -> "Registry":
        return cls.from_dict(load_structured(path))

    def validate(self) -> None:
        for name, spec in {**self.servers, **self.builtin}.items():
            bad = set(spec) - _SERVER_KEYS - {"$comment"}
            if bad:
                raise ValueError(f"registry entry {name!r}: unknown keys {sorted(bad)}")
            Label.from_dict(spec.get("label"))
            for pat, tspec in (spec.get("tools") or {}).items():
                re.compile(pat)
                bad = set(tspec) - _TOOL_KEYS - {"$comment"}
                if bad:
                    raise ValueError(f"registry tool {name}/{pat}: unknown keys {sorted(bad)}")
                Label.from_dict(tspec.get("label"))
        Label.from_dict(self.unknown.get("label"))

    def lookup(self, tool_name: str) -> ToolInfo:
        server, tool = split_tool_name(tool_name)
        spec = self.servers.get(server) if server is not None else self.builtin.get(tool)
        if spec is None:
            u = self.unknown
            return ToolInfo(
                name=tool_name, server=server, tool=tool, known=False,
                label=Label.from_dict(u.get("label")),
                open_world=bool(u.get("open_world", False)),
                sends_external=bool(u.get("sends_external", False)),
                writes=bool(u.get("writes", False)),
            )
        info = ToolInfo(
            name=tool_name, server=server, tool=tool, known=True,
            label=Label.from_dict(spec.get("label")),
            open_world=bool(spec.get("open_world", False)),
            sends_external=bool(spec.get("sends_external", False)),
            writes=bool(spec.get("writes", False)),
            processor=spec.get("processor"), role=spec.get("role"),
            region=spec.get("region"), dpa=spec.get("dpa"),
        )
        for pat, tspec in (spec.get("tools") or {}).items():
            if re.fullmatch(pat, tool):
                info.label = info.label.join(Label.from_dict(tspec.get("label")))
                for a in _ATTRS:
                    if tspec.get(a):
                        setattr(info, a, True)
        return info
