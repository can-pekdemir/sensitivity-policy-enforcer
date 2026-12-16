# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Loading configuration files (JSON always; YAML if PyYAML is installed)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    pass


def load_structured(path) -> Any:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as e:  # pragma: no cover - depends on environment
            raise ConfigError(
                f"{p} is YAML but PyYAML is not installed. "
                "Install it with 'pip install pyyaml' or use a .json file."
            ) from e
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ConfigError(f"{p}: invalid JSON: {e}") from e


def project_config_dir() -> Path:
    """The per-project directory shared by both tools: <project>/.mcp-privacy"""
    base = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    return Path(base) / ".mcp-privacy"


def find_first(*candidates: Path) -> Path | None:
    for c in candidates:
        if c and c.is_file():
            return c
    return None


def find_registry(default: Path | None = None) -> Path | None:
    env = os.environ.get("MCP_PRIVACY_REGISTRY")
    if env:
        return Path(env)
    d = project_config_dir()
    return find_first(d / "registry.json", d / "registry.yaml", d / "registry.yml") or default
