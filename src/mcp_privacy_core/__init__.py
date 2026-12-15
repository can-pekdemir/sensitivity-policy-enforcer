# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Shared privacy primitives for MCP agent hosts.

This package holds the parts that the Agent Processing Ledger and the
Sensitivity Policy Enforcer have in common: personal-data detectors,
the label lattice, the connector registry, helpers for Claude Code hook
input and output, and canonical JSON.

It uses only the Python standard library. PyYAML and Presidio are
optional extras.
"""

__version__ = "0.1.0"

from .labels import Label, LEVELS, join_all  # noqa: F401
from .detect import classify, Classification, Finding, CATEGORIES  # noqa: F401
from .registry import Registry, ToolInfo  # noqa: F401
