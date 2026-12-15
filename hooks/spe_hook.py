#!/usr/bin/env python3
# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Entry point that Claude Code runs for each hook event (see hooks.json)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from spe.hook import main  # noqa: E402

sys.exit(main())
