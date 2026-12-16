# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Command-line interface: python -m spe <command>."""

from __future__ import annotations

import argparse
import json
import sys

from mcp_privacy_core.labels import Label

from . import __version__
from .hook import load_registry, policy_path
from .policy import Policy
from .state import purge_all


def cmd_check(args) -> int:
    path = args.policy or policy_path()
    try:
        p = Policy.load(path)
        load_registry()
    except Exception as e:
        print(f"INVALID: {path}: {type(e).__name__}: {e}")
        return 1
    pre = sum(r.phase == "pre" for r in p.rules)
    print(f"OK: {path}: {len(p.rules)} rules ({pre} pre-call, {len(p.rules) - pre} post-call); "
          f"unknown servers -> {p.unknown_server}; token restoration -> {p.restore_tokens}")
    bad = p.non_monotone_rules()
    if bad:
        print("WARNING: these ask/deny rules use session conditions that can stop matching as the session "
              f"accumulates more sensitive data, so they are not guards in the sense of the paper: {', '.join(bad)}")
    return 0


def cmd_explain(args) -> int:
    """Show what the policy would decide for a tool, given a session taint."""
    p = Policy.load(args.policy or policy_path())
    tool = load_registry().lookup(args.tool)
    taint = Label(args.level, args.private, args.untrusted)
    d = p.evaluate_pre(taint, tool)
    print(json.dumps({"tool": tool.name, "known": tool.known, "attributes": tool.attrs(),
                      "result_label_floor": tool.label.to_dict(), "session_taint": taint.to_dict(),
                      "decision": d.action, "rules": d.rules}, indent=2))
    return 0


def cmd_purge(args) -> int:
    print(f"deleted {purge_all()} session state files")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spe", description="Sensitivity Policy Enforcer (experimental prototype)")
    ap.add_argument("--version", action="version", version=f"spe {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="validate the policy and registry")
    c.add_argument("--policy")
    c.set_defaults(fn=cmd_check)
    e = sub.add_parser("explain", help="show the pre-call decision for a tool and a session taint")
    e.add_argument("tool")
    e.add_argument("--level", default="none", choices=["none", "low", "medium", "high"])
    e.add_argument("--private", action="store_true")
    e.add_argument("--untrusted", action="store_true")
    e.add_argument("--policy")
    e.set_defaults(fn=cmd_explain)
    pg = sub.add_parser("purge", help="delete all stored session state (taint and pseudonym tables)")
    pg.set_defaults(fn=cmd_purge)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
