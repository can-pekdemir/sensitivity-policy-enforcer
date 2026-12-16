# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Declarative policies.

A policy is a list of rules. A rule has an optional ``match`` (regular
expression on the full tool name), a ``when`` block of conditions, and a
``then`` action. Rules whose conditions mention ``result.*`` are post-call
rules; all others are pre-call rules. When several rules match, the
strictest action wins:

    pre-call:   allow < ask < deny
    post-call:  pass < pseudonymise < redact
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from mcp_privacy_core.config import load_structured
from mcp_privacy_core.detect import Classification
from mcp_privacy_core.labels import Label, level_index
from mcp_privacy_core.registry import ToolInfo

PRE_ACTIONS = ("allow", "ask", "deny")
POST_ACTIONS = ("pass", "pseudonymise", "redact")
RESTORE_MODES = ("internal-only", "never", "always")

_SESSION_KEYS = {"session.private", "session.untrusted", "session.level", "session.level_at_least"}
_TOOL_KEYS = {"tool.open_world", "tool.sends_external", "tool.writes", "tool.known"}
_RESULT_KEYS = {"result.categories.any", "result.kinds.any", "result.special_categories.any",
                "result.level_at_least", "result.private"}
_ALL_KEYS = _SESSION_KEYS | _TOOL_KEYS | _RESULT_KEYS


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    when: dict
    then: str
    match: re.Pattern | None = None
    phase: str = "pre"


@dataclass
class Decision:
    action: str
    rules: list[str] = field(default_factory=list)


@dataclass
class Policy:
    rules: list[Rule]
    unknown_server: str = "ask"
    restore_tokens: str = "internal-only"
    detection: dict = field(default_factory=dict)
    category_labels: dict | None = None

    # --------------------------------------------------------------- loading
    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Policy":
        if not isinstance(data, Mapping):
            raise PolicyError("policy must be an object")
        extra = set(data) - {"version", "defaults", "rules", "detection", "category_labels", "$comment"}
        if extra:
            raise PolicyError(f"unknown policy keys: {sorted(extra)}")
        if data.get("version") != 1:
            raise PolicyError("policy 'version' must be 1")
        defaults = dict(data.get("defaults") or {})
        extra = set(defaults) - {"unknown_server", "restore_tokens"}
        if extra:
            raise PolicyError(f"unknown defaults: {sorted(extra)}")
        unknown_server = defaults.get("unknown_server", "ask")
        if unknown_server not in PRE_ACTIONS:
            raise PolicyError(f"defaults.unknown_server must be one of {PRE_ACTIONS}")
        restore = defaults.get("restore_tokens", "internal-only")
        if restore not in RESTORE_MODES:
            raise PolicyError(f"defaults.restore_tokens must be one of {RESTORE_MODES}")
        rules = []
        seen = set()
        for i, r in enumerate(data.get("rules") or []):
            rules.append(cls._parse_rule(r, i, seen))
        cat = data.get("category_labels")
        if cat is not None:
            if not isinstance(cat, Mapping):
                raise PolicyError("category_labels must be an object")
            for v in cat.values():
                Label.from_dict(v)
        return cls(rules=rules, unknown_server=unknown_server, restore_tokens=restore,
                   detection=dict(data.get("detection") or {}),
                   category_labels=dict(cat) if cat is not None else None)

    @staticmethod
    def _parse_rule(r: Any, i: int, seen: set) -> Rule:
        if not isinstance(r, Mapping):
            raise PolicyError(f"rule {i} is not an object")
        extra = set(r) - {"id", "match", "when", "then", "$comment"}
        if extra:
            raise PolicyError(f"rule {i}: unknown keys {sorted(extra)}")
        rid = r.get("id")
        if not isinstance(rid, str) or not rid or rid in seen:
            raise PolicyError(f"rule {i}: 'id' must be a unique non-empty string")
        seen.add(rid)
        when = dict(r.get("when") or {})
        bad = set(when) - _ALL_KEYS
        if bad:
            raise PolicyError(f"rule {rid}: unknown conditions {sorted(bad)}")
        for k in ("session.level_at_least", "result.level_at_least"):
            if k in when:
                level_index(when[k])
        if "session.level" in when:
            lv = when["session.level"]
            for x in (lv if isinstance(lv, list) else [lv]):
                level_index(x)
        phase = "post" if set(when) & _RESULT_KEYS else "pre"
        then = r.get("then")
        allowed = POST_ACTIONS if phase == "post" else PRE_ACTIONS
        if then not in allowed:
            raise PolicyError(f"rule {rid}: a {phase}-call rule must use one of {allowed}, got {then!r}")
        match = None
        if r.get("match") is not None:
            try:
                match = re.compile(str(r["match"]))
            except re.error as e:
                raise PolicyError(f"rule {rid}: bad match pattern: {e}") from e
        return Rule(id=rid, when=when, then=then, match=match, phase=phase)

    @classmethod
    def load(cls, path) -> "Policy":
        return cls.from_dict(load_structured(path))

    def non_monotone_rules(self) -> list[str]:
        """Pre-call ask/deny rules whose session condition is not upward closed.

        The guarantee in the accompanying paper (a guard still fires when the
        computed taint over-approximates the true taint) holds only for
        conditions that stay true as the taint grows. ``session.private: false``
        or ``session.level: [low]`` do not.
        """
        out = []
        for r in self.rules:
            if r.phase != "pre" or r.then == "allow":
                continue
            w = r.when
            if w.get("session.private") is False or w.get("session.untrusted") is False:
                out.append(r.id)
                continue
            if "session.level" in w:
                lv = w["session.level"]
                idx = {level_index(x) for x in (lv if isinstance(lv, list) else [lv])}
                if idx != set(range(min(idx), 4)):
                    out.append(r.id)
        return out

    # ------------------------------------------------------------ evaluation
    @staticmethod
    def _session_ok(when: dict, taint: Label) -> bool:
        if "session.private" in when and bool(when["session.private"]) != taint.private:
            return False
        if "session.untrusted" in when and bool(when["session.untrusted"]) != taint.untrusted:
            return False
        if "session.level" in when:
            lv = when["session.level"]
            wanted = {level_index(x) for x in (lv if isinstance(lv, list) else [lv])}
            if taint.level not in wanted:
                return False
        if "session.level_at_least" in when and taint.level < level_index(when["session.level_at_least"]):
            return False
        return True

    @staticmethod
    def _tool_ok(when: dict, tool: ToolInfo) -> bool:
        for key in _TOOL_KEYS:
            if key in when and bool(when[key]) != bool(getattr(tool, key.split(".", 1)[1])):
                return False
        return True

    @staticmethod
    def _result_ok(when: dict, label: Label, c: Classification) -> bool:
        if "result.categories.any" in when and not (set(when["result.categories.any"]) & set(c.counts)):
            return False
        if "result.kinds.any" in when and not (set(when["result.kinds.any"]) & set(c.kinds)):
            return False
        if "result.special_categories.any" in when:
            want = when["result.special_categories.any"]
            if want is True and not c.special_categories:
                return False
            if isinstance(want, list) and not (set(want) & set(c.special_categories)):
                return False
        if "result.level_at_least" in when and label.level < level_index(when["result.level_at_least"]):
            return False
        if "result.private" in when and bool(when["result.private"]) != label.private:
            return False
        return True

    def _matches(self, rule: Rule, tool: ToolInfo) -> bool:
        return rule.match is None or rule.match.fullmatch(tool.name) is not None

    def evaluate_pre(self, taint: Label, tool: ToolInfo) -> Decision:
        action, fired = "allow", []
        if not tool.known and self.unknown_server != "allow":
            action, fired = self.unknown_server, ["defaults.unknown_server"]
        for r in self.rules:
            if r.phase == "pre" and self._matches(r, tool) and self._session_ok(r.when, taint) and self._tool_ok(r.when, tool):
                fired.append(r.id)
                if PRE_ACTIONS.index(r.then) > PRE_ACTIONS.index(action):
                    action = r.then
        return Decision(action, fired)

    def evaluate_post(self, taint: Label, tool: ToolInfo, label: Label, c: Classification) -> Decision:
        action, fired = "pass", []
        for r in self.rules:
            if (r.phase == "post" and self._matches(r, tool) and self._session_ok(r.when, taint)
                    and self._tool_ok(r.when, tool) and self._result_ok(r.when, label, c)):
                fired.append(r.id)
                if POST_ACTIONS.index(r.then) > POST_ACTIONS.index(action):
                    action = r.then
        return Decision(action, fired)
