# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Claude Code hook entry point for the Sensitivity Policy Enforcer.

PreToolUse   decide ask / deny before a call (never "allow": an explicit
             allow could skip the host's own permission prompts), and put
             pseudonymised values back into the arguments where policy permits.
PostToolUse  label the result, update the session taint, and redact or
             pseudonymise what the model will see.
SessionStart check the policy; reset the taint when the context was cleared.
SessionEnd   delete the session state (it holds the pseudonym table).

Failure handling: if the enforcer itself fails, a pre-call is denied and a
post-call result is withheld. Note that Claude Code lets a call proceed if
a hook times out; that case cannot be made fail-closed from inside the hook.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Mapping

from mcp_privacy_core.config import find_first, find_registry, project_config_dir
from mcp_privacy_core.detect import classify
from mcp_privacy_core.hookio import read_input, write_output
from mcp_privacy_core.labels import TOP, Label
from mcp_privacy_core.registry import Registry

from .policy import Policy
from .state import delete_state, open_state
from .transform import find_tokens, pseudonymise, redact, restore

PLUGIN_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = PLUGIN_ROOT / "config" / "policy.default.json"
DEFAULT_REGISTRY = PLUGIN_ROOT / "config" / "registry.default.json"

PSEUDONYM_NOTE = (
    "The Sensitivity Policy Enforcer replaced personal data in this tool result with placeholders "
    "such as [[EMAIL_1]]. Use the placeholders unchanged when you refer to those values in later "
    "tool calls; the enforcer puts the original values back where its policy allows."
)


def policy_path() -> Path:
    env = os.environ.get("SPE_POLICY")
    if env:
        return Path(env)
    d = project_config_dir()
    return find_first(d / "policy.json", d / "policy.yaml", d / "policy.yml") or DEFAULT_POLICY


def load_policy() -> Policy:
    return Policy.load(policy_path())


def load_registry() -> Registry:
    p = find_registry(DEFAULT_REGISTRY)
    return Registry.load(p) if p else Registry()


def _hint_label(response: Any) -> Label:
    """Collect SEP-1913-style hints from a result's _meta, if the host passes any."""
    out = Label()
    if isinstance(response, Mapping):
        meta = response.get("_meta")
        if isinstance(meta, Mapping):
            out = out.join(Label.from_hints(meta))
            for v in meta.values():
                if isinstance(v, Mapping):
                    out = out.join(Label.from_hints(v))
    return out


def _withhold(payload: Any, message: str) -> Any:
    keep = {"type", "mimeType", "uri", "name"}
    if isinstance(payload, str):
        return message
    if isinstance(payload, dict):
        return {k: (v if k in keep else _withhold(v, message)) for k, v in payload.items()}
    if isinstance(payload, list):
        return [_withhold(v, message) for v in payload]
    return payload


def _describe(label: Label) -> str:
    parts = [f"sensitivity {label.level_name}"]
    if label.private:
        parts.append("private data")
    if label.untrusted:
        parts.append("untrusted content")
    return ", ".join(parts)


# ---------------------------------------------------------------- handlers

def on_pre(data: dict) -> dict | None:
    try:
        policy = load_policy()
        registry = load_registry()
        tool = registry.lookup(str(data.get("tool_name", "")))
        tool_input = data.get("tool_input")
        with open_state(str(data.get("session_id", ""))) as st:
            taint = st.taint
            decision = policy.evaluate_pre(taint, tool)
            tokens = find_tokens(tool_input)
            restore_ok = bool(tokens) and decision.action != "deny" and (
                policy.restore_tokens == "always"
                or (policy.restore_tokens == "internal-only" and not tool.open_world and not tool.sends_external)
            )
            new_input = restore(tool_input, st) if restore_ok else None
    except Exception as e:
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": f"Sensitivity Policy Enforcer could not evaluate its policy ({type(e).__name__}: {e}). The call is blocked until this is fixed.",
        }}

    out: dict = {"hookEventName": "PreToolUse"}
    if decision.action in ("ask", "deny"):
        out["permissionDecision"] = decision.action
        why = f"rule(s) {', '.join(decision.rules)}" if decision.rules else "policy"
        attrs = [a.replace("_", "-") for a, v in tool.attrs().items() if v] or (["unregistered"] if not tool.known else [])
        out["permissionDecisionReason"] = (
            f"Sensitivity Policy Enforcer, {why}: this session already holds {_describe(taint)}, "
            f"and {tool.name} is {', '.join(attrs) or 'covered by the policy'}."
        )
    if new_input is not None:
        out["updatedInput"] = new_input
    if tokens and new_input is None and decision.action != "deny":
        out["additionalContext"] = ("Placeholders in this call were left as they are: the enforcer's policy "
                                    "does not put original values into calls to this tool.")
    return {"hookSpecificOutput": out} if len(out) > 1 else None


def on_post(data: dict) -> dict | None:
    response = data.get("tool_response")
    session = str(data.get("session_id", ""))
    try:
        policy = load_policy()
        registry = load_registry()
        tool = registry.lookup(str(data.get("tool_name", "")))
        c = classify(response, policy.detection)
        label = tool.label.join(c.label(policy.category_labels)).join(_hint_label(response))
        with open_state(session) as st:
            decision = policy.evaluate_post(st.taint, tool, label, c)
            if decision.action == "redact":
                new = redact(response, policy.detection)
            elif decision.action == "pseudonymise":
                new = pseudonymise(response, st, label, policy.detection)
            else:
                new = None
            # Conservative: the full label is joined even if parts were removed.
            st.taint = st.taint.join(label)
    except Exception as e:
        try:
            with open_state(session) as st:
                st.taint = TOP
        except Exception:
            pass
        msg = f"[Sensitivity Policy Enforcer: result withheld after an internal error ({type(e).__name__}).]"
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": _withhold(response, msg)}}

    if new is None or new == response:
        return None
    out = {"hookEventName": "PostToolUse", "updatedToolOutput": new}
    if decision.action == "pseudonymise":
        out["additionalContext"] = PSEUDONYM_NOTE
    return {"hookSpecificOutput": out}


def on_session_start(data: dict) -> dict | None:
    if data.get("source") in ("startup", "clear"):
        delete_state(str(data.get("session_id", "")))
    try:
        load_policy()
        load_registry()
    except Exception as e:
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext":
                f"Warning: the Sensitivity Policy Enforcer could not load its policy or registry ({type(e).__name__}: {e}). "
                "Every tool call it covers will be denied until this is fixed."}}
    return None


def on_session_end(data: dict) -> None:
    delete_state(str(data.get("session_id", "")))
    return None


HANDLERS = {"PreToolUse": on_pre, "PostToolUse": on_post, "SessionStart": on_session_start, "SessionEnd": on_session_end}


def main(stdin=None, stdout=None) -> int:
    try:
        data = read_input(stdin)
    except Exception as e:
        sys.stderr.write(f"spe: could not read hook input ({type(e).__name__})\n")
        return 0
    handler = HANDLERS.get(data.get("hook_event_name", ""))
    if handler is None:
        return 0
    result = handler(data)
    if result:
        write_output(result, stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
