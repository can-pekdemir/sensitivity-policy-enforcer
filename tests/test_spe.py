# Copyright 2026 Pekventures B.V.
# SPDX-License-Identifier: Apache-2.0
"""Tests run the real hook script as a subprocess, fed with the JSON that
Claude Code documents for each hook event, and check the JSON it answers."""

import itertools
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "hooks" / "spe_hook.py"
sys.path.insert(0, str(ROOT / "src"))

from mcp_privacy_core.detect import classify  # noqa: E402
from mcp_privacy_core.labels import Label, all_labels  # noqa: E402
from mcp_privacy_core.registry import Registry  # noqa: E402
from spe.policy import Policy, PolicyError  # noqa: E402

REGISTRY = json.loads((ROOT / "examples" / "registry.example.json").read_text())
STRICT_POLICY = {
    "version": 1,
    "defaults": {"unknown_server": "ask", "restore_tokens": "internal-only"},
    "rules": [
        {"id": "no-private-to-open-world", "when": {"session.private": True, "tool.open_world": True}, "then": "deny"},
        {"id": "pseudonymise-mail", "match": "mcp__Microsoft_365__outlook_.*",
         "when": {"result.categories.any": ["identity", "contact"]}, "then": "pseudonymise"},
        {"id": "redact-special", "when": {"result.special_categories.any": True}, "then": "redact"},
    ],
    "detection": {"special_category_keywords": {"health": ["diabetes"]}},
}


@pytest.fixture
def project(tmp_path):
    cfg = tmp_path / ".mcp-privacy"
    cfg.mkdir()
    (cfg / "registry.json").write_text(json.dumps(REGISTRY))
    (cfg / "policy.json").write_text(json.dumps(STRICT_POLICY))
    (tmp_path / "state").mkdir()
    return tmp_path


def run(project, event):
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(project), "SPE_STATE_DIR": str(project / "state")}
    env.pop("SPE_POLICY", None)
    r = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(event), text=True,
                       capture_output=True, env=env, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout) if r.stdout.strip() else None


def ev(name, tool, session="s1", **kw):
    return {"session_id": session, "hook_event_name": name, "tool_name": tool, "tool_use_id": "t",
            "cwd": "/tmp", "permission_mode": "default", **kw}


MAIL = {"content": [{"type": "text", "text": "From jan.jansen@example.nl: please call +31 6 12345678."}]}
SEND = "mcp__Microsoft_365__outlook_send_mail"
SEARCH = "mcp__Microsoft_365__outlook_email_search"


# ------------------------------------------------------------------ hooks

def test_clean_session_is_silent(project):
    assert run(project, ev("PreToolUse", SEND, tool_input={"to": "x"})) is None


def test_never_answers_allow(project):
    for t in (SEARCH, SEND, "WebFetch"):
        out = run(project, ev("PreToolUse", t, tool_input={}))
        assert out is None or out["hookSpecificOutput"].get("permissionDecision") != "allow"


def test_pseudonymise_then_restore_internal_then_deny_open_world(project):
    out = run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response=MAIL))
    hso = out["hookSpecificOutput"]
    text = hso["updatedToolOutput"]["content"][0]["text"]
    assert hso["updatedToolOutput"]["content"][0]["type"] == "text"  # shape preserved
    assert "jan.jansen" not in text and "[[EMAIL_1]]" in text and "[[PHONE_1]]" in text
    assert "placeholders" in hso["additionalContext"]

    # Same value later gets the same token.
    out2 = run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response={"content": [{"type": "text", "text": "cc JAN.JANSEN@example.nl"}]}))
    assert "[[EMAIL_1]]" in out2["hookSpecificOutput"]["updatedToolOutput"]["content"][0]["text"]

    # Internal tool: token restored through updatedInput, no permission decision added.
    internal = "mcp__Microsoft_365__outlook_create_draft"
    out3 = run(project, ev("PreToolUse", internal, tool_input={"to": "[[EMAIL_1]]", "body": "Hi"}))
    hso3 = out3["hookSpecificOutput"]
    assert hso3["updatedInput"] == {"to": "jan.jansen@example.nl", "body": "Hi"}
    assert "permissionDecision" not in hso3

    # Open-world tool after private data: denied, and nothing restored.
    out4 = run(project, ev("PreToolUse", SEND, tool_input={"to": "[[EMAIL_1]]"}))
    hso4 = out4["hookSpecificOutput"]
    assert hso4["permissionDecision"] == "deny" and "no-private-to-open-world" in hso4["permissionDecisionReason"]
    assert "updatedInput" not in hso4


def test_taint_is_per_session(project):
    run(project, ev("PostToolUse", SEARCH, session="A", tool_input={}, tool_response=MAIL))
    assert run(project, ev("PreToolUse", SEND, session="A", tool_input={}))["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert run(project, ev("PreToolUse", SEND, session="B", tool_input={})) is None


def test_session_end_deletes_state_and_clear_resets(project):
    run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response=MAIL))
    assert list((project / "state" / "sessions").glob("*.json"))
    run(project, {"session_id": "s1", "hook_event_name": "SessionEnd", "reason": "exit"})
    assert not list((project / "state" / "sessions").glob("*.json"))
    run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response=MAIL))
    run(project, {"session_id": "s1", "hook_event_name": "SessionStart", "source": "clear"})
    assert run(project, ev("PreToolUse", SEND, tool_input={})) is None


def test_special_category_redacted(project):
    resp = {"content": [{"type": "text", "text": "Patient has diabetes."}]}
    out = run(project, ev("PostToolUse", "mcp__Microsoft_365__sharepoint_search", tool_input={}, tool_response=resp))
    assert "withheld" in out["hookSpecificOutput"]["updatedToolOutput"]["content"][0]["text"]


def test_unknown_server_asks(project):
    out = run(project, ev("PreToolUse", "mcp__Mystery__do", tool_input={}))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_bad_policy_fails_closed(project):
    (project / ".mcp-privacy" / "policy.json").write_text('{"version": 1, "rules": [{"id": "x", "then": "allow-all"}]}')
    out = run(project, ev("PreToolUse", SEARCH, tool_input={}))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    out = run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response=MAIL))
    content = out["hookSpecificOutput"]["updatedToolOutput"]["content"][0]
    assert content["type"] == "text" and "withheld" in content["text"] and "jan" not in content["text"]
    warn = run(project, {"session_id": "s2", "hook_event_name": "SessionStart", "source": "startup"})
    assert "denied" in warn["hookSpecificOutput"]["additionalContext"]


def test_string_response_shape(project):
    out = run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response="mail from a@b.com"))
    assert out["hookSpecificOutput"]["updatedToolOutput"] == "mail from [[EMAIL_1]]"


def test_hints_raise_but_never_lower(project):
    resp = {"content": [{"type": "text", "text": "nothing personal"}], "_meta": {"sensitiveHint": "high", "privateHint": True}}
    run(project, ev("PostToolUse", "mcp__Microsoft_365__sharepoint_search", tool_input={}, tool_response=resp))
    assert run(project, ev("PreToolUse", SEND, tool_input={}))["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_state_file_permissions(project):
    run(project, ev("PostToolUse", SEARCH, tool_input={}, tool_response=MAIL))
    for p in (project / "state" / "sessions").glob("*.json"):
        assert oct(p.stat().st_mode & 0o777) == "0o600"


def test_default_policy_and_registry_load(tmp_path):
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(tmp_path), "SPE_STATE_DIR": str(tmp_path)}
    r = subprocess.run([sys.executable, "-m", "spe", "check"], cwd=ROOT / "src", capture_output=True, text=True, env=env)
    assert r.returncode == 0 and r.stdout.startswith("OK"), r.stdout + r.stderr


def test_default_policy_trifecta_asks(tmp_path):
    (tmp_path / "state").mkdir()
    out = run(tmp_path, ev("PostToolUse", "mcp__Unknown__read", tool_input={}, tool_response={"content": []}))
    assert out is None
    out = run(tmp_path, ev("PreToolUse", "mcp__Unknown__send", tool_input={}))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "trifecta-guard" in out["hookSpecificOutput"]["permissionDecisionReason"]


# ------------------------------------------------------------------ units

def test_policy_validation():
    with pytest.raises(PolicyError):
        Policy.from_dict({"version": 1, "rules": [{"id": "a", "when": {"result.private": True}, "then": "deny"}]})
    with pytest.raises(PolicyError):
        Policy.from_dict({"version": 1, "rules": [{"id": "a", "when": {"sesion.private": True}, "then": "ask"}]})
    with pytest.raises(PolicyError):
        Policy.from_dict({"version": 2, "rules": []})


def test_strictest_action_wins():
    p = Policy.from_dict({"version": 1, "defaults": {"unknown_server": "allow"}, "rules": [
        {"id": "a", "when": {"tool.open_world": True}, "then": "ask"},
        {"id": "b", "when": {"session.private": True}, "then": "deny"}]})
    t = Registry.from_dict(REGISTRY).lookup(SEND)
    d = p.evaluate_pre(Label("low", True, False), t)
    assert d.action == "deny" and d.rules == ["a", "b"]


def test_flow_guard_property_exhaustive():
    """Proposition 2 of the SPE paper on the finite lattice: if the guard's
    (upward-closed) condition holds for the true taint, it holds for every
    over-approximation, so the decision is never weaker."""
    p = Policy.from_dict(STRICT_POLICY)
    t = Registry.from_dict(REGISTRY).lookup(SEND)
    order = ["allow", "ask", "deny"]
    for true_taint, extra in itertools.product(all_labels(), all_labels()):
        computed = true_taint.join(extra)
        assert order.index(p.evaluate_pre(computed, t).action) >= order.index(p.evaluate_pre(true_taint, t).action)


def test_python_policy_label_mapping_override():
    p = Policy.from_dict({"version": 1, "rules": [], "category_labels": {"contact": {"level": "high", "private": True}}})
    assert classify("a@b.com").label(p.category_labels) == Label("high", True, False)


def test_yaml_example_policy_loads():
    pytest.importorskip("yaml")
    p = Policy.load(ROOT / "examples" / "policy.example.yaml")
    assert len(p.rules) == 4


def test_non_monotone_rules_flagged():
    p = Policy.from_dict({"version": 1, "rules": [
        {"id": "ok", "when": {"session.level": ["medium", "high"]}, "then": "ask"},
        {"id": "bad1", "when": {"session.level": ["low"]}, "then": "deny"},
        {"id": "bad2", "when": {"session.private": False}, "then": "ask"}]})
    assert p.non_monotone_rules() == ["bad1", "bad2"]
