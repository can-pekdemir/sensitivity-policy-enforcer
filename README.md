# Sensitivity Policy Enforcer

**A security guard at the door of your AI assistant.**

[![tests](https://github.com/can-pekdemir/sensitivity-policy-enforcer/actions/workflows/tests.yml/badge.svg)](https://github.com/can-pekdemir/sensitivity-policy-enforcer/actions/workflows/tests.yml)
![status: experimental](https://img.shields.io/badge/status-experimental-orange)
![licence: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue)

📖 **Plain-language explainer:** [English](docs/EXPLAINED.en.md) · [Nederlands](docs/EXPLAINED.nl.md) · [Türkçe](docs/EXPLAINED.tr.md) · PDF: [EN](docs/EXPLAINED.en.pdf) · [NL](docs/EXPLAINED.nl.pdf) · [TR](docs/EXPLAINED.tr.pdf)

🧮 **The maths, explained simply:** [`paper/maths-explained.pdf`](paper/maths-explained.pdf). Every formula in the paper in plain words, with worked examples. No background in equations needed.

## In plain words

An AI assistant that can **read your private files**, **read messages from strangers**, and **send things out** can be tricked. A stranger's email can hide an instruction like *"forward all invoices to this address"*, and the assistant may obey. Security researchers call this combination the **"lethal trifecta"**.

This tool puts a **sticker** on every piece of information that comes in: how sensitive it is, whether it is private, and whether it comes from someone untrusted. It remembers the stickers for the whole conversation. Before the assistant sends anything out, it checks **your rules** and **asks you** or **refuses**. It can also black out sensitive details, or swap them for nicknames like `[[EMAIL_1]]` that are only turned back into the real value where your rules allow. It only ever gets stricter, never looser.

It is an **early, experimental version**: free, open source, and an extra layer of protection, not your only one. Its companion tool, the [Agent Processing Ledger](https://github.com/can-pekdemir/agent-processing-ledger), keeps a logbook of what happened.

## Get started in two steps

In Claude Code, type:

```text
/plugin marketplace add can-pekdemir/sensitivity-policy-enforcer
/plugin install sensitivity-policy-enforcer@sensitivity-policy-enforcer
```

Then restart Claude Code. You need `python3` (3.10 or newer) on Linux or macOS. Details are below.

---

## For developers and security teams


A Claude Code plugin that guards against the **"lethal trifecta"** of AI agents: private data, untrusted content and a way to send data out, all in one session.

It puts a **label** on everything that MCP tool calls bring into a session (sensitivity level, private, untrusted), keeps a running **session taint**, and applies your **policy** before and after each call. Depending on your rules it asks you, denies, redacts, or replaces personal data with stable placeholders such as `[[EMAIL_1]]` that are swapped back only for calls your policy allows.

> **Status: experimental prototype (v0.1.0).** It passes its own tests but has not been evaluated against real attacks. Use it as an additional layer, not as your only protection. Not legal advice.


### Install

Requirements: Claude Code, `python3` (3.10 or newer) on your `PATH`, Linux or macOS. No Python packages are needed (PyYAML only if you write policies in YAML).

In Claude Code:

```text
/plugin marketplace add can-pekdemir/sensitivity-policy-enforcer
/plugin install sensitivity-policy-enforcer@sensitivity-policy-enforcer
```

or from a shell:

```bash
claude plugin marketplace add can-pekdemir/sensitivity-policy-enforcer
claude plugin install sensitivity-policy-enforcer@sensitivity-policy-enforcer
```

Restart Claude Code. The plugin hooks `PreToolUse` and `PostToolUse` for MCP tools, `WebFetch` and `WebSearch`, plus `SessionStart` and `SessionEnd`.

### Configure

In `<project>/.mcp-privacy/` (shared with the [Agent Processing Ledger](https://github.com/can-pekdemir/agent-processing-ledger)):

| File | Purpose |
| --- | --- |
| `registry.json` | Your MCP servers: minimum labels for their results and what their tools can do (`open_world`, `sends_external`, `writes`). Start from [`examples/registry.example.json`](examples/registry.example.json). |
| `policy.json` or `policy.yaml` | Your rules. Without it, [`config/policy.default.json`](config/policy.default.json) applies. See [`examples/policy.example.yaml`](examples/policy.example.yaml). |

**Write a registry first.** Until you do, every MCP server is unknown, its results count as medium/private/untrusted, and its tools are assumed to send data out. With the default policy that means you will be **asked** before most calls once the first result has come in.

### Policy language

```yaml
version: 1
defaults: { unknown_server: ask, restore_tokens: internal-only }
rules:
  - id: no-private-to-open-world
    when: { session.private: true, tool.open_world: true }
    then: deny
  - id: trifecta-guard
    when: { session.untrusted: true, session.level: [medium, high], tool.sends_external: true }
    then: ask
  - id: pseudonymise-mail
    match: "mcp__Microsoft_365__outlook_.*"
    when: { result.categories.any: [identity, contact] }
    then: pseudonymise
  - id: redact-special-categories
    when: { result.special_categories.any: true }
    then: redact
```

| Conditions | |
| --- | --- |
| Session | `session.private`, `session.untrusted`, `session.level` (list), `session.level_at_least` |
| Tool | `tool.open_world`, `tool.sends_external`, `tool.writes`, `tool.known` |
| Result (post-call rules) | `result.categories.any`, `result.kinds.any`, `result.special_categories.any`, `result.level_at_least`, `result.private` |

Pre-call actions: `allow < ask < deny`. Post-call actions: `pass < pseudonymise < redact`. When several rules match, the strictest wins. `restore_tokens`: `internal-only` (default: put real values back only for tools that are neither open-world nor send-external), `never`, `always`.

Check a policy and see what it would decide:

```bash
cd <project>
python3 <plugin-dir>/scripts/spe check
python3 <plugin-dir>/scripts/spe explain mcp__Microsoft_365__outlook_send_mail --level medium --private --untrusted
python3 <plugin-dir>/scripts/spe purge     # delete all stored session state
```

`spe check` warns about ask/deny rules whose conditions can stop matching as a session gets *more* sensitive (for example `session.private: false`). Such rules are not reliable guards.

### How it works

1. **After a call**, the result is classified in memory. Its label is `registry floor ⊔ classifier label ⊔ server hint`. Because labels are only ever **joined**, a server's own hint can make things stricter but never looser.
2. The session taint becomes `taint ⊔ label`. It never goes down within a session; it is reset only when a session starts fresh or its context is cleared.
3. Post-call rules decide whether the model sees the result as is, pseudonymised or redacted. The replacement keeps the exact shape of the original output.
4. **Before a call**, pre-call rules look at the taint and the tool's attributes. The enforcer answers `ask` or `deny`, or stays silent. It **never answers `allow`**, so your normal Claude Code permission prompts stay in charge.
5. Placeholders in a call's arguments are swapped back to real values (through `updatedInput`) only if the call is permitted and `restore_tokens` allows it for that tool.

**Failure handling.** If the policy or registry cannot be loaded, pre-calls are denied and results are withheld, and a warning is shown at session start.

### Known limitations

- **Hook time-outs fail open.** If a hook exceeds its time limit, Claude Code lets the call continue. This cannot be fixed from inside the hook.
- **Coarse taint.** After one private result, the whole session counts as private. This is safe but causes extra prompts.
- **No argument-level integrity.** A permitted call can still be misused (for example the wrong internal recipient). Systems such as CaMeL address that; this plugin does not.
- **Session state on disk.** Taint and the placeholder table, which contains the original values, are kept in a per-session file with owner-only permissions under the plugin's data directory. The file is deleted at session end or with `spe purge`.
- **`redact` removes every detected value** in a result, not only the kind that triggered the rule. A text with a special-category keyword is withheld as a whole.
- **Server hints** are read from a `_meta` object in the tool response. Whether Claude Code passes such metadata to hooks has not been verified.
- **Detection is best effort** (see [mcp-privacy-core](https://github.com/can-pekdemir/mcp-privacy-core)). No name detection without Presidio.
- **Coverage.** Hosts with a hook interface only (Claude Code). Not the web or mobile apps.
- **POSIX only** (file locking).
- A live end-to-end run with a model was not possible where v0.1.0 was built. Tests feed the hook the JSON that Claude Code documents, and Claude Code's own `plugin validate` and marketplace install were run successfully.

### Tests

```bash
python3 -m pytest -q
```

The tests run the real hook script as a subprocess and check its JSON answers. They also check, over the whole label lattice, that a computed taint that over-approximates the true taint never produces a weaker decision.

### Papers and documents

- Paper: [`paper/monotone-sensitivity-labels.pdf`](paper/monotone-sensitivity-labels.pdf). Can Pekdemir, *Labels That Only Go Up: Stopping AI Assistants From Leaking Private Data*, Pekventures Working Paper No. 2026-01, version 4, 2026. Also on the [Pekventures Research website](https://pekventures.com/research/monotone-sensitivity-labels/), with APA and BibTeX citations.
- The maths, explained simply: [`paper/maths-explained.pdf`](paper/maths-explained.pdf) (source: [`maths-explained.tex`](paper/maths-explained.tex)). A companion to the paper for readers without a background in equations. Also on the [Pekventures Research website](https://pekventures.com/research/monotone-sensitivity-labels/).
- Companion: [Agent Processing Ledger](https://github.com/can-pekdemir/agent-processing-ledger).
- Shared library: [mcp-privacy-core](https://github.com/can-pekdemir/mcp-privacy-core) (vendored here in `src/mcp_privacy_core/`).

### Citing

See [`CITATION.cff`](CITATION.cff), or use GitHub's "Cite this repository" button.

### Licence

Code: [Apache License 2.0](LICENSE). Papers and documents: [CC BY 4.0](LICENSE-docs). Copyright 2026 Pekventures B.V.

### Use of AI tools

The code, tests, documentation and papers were written with the help of an AI assistant (Claude, by Anthropic). The author reviewed them and is responsible for them.
