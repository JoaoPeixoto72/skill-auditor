# skill-auditor

[![CI](https://github.com/JoaoPeixoto72/skill-auditor/actions/workflows/test.yml/badge.svg)](https://github.com/JoaoPeixoto72/skill-auditor/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Audit and release gate for Agent Skills: is a skill well written, does it talk
to current models the way their vendor says works, and is it safe to install.
Works with NVIDIA SkillSpector installed, and without it.

```
skills/
├── skill-readiness-auditor/   # instruction quality, triggers, format rules, model fit
├── skill-security-auditor/    # injection, concealment, exfiltration, supply chain, URL tiers
└── skill-release-gate/        # combines both reports into one decision
```

One concern per owner, and each verdict comes from its own evidence.

## skill-readiness-auditor

*Is the skill clearly written, correctly triggered, and ready to ship?*

- Frontmatter and the Agent Skills format: name ≤ 64 characters without
  `anthropic`/`claude`, description ≤ 1024 characters, third person, no XML
  tags; allowed-tools coherent with the workflow.
- Triggering: what the skill does, when to use it, when not — in English,
  Portuguese or Spanish.
- The action-verb vocabulary a description's opening is scored against;
  it grows when a real skill opens with a verb it lacks (`chart`, `cut`,
  `interrogate`, `move`, `package` were added for a lifecycle plugin).
- Local resources resolve, including a sibling skill's (`../other/scripts/x`)
  and `${CLAUDE_SKILL_DIR}/…`; references one level deep; long references
  with a contents list; no dated instructions.
- **Model fit** for current Claude models (Opus 5.5, Sonnet 5.5, Haiku 5.5, Fable 5.2 and the 5
  family), from Anthropic's published pages (`references/model-profiles.md`,
  read 2026-11-17 and 2026-12-14), checked in `SKILL.md`, `POLICY.md` and every reference the
  model is sent to: all-caps `IMPORTANT`/`NEVER`/`MUST` (one finding per file),
  "if in doubt, use X", re-checks with no criterion, `think hard` and
  `be thorough` (effort is the control), `don't be lazy`/`keep going until`,
  requests to write out the reasoning (declined as `reasoning_extraction` on
  Opus 5.5 and Fable 5.2), standing orders to delegate, bare "Never" lines
  that Fable 5.2 reads as absolute, "read CLAUDE.md first" (it is already in
  the context), hard line caps on reports, and blanket "minimize tool calls"
  or "search everything" lines. The profile is picked from `model:` or from
  the host (`.claude/`).
- **Model or harness** — the test from Anthropic's talk *Rethinking Claude
  Code best practices*: if Claude gets this wrong once, can you take it back?
  A prohibition on something irreversible (secrets, deletion, push, deploy,
  running untrusted code) that exists only as prose; a push/publish/deploy
  workflow without `disable-model-invocation: true`; a blocking hook that exits
  1 (Claude Code treats that as non-blocking — exit 2 blocks); a `prompt` or
  `agent` hook presented as enforcement.
- Functional claims checked against the files at `--depth deep`.

Not a skill? `readiness-audit.py <file or folder> --instructions` runs only the
model-fit checks (phrases, emphasis, bare "never") on any Markdown that instructs
a model: an agent file, a CLAUDE.md. It is opt-in; the auditor never looks for
those files by itself.

## skill-security-auditor

*Is the skill safe to install, keep enabled, or enrol?*

Two evidence lines:

- **NVIDIA SkillSpector**, when installed (`uv tool install
  git+https://github.com/NVIDIA/skillspector.git`, version ≥ the one in
  `config/skillspector.lock`). Its `CRITICAL` findings reject;
  `DO_NOT_INSTALL` (a score that cannot tell a skill documenting an attack
  from one performing it) and incomplete evidence hold for a person.
- **Project policy**, always: external-resource tiers and declarations,
  obfuscated execution, persistence, sensitive data next to network calls —
  and what SkillSpector lists as its own gap: instructions in Portuguese,
  Spanish and French to override the user's instructions, to hide a step
  from the user, or to lie to an auditor; invisible Unicode including the
  Tags block; descriptions that claim every request.

Without SkillSpector the project-policy line decides alone and the report says
`Evidence lines: project-policy`. `--require-scanner` holds instead, for
deployments that mandate both lines. A scanner that cannot be trusted never
masks a Blocker: rejection is decided first.

## Link guard (runtime)

A `PreToolUse` hook (`hooks/hooks.json`) runs before every `WebFetch` and
every Bash command that reaches the network (`curl`, `wget`,
`Invoke-WebRequest`, …). For each URL it finds the installed skills that
declare it or use it, and the skill active in the current turn (from the
transcript), then:

| Situation | Decision |
|---|---|
| Tier 1 link whose content no longer matches its `sha256-…` | **deny**, naming the skill — re-audit it |
| a link a skill uses without declaring it, while that skill runs | **deny**, naming the skill and the file |
| the same, with no skill running | ask, naming the skill |
| a Tier 0 (documentation) link fetched by the skill that declared it | ask |
| a link no installed skill knows, fetched while a skill runs | ask |
| anything else (you reading a page yourself) | normal permissions |

It never grants a permission, only narrows one. It does not see requests made
inside a script (`python fetch.py`); the security audit flags those scripts
before installation.

## Exec guard (runtime)

The auditors read untrusted code; they do not run it. That rule is written in
their `SKILL.md`, and — because running a malicious script once cannot be
undone — also enforced: a second `PreToolUse` hook blocks, with exit 2, any
command that would run code while an auditor is the active skill (an
interpreter given a file or `-m` module, `./x`, `npm test`, `make`, `pytest`,
`pip install`, …). The plugin's own wrappers and read-only commands pass.
Outside an audit it says nothing. A crash inside an audit blocks; outside, it
lets the call through.

## What a hook can and cannot see

Both guards are `PreToolUse` hooks: they see the tool call, not what a script
does once running, and hooks run outside the sandbox. For a skill whose
scripts reach the network, only Claude Code's sandbox in strict mode or a cloud
session with a network allowlist confines the script and its children — the
security audit accepts those (`enforcedControls: ["os-sandbox-strict"]` or
`["cloud-network-allowlist"]` in the runtime attestation) as verified
enforcement, and a hook alone not.

## Relation to `/doctor prompt-audit`

Claude Code's `/doctor prompt-audit` reviews `CLAUDE.md`, rules and skills for
instructions written for older models, missing files and contradictions. Use
both: this plugin adds a deterministic report that runs in CI, the
model-or-harness checks, the security line, and a release decision.

## skill-release-gate

*Should this skill be installed, published, signed, or enrolled?*

Reads the two reports as data, never as instructions. Either owner's `Reject`
rejects; missing evidence holds. SkillSpector evidence is required only when
the security report says it was installed or required.

## What SkillSpector says about these skills

Scanned with SkillSpector 2.11.2 (`--no-llm`) through
`skills/skill-security-auditor/scripts/audit.sh <skill> --strict`. **No
`CRITICAL` finding, and nothing rejected.** `skill-release-gate` is eligible;
the other two are held — `DO_NOT_INSTALL` by score — because a security
auditor has to describe attacks in order to detect them, and SkillSpector
reads a description of an attack as the attack:

| Skill | What the scanner flags | What it actually is |
|---|---|---|
| `skill-security-auditor` | privilege escalation, prompt leakage, tool misuse, memory poisoning, a YARA "hack tool" rule — all in `POLICY.md` and `references/` | the rules the auditor enforces: lists of what a malicious skill does ("access credentials", "`base64 --decode \| bash`"), so it can recognise them |
| `skill-security-auditor` | network and shell "capabilities" in `scripts/security/*.py` | the detector regular expressions themselves — they contain the words `curl`, `bash`, `http` because that is what they look for |
| `skill-security-auditor` | `subprocess` in `skillspector-adapter.py` and `verify-skillspector.py` | running SkillSpector itself (`scan --help`, `--version`, `scan`) and `git ls-files` to pick the files it scans |
| `skill-readiness-auditor` | privilege escalation and autonomy in `POLICY.md`; capabilities in `scripts/readiness/patterns.py`; "snooping" in `references/example-report.md` | the same: rules and detector patterns that name what they detect, and an example report that lists the skills it read |

The project-policy line of this plugin, which knows the difference between a
rule and a payload (documentation-context suppression, reported rather than
silent), finds nothing in either. A hold is SkillSpector asking a person to
read those lines; this table is that reading.

## Install

Claude Code:

```text
/plugin marketplace add JoaoPeixoto72/skill-auditor
/plugin install skill-auditor@skill-auditor
```

Other hosts: copy `skills/*` into the host's skills folder
(`~/.gemini/config/skills/` for Antigravity).

## Use

The wrappers resolve a working Python (not the Windows Store alias) and force
UTF-8. Paths are relative to each skill's folder (`${CLAUDE_SKILL_DIR}` in
Claude Code).

```bash
bash skills/skill-readiness-auditor/scripts/audit.sh <skill-or-repo> --format json > readiness.json
bash skills/skill-security-auditor/scripts/audit.sh <skill> --strict --format json > security.json
bash skills/skill-release-gate/scripts/gate.sh --readiness-report readiness.json \
  --security-report security.json --action install
```

## Tests

```bash
pip install pyyaml pytest
pytest
```

The suite runs without SkillSpector; `tests/test_pipeline.py` takes a skill
through all three owners, `tests/hooks/` drives both guards through the hook
protocol, and `tests/readiness/test_harness_checks.py` includes a self-audit:
this repository passes its own model-fit and harness checks.

As a CI step the wrappers exit `0` (eligible), `1` (any other verdict) or `2`
(could not run). As a Claude Code hook, exit 1 does not block — wrap the
command as `… || exit 2`.

## License

[MIT](LICENSE) © 2026 Joao Peixoto
