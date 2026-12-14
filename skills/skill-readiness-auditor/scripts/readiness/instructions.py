"""Model-fit checks for any Markdown file that instructs a model, not only a SKILL.md.

An agent file (`.claude/agents/*.md`), a CLAUDE.md or a brief is not an Agent Skill:
the format, trigger and resource checks do not apply to it. Only the checks that
read the words do: the profile phrases, all-caps emphasis and bare "never" lines.
Opt-in (`--instructions`); the auditor never goes looking for these files.
"""

from __future__ import annotations

from pathlib import Path

from .checks_content import check_model_fit
from .checks_harness import check_bare_never, check_emphasis
from .files import read_text
from .model import Finding


def instruction_paths(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(p for p in path.rglob("*.md") if p.is_file())


def audit_instructions(path: Path, profile: str) -> dict[Path, list[Finding]]:
    """Findings per file, in the profile given (the files carry no `model:` to resolve)."""
    source = "--model" if profile != "generic" else "fallback"
    results: dict[Path, list[Finding]] = {}
    for file in instruction_paths(path):
        text = read_text(file)
        if text is None:
            continue
        findings: list[Finding] = []
        check_model_fit(file, text, profile, source, findings)
        check_emphasis(file, text, profile, source, findings)
        check_bare_never(file, text, profile, findings)
        results[file] = findings
    return results
