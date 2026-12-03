"""Ignore rules for workspace copying and file snapshots.

``.drygateignore`` and ``.gitignore`` are both honoured with a *simplified*
gitignore subset: comments (``#``), blank lines, negation (``!pattern``),
leading ``/`` (anchored at the workspace root) and trailing ``/``
(directory-only rule).  Wildcards are matched by :mod:`drygate.globs`.

A handful of built-in excludes always applies because copying or hashing
``.git`` / ``node_modules`` / virtualenvs is never what the user wants.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .globs import match_path, normalize_path

__all__ = ["IgnoreRules", "BUILTIN_IGNORES", "load_ignore_rules"]

#: Always skipped, unless a project explicitly negates them.
BUILTIN_IGNORES: tuple[str, ...] = (
    ".git/",
    ".hg/",
    ".svn/",
    ".drygate/",
    # 编排层（agentstack）的 run 目录：里面有台账、日志和复制出来的工作区，
    # 快照它既没意义，又会让「agent 改了什么」被自己写出来的文件污染。
    ".agentstack/",
    ".replaykit/",
    "node_modules/",
    "*.pyc",
    "__pycache__/",
    ".venv/",
    "venv/",
    "env/",
    "dist/",
    "build/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".tox/",
    ".DS_Store",
    "*.egg-info/",
    ".coverage",
)

#: Files read when building the ignore set for a workspace root.
IGNORE_FILES: tuple[str, ...] = (".drygateignore", ".gitignore")


@dataclass(frozen=True)
class _Rule:
    pattern: str
    negated: bool = False
    dir_only: bool = False


class IgnoreRules:
    """An ordered matcher list; the last matching rule wins (gitignore style)."""

    def __init__(self, patterns: "Iterable[str] | None" = None) -> None:
        self._rules: list[_Rule] = []
        for raw in patterns or ():
            self.add(raw)

    def add(self, raw: str) -> None:
        """Append one ignore-file line (comments/blank lines are ignored)."""
        line = str(raw).strip()
        if not line or line.startswith("#"):
            return
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        dir_only = line.endswith("/")
        if line.startswith("/"):
            line = line[1:]
        if not line:
            return
        self._rules.append(_Rule(normalize_path(line), negated, dir_only))

    def __len__(self) -> int:
        return len(self._rules)

    def __bool__(self) -> bool:
        return bool(self._rules)

    def patterns(self) -> list[str]:
        """Return the parsed rules as ``["!?pattern", ...]`` for diagnostics."""
        return [
            ("!" if rule.negated else "") + rule.pattern + ("/" if rule.dir_only else "")
            for rule in self._rules
        ]

    def _match_one(self, relpath: str, is_dir: bool) -> "bool | None":
        """``True`` ignored, ``False`` explicitly un-ignored, ``None`` no rule."""
        verdict: "bool | None" = None
        for rule in self._rules:
            if rule.dir_only and not is_dir:
                continue
            if match_path(relpath, rule.pattern):
                verdict = not rule.negated
        return verdict

    def is_ignored(self, relpath: "str | Path", is_dir: bool = False) -> bool:
        """True when *relpath* (or any of its parents) is ignored."""
        path = normalize_path(relpath)
        if not path or path == ".":
            return False
        parts = path.split("/")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            prefix_is_dir = is_dir or index < len(parts)
            verdict = self._match_one(prefix, prefix_is_dir)
            if verdict is True:
                return True
            if verdict is False and index == len(parts):
                return False
        return False

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return f"IgnoreRules({len(self._rules)} rules)"


def load_ignore_rules(
    root: "Path | str",
    extra_files: Sequence[str] = IGNORE_FILES,
    include_builtin: bool = True,
) -> IgnoreRules:
    """Build an :class:`IgnoreRules` for *root* from built-ins + ignore files.

    Missing files are not an error; unreadable files raise :class:`OSError`
    through the caller so the CLI can report a real problem.
    """
    root_path = Path(root)
    rules = IgnoreRules(BUILTIN_IGNORES if include_builtin else ())
    for name in extra_files:
        candidate = root_path / name
        try:
            if not candidate.is_file():
                continue
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - filesystem edge
            raise OSError(f"cannot read {candidate}: {exc}") from exc
        for line in text.splitlines():
            rules.add(line)
    return rules
