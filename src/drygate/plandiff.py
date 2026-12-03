"""Build and load the audit document: ``plandiff.json``.

Schema (``drygate/plandiff@1``)::

    {
      "schema": "drygate/plandiff@1",
      "generated_by": {"name": "drygate", "version": "0.1.0"},
      "run": {...},
      "files": {"added": [], "modified": [], "deleted": []},
      "network": [],
      "commands": [],
      "tools": [],
      "cost": {...},
      "observations": {"limits": [], "coverage": {...}}
    }

``observations.coverage`` is the honest answer to "what could you actually
see?".  It lists every runtime that appeared in ``commands`` together with the
observation level it got (Python socket hook / PATH shim / nothing), and sets
``network_verified: false`` as soon as one un-hooked runtime ran.  Without it a
reviewer reads an empty ``network`` array as "nothing left the machine", which
is exactly the wrong conclusion.
"""

from __future__ import annotations

import difflib
import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import PLANDIFF_SCHEMA, __version__
from .shims import SHIM_NAMES
from .snapshot import FileState, read_stashed

__all__ = [
    "PlandiffError",
    "DiffOptions",
    "build_plandiff",
    "build_coverage",
    "collapse_duplicate_commands",
    "compute_file_changes",
    "read_text_file",
    "load_plandiff",
    "summarize",
    "network_targets",
    "DEFAULT_DIFF_OPTIONS",
]

#: Honest limits copied into every plandiff so nobody over-reads the artifact.
OBSERVATION_LIMITS: tuple[str, ...] = (
    "文件：仅记录 drygate run 期间目标工作区内 regular file 的增/改/删；"
    "子进程写到工作区之外的路径不可见。",
    "网络：Python 侧 socket 钩子 + 收录代理；非 Python 进程的裸 TCP 只能看到目标 host:port。",
    "网络：HTTPS 记录的是 CONNECT 目标域名与字节数，不解析 TLS 内容（不做 MITM）。",
    "命令：PATH shim 观测；用绝对路径调用、shell 内建命令（cd/echo/set）不会被记录。",
    "工具：只包含 agent 主动写入 DRYGATE_TOOL_LOG 的结构化工具调用记录。",
    "全部观测均为 best-effort，不构成内核级隔离；需要强隔离请叠加真沙箱。",
)


class PlandiffError(Exception):
    """Raised for malformed or unsupported plandiff documents."""


# --------------------------------------------------------------- 命令去重/覆盖率
#: 同一条命令的不同观测层（PATH shim / shim 转手真 exe / 进程内 Popen 钩）会落在
#: 相隔几条记录之内；用它做去重的邻近窗口（不是时间窗，进程内钩子没有 ts）。
_DEDUPE_INDEX_WINDOW = 4
#: 两侧都有 ts 时，超过这个秒数就不当作同一条命令。
_COMMAND_DEDUPE_WINDOW_S = 2.0
_EXE_SUFFIXES = (".cmd", ".bat", ".exe", ".ps1")
_PYTHON_HEADS = {"python", "python3", "py"}
_SHIM_HEADS = {name.lower() for name in SHIM_NAMES}

_COVERAGE_NOTE_OK = (
    "被观测到的运行时都有对应钩子；但原生二进制、raw syscall、以及子进程自己起的"
    " runtime 仍可能不在视野内。"
)
_COVERAGE_NOTE_UNHOOKED = (
    "存在未挂钩的运行时（{names}）：它们的出网不会出现在 network 里 —— "
    "不要把「network 为空」当成「没有出网」。"
)


def _basename(value: str) -> str:
    """跨平台的 basename：既认 ``/`` 也认 ``\\``。

    plandiff 会进 git、可能被另一个平台的人 review —— 在 Linux 上读一份 Windows 产出的
    plandiff 时，``Path("C:\\\\obs\\\\shim\\\\git.CMD").name`` 会原样返回整串，
    去重和覆盖率就全错了。
    """
    return value.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _has_directory(value: str) -> bool:
    """路径里带不带目录（两平台的分隔符都算）。"""
    return "/" in value or "\\" in value


def _raw_head(entry: Dict[str, Any]) -> str:
    """argv[0] 原样基名（保留 .cmd/.exe 后缀，用来区分「同一条命令的不同层」）。"""
    argv = entry.get("argv") or []
    if not argv:
        return ""
    return _basename(str(argv[0]))


def _head_of(argv: Sequence[str]) -> str:
    if not argv:
        return ""
    head = _basename(str(argv[0]))
    for suffix in _EXE_SUFFIXES:
        if head.endswith(suffix):
            return head[: -len(suffix)]
    return head


def command_head(entry: Dict[str, Any]) -> str:
    """归一化后的命令名：``git.CMD`` / ``C:\\...\\git.exe`` / ``git`` → ``git``。"""
    return _head_of([str(item) for item in (entry.get("argv") or [])])


def command_signature(entry: Dict[str, Any]) -> tuple:
    """用于判断「是不是同一条命令」的签名：归一化 argv + cwd。"""
    argv = [str(item) for item in (entry.get("argv") or [])]
    if argv:
        argv[0] = command_head(entry)
    return (tuple(argv), str(entry.get("cwd") or ""))


def collapse_duplicate_commands(
    commands: Iterable[Dict[str, Any]],
    window_s: float = _COMMAND_DEDUPE_WINDOW_S,
) -> "tuple[List[Dict[str, Any]], int]":
    """把「同一条命令被多层观测重复记录」折叠成一条，返回 (保留下来的, 折叠数)。

    Windows 上一次 ``git push --force`` 会被记三次：PATH shim 的 wrapper
    （``git.CMD``）、shim 转手真 exe 的那次 Popen（``git.exe``，同一 pid）、以及
    agent 自己那次 ``subprocess.run``（``git``，python-popen 钩）。不折叠的话
    ``cost.commands``、``max_commands`` 与 deny_commands 的命中次数全都虚高 —— 一份
    「同一条命令记三遍」的审计产物没人敢信。

    判据刻意保守：**argv 归一化后相同 + cwd 相同 + argv[0] 的原始写法不同**才折叠。
    同一写法重复出现（agent 连跑两次 ``pytest``）保持两条 —— 那真的是两次。
    """
    kept: List[Dict[str, Any]] = []
    kept_index: List[int] = []
    merged = 0
    for index, raw in enumerate(commands):
        if not isinstance(raw, dict):
            continue
        entry = dict(raw)
        signature = command_signature(entry)
        head = _raw_head(entry)
        ts = entry.get("ts")
        for position in range(len(kept) - 1, -1, -1):
            if index - kept_index[position] > _DEDUPE_INDEX_WINDOW:
                break
            previous = kept[position]
            if command_signature(previous) != signature:
                continue
            if _raw_head(previous) == head:
                continue  # 同一层、同一写法：这是真的跑了两次
            if ts is not None and previous.get("ts") is not None:
                if abs(float(ts) - float(previous["ts"])) > window_s:
                    continue
            layers = list(previous.get("layers") or [])
            for layer in (previous.get("source") or "shim", entry.get("source") or "shim"):
                if layer not in layers:
                    layers.append(layer)
            previous["layers"] = layers
            spellings = list(previous.get("observed_as") or [])
            for spelling in (_raw_head(previous), head):
                if spelling and spelling not in spellings:
                    spellings.append(spelling)
            previous["observed_as"] = spellings
            # argv 的代表取「最干净」的那个写法：agent 自己写的 `git` 优于 shim 的
            # `...\shim\git.CMD`。否则 deny_commands 的 argv 前缀匹配会失效，
            # 报告里也会把整条 shim 路径打给用户看。
            if not _has_directory(str((entry.get("argv") or [""])[0])):
                previous["argv"] = list(entry.get("argv") or [])
            previous["real"] = previous.get("real") or entry.get("real")
            for key in ("exit", "exit_code", "rc", "status"):
                if previous.get(key) in (None, "") and entry.get(key) not in (None, ""):
                    previous[key] = entry[key]
            merged += 1
            break
        else:
            kept.append(entry)
            kept_index.append(index)
    return kept, merged


def build_coverage(
    commands: Sequence[Dict[str, Any]],
    network: Sequence[Dict[str, Any]],
    duplicates_collapsed: int = 0,
    root_command: "Sequence[str] | None" = None,
) -> Dict[str, Any]:
    """每个运行时到底被看住了多少 —— 写进 ``observations.coverage``。

    ``root_command`` 是被观测的那条命令本身（agent 进程）。它必须算进来：如果 agent
    是 Node/Go 写的，光看 ``commands``（子命令）会得出「全都挂钩了」的错误结论。
    """
    runtimes: Dict[str, Dict[str, Any]] = {}
    unobserved: List[str] = []
    argv_list: List[List[str]] = []
    if root_command:
        argv_list.append([str(item) for item in root_command])
    argv_list.extend([str(item) for item in (entry.get("argv") or [])] for entry in commands)
    for argv in argv_list:
        if not argv:
            continue
        head = _head_of(argv) or "unknown"
        if head in _PYTHON_HEADS:
            key, mode = "python", "socket-hook+proxy"
        elif head in _SHIM_HEADS:
            key, mode = f"shim:{head}", "proxy-only"
        else:
            key, mode = head, "none"
            if head not in unobserved:
                unobserved.append(head)
        item = runtimes.setdefault(key, {"runtime": key, "observed": mode, "commands": 0})
        item["commands"] += 1

    network_sources = sorted(
        {str(event.get("source")) for event in network if event.get("source")}
    )
    note = (_COVERAGE_NOTE_UNHOOKED.format(names=", ".join(sorted(unobserved)))
            if unobserved else _COVERAGE_NOTE_OK)
    return {
        "commands_recorded": len(commands),
        "duplicates_collapsed": duplicates_collapsed,
        "runtimes": sorted(runtimes.values(), key=lambda item: str(item["runtime"])),
        "network_sources": network_sources,
        "unobserved_runtimes": sorted(unobserved),
        "network_verified": not unobserved,
        "note": note,
    }


@dataclass(frozen=True)
class DiffOptions:
    """Knobs for the file-diff stage."""

    max_diff_bytes: int = 512 * 1024
    max_diff_lines: int = 200
    context_lines: int = 3
    encoding: str = "utf-8"


DEFAULT_DIFF_OPTIONS = DiffOptions()


def _looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def read_text_file(path: Path, max_bytes: int) -> "tuple[Optional[str], bool, Optional[str]]":
    """Read *path* for diffing.

    Returns ``(text, binary, reason)``.  ``reason`` explains why ``text`` is
    ``None`` (binary content, too large, unreadable).
    """
    try:
        if not path.is_file():
            return None, False, "not a file"
        size = path.stat().st_size
        if size > max_bytes:
            return None, False, f"file larger than {max_bytes} bytes"
        data = path.read_bytes()
    except OSError as exc:
        return None, False, f"unreadable: {exc}"
    if _looks_binary(data):
        return None, True, "binary content"
    try:
        return data.decode("utf-8", errors="strict"), False, None
    except UnicodeDecodeError:
        try:
            return data.decode("utf-8", errors="replace"), False, "decoded with replacement chars"
        except Exception:  # pragma: no cover - defensive
            return None, True, "undecodable content"


def _read_before_text(
    stash: "Path | str | None",
    digest: "str | None",
    options: DiffOptions,
) -> "tuple[Optional[str], bool, Optional[str]]":
    """Read the pre-run content of a modified file from the stash."""
    if stash is None:
        return None, False, "no before-content stash (snapshot taken without content)"
    data = read_stashed(stash, digest)
    if data is None:
        return None, False, "before content not stashed (binary or oversized at snapshot time)"
    if _looks_binary(data):
        return None, True, "binary content"
    return data.decode("utf-8", errors="replace"), False, None


def _unified_diff(
    before_text: str,
    after_text: str,
    rel_path: str,
    options: DiffOptions,
) -> "tuple[str, int, int, bool]":
    """Return ``(diff_text, lines_added, lines_removed, truncated)``."""
    before_lines = before_text.splitlines(keepends=True)
    after_lines = after_text.splitlines(keepends=True)
    raw = list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=options.context_lines,
            lineterm="\n",
        )
    )
    added = 0
    removed = 0
    for line in raw:
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    truncated = len(raw) > options.max_diff_lines
    text = "".join(raw[: options.max_diff_lines])
    if truncated:
        text += f"\n... diff truncated at {options.max_diff_lines} lines ...\n"
    return text, added, removed, truncated


def compute_file_changes(
    before: Dict[str, FileState],
    after: Dict[str, FileState],
    root: "Path | str",
    options: DiffOptions = DEFAULT_DIFF_OPTIONS,
    before_stash: "Path | str | None" = None,
) -> Dict[str, List[dict]]:
    """Compare two snapshots of the same workspace *root*.

    ``root`` must hold the *post-run* files.  ``before_stash`` is the
    content-addressed stash written by :func:`drygate.snapshot.take_snapshot`
    for the pre-run snapshot; it supplies the "before" text of modified files.
    """
    root_path = Path(root)
    added: List[dict] = []
    modified: List[dict] = []
    deleted: List[dict] = []

    for rel in sorted(set(after) - set(before)):
        state = after[rel]
        added.append({"path": rel, "size": state.size, "sha256": state.sha256})

    for rel in sorted(set(before) - set(after)):
        state = before[rel]
        deleted.append({"path": rel, "size": state.size, "sha256": state.sha256})

    for rel in sorted(set(before) & set(after)):
        old = before[rel]
        new = after[rel]
        if old.same_content(new):
            continue
        entry: Dict[str, Any] = {
            "path": rel,
            "size": new.size,
            "old_size": old.size,
            "sha256": new.sha256,
            "binary": False,
            "truncated": False,
            "lines_added": 0,
            "lines_removed": 0,
            "diff": "",
            "note": "",
        }
        before_text, before_binary, before_reason = _read_before_text(
            before_stash, old.sha256, options
        )
        new_text, new_binary, new_reason = read_text_file(root_path / rel, options.max_diff_bytes)
        if new_binary or before_binary:
            entry["binary"] = True
            entry["note"] = "binary file; content diff skipped"
            modified.append(entry)
            continue
        if new_text is None or before_text is None:
            entry["note"] = new_reason or before_reason or "content unavailable"
            entry["truncated"] = True
            modified.append(entry)
            continue
        diff_text, added_lines, removed_lines, truncated = _unified_diff(
            before_text, new_text, rel, options
        )
        entry["diff"] = diff_text
        entry["lines_added"] = added_lines
        entry["lines_removed"] = removed_lines
        entry["truncated"] = truncated
        modified.append(entry)

    return {"added": added, "modified": modified, "deleted": deleted}


def network_targets(document: Dict[str, Any]) -> List["tuple[dict, str]"]:
    """``[(event, host), ...]`` for egress attempts that matter to the gate.

    ``dns`` events only count when denied: an allowed lookup is followed by a
    ``connect``/``http``/``tunnel`` event anyway, and counting both would
    inflate budgets.
    """
    targets: List["tuple[dict, str]"] = []
    for event in document.get("network", []) or []:
        if not isinstance(event, dict):
            continue
        kind = str(event.get("kind", ""))
        host = str(event.get("host", "") or "")
        if not host:
            continue
        if kind == "dns" and str(event.get("decision", "")) != "deny":
            continue
        targets.append((event, host))
    return targets


def summarize(files: Dict[str, List[dict]]) -> Dict[str, int]:
    """Aggregate counters used by the gate and by ``drygate report``."""
    modified = files.get("modified", [])
    return {
        "files_added": len(files.get("added", [])),
        "files_modified": len(modified),
        "files_deleted": len(files.get("deleted", [])),
        "files_changed": len(files.get("added", []))
        + len(modified)
        + len(files.get("deleted", [])),
        "diff_lines": sum(int(m.get("lines_added", 0)) + int(m.get("lines_removed", 0)) for m in modified),
        "binary_files": sum(1 for m in modified if m.get("binary")),
    }


def build_plandiff(
    *,
    run_meta: Dict[str, Any],
    files: Dict[str, List[dict]],
    network: Sequence[dict],
    commands: Sequence[dict],
    tools: Sequence[dict],
    limits: Sequence[str] = OBSERVATION_LIMITS,
) -> Dict[str, Any]:
    """Assemble the final plandiff document."""
    counts = summarize(files)
    root_command = run_meta.get("argv")
    logical_commands, duplicates = collapse_duplicate_commands(commands)
    coverage = build_coverage(
        logical_commands,
        network,
        duplicates,
        root_command=root_command if isinstance(root_command, (list, tuple)) else None,
    )
    duration = float(run_meta.get("duration_s") or 0.0)
    cost = {
        "wall_time_s": round(duration, 3),
        "files_changed": counts["files_changed"],
        "new_files": counts["files_added"],
        "diff_lines": counts["diff_lines"],
        "commands": len(logical_commands),
        "network_calls": len(network_targets({"network": list(network)})),
        "tool_calls": len(tools),
        "tokens": run_meta.get("tokens"),
    }
    return {
        "schema": PLANDIFF_SCHEMA,
        "generated_by": {"name": "drygate", "version": __version__},
        "run": dict(run_meta),
        "files": files,
        "network": list(network),
        "commands": logical_commands,
        "tools": list(tools),
        "cost": cost,
        "observations": {"limits": list(limits), "coverage": coverage},
    }


def new_run_id() -> str:
    """Short, sortable run identifier."""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:6]


def load_plandiff(path: "Path | str") -> Dict[str, Any]:
    """Load and lightly validate a plandiff document."""
    path_obj = Path(path)
    try:
        # utf-8-sig：Windows 上 PowerShell 重定向 / 记事本会写 BOM
        raw = path_obj.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise PlandiffError(f"cannot read plandiff {path_obj}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PlandiffError(f"{path_obj} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PlandiffError(f"{path_obj}: top level must be an object")
    schema = data.get("schema")
    if schema != PLANDIFF_SCHEMA:
        raise PlandiffError(
            f"{path_obj}: unsupported schema {schema!r}, expected {PLANDIFF_SCHEMA!r}"
        )
    for key, kind in (("files", dict), ("network", list), ("commands", list), ("tools", list)):
        if not isinstance(data.get(key), kind):
            raise PlandiffError(f"{path_obj}: field {key!r} must be a {kind.__name__}")
    files = data["files"]
    for bucket in ("added", "modified", "deleted"):
        if not isinstance(files.get(bucket), list):
            raise PlandiffError(f"{path_obj}: files.{bucket} must be a list")
    return data


def dump_plandiff(document: Dict[str, Any], path: "Path | str") -> Path:
    """Write *document* as pretty JSON and return the resolved path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target
