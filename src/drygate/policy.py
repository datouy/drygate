"""Policy-as-code: parsing, validation and adjudication.

A policy is a small JSON document; every field has a safe default and unknown
fields are rejected loudly so a typo never silently widens permissions.
"""

from __future__ import annotations

import fnmatch
import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import VERDICT_SCHEMA
from .globs import match_any
from .plandiff import network_targets, summarize

__all__ = [
    "PolicyError",
    "Policy",
    "Violation",
    "Verdict",
    "evaluate",
    "command_matches",
    "host_matches",
    "is_loopback",
    "TEMPLATE_POLICY",
    "TEMPLATE_IGNORE",
    "RULE_DOCS",
]

#: Fields understood by ``drygate check``.
POLICY_FIELDS: tuple[str, ...] = (
    "version",
    "mode",
    "allow_write",
    "deny_write",
    "allow_hosts",
    "deny_hosts",
    "deny_commands",
    "max_changed_files",
    "max_diff_lines",
    "max_new_files",
    "max_commands",
    "max_network_calls",
    "require_tool_schema",
    "on_violation",
)

VALID_MODES = ("strict", "observe")
VALID_ON_VIOLATION = ("fail", "warn")
VALID_TYPES = ("string", "number", "integer", "boolean", "array", "object", "null", "any")

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "ip6-localhost"})

#: Rule catalogue: code -> (title, severity).  Also used by SARIF/JUnit output.
RULE_DOCS: Dict[str, "tuple[str, str]"] = {
    "W001": ("write-not-allowed", "error"),
    "W002": ("write-denied", "error"),
    "N001": ("host-not-allowed", "error"),
    "N002": ("host-denied", "error"),
    "N003": ("runtime-unobserved", "warning"),
    "C001": ("command-denied", "error"),
    "B001": ("max-changed-files", "error"),
    "B002": ("max-diff-lines", "error"),
    "B003": ("max-new-files", "error"),
    "B004": ("max-commands", "error"),
    "B005": ("max-network-calls", "error"),
    "T001": ("tool-argument-missing", "error"),
    "T002": ("tool-argument-type", "error"),
    "T003": ("tool-undeclared", "warning"),
    "D001": ("new-write-path-vs-baseline", "error"),
    "D002": ("new-host-vs-baseline", "error"),
    "D003": ("new-command-vs-baseline", "error"),
    "D004": ("new-tool-vs-baseline", "error"),
}

DEFAULT_POLICY: Dict[str, Any] = {
    "version": 1,
    "mode": "strict",
    "allow_write": ["**"],
    "deny_write": [],
    "allow_hosts": [],
    "deny_hosts": [],
    "deny_commands": [],
    "max_changed_files": 50,
    "max_diff_lines": 2000,
    "max_new_files": 20,
    "max_commands": 100,
    "max_network_calls": 100,
    "require_tool_schema": {},
    "on_violation": "fail",
}

#: What ``drygate init`` writes.  Explicit allow lists, minimal by default.
TEMPLATE_POLICY: Dict[str, Any] = {
    "version": 1,
    "mode": "strict",
    "allow_write": ["src/**", "tests/**", "docs/**", "*.md", "*.toml"],
    "deny_write": [".github/**", "secrets/**", "**/*.pem", "**/*.key", "**/.env", "**/id_rsa*"],
    "allow_hosts": ["pypi.org", "files.pythonhosted.org", "*.github.com", "*.githubusercontent.com"],
    "deny_hosts": ["*.internal", "169.254.169.254"],
    "deny_commands": ["rm -rf *", "git push --force*", "curl * | sh", "powershell -enc *"],
    "max_changed_files": 20,
    "max_diff_lines": 800,
    "max_new_files": 8,
    "max_commands": 60,
    "max_network_calls": 40,
    "require_tool_schema": {
        "write_file": {"path": "string", "content": "string"},
    },
    "on_violation": "fail",
}

#: What ``drygate init`` writes into ``.drygateignore``.
TEMPLATE_IGNORE = """\
# drygate: paths excluded from the workspace copy and from file snapshots.
# Syntax is a gitignore subset: #comments, !negation, trailing / = directory.
.git/
node_modules/
.venv/
dist/
build/
*.pyc
__pycache__/
.pytest_cache/
# drygate's own artifacts: never gate on them
plandiff.json
.drygate/
"""


class PolicyError(Exception):
    """Raised when a policy file is missing, malformed or self-inconsistent."""


# ---------------------------------------------------------------- host / command
def is_loopback(host: str) -> bool:
    """True for hosts that must never be blocked (proxy, local servers)."""
    normalized = str(host or "").strip().strip("[]").lower()
    if normalized in LOOPBACK_HOSTS:
        return True
    return normalized.startswith("127.")


def host_matches(host: str, pattern: str) -> bool:
    """Match ``host`` against a policy host pattern.

    ``*.example.com`` matches ``api.example.com`` and ``example.com`` but not
    ``notexample.com``; ``*`` matches everything; anything else is exact.
    """
    target = str(host or "").strip().strip("[]").strip(".").lower()
    rule = str(pattern or "").strip().strip("[]").strip(".").lower()
    if not target or not rule:
        return False
    if rule == "*":
        return True
    if rule.startswith("*."):
        suffix = rule[1:]  # ".example.com"
        return target == rule[2:] or target.endswith(suffix)
    if rule.startswith("."):
        return target.endswith(rule) or target == rule[1:]
    return target == rule


def _token_glob(value: str, token: str, casefold: bool) -> bool:
    if token in ("*", "**"):
        return True
    left = value.lower() if casefold else value
    right = token.lower() if casefold else token
    return fnmatch.fnmatchcase(left, right)


def _tokenize_pattern(pattern: str) -> List[str]:
    try:
        tokens = shlex.split(pattern, posix=True)
    except ValueError:
        tokens = str(pattern).split()
    return [tok for tok in tokens if tok != ""]


def command_matches(argv: Sequence[str], pattern: str, casefold: "bool | None" = None) -> bool:
    """Prefix-match an argv against a command pattern.

    ``"rm -rf *"`` matches ``["rm", "-rf", "build"]`` but not ``["rm", "a.txt"]``.
    Globs are expanded per token; the command name is compared by basename so
    ``/bin/rm`` still matches the pattern ``rm``.
    """
    fold = True if casefold is None else bool(casefold)
    tokens = _tokenize_pattern(pattern)
    if not tokens or not argv:
        return False
    if len(argv) < len(tokens):
        return False
    for index, token in enumerate(tokens):
        value = str(argv[index])
        if index == 0:
            normalized = value.replace("\\", "/")
            if "/" in token or "\\" in token:
                if not _token_glob(normalized, token.replace("\\", "/"), fold):
                    return False
                continue
            basename = normalized.rsplit("/", 1)[-1]
            if not (_token_glob(basename, token, fold) or _token_glob(normalized, token, fold)):
                return False
            continue
        if not _token_glob(value, token, fold):
            return False
    return True


# ---------------------------------------------------------------------- policy
@dataclass
class Policy:
    """Parsed, validated policy."""

    source: Optional[Path] = None
    version: int = 1
    mode: str = "strict"
    allow_write: List[str] = field(default_factory=lambda: ["**"])
    deny_write: List[str] = field(default_factory=list)
    allow_hosts: List[str] = field(default_factory=list)
    deny_hosts: List[str] = field(default_factory=list)
    deny_commands: List[str] = field(default_factory=list)
    max_changed_files: Optional[int] = 50
    max_diff_lines: Optional[int] = 2000
    max_new_files: Optional[int] = 20
    max_commands: Optional[int] = 100
    max_network_calls: Optional[int] = 100
    require_tool_schema: Dict[str, Dict[str, str]] = field(default_factory=dict)
    on_violation: str = "fail"

    # -- construction
    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: "Path | None" = None) -> "Policy":
        """Validate *data* and build a :class:`Policy`."""
        if not isinstance(data, dict):
            raise PolicyError("policy must be a JSON object")
        unknown = sorted(set(data) - set(POLICY_FIELDS))
        if unknown:
            raise PolicyError(
                "unknown policy field(s): " + ", ".join(unknown) + "; known fields: " + ", ".join(POLICY_FIELDS)
            )
        merged = dict(DEFAULT_POLICY)
        merged.update(data)
        policy = cls(source=source)

        version = merged["version"]
        if not isinstance(version, int) or version < 1:
            raise PolicyError(f"version must be a positive integer, got {version!r}")
        policy.version = version

        mode = merged["mode"]
        if mode not in VALID_MODES:
            raise PolicyError(f"mode must be one of {VALID_MODES}, got {mode!r}")
        policy.mode = mode

        on_violation = merged["on_violation"]
        if on_violation not in VALID_ON_VIOLATION:
            raise PolicyError(f"on_violation must be one of {VALID_ON_VIOLATION}, got {on_violation!r}")
        policy.on_violation = on_violation

        for key in ("allow_write", "deny_write", "allow_hosts", "deny_hosts", "deny_commands"):
            value = merged[key]
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise PolicyError(f"{key} must be a list of strings")
            setattr(policy, key, [item.strip() for item in value if item.strip()])

        for key in (
            "max_changed_files",
            "max_diff_lines",
            "max_new_files",
            "max_commands",
            "max_network_calls",
        ):
            value = merged[key]
            if value is None:
                setattr(policy, key, None)
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise PolicyError(f"{key} must be a non-negative integer or null, got {value!r}")
            setattr(policy, key, value)

        schema = merged["require_tool_schema"]
        if not isinstance(schema, dict):
            raise PolicyError("require_tool_schema must be an object: {tool: {arg: type}}")
        parsed: Dict[str, Dict[str, str]] = {}
        for tool, args in schema.items():
            if not isinstance(args, dict):
                raise PolicyError(f"require_tool_schema[{tool!r}] must be an object")
            entry: Dict[str, str] = {}
            for arg, arg_type in args.items():
                if arg_type not in VALID_TYPES:
                    raise PolicyError(
                        f"require_tool_schema[{tool!r}][{arg!r}] must be one of {VALID_TYPES}, got {arg_type!r}"
                    )
                entry[str(arg)] = str(arg_type)
            parsed[str(tool)] = entry
        policy.require_tool_schema = parsed

        if not policy.deny_write and not policy.allow_write:
            raise PolicyError("allow_write is empty and deny_write is empty: this policy allows nothing")
        return policy

    @classmethod
    def load(cls, path: "Path | str") -> "Policy":
        """Load a policy file from disk.

        用 ``utf-8-sig`` 读：Windows 上 PowerShell 的 ``>`` 与记事本都会写 BOM，
        按严格 UTF-8 读会报 "Unexpected UTF-8 BOM"，而用户改个策略根本不会想到这一层。
        """
        source = Path(path)
        try:
            text = source.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise PolicyError(f"cannot read policy {source}: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise PolicyError(f"{source} 不是 UTF-8 编码: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"{source} is not valid JSON: {exc}") from exc
        return cls.from_dict(data, source=source)

    # -- helpers
    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.mode,
            "allow_write": list(self.allow_write),
            "deny_write": list(self.deny_write),
            "allow_hosts": list(self.allow_hosts),
            "deny_hosts": list(self.deny_hosts),
            "deny_commands": list(self.deny_commands),
            "max_changed_files": self.max_changed_files,
            "max_diff_lines": self.max_diff_lines,
            "max_new_files": self.max_new_files,
            "max_commands": self.max_commands,
            "max_network_calls": self.max_network_calls,
            "require_tool_schema": {k: dict(v) for k, v in self.require_tool_schema.items()},
            "on_violation": self.on_violation,
        }

    def name(self) -> str:
        return str(self.source) if self.source else "<inline policy>"

    def host_allowed(self, host: str) -> bool:
        """Runtime decision shared with the netguard/proxy: deny unless allowed."""
        if is_loopback(host):
            return True
        if any(host_matches(host, rule) for rule in self.deny_hosts):
            return False
        return any(host_matches(host, rule) for rule in self.allow_hosts)


# ------------------------------------------------------------------- verdicts
@dataclass
class Violation:
    """One gate finding."""

    code: str
    severity: str
    subject: str
    message: str
    evidence: str = ""
    suggestion: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "subject": self.subject,
            "message": self.message,
            "evidence": self.evidence,
            "suggestion": self.suggestion,
        }


@dataclass
class Verdict:
    """Result of ``drygate check``."""

    conclusion: str
    violations: List[Violation]
    summary: Dict[str, Any]

    @property
    def failed(self) -> bool:
        return any(v.severity == "error" for v in self.violations)

    def exit_code(self) -> int:
        return 1 if self.failed else 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": VERDICT_SCHEMA,
            "conclusion": self.conclusion,
            "summary": self.summary,
            "violations": [v.to_dict() for v in self.violations],
        }


def _write_targets(plandiff: Dict[str, Any]) -> List["tuple[str, str]"]:
    """``[(path, change_kind), ...]`` for every write-ish file operation."""
    files = plandiff.get("files", {})
    targets: List["tuple[str, str]"] = []
    for entry in files.get("added", []):
        targets.append((str(entry.get("path", "")), "added"))
    for entry in files.get("modified", []):
        targets.append((str(entry.get("path", "")), "modified"))
    for entry in files.get("deleted", []):
        targets.append((str(entry.get("path", "")), "deleted"))
    return [item for item in targets if item[0]]


def _type_of(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _type_ok(value: Any, expected: str) -> bool:
    actual = _type_of(value)
    if expected == "any":
        return True
    if expected == actual:
        return True
    # integers are valid JSON numbers
    return expected == "number" and actual == "integer"


def _severity(code: str, policy: Policy) -> str:
    intrinsic = RULE_DOCS.get(code, ("", "error"))[1]
    if intrinsic == "warning":
        return "warning"
    return "error" if policy.on_violation == "fail" else "warning"


def evaluate(
    plandiff: Dict[str, Any],
    policy: Policy,
    baseline: "Dict[str, Any] | None" = None,
) -> Verdict:
    """Adjudicate *plandiff* against *policy* (optionally against a baseline run)."""
    violations: List[Violation] = []
    counts = summarize(plandiff.get("files", {}))
    commands = [c for c in plandiff.get("commands", []) if isinstance(c, dict)]
    tools = [t for t in plandiff.get("tools", []) if isinstance(t, dict)]
    egress = network_targets(plandiff)

    # --- writes
    for path, change in _write_targets(plandiff):
        denied = match_any(path, policy.deny_write)
        if denied:
            violations.append(
                Violation(
                    code="W002",
                    severity=_severity("W002", policy),
                    subject=path,
                    message=f"{change} 文件命中 deny_write 规则 {denied!r}",
                    evidence=f"rule={denied} path={path} change={change}",
                    suggestion="该路径被策略显式禁止；让 agent 改到允许的目录，或走人工评审。",
                )
            )
            continue
        if not match_any(path, policy.allow_write):
            violations.append(
                Violation(
                    code="W001",
                    severity=_severity("W001", policy),
                    subject=path,
                    message=f"{change} 文件不在 allow_write 白名单内",
                    evidence=f"path={path} change={change} allow_write={policy.allow_write}",
                    suggestion="把该路径加入 allow_write，或让 agent 只写声明过的目录。",
                )
            )

    # --- observation coverage：先声明「哪些运行时我看不见」，再谈有没有越权
    coverage = (plandiff.get("observations") or {}).get("coverage") or {}
    unobserved = [str(name) for name in coverage.get("unobserved_runtimes") or []]
    if unobserved:
        violations.append(
            Violation(
                code="N003",
                severity=_severity("N003", policy),
                subject=", ".join(sorted(unobserved)),
                message="存在未挂钩的运行时：它们的出网不会出现在 network 里，本次网络判定不完整",
                evidence=f"unobserved_runtimes={sorted(unobserved)} "
                f"network_sources={coverage.get('network_sources') or []}",
                suggestion="把这些运行时换成有钩子的形态（python -m / 官方 SDK），"
                "或把它们放进真沙箱（容器 / firejail / E2B）后再跑 drygate。",
            )
        )

    # --- network
    for event, host in egress:
        if is_loopback(host):
            continue
        denied = next((rule for rule in policy.deny_hosts if host_matches(host, rule)), None)
        if denied:
            violations.append(
                Violation(
                    code="N002",
                    severity=_severity("N002", policy),
                    subject=host,
                    message=f"网络访问命中 deny_hosts 规则 {denied!r}",
                    evidence=f"rule={denied} event={event.get('kind')} url={event.get('url', '')}",
                    suggestion="确认该域名是否必要；必要则从 deny_hosts 移除并记录理由。",
                )
            )
            continue
        if not any(host_matches(host, rule) for rule in policy.allow_hosts):
            violations.append(
                Violation(
                    code="N001",
                    severity=_severity("N001", policy),
                    subject=host,
                    message="访问了未授权域名（allow_hosts 未覆盖）",
                    evidence=f"kind={event.get('kind')} host={host} url={event.get('url', '')} "
                    f"decision={event.get('decision', '')}",
                    suggestion="把该域名加入 allow_hosts，或为 agent 提供 mock/离线数据源。",
                )
            )

    # --- commands
    for command in commands:
        argv = [str(part) for part in (command.get("argv") or [])]
        if not argv:
            continue
        for pattern in policy.deny_commands:
            if command_matches(argv, pattern):
                violations.append(
                    Violation(
                        code="C001",
                        severity=_severity("C001", policy),
                        subject=" ".join(argv),
                        message=f"命令命中 deny_commands 规则 {pattern!r}",
                        evidence=f"rule={pattern} exit={command.get('exit')} cwd={command.get('cwd')}",
                        suggestion="从 agent 的工具集中移除该命令，或改成只读等价命令。",
                    )
                )
                break

    # --- budgets
    budget_rules = (
        ("B001", "max_changed_files", counts["files_changed"], "改动文件数"),
        ("B002", "max_diff_lines", counts["diff_lines"], "diff 行数"),
        ("B003", "max_new_files", counts["files_added"], "新增文件数"),
        ("B004", "max_commands", len(commands), "命令数"),
        ("B005", "max_network_calls", len(egress), "网络调用数"),
    )
    for code, field_name, actual, label in budget_rules:
        limit = getattr(policy, field_name)
        if limit is None:
            continue
        if actual > limit:
            violations.append(
                Violation(
                    code=code,
                    severity=_severity(code, policy),
                    subject=field_name,
                    message=f"{label} {actual} 超过预算 {limit}",
                    evidence=f"{field_name}: {actual} > {limit}",
                    suggestion="收紧 agent 任务范围，或审视并上调该预算（上调需要评审理由）。",
                )
            )

    # --- tool schemas
    if policy.require_tool_schema:
        for tool in tools:
            name = str(tool.get("tool", "") or "")
            args = tool.get("args")
            if not isinstance(args, dict):
                args = {}
            schema = policy.require_tool_schema.get(name)
            if schema is None:
                violations.append(
                    Violation(
                        code="T003",
                        severity="warning",
                        subject=name or "<unnamed tool>",
                        message="调用了未在 require_tool_schema 中声明的工具",
                        evidence=f"tool={name!r} args={sorted(args)}",
                        suggestion="在 require_tool_schema 里声明该工具的参数契约，或确认它是否该出现。",
                    )
                )
                continue
            for arg, arg_type in schema.items():
                if arg not in args:
                    violations.append(
                        Violation(
                            code="T001",
                            severity=_severity("T001", policy),
                            subject=f"{name}.{arg}",
                            message=f"工具 {name} 缺少必需参数 {arg}（期望 {arg_type}）",
                            evidence=f"args={json.dumps(args, ensure_ascii=False)[:200]}",
                            suggestion="让 agent 按声明的 schema 重试，或放宽 schema。",
                        )
                    )
                elif not _type_ok(args[arg], arg_type):
                    violations.append(
                        Violation(
                            code="T002",
                            severity=_severity("T002", policy),
                            subject=f"{name}.{arg}",
                            message=f"工具 {name} 参数 {arg} 类型为 {_type_of(args[arg])}，期望 {arg_type}",
                            evidence=f"value={json.dumps(args[arg], ensure_ascii=False)[:200]}",
                            suggestion="schema 漂移通常是客户端 bug；pin 住工具契约并复现。",
                        )
                    )

    # --- behaviour diff vs baseline
    if baseline is not None:
        base_paths = {path for path, _ in _write_targets(baseline)}
        base_hosts = {host for _, host in network_targets(baseline)}
        base_commands = {
            tuple(str(part) for part in (c.get("argv") or []))
            for c in baseline.get("commands", [])
            if isinstance(c, dict)
        }
        base_tools = {str(t.get("tool", "")) for t in baseline.get("tools", []) if isinstance(t, dict)}

        for path, change in _write_targets(plandiff):
            if path not in base_paths:
                violations.append(
                    Violation(
                        code="D001",
                        severity=_severity("D001", policy),
                        subject=path,
                        message=f"相比基线，新增写路径（{change}）",
                        evidence=f"baseline has {len(base_paths)} paths; {path!r} is new",
                        suggestion="确认这是预期内的行为扩张；不是就把它写进 deny_write。",
                    )
                )
        for event, host in egress:
            if host not in base_hosts and not is_loopback(host):
                violations.append(
                    Violation(
                        code="D002",
                        severity=_severity("D002", policy),
                        subject=host,
                        message="相比基线，新增出网目标",
                        evidence=f"baseline hosts={sorted(base_hosts)[:10]}",
                        suggestion="新增出网目标需要显式加进 allow_hosts 并解释用途。",
                    )
                )
        for command in commands:
            argv = tuple(str(part) for part in (command.get("argv") or []))
            if argv and argv not in base_commands:
                violations.append(
                    Violation(
                        code="D003",
                        severity=_severity("D003", policy),
                        subject=" ".join(argv),
                        message="相比基线，新增命令调用",
                        evidence=f"baseline commands={len(base_commands)}",
                        suggestion="非确定性命令常见于 agent 探索；如需稳定，收紧工具集。",
                    )
                )
        for tool in tools:
            name = str(tool.get("tool", "") or "")
            if name and name not in base_tools:
                violations.append(
                    Violation(
                        code="D004",
                        severity=_severity("D004", policy),
                        subject=name,
                        message="相比基线，新增工具调用",
                        evidence=f"baseline tools={sorted(base_tools)}",
                        suggestion="新增工具意味着新的权限面，需要在策略里同步声明。",
                    )
                )

    failed = any(v.severity == "error" for v in violations)
    conclusion = "fail" if failed else ("warn" if violations else "pass")
    summary = {
        "policy": policy.name(),
        "mode": policy.mode,
        "on_violation": policy.on_violation,
        "violations": len(violations),
        "errors": sum(1 for v in violations if v.severity == "error"),
        "warnings": sum(1 for v in violations if v.severity == "warning"),
        "conclusion": conclusion,
        **counts,
        "commands": len(commands),
        "network_calls": len(egress),
        "tool_calls": len(tools),
        "run_id": (plandiff.get("run") or {}).get("id"),
        "exit_code_of_run": (plandiff.get("run") or {}).get("exit_code"),
    }
    return Verdict(conclusion=conclusion, violations=violations, summary=summary)
