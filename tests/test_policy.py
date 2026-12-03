"""Policy parsing/validation tests plus the adjudication matrix."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from drygate.policy import (
    POLICY_FIELDS,
    TEMPLATE_POLICY,
    Policy,
    PolicyError,
    command_matches,
    evaluate,
    host_matches,
    is_loopback,
)


def _plandiff(**overrides) -> dict:
    """Minimal valid plandiff for gate tests."""
    document = {
        "schema": "drygate/plandiff@1",
        "run": {"id": "test-run", "exit_code": 0, "duration_s": 1.0},
        "files": {"added": [], "modified": [], "deleted": []},
        "network": [],
        "commands": [],
        "tools": [],
        "cost": {},
        "observations": {"limits": []},
    }
    document.update(overrides)
    return document


class PolicyParsingTests(unittest.TestCase):
    def test_template_policy_is_valid(self) -> None:
        policy = Policy.from_dict(TEMPLATE_POLICY)
        self.assertEqual(policy.on_violation, "fail")
        self.assertEqual(policy.version, 1)
        self.assertIn("write_file", policy.require_tool_schema)

    def test_full_round_trip(self) -> None:
        policy = Policy.from_dict(TEMPLATE_POLICY)
        again = Policy.from_dict(policy.to_dict())
        self.assertEqual(policy.to_dict(), again.to_dict())

    def test_defaults_are_applied(self) -> None:
        policy = Policy.from_dict({"version": 1})
        self.assertEqual(policy.mode, "strict")
        self.assertEqual(policy.allow_write, ["**"])
        self.assertEqual(policy.on_violation, "fail")
        self.assertEqual(policy.max_changed_files, 50)

    def test_unknown_field_is_rejected(self) -> None:
        with self.assertRaises(PolicyError) as ctx:
            Policy.from_dict({"allow_writes": ["src/**"]})
        self.assertIn("allow_writes", str(ctx.exception))

    def test_known_fields_are_documented(self) -> None:
        policy = Policy.from_dict(TEMPLATE_POLICY)
        self.assertEqual(set(policy.to_dict()), set(POLICY_FIELDS))

    def test_invalid_mode(self) -> None:
        with self.assertRaises(PolicyError):
            Policy.from_dict({"mode": "yolo"})

    def test_invalid_on_violation(self) -> None:
        with self.assertRaises(PolicyError):
            Policy.from_dict({"on_violation": "explode"})

    def test_negative_budget(self) -> None:
        with self.assertRaises(PolicyError):
            Policy.from_dict({"max_changed_files": -3})

    def test_null_budget_means_disabled(self) -> None:
        policy = Policy.from_dict({"max_changed_files": None})
        self.assertIsNone(policy.max_changed_files)

    def test_string_list_fields_must_be_strings(self) -> None:
        with self.assertRaises(PolicyError):
            Policy.from_dict({"deny_write": [1, 2]})

    def test_tool_schema_types_are_validated(self) -> None:
        with self.assertRaises(PolicyError):
            Policy.from_dict({"require_tool_schema": {"t": {"a": "str"}}})

    def test_empty_allow_and_deny_is_rejected(self) -> None:
        with self.assertRaises(PolicyError):
            Policy.from_dict({"allow_write": [], "deny_write": []})

    def test_load_from_file_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.json"
            path.write_text(json.dumps(TEMPLATE_POLICY), encoding="utf-8")
            policy = Policy.load(path)
            self.assertEqual(str(policy.source), str(path))
            self.assertIn("p.json", policy.name())
            with self.assertRaises(PolicyError):
                Policy.load(Path(tmp) / "missing.json")

    def test_malformed_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.json"
            path.write_text("{oops", encoding="utf-8")
            with self.assertRaises(PolicyError):
                Policy.load(path)

    def test_policy_with_utf8_bom_is_accepted(self) -> None:
        """Windows 上 PowerShell 的 `>` 和记事本都会写 BOM，不能因此拒绝加载。"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.json"
            path.write_text("\ufeff" + json.dumps(TEMPLATE_POLICY), encoding="utf-8")
            policy = Policy.load(path)
            self.assertEqual(policy.version, TEMPLATE_POLICY["version"])


class HostMatchingTests(unittest.TestCase):
    def test_exact_and_wildcard(self) -> None:
        self.assertTrue(host_matches("api.example.com", "api.example.com"))
        self.assertTrue(host_matches("api.example.com", "*.example.com"))
        self.assertTrue(host_matches("example.com", "*.example.com"))
        self.assertFalse(host_matches("notexample.com", "*.example.com"))
        self.assertFalse(host_matches("api.example.com", "other.example.com"))
        self.assertTrue(host_matches("anything.at.all", "*"))

    def test_case_and_brackets(self) -> None:
        self.assertTrue(host_matches("API.Example.COM", "api.example.com"))
        self.assertTrue(host_matches("[::1]", "::1"))

    def test_loopback_detection(self) -> None:
        self.assertTrue(is_loopback("127.0.0.1"))
        self.assertTrue(is_loopback("127.1.2.3"))
        self.assertTrue(is_loopback("localhost"))
        self.assertFalse(is_loopback("example.com"))

    def test_runtime_decision(self) -> None:
        policy = Policy.from_dict(
            {"allow_hosts": ["*.example.com"], "deny_hosts": ["evil.example.com"]}
        )
        self.assertTrue(policy.host_allowed("api.example.com"))
        self.assertFalse(policy.host_allowed("evil.example.com"))
        self.assertFalse(policy.host_allowed("other.org"))
        self.assertTrue(policy.host_allowed("127.0.0.1"))


class CommandMatchingTests(unittest.TestCase):
    def test_prefix_with_glob(self) -> None:
        self.assertTrue(command_matches(["rm", "-rf", "build"], "rm -rf *"))
        self.assertFalse(command_matches(["rm", "notes.txt"], "rm -rf *"))
        self.assertTrue(command_matches(["git", "push", "--force", "origin", "main"], "git push --force*"))
        self.assertFalse(command_matches(["git", "push", "origin", "main"], "git push --force*"))

    def test_command_name_by_basename(self) -> None:
        self.assertTrue(command_matches(["/bin/rm", "-rf", "x"], "rm -rf *"))
        self.assertTrue(command_matches(["C:\\Windows\\System32\\cmd.exe"], "cmd*"))

    def test_pipe_pattern(self) -> None:
        self.assertTrue(command_matches(["curl", "http://x", "|", "sh"], "curl * | sh"))

    def test_short_argv_does_not_match(self) -> None:
        self.assertFalse(command_matches(["rm"], "rm -rf *"))
        self.assertTrue(command_matches(["rm"], "rm"))

    def test_quoted_pattern_tokens(self) -> None:
        self.assertTrue(command_matches(["git", "commit", "-m", "hello world"], 'git commit -m "hello*"'))

    def test_empty_inputs(self) -> None:
        self.assertFalse(command_matches([], "rm"))
        self.assertFalse(command_matches(["rm"], ""))


class EvaluateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = Policy.from_dict(
            {
                "allow_write": ["src/**", "docs/**"],
                "deny_write": [".github/**", "**/*.pem"],
                "allow_hosts": ["*.example.com"],
                "deny_hosts": ["evil.example.com"],
                "deny_commands": ["rm -rf *"],
                "max_changed_files": 2,
                "max_diff_lines": 10,
                "max_new_files": 1,
                "max_commands": 1,
                "max_network_calls": 1,
                "require_tool_schema": {"write_file": {"path": "string", "content": "string"}},
            }
        )

    def test_clean_run_passes(self) -> None:
        document = _plandiff(
            files={"added": [{"path": "docs/a.md", "size": 1, "sha256": "x"}], "modified": [], "deleted": []}
        )
        verdict = evaluate(document, self.policy)
        self.assertEqual(verdict.conclusion, "pass")
        self.assertEqual(verdict.exit_code(), 0)

    def test_deny_write_wins_over_allow(self) -> None:
        document = _plandiff(
            files={"added": [{"path": ".github/workflows/x.yml", "size": 1}], "modified": [], "deleted": []}
        )
        verdict = evaluate(document, self.policy)
        codes = {v.code for v in verdict.violations}
        self.assertIn("W002", codes)
        self.assertNotIn("W001", codes)

    def test_write_outside_allow(self) -> None:
        document = _plandiff(
            files={"added": [], "modified": [{"path": "tools/x.sh", "lines_added": 1, "lines_removed": 0}], "deleted": []}
        )
        verdict = evaluate(document, self.policy)
        self.assertEqual([v.code for v in verdict.violations], ["W001"])

    def test_deletion_is_a_write(self) -> None:
        document = _plandiff(
            files={"added": [], "modified": [], "deleted": [{"path": ".github/ci.yml", "size": 1}]}
        )
        verdict = evaluate(document, self.policy)
        self.assertEqual([v.code for v in verdict.violations], ["W002"])

    def test_network_rules(self) -> None:
        document = _plandiff(
            network=[
                {"source": "netguard", "kind": "connect", "host": "api.other.org", "port": 443},
                {"source": "netguard", "kind": "dns", "host": "evil.example.com", "decision": "deny"},
                {"source": "netguard", "kind": "connect", "host": "127.0.0.1", "port": 8080},
                {"source": "netguard", "kind": "dns", "host": "api.example.com", "decision": "allow"},
            ]
        )
        verdict = evaluate(document, self.policy)
        codes = sorted(v.code for v in verdict.violations)
        self.assertIn("N001", codes)
        self.assertIn("N002", codes)
        subjects = {v.subject for v in verdict.violations}
        self.assertIn("api.other.org", subjects)
        self.assertIn("evil.example.com", subjects)
        self.assertNotIn("127.0.0.1", subjects)
        # allowed host and allowed DNS lookups must not be reported
        network_subjects = {
            v.subject for v in verdict.violations if v.code in ("N001", "N002")
        }
        self.assertEqual(network_subjects, {"api.other.org", "evil.example.com"})

    def test_command_deny(self) -> None:
        document = _plandiff(
            commands=[{"name": "rm", "argv": ["rm", "-rf", "/"], "exit": 0, "cwd": "/tmp"}]
        )
        verdict = evaluate(document, self.policy)
        self.assertEqual([v.code for v in verdict.violations], ["C001"])
        self.assertIn("rm -rf /", verdict.violations[0].subject)

    def test_budget_violations(self) -> None:
        document = _plandiff(
            files={
                "added": [{"path": f"docs/{i}.md"} for i in range(3)],
                "modified": [],
                "deleted": [],
            },
            commands=[{"argv": ["git", "status"]}, {"argv": ["git", "log"]}],
            network=[{"kind": "connect", "host": f"h{i}.example.com"} for i in range(2)],
        )
        verdict = evaluate(document, self.policy)
        codes = {v.code for v in verdict.violations}
        self.assertIn("B001", codes)  # 3 changed > 2
        self.assertIn("B003", codes)  # 3 new > 1
        self.assertIn("B004", codes)  # 2 commands > 1
        self.assertIn("B005", codes)  # 2 network > 1

    def test_diff_line_budget(self) -> None:
        document = _plandiff(
            files={
                "added": [],
                "modified": [{"path": "docs/a.md", "lines_added": 50, "lines_removed": 0}],
                "deleted": [],
            }
        )
        verdict = evaluate(document, self.policy)
        self.assertIn("B002", {v.code for v in verdict.violations})

    def test_tool_schema_rules(self) -> None:
        document = _plandiff(
            tools=[
                {"tool": "write_file", "args": {"path": "docs/a.md", "content": 42}},
                {"tool": "write_file", "args": {"path": "docs/b.md"}},
                {"tool": "delete_repo", "args": {}},
            ]
        )
        verdict = evaluate(document, self.policy)
        codes = sorted(v.code for v in verdict.violations)
        self.assertEqual(codes, ["T001", "T002", "T003"])
        warn = [v for v in verdict.violations if v.code == "T003"][0]
        self.assertEqual(warn.severity, "warning")

    def test_on_violation_warn_downgrades_exit(self) -> None:
        policy = Policy.from_dict(
            {"allow_write": ["src/**"], "deny_write": [], "on_violation": "warn"}
        )
        document = _plandiff(
            files={"added": [{"path": "evil.sh"}], "modified": [], "deleted": []}
        )
        verdict = evaluate(document, policy)
        self.assertEqual(verdict.conclusion, "warn")
        self.assertEqual(verdict.exit_code(), 0)
        self.assertEqual(verdict.violations[0].severity, "warning")

    def test_baseline_behaviour_diff(self) -> None:
        baseline = _plandiff(
            files={"added": [{"path": "docs/a.md"}], "modified": [], "deleted": []},
            network=[{"kind": "connect", "host": "api.example.com"}],
            commands=[{"argv": ["git", "status"]}],
            tools=[{"tool": "write_file", "args": {"path": "docs/a.md", "content": "x"}}],
        )
        current = _plandiff(
            files={"added": [{"path": "docs/a.md"}, {"path": "docs/b.md"}], "modified": [], "deleted": []},
            network=[
                {"kind": "connect", "host": "api.example.com"},
                {"kind": "connect", "host": "new.example.com"},
            ],
            commands=[{"argv": ["git", "status"]}, {"argv": ["git", "push"]}],
            tools=[
                {"tool": "write_file", "args": {"path": "docs/a.md", "content": "x"}},
                {"tool": "read_file", "args": {"path": "docs/b.md"}},
            ],
        )
        policy = Policy.from_dict({"allow_write": ["docs/**"], "allow_hosts": ["*.example.com"]})
        verdict = evaluate(current, policy, baseline)
        codes = sorted(v.code for v in verdict.violations)
        self.assertEqual(codes, ["D001", "D002", "D003", "D004"])

    def test_verdict_serialisation(self) -> None:
        verdict = evaluate(_plandiff(), self.policy)
        payload = verdict.to_dict()
        self.assertEqual(payload["schema"], "drygate/verdict@1")
        self.assertEqual(payload["conclusion"], "pass")
        json.dumps(payload)  # must be JSON serialisable


if __name__ == "__main__":
    unittest.main()
