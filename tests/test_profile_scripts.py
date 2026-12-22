#!/usr/bin/env python3
import ast
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

# Add scripts directory to sys.path
repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
scripts_dir = os.path.join(repo_root, "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

import console_utils
import security_sentinel
import update_profile


class TestConsoleUtils(unittest.TestCase):
    """Tests for shared console helper markup stripping."""

    def test_strip_rich_markup_preserves_literal_brackets(self):
        text = "[bold cyan]Syncing[/bold cyan] chore: heartbeat [skip ci] item [0]"
        cleaned = console_utils._strip_rich_markup(text)
        self.assertEqual(cleaned, "Syncing chore: heartbeat [skip ci] item [0]")


class TestSecuritySentinel(unittest.TestCase):
    """Tests for repository security sentinel scanner."""

    def test_secret_detection_patterns(self):
        # Dynamically constructed test tokens to avoid static regex matches on test source
        dummy_gh_classic = "ghp_" + "1" * 36
        dummy_aws_key = "AKIA" + "A" * 16
        dummy_anthropic = "sk-ant-" + "a" * 35
        dummy_openai = "sk-" + "b" * 48
        dummy_slack_webhook = "https://hooks.slack.com/services/T12345678/B12345678/" + "c" * 24

        sample_text = f"""
        # Configuration
        GITHUB_TOKEN = "{dummy_gh_classic}"
        AWS_ACCESS_KEY = "{dummy_aws_key}"
        CLAUDE_KEY = "{dummy_anthropic}"
        OPENAI_KEY = "{dummy_openai}"
        SLACK = "{dummy_slack_webhook}"
        """

        detected_types = []
        for name, pattern in security_sentinel.SECRET_PATTERNS.items():
            if re.search(pattern, sample_text):
                detected_types.append(name)

        self.assertIn("GitHub Token (Classic)", detected_types)
        self.assertIn("AWS Access Key ID", detected_types)
        self.assertIn("Anthropic API Key", detected_types)
        self.assertIn("OpenAI API Key", detected_types)
        self.assertIn("Slack Webhook URL", detected_types)

    def test_secret_redaction_hides_entire_value(self):
        tmp_dir = tempfile.mkdtemp()
        try:
            leaked = "ghp_" + "Z" * 36
            target = os.path.join(tmp_dir, "sample.py")
            with open(target, "w", encoding="utf-8") as f:
                f.write(f'TOKEN = "{leaked}"\n')
            res = security_sentinel.audit_file(target)
            self.assertGreaterEqual(len(res["secrets"]), 1)
            for finding in res["secrets"]:
                self.assertEqual(finding["value"], "[REDACTED]")
                self.assertNotIn("ghp_", finding["value"])
                self.assertNotIn("ZZZZ", finding["value"])
        finally:
            shutil.rmtree(tmp_dir)

    def test_benign_text_no_false_positives(self):
        benign_text = """
        def fetch_repos():
            return "https://github.com/gbvk312/multi-agent-orchestrator"
        user_uuid = "123e4567-e89b-12d3-a456-426614174000"
        """
        for name, pattern in security_sentinel.SECRET_PATTERNS.items():
            matches = list(re.finditer(pattern, benign_text))
            self.assertEqual(len(matches), 0, f"False positive for {name}: {matches}")

    def test_ast_vulnerability_auditor(self):
        unsafe_code = """
import subprocess
import pickle
import tempfile
import os
import yaml

eval("2 + 2")
exec("import os")
subprocess.run("ls -la", shell=True)
pickle.loads(b"data")
tempfile.mktemp()
os.system("id")
yaml.load("a: 1")
"""
        tree = ast.parse(unsafe_code)
        auditor = security_sentinel.PythonSecurityAuditor("test_file.py", source_lines=unsafe_code.splitlines())
        auditor.visit(tree)

        vuln_types = [v["type"].lower() for v in auditor.vulnerabilities]
        self.assertTrue(any("eval" in t for t in vuln_types))
        self.assertTrue(any("exec" in t for t in vuln_types))
        self.assertTrue(any("subprocess" in t for t in vuln_types))
        self.assertTrue(any("pickle" in t for t in vuln_types))
        self.assertTrue(any("tempfile" in t for t in vuln_types))
        self.assertTrue(any("os.system" in t for t in vuln_types))
        self.assertTrue(any("yaml" in t for t in vuln_types))

    def test_ast_aliased_imports_and_safe_yaml(self):
        code = """
from subprocess import run as srun
from os import popen
import yaml

srun("echo hi", shell=True)
popen("whoami")
yaml.load("a: 1", Loader=yaml.SafeLoader)
"""
        tree = ast.parse(code)
        auditor = security_sentinel.PythonSecurityAuditor("alias.py", source_lines=code.splitlines())
        auditor.visit(tree)

        vuln_types = [v["type"] for v in auditor.vulnerabilities]
        self.assertIn("Unsafe Subprocess Execution", vuln_types)
        self.assertIn("Unsafe Shell Execution (os.popen)", vuln_types)
        self.assertNotIn("Unsafe YAML Deserialization", vuln_types)

    def test_safe_python_code_passes(self):
        safe_code = """
import subprocess
import json

def run_task():
    result = subprocess.run(["git", "status"], stdout=subprocess.PIPE)
    return json.loads("{}")
"""
        tree = ast.parse(safe_code)
        auditor = security_sentinel.PythonSecurityAuditor("safe_file.py", source_lines=safe_code.splitlines())
        auditor.visit(tree)
        self.assertEqual(len(auditor.vulnerabilities), 0)

    def test_repository_audit_is_clean(self):
        """Validates that the current codebase (including scripts & tests) passes cleanly."""
        report = security_sentinel.run_audit(root_dir=repo_root, save_report=False, display_results=False)
        self.assertEqual(report["status"], "PASSING")
        self.assertEqual(report["secrets_found"], 0)
        self.assertEqual(report["vulnerabilities_found"], 0)
        self.assertGreaterEqual(report["files_scanned"], 7)

    def test_workflow_pull_request_target_permissions_check(self):
        tmp_dir = tempfile.mkdtemp()
        try:
            wf_dir = os.path.join(tmp_dir, ".github", "workflows")
            os.makedirs(wf_dir)

            unsafe_wf = os.path.join(wf_dir, "unsafe.yml")
            with open(unsafe_wf, "w", encoding="utf-8") as f:
                f.write("name: unsafe\non:\n  pull_request_target:\n# permissions:\n#   contents: read\njobs:\n  run:\n    runs-on: ubuntu-latest\n")
            unsafe_res = security_sentinel.audit_file(unsafe_wf)
            self.assertTrue(any(v["type"] == "Missing Workflow Permissions Block" for v in unsafe_res["vulnerabilities"]))

            safe_wf = os.path.join(wf_dir, "safe.yml")
            with open(safe_wf, "w", encoding="utf-8") as f:
                f.write("name: safe\non:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  run:\n    runs-on: ubuntu-latest\n")
            safe_res = security_sentinel.audit_file(safe_wf)
            self.assertEqual(len(safe_res["vulnerabilities"]), 0)
        finally:
            shutil.rmtree(tmp_dir)


class TestProfileUpdater(unittest.TestCase):
    """Tests for profile updater logic and README template replacements."""

    def test_safe_replace_utility_and_backreferences(self):
        template = "<!-- TEST_START -->OLD<!-- TEST_END -->"
        pattern = r"(<!-- TEST_START -->\s*).*?(\s*<!-- TEST_END -->)"
        replaced = update_profile.safe_replace(pattern, r"NEW \1 \g<0>", template)
        self.assertIn(r"NEW \1 \g<0>", replaced)
        self.assertNotIn("OLD", replaced)

    def test_markdown_and_html_escaping(self):
        # Test HTML escaping of issue title
        raw_issue_title = "<script>alert('xss')</script> & 'Attack'"
        escaped_title = update_profile.html.escape(raw_issue_title)
        self.assertNotIn("<script>", escaped_title)
        self.assertIn("&lt;script&gt;", escaped_title)
        self.assertIn("&amp;", escaped_title)

        # Test markdown cell escaping
        sanitized_desc = update_profile._escape_markdown_table_cell("Fast tool for A | B [x] <y>\nline2")
        self.assertIn(r"A \| B \[x\] &lt;y&gt; line2", sanitized_desc)

    def test_spotlight_is_deterministic_and_url_encoded(self):
        repos = [
            {"name": "tool-b", "description": "Second | tool"},
            {"name": "tool-a", "description": "First tool"},
            {"name": "tool with space", "description": "Third tool"},
            {"name": "no-desc", "description": ""},
        ]
        now = datetime(2026, 12, 22, 9, 0, tzinfo=timezone.utc)
        md1 = update_profile._format_spotlight_markdown(repos, now)
        md2 = update_profile._format_spotlight_markdown(repos, now)
        self.assertEqual(md1, md2)
        self.assertIn("tool%20with%20space", md1)
        self.assertIn(r"Second \| tool", md1)
        self.assertNotIn("no-desc", md1)

    def test_readme_markers_exist(self):
        readme_path = os.path.join(repo_root, "README.md")
        with open(readme_path, "r", encoding="utf-8") as f:
            content = f.read()

        required_markers = [
            "REPO_BADGE",
            "TELECOM_BADGE",
            "UTILITY_BADGE",
            "FOCUS_SECTION",
            "SYSTEM_STATUS",
            "SECURITY_SENTINEL",
            "UTILITY_SPOTLIGHT"
        ]

        for marker in required_markers:
            start_tag = f"<!-- {marker}_START -->"
            end_tag = f"<!-- {marker}_END -->"
            self.assertIn(start_tag, content, f"Missing start tag: {start_tag}")
            self.assertIn(end_tag, content, f"Missing end tag: {end_tag}")

    def test_fetch_repos_api_pagination(self):
        page1 = [{"name": f"r{i}", "description": "", "stargazers_count": 0, "pushed_at": "", "topics": [], "fork": False} for i in range(100)]
        page2 = [{"name": "r100", "description": "last", "stargazers_count": 1, "pushed_at": "", "topics": [], "fork": False}]
        with mock.patch.object(update_profile, "console"), \
             mock.patch.object(update_profile, "github_get_json", side_effect=[page1, page2]) as mock_get:
            repos = update_profile.fetch_repos_api("gbvkUtilities", is_org=True)
            self.assertEqual(mock_get.call_count, 2)
            self.assertEqual(len(repos), 101)

    def test_fetch_repos_api_mid_pagination_error_returns_none(self):
        page1 = [{"name": f"r{i}", "description": "", "stargazers_count": 0, "pushed_at": "", "topics": [], "fork": False} for i in range(100)]
        with mock.patch.object(update_profile, "console"), \
             mock.patch.object(update_profile, "github_get_json", side_effect=[page1, OSError("boom")]):
            repos = update_profile.fetch_repos_api("gbvkUtilities", is_org=True)
            self.assertIsNone(repos)

    def test_fetch_repos_gh_fallback_filters_forks_and_org_dot_github(self):
        sample_repos = json.dumps([
            {"name": "zeta", "isFork": False},
            {"name": ".github", "isFork": False},
            {"name": "forked", "isFork": True},
            {"name": "Alpha", "isFork": False},
        ])
        with mock.patch.object(update_profile, "console"), \
             mock.patch.object(update_profile, "fetch_repos_api", return_value=None), \
             mock.patch.object(update_profile, "run_command", return_value=sample_repos) as mock_cmd:
            repos, source = update_profile.fetch_repos_with_source("telecom-test-tools", "name,isFork", is_org=True)
            self.assertEqual(source, "gh")
            called_cmd = mock_cmd.call_args[0][0]
            limit_idx = called_cmd.index("--limit")
            self.assertEqual(int(called_cmd[limit_idx + 1]), 1000)
            self.assertEqual([r["name"] for r in repos], ["Alpha", "zeta"])

    def test_fetch_repos_falls_back_to_local_cache(self):
        tmp_dir = tempfile.mkdtemp()
        old_cwd = os.getcwd()
        try:
            os.makedirs(os.path.join(tmp_dir, "data"))
            cached = [{"name": "cached-repo", "stargazerCount": 2}]
            with open(os.path.join(tmp_dir, "data", "repos.json"), "w", encoding="utf-8") as f:
                json.dump(cached, f)
            os.chdir(tmp_dir)
            with mock.patch.object(update_profile, "console"), \
                 mock.patch.object(update_profile, "fetch_repos_api", return_value=None), \
                 mock.patch.object(update_profile, "run_command", side_effect=RuntimeError("gh missing")):
                repos, source = update_profile.fetch_repos_with_source("gbvk312", "name", is_org=False)
                self.assertEqual(source, "cache")
                self.assertEqual(repos, cached)
        finally:
            os.chdir(old_cwd)
            shutil.rmtree(tmp_dir)

    def test_save_repos_json_ignores_self_pushed_at_churn(self):
        tmp_dir = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp_dir, "repos.json")
            old = [{"name": "gbvk312", "pushedAt": "2026-12-21T00:00:00Z", "stargazerCount": 0}]
            new = [{"name": "gbvk312", "pushedAt": "2026-12-22T00:00:00Z", "stargazerCount": 0}]
            with open(path, "w", encoding="utf-8") as f:
                json.dump(old, f, indent=2, sort_keys=True)
            changed = update_profile._save_repos_json_if_changed(path, new, ignore_self_push=True)
            self.assertFalse(changed)
        finally:
            shutil.rmtree(tmp_dir)

    def test_fetch_current_focus_escapes_title_and_url(self):
        payload = [{
            "title": "<b>Focus</b>",
            "html_url": 'https://example.com/" onclick="alert(1)'
        }]
        with mock.patch.object(update_profile, "console"), \
             mock.patch.object(update_profile, "github_get_json", return_value=payload):
            html_out = update_profile.fetch_current_focus_inner()
            self.assertIn("&lt;b&gt;Focus&lt;/b&gt;", html_out)
            self.assertIn("&quot; onclick=&quot;", html_out)
            self.assertNotIn('" onclick="', html_out)

    def test_fetch_current_focus_gh_fallback_escapes_url(self):
        gh_payload = json.dumps([{
            "title": "<script>x</script>",
            "url": 'https://example.com/" onmouseover="bad()'
        }])
        with mock.patch.object(update_profile, "console"), \
             mock.patch.object(update_profile, "github_get_json", side_effect=OSError("network down")), \
             mock.patch.object(update_profile, "run_command", return_value=gh_payload):
            html_out = update_profile.fetch_current_focus_inner()
            self.assertIn("&lt;script&gt;x&lt;/script&gt;", html_out)
            self.assertIn("&quot; onmouseover=&quot;", html_out)
            self.assertNotIn('" onmouseover="', html_out)

    def test_run_security_audit_reports_low_warnings_accurately(self):
        low_report = {"status": "PASSING", "secrets_found": 0, "vulnerabilities_found": 2}
        with mock.patch.object(update_profile, "console"), \
             mock.patch.object(security_sentinel, "run_audit", return_value=low_report):
            out = update_profile.run_security_audit_inner()
            self.assertIn("Passed with Warnings", out)
            self.assertIn("2 Warnings", out)
            self.assertNotIn("0 Vulns", out)

    def test_run_security_audit_subprocess_failure_ignores_stale_report(self):
        tmp_dir = tempfile.mkdtemp()
        old_cwd = os.getcwd()
        try:
            os.makedirs(os.path.join(tmp_dir, "data"))
            stale_report = {"status": "PASSING", "secrets_found": 0, "vulnerabilities_found": 0}
            with open(os.path.join(tmp_dir, "data", "security_report.json"), "w", encoding="utf-8") as f:
                json.dump(stale_report, f)
            os.chdir(tmp_dir)
            fake_proc = mock.Mock(returncode=1, stdout="", stderr="sentinel crashed")
            with mock.patch.object(update_profile, "console"), \
                 mock.patch.object(security_sentinel, "run_audit", side_effect=RuntimeError("import failed")), \
                 mock.patch.object(update_profile.subprocess, "run", return_value=fake_proc):
                out = update_profile.run_security_audit_inner()
                self.assertIn("Sentinel Audit Failed", out)
                self.assertNotIn("Scanned & Secure", out)
        finally:
            os.chdir(old_cwd)
            shutil.rmtree(tmp_dir)


class TestDataIntegrity(unittest.TestCase):
    """Tests to verify repository data files are well-formed."""

    def test_data_files_valid_json(self):
        data_dir = os.path.join(repo_root, "data")
        expected_files = [
            ("repos.json", list),
            ("telecom_repos.json", list),
            ("utility_repos.json", list),
            ("security_report.json", dict)
        ]

        for fname, expected_type in expected_files:
            fpath = os.path.join(data_dir, fname)
            self.assertTrue(os.path.exists(fpath), f"File {fname} does not exist.")
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertIsInstance(data, expected_type, f"{fname} root is not {expected_type}")
            self.assertTrue(len(data) > 0, f"{fname} is empty")


if __name__ == "__main__":
    unittest.main()
