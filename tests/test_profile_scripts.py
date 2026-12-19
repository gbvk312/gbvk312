#!/usr/bin/env python3
import unittest
import os
import sys
import json
import ast
import re
import shutil
import tempfile
from unittest import mock

# Add scripts directory to sys.path
repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
scripts_dir = os.path.join(repo_root, "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

import security_sentinel
import update_profile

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

eval("2 + 2")
exec("import os")
subprocess.run("ls -la", shell=True)
pickle.loads(b"data")
tempfile.mktemp()
"""
        tree = ast.parse(unsafe_code)
        auditor = security_sentinel.PythonSecurityAuditor("test_file.py")
        auditor.visit(tree)

        vuln_types = [v["type"].lower() for v in auditor.vulnerabilities]
        self.assertTrue(any("eval" in t for t in vuln_types))
        self.assertTrue(any("exec" in t for t in vuln_types))
        self.assertTrue(any("subprocess" in t for t in vuln_types))
        self.assertTrue(any("pickle" in t for t in vuln_types))
        self.assertTrue(any("tempfile" in t for t in vuln_types))

    def test_safe_python_code_passes(self):
        safe_code = """
import subprocess
import json

def run_task():
    result = subprocess.run(["git", "status"], stdout=subprocess.PIPE)
    return json.loads("{}")
"""
        tree = ast.parse(safe_code)
        auditor = security_sentinel.PythonSecurityAuditor("safe_file.py")
        auditor.visit(tree)
        self.assertEqual(len(auditor.vulnerabilities), 0)

    def test_repository_audit_is_clean(self):
        """Validates that the current codebase passes the security sentinel with zero issues."""
        report = security_sentinel.run_audit(root_dir=repo_root, save_report=False, display_results=False)
        self.assertEqual(report["status"], "PASSING")
        self.assertEqual(report["secrets_found"], 0)
        self.assertEqual(report["vulnerabilities_found"], 0)

    def test_workflow_pull_request_target_permissions_check(self):
        tmp_dir = tempfile.mkdtemp()
        try:
            wf_dir = os.path.join(tmp_dir, ".github", "workflows")
            os.makedirs(wf_dir)

            unsafe_wf = os.path.join(wf_dir, "unsafe.yml")
            with open(unsafe_wf, "w", encoding="utf-8") as f:
                f.write("name: unsafe\non:\n  pull_request_target:\njobs:\n  run:\n    runs-on: ubuntu-latest\n")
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

    def test_safe_replace_utility(self):
        template = "<!-- TEST_START -->OLD<!-- TEST_END -->"
        pattern = r"(<!-- TEST_START -->\s*).*?(\s*<!-- TEST_END -->)"
        replaced = update_profile.safe_replace(pattern, "NEW_CONTENT", template)
        self.assertIn("NEW_CONTENT", replaced)
        self.assertNotIn("OLD", replaced)

    def test_markdown_and_html_escaping(self):
        # Test HTML escaping of issue title
        raw_issue_title = "<script>alert('xss')</script> & 'Attack'"
        escaped_title = update_profile.html.escape(raw_issue_title)
        self.assertNotIn("<script>", escaped_title)
        self.assertIn("&lt;script&gt;", escaped_title)
        self.assertIn("&amp;", escaped_title)

        # Test pipe character escaping in markdown tables
        raw_desc = "Fast tool for A | B testing"
        sanitized_desc = raw_desc.replace("|", "\\|")
        self.assertIn("A \\| B", sanitized_desc)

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

    def test_fetch_repos_gh_fallback_uses_high_limit_and_filters_forks(self):
        sample_repos = json.dumps([
            {"name": "zeta", "isFork": False},
            {"name": "forked", "isFork": True},
            {"name": "Alpha", "isFork": False},
        ])
        with mock.patch.object(update_profile, "fetch_repos_api", return_value=None), \
             mock.patch.object(update_profile, "run_command", return_value=sample_repos) as mock_cmd:
            repos = update_profile.fetch_repos("gbvkUtilities", "name,isFork", is_org=True)
            mock_cmd.assert_called_once()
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
            with mock.patch.object(update_profile, "fetch_repos_api", return_value=None), \
                 mock.patch.object(update_profile, "run_command", side_effect=RuntimeError("gh missing")):
                repos = update_profile.fetch_repos("gbvk312", "name", is_org=False)
                self.assertEqual(repos, cached)
        finally:
            os.chdir(old_cwd)
            shutil.rmtree(tmp_dir)

    def test_fetch_current_focus_escapes_title_and_url(self):
        payload = json.dumps([{
            "title": "<b>Focus</b>",
            "html_url": 'https://example.com/" onclick="alert(1)'
        }]).encode("utf-8")
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value.read.return_value = payload
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            html_out = update_profile.fetch_current_focus_inner()
            self.assertIn("&lt;b&gt;Focus&lt;/b&gt;", html_out)
            self.assertIn("&quot; onclick=&quot;", html_out)
            self.assertNotIn('" onclick="', html_out)

    def test_fetch_current_focus_gh_fallback_escapes_url(self):
        gh_payload = json.dumps([{
            "title": "<script>x</script>",
            "url": 'https://example.com/" onmouseover="bad()'
        }])
        with mock.patch("urllib.request.urlopen", side_effect=OSError("network down")), \
             mock.patch.object(update_profile, "run_command", return_value=gh_payload):
            html_out = update_profile.fetch_current_focus_inner()
            self.assertIn("&lt;script&gt;x&lt;/script&gt;", html_out)
            self.assertIn("&quot; onmouseover=&quot;", html_out)
            self.assertNotIn('" onmouseover="', html_out)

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
            with mock.patch.object(security_sentinel, "run_audit", side_effect=RuntimeError("import failed")), \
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
