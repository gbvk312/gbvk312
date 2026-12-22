#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "rich",
# ]
# ///
import ast
import json
import os
import re
import sys
from datetime import datetime, timezone

# Ensure local script directory is in sys.path for direct module imports
script_dir = os.path.dirname(os.path.abspath(__file__))
if script_dir not in sys.path:
    sys.path.insert(0, script_dir)

from console_utils import Panel, Table, console

# Regex patterns for common secrets/keys (DevSecOps Pattern Library)
SECRET_PATTERNS = {
    "GitHub Token (Classic)": r"\bghp_[a-zA-Z0-9]{36}\b",
    "GitHub OAuth Token": r"\bgho_[a-zA-Z0-9]{36}\b",
    "GitHub User / Server Token": r"\bgh[usr]_[a-zA-Z0-9]{36}\b",
    "GitHub Fine-grained Token": r"\bgithub_pat_[a-zA-Z0-9_]{82}\b",
    "Google API Key": r"\bAIzaSy[a-zA-Z0-9\-_]{33}\b",
    "AWS Access Key ID": r"\bAKIA[0-9A-Z]{16}\b",
    "Slack Webhook URL": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}",
    "Private Key Block": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "HuggingFace Token": r"\bhf_[a-zA-Z0-9]{34,}\b",
    "OpenAI API Key": r"\bsk-[a-zA-Z0-9]{48}\b",
    "OpenAI Project Key": r"\bsk-proj-[a-zA-Z0-9-]{48,160}\b",
    "Anthropic API Key": r"\bsk-ant-[a-zA-Z0-9\-_]{32,}\b",
    "Slack Token": r"\bxox[baprs]-[a-zA-Z0-9-]{10,48}\b",
    "Discord Bot Token": r"\b[MNO][a-zA-Z0-9_\-]{23,25}\.[a-zA-Z0-9_\-]{6}\.[a-zA-Z0-9_\-]{27,38}\b",
    "Stripe Secret Key": r"\bsk_live_[0-9a-zA-Z]{24}\b",
    "Generic High-Entropy Key Assignment": r"(?i)(api[-_]?key|secret[-_]?key|private[-_]?key|token)\s*[:=]\s*['\"][a-zA-Z0-9_\-\.\/\+]{20,}['\"]"
}

# Directories and files to exclude from scanning
EXCLUDE_DIRS = {
    ".git", "data", "scratch", "venv", ".venv", "node_modules", "dist",
    "build", "__pycache__", ".pytest_cache", ".ruff_cache"
}
# Skip secret regex scanning on this file to avoid matching its own pattern definitions
# (AST auditing still runs on it).
SECRET_SKIP_FILES = {"security_sentinel.py"}
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".pdf", ".zip", ".tar", ".gz", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".mp3", ".pyc"
}
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MiB safety guard

_SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}
_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}


def _resolve_dotted_name(node):
    """Returns a dotted attribute name for simple Name/Attribute chains."""
    parts = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


class PythonSecurityAuditor(ast.NodeVisitor):
    """AST visitor to audit Python code for security anti-patterns."""
    def __init__(self, filename, source_lines=None):
        self.filename = filename
        self.source_lines = source_lines or []
        self.vulnerabilities = []
        # Map local alias -> canonical module/symbol name
        self._aliases = {}

    def _is_suppressed(self, lineno):
        if 1 <= lineno <= len(self.source_lines):
            return "nosec" in self.source_lines[lineno - 1].lower()
        return False

    def _record(self, vuln_type, lineno, severity, description):
        if self._is_suppressed(lineno):
            return
        self.vulnerabilities.append({
            "type": vuln_type,
            "line": lineno,
            "severity": severity,
            "description": description,
        })

    def visit_Import(self, node):
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            target = alias.name if alias.asname else alias.name.split(".")[0]
            self._aliases[local] = target
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if not node.module:
            self.generic_visit(node)
            return
        for alias in node.names:
            local = alias.asname or alias.name
            self._aliases[local] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def _canonical_call_name(self, func_node):
        dotted = _resolve_dotted_name(func_node)
        if not dotted:
            return None
        head, *rest = dotted.split(".")
        resolved_head = self._aliases.get(head, head)
        return ".".join([resolved_head, *rest]) if rest else resolved_head

    def _has_unsafe_yaml_loader(self, call_node):
        loader_node = None
        if len(call_node.args) >= 2:
            loader_node = call_node.args[1]
        for kw in call_node.keywords:
            if kw.arg == "Loader":
                loader_node = kw.value
                break
        if loader_node is None:
            return True
        canonical = self._canonical_call_name(loader_node)
        if not canonical:
            return True
        loader_name = canonical.split(".")[-1]
        return loader_name not in _SAFE_YAML_LOADERS

    def visit_Call(self, node):
        canonical = self._canonical_call_name(node.func)

        # 1. Check for eval() and exec() usage
        if canonical in ("eval", "exec"):
            self._record(
                f"Dangerous Built-in Call ({canonical})",
                node.lineno,
                "HIGH",
                f"Use of '{canonical}()' found, which can execute arbitrary code.",
            )

        # 2. Check for unsafe subprocess calls with shell=True
        elif canonical and canonical.startswith("subprocess.") and canonical.split(".", 1)[1] in _SUBPROCESS_FUNCS:
            for keyword in node.keywords:
                if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                    self._record(
                        "Unsafe Subprocess Execution",
                        node.lineno,
                        "MEDIUM",
                        f"{canonical} called with shell=True, vulnerable to shell injection.",
                    )

        # 3. Check for os.system() / os.popen()
        elif canonical in ("os.system", "os.popen"):
            self._record(
                f"Unsafe Shell Execution ({canonical})",
                node.lineno,
                "HIGH",
                f"{canonical}() invokes a shell directly and is vulnerable to command injection.",
            )

        # 4. Check for insecure deserialization (pickle)
        elif canonical in ("pickle.load", "pickle.loads"):
            self._record(
                "Insecure Deserialization (pickle)",
                node.lineno,
                "HIGH",
                f"{canonical}() found; deserializing untrusted data can lead to arbitrary code execution.",
            )

        # 5. Check for deprecated / race-condition tempfile usage
        elif canonical == "tempfile.mktemp":
            self._record(
                "Insecure Tempfile Usage",
                node.lineno,
                "MEDIUM",
                "tempfile.mktemp() is deprecated and susceptible to race conditions. Use tempfile.NamedTemporaryFile() instead.",
            )

        # 6. Check for unsafe yaml.load()
        elif canonical == "yaml.load" and self._has_unsafe_yaml_loader(node):
            self._record(
                "Unsafe YAML Deserialization",
                node.lineno,
                "HIGH",
                "yaml.load() without SafeLoader can execute arbitrary Python objects. Use yaml.safe_load() instead.",
            )

        self.generic_visit(node)


def _strip_yaml_comment(line):
    """Strips trailing YAML comments outside single or double quotes."""
    in_quote = None
    for idx, ch in enumerate(line):
        if ch in ("'", '"') and (idx == 0 or line[idx - 1] != "\\"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _audit_workflow(content):
    """Performs comment-aware static checks on GitHub Actions workflow YAML."""
    vulnerabilities = []
    active_lines = []
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = _strip_yaml_comment(raw_line).strip()
        if stripped:
            active_lines.append((lineno, raw_line, stripped))

    has_pr_trigger = any(
        re.match(r"^(pull_request|pull_request_target)\s*:", stripped)
        or re.search(r"\bon\s*:\s*.*?\b(pull_request|pull_request_target)\b", stripped)
        for _, _, stripped in active_lines
    )
    has_permissions_block = any(
        re.match(r"^permissions\s*:", stripped)
        for _, _, stripped in active_lines
    )
    if has_pr_trigger and not has_permissions_block:
        vulnerabilities.append({
            "type": "Missing Workflow Permissions Block",
            "line": 1,
            "severity": "MEDIUM",
            "description": "Workflow handles pull request events (pull_request / pull_request_target) but lacks custom permissions constraints."
        })

    uses_checkout = any(
        re.search(r"\buses\s*:\s*['\"]?actions/checkout@", stripped)
        for _, _, stripped in active_lines
    )
    has_full_depth = any(
        re.match(r"^fetch-depth\s*:\s*0\b", stripped)
        for _, _, stripped in active_lines
    )
    uses_touch_cmd = any(
        re.search(r"(^|[;&|`$]\s*|\s)touch\s+\S", stripped)
        and not stripped.startswith(("name:", "echo "))
        for _, _, stripped in active_lines
    )
    if uses_checkout and not has_full_depth and uses_touch_cmd:
        vulnerabilities.append({
            "type": "Shallow Clone Touch Warning",
            "line": 1,
            "severity": "LOW",
            "description": "Workflow uses checkout action without fetch-depth: 0 but performs file touches, which might fail or be inaccurate on shallow clones."
        })

    return vulnerabilities


def audit_file(filepath):
    """Performs both regex-based secret scanning and language-specific AST audits."""
    results = {
        "filepath": filepath,
        "secrets": [],
        "vulnerabilities": []
    }

    # Skip binary files and oversized files
    _, ext = os.path.splitext(filepath)
    if ext.lower() in BINARY_EXTENSIONS:
        return results

    try:
        if os.path.getsize(filepath) > MAX_FILE_SIZE_BYTES:
            return results

        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        basename = os.path.basename(filepath)

        # 1. Secret Scanning via Regex (skip pattern definition file itself)
        if basename not in SECRET_SKIP_FILES:
            for name, pattern in SECRET_PATTERNS.items():
                for m in re.finditer(pattern, content):
                    line_no = content.count("\n", 0, m.start()) + 1
                    results["secrets"].append({
                        "type": name,
                        "line": line_no,
                        "value": "[REDACTED]"
                    })

        # 2. AST Audits for Python files
        if filepath.endswith(".py"):
            try:
                tree = ast.parse(content, filename=filepath)
                visitor = PythonSecurityAuditor(filepath, source_lines=content.splitlines())
                visitor.visit(tree)
                results["vulnerabilities"].extend(visitor.vulnerabilities)
            except SyntaxError as e:
                results["vulnerabilities"].append({
                    "type": "Syntax Error during Audit",
                    "line": e.lineno or 0,
                    "severity": "LOW",
                    "description": f"Failed to parse AST: {e.msg}"
                })

        # 3. Security Audits for GitHub Workflow files
        normalized_fp = filepath.replace(os.sep, "/")
        if ".github/workflows/" in normalized_fp and normalized_fp.endswith((".yml", ".yaml")):
            results["vulnerabilities"].extend(_audit_workflow(content))

    except Exception as e:
        console.print(f"[danger]Error auditing file {filepath}: {e}[/danger]", file=sys.stderr)

    return results


def get_tracked_files(root_dir="."):
    """Recursively lists all files to scan, respecting excludes and skipping binary files."""
    files_to_scan = []
    for root, dirs, files in os.walk(root_dir):
        # Exclude directories in-place (exclude hidden dirs except .github)
        dirs[:] = [
            d for d in dirs
            if d not in EXCLUDE_DIRS and (not d.startswith(".") or d == ".github")
        ]
        for f in files:
            if f.startswith("."):
                continue
            _, ext = os.path.splitext(f)
            if ext.lower() in BINARY_EXTENSIONS:
                continue
            files_to_scan.append(os.path.join(root, f))
    return sorted(files_to_scan)


def _save_report_if_changed(report_path, scan_report):
    """Writes security report JSON only when substantive fields changed."""
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    if os.path.exists(report_path):
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                existing = json.load(f)
            comparable_keys = ("status", "files_scanned", "secrets_found", "vulnerabilities_found", "details")
            if all(existing.get(k) == scan_report.get(k) for k in comparable_keys):
                return False
        except Exception as exc:
            console.print(f"[warning]Could not compare existing security report: {exc}[/warning]", file=sys.stderr)

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(scan_report, f, indent=2)
        f.write("\n")
    return True


def run_audit(root_dir=".", save_report=True, display_results=True):
    """
    Executes the DevSecOps security scan across the repository.
    Can be imported programmatically or run via CLI.
    """
    if display_results:
        console.print(Panel(
            "[bold cyan]Security Sentinel[/bold cyan]\n[dim]Starting repository security & credential audit...[/dim]",
            border_style="cyan"
        ))

    tracked_files = get_tracked_files(root_dir)

    scan_report = {
        "status": "PASSING",
        "files_scanned": 0,
        "secrets_found": 0,
        "vulnerabilities_found": 0,
        "last_audit": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "details": []
    }

    for filepath in tracked_files:
        normal_path = os.path.relpath(filepath, root_dir)
        res = audit_file(filepath)
        scan_report["files_scanned"] += 1

        if res["secrets"] or res["vulnerabilities"]:
            scan_report["secrets_found"] += len(res["secrets"])
            scan_report["vulnerabilities_found"] += len(res["vulnerabilities"])
            res["filepath"] = normal_path
            scan_report["details"].append(res)

    # Set status to FAILING if any high/medium vulnerabilities or secrets are found
    has_threats = scan_report["secrets_found"] > 0
    if not has_threats:
        for file_res in scan_report["details"]:
            for vuln in file_res.get("vulnerabilities", []):
                if vuln.get("severity") in ("HIGH", "MEDIUM"):
                    has_threats = True
                    break

    if has_threats:
        scan_report["status"] = "FAILING"

    if display_results:
        if scan_report["details"]:
            table = Table(title="Detected Security Issues / Warnings", show_header=True, header_style="bold magenta")
            table.add_column("File Path", style="cyan")
            table.add_column("Type", style="yellow")
            table.add_column("Line", justify="right", style="green")
            table.add_column("Severity / Info", style="red")
            table.add_column("Description", style="white")

            for file_res in scan_report["details"]:
                filepath = file_res["filepath"]
                for secret in file_res.get("secrets", []):
                    table.add_row(
                        filepath,
                        secret["type"],
                        str(secret["line"]),
                        "[bold red]CRITICAL (Secret)[/bold red]",
                        f"Credential leaked: {secret['value']}"
                    )
                for vuln in file_res.get("vulnerabilities", []):
                    sev = vuln.get("severity", "LOW")
                    if sev == "HIGH":
                        sev_str = f"[bold red]{sev}[/bold red]"
                    elif sev == "MEDIUM":
                        sev_str = f"[bold yellow]{sev}[/bold yellow]"
                    else:
                        sev_str = f"[dim cyan]{sev}[/dim cyan]"
                    table.add_row(
                        filepath,
                        vuln["type"],
                        str(vuln["line"]),
                        sev_str,
                        vuln["description"]
                    )
            console.print(table)
        else:
            console.print("\n[success]No security threats or vulnerabilities detected in this repository.[/success]\n")

    # Save output report JSON if requested (skip rewriting if substantive fields unchanged)
    if save_report:
        report_path = os.path.join(root_dir, "data", "security_report.json")
        updated = _save_report_if_changed(report_path, scan_report)
        if display_results:
            if updated:
                console.print(f"[info]Saved security report to {report_path}[/info]")
            else:
                console.print(f"[info]Security report unchanged: {report_path}[/info]")

    if display_results:
        status_color = "success" if scan_report["status"] == "PASSING" else "danger"
        status_emoji = "✅" if scan_report["status"] == "PASSING" else "❌"

        summary_text = (
            f"• Status: [{status_color}]{scan_report['status']}[/{status_color}] {status_emoji}\n"
            f"• Files Scanned: {scan_report['files_scanned']}\n"
            f"• Secrets Detected: [danger]{scan_report['secrets_found']}[/danger]\n"
            f"• Code Vulnerabilities: [warning]{scan_report['vulnerabilities_found']}[/warning]"
        )

        console.print(Panel(
            summary_text,
            title="[bold]Audit Summary[/bold]",
            border_style="cyan" if scan_report["status"] == "PASSING" else "red"
        ))

    return scan_report


def main():
    strict = "--strict" in sys.argv or "--fail-on-threats" in sys.argv
    quiet = "--quiet" in sys.argv
    output_json = "--json" in sys.argv
    no_save = "--no-save" in sys.argv

    scan_report = run_audit(
        root_dir=".",
        save_report=not no_save,
        display_results=not (quiet or output_json)
    )

    if output_json:
        print(json.dumps(scan_report, indent=2))

    if scan_report["status"] == "FAILING":
        if not quiet:
            console.print("\n[danger]Threat Detected! Please fix the reported items.[/danger]\n", file=sys.stderr)
        if strict:
            sys.exit(1)


if __name__ == "__main__":
    main()
