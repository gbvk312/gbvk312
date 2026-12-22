#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "rich",
# ]
# ///
import html
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# Ensure local script directory is in sys.path for direct module imports
script_dir = os.path.dirname(os.path.abspath(__file__))
if script_dir not in sys.path:
    sys.path.insert(0, script_dir)

from console_utils import Panel, console

CACHE_MAP = {
    "gbvk312": "data/repos.json",
    "telecom-test-tools": "data/telecom_repos.json",
    "gbvkUtilities": "data/utility_repos.json",
}
_RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}


def run_command(cmd):
    """Runs a shell command and returns the output string, or raises an exception."""
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        raise Exception(f"Command failed: {' '.join(cmd)}\nError: {result.stderr.strip()}")
    return result.stdout


def github_get_json(url, timeout=15, retries=2):
    """Fetches JSON from the GitHub REST API with standard headers and transient retry backoff."""
    token = os.environ.get("GITHUB_TOKEN")
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "Profile-Updater-Script")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        req.add_header("Authorization", f"Bearer {token}")

    last_error = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code in _RETRYABLE_HTTP_CODES and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    raise last_error


def _filter_and_sort_repos(repos, is_org=False):
    """Excludes forks (and org .github config repos) and sorts deterministically by name."""
    filtered = [
        repo
        for repo in repos
        if not repo.get("isFork", False)
        and not (is_org and repo.get("name") == ".github")
    ]
    filtered.sort(key=lambda r: (r.get("name") or "").lower())
    return filtered


def fetch_repos_api(owner, is_org=False):
    """Fetches all repositories from GitHub REST API as a resilient fallback with pagination."""
    all_repos = []
    page = 1

    while True:
        url = (
            f"https://api.github.com/orgs/{owner}/repos?per_page=100&page={page}"
            if is_org
            else f"https://api.github.com/users/{owner}/repos?per_page=100&page={page}"
        )
        console.print(f"[info]Fetching API page {page} for {owner}...[/info]")

        try:
            data = github_get_json(url, timeout=15)
            if not data:
                break
            all_repos.extend(data)
            if len(data) < 100:
                break
            page += 1
        except urllib.error.HTTPError as e:
            console.print(f"[warning]GitHub API HTTP {e.code} for {owner} page {page}: {e.reason}[/warning]")
            return None
        except Exception as e:
            console.print(f"[warning]API fetch failed for {owner} page {page}: {e}[/warning]")
            return None

    # Normalize to standard repository format
    normalized = []
    for r in all_repos:
        topics = [{"name": t} for t in r.get("topics", [])]
        normalized.append({
            "name": r.get("name"),
            "description": r.get("description") or "",
            "stargazerCount": r.get("stargazers_count", 0),
            "pushedAt": r.get("pushed_at"),
            "repositoryTopics": topics,
            "isFork": r.get("fork", False),
        })
    return normalized


def fetch_repos_with_source(owner, fields, is_org=False):
    """
    Fetches repositories using GitHub API, falling back to gh CLI,
    and finally to local data/*.json cache.
    Returns (repos, source) where source is 'api', 'gh', 'cache', or 'none'.
    """
    repos = fetch_repos_api(owner, is_org)
    if repos is not None:
        return _filter_and_sort_repos(repos, is_org=is_org), "api"

    # Fallback 1: gh CLI
    console.print(f"[warning]Falling back to gh CLI for {owner}...[/warning]")
    try:
        cmd = ["gh", "repo", "list", owner, "--limit", "1000", "--json", fields]
        output = run_command(cmd)
        repos = json.loads(output)
        return _filter_and_sort_repos(repos, is_org=is_org), "gh"
    except Exception as e:
        console.print(f"[warning]gh CLI fetch failed for {owner}: {e}[/warning]")

    # Fallback 2: Cached data files in data/
    cache_file = CACHE_MAP.get(owner)
    if cache_file and os.path.exists(cache_file):
        try:
            with open(cache_file, "r", encoding="utf-8") as f:
                cached_data = json.load(f)
            console.print(f"[warning]Loaded {len(cached_data)} cached repositories for {owner} from {cache_file}[/warning]")
            return _filter_and_sort_repos(cached_data, is_org=is_org), "cache"
        except Exception as e:
            console.print(f"[danger]Failed to load cache file {cache_file}: {e}[/danger]")

    return [], "none"


def fetch_repos(owner, fields, is_org=False):
    """Backwards-compatible wrapper returning only the filtered repository list."""
    repos, _ = fetch_repos_with_source(owner, fields, is_org=is_org)
    return repos


def fetch_current_focus_inner():
    """Queries open issues labeled 'focus' in gbvk312/gbvk312, returning the inner HTML block."""
    console.print("[info]Fetching current focus from issues...[/info]")
    url = "https://api.github.com/repos/gbvk312/gbvk312/issues?labels=focus&state=open&per_page=1"

    try:
        issues = github_get_json(url, timeout=10)
        if issues and isinstance(issues, list):
            issue = issues[0]
            title = html.escape(issue.get("title", ""))
            issue_url = html.escape(issue.get("html_url", ""), quote=True)
            console.print(f"[info]Focus found: {title}[/info]")
            return f'<p align="center">\n  <sub>🎯 <b>Current Focus:</b> <a href="{issue_url}">{title}</a></sub>\n</p>'
    except Exception as e:
        console.print(f"[warning]API fetch for focus issues failed: {e}. Falling back to gh CLI...[/warning]")

    # Fallback to gh CLI
    try:
        cmd = ["gh", "issue", "list", "--repo", "gbvk312/gbvk312", "--label", "focus", "--limit", "1", "--json", "title,url"]
        output = run_command(cmd)
        issues = json.loads(output)
        if issues:
            title = html.escape(issues[0].get("title", ""))
            issue_url = html.escape(issues[0].get("url", ""), quote=True)
            console.print(f"[info]Focus found via gh CLI: {title}[/info]")
            return f'<p align="center">\n  <sub>🎯 <b>Current Focus:</b> <a href="{issue_url}">{title}</a></sub>\n</p>'
    except Exception as e:
        console.print(f"[warning]gh CLI fetch for focus issues failed: {e}[/warning]")

    # Default fallback
    console.print("[info]No active focus issue found. Using default focus.[/info]")
    return '<p align="center">\n  <sub>🎯 <b>Current Focus:</b> <a href="https://github.com/gbvk312/multi-agent-orchestrator">Hardening the asynchronous multi-agent orchestrator framework</a></sub>\n</p>'


def _run_security_audit_with_report():
    """Runs the DevSecOps security audit sentinel and returns (html_snippet, report_or_none)."""
    console.print("[info]Running DevSecOps security audit sentinel...[/info]")
    try:
        # Try direct in-process audit invocation
        try:
            import security_sentinel
            report = security_sentinel.run_audit(root_dir=".", save_report=True, display_results=True)
        except Exception as exc:
            console.print(f"[warning]In-process security audit failed ({exc}); retrying via subprocess...[/warning]")
            sentinel_script = os.path.join(script_dir, "security_sentinel.py")
            result = subprocess.run([sys.executable, sentinel_script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if result.returncode != 0:
                raise RuntimeError(f"Security sentinel subprocess failed (exit {result.returncode}): {result.stderr.strip()}")
            if os.path.exists("data/security_report.json"):
                with open("data/security_report.json", "r", encoding="utf-8") as f:
                    report = json.load(f)
            else:
                raise RuntimeError("Security report was not generated.")

        status = report.get("status", "PASSING")
        secrets = int(report.get("secrets_found", 0))
        vulns = int(report.get("vulnerabilities_found", 0))
        secret_label = "Secret" if secrets == 1 else "Secrets"
        vuln_label = "Vuln" if vulns == 1 else "Vulns"

        if status == "PASSING":
            if secrets == 0 and vulns == 0:
                console.print("[success]Sentinel Audit: PASSED securely.[/success]")
                return (
                    f"<sub><i>🛡️ DevSecOps Shield: Scanned & Secure • {secrets} {secret_label} • {vulns} {vuln_label} • Verified by Security Sentinel</i></sub>",
                    report,
                )
            warn_label = "Warning" if vulns == 1 else "Warnings"
            console.print(f"[warning]Sentinel Audit: PASSED with {vulns} low-severity {warn_label.lower()}.[/warning]")
            return (
                f"<sub><i>🛡️ DevSecOps Shield: Passed with Warnings • {secrets} {secret_label} • {vulns} {warn_label} • Verified by Security Sentinel</i></sub>",
                report,
            )

        console.print(f"[danger]Sentinel Audit: THREAT DETECTED! Secrets: {secrets}, Vulns: {vulns}.[/danger]")
        return (
            f"<sub><i>⚠️ DevSecOps Shield: THREAT DETECTED • {secrets} {secret_label} • {vulns} {vuln_label} • Verified by Security Sentinel</i></sub>",
            report,
        )
    except Exception as e:
        console.print(f"[danger]Security sentinel run failed: {e}[/danger]")
        return "<sub><i>🛡️ DevSecOps Shield: Sentinel Audit Failed • Verified by Security Sentinel</i></sub>", None


def run_security_audit_inner():
    """Runs the DevSecOps security audit sentinel and returns the status inner HTML."""
    snippet, _ = _run_security_audit_with_report()
    return snippet


def safe_replace(pattern, repl_str, content):
    """Safely replaces regex matched regions using lambda to prevent backreference bugs."""
    if re.search(pattern, content, flags=re.DOTALL):
        return re.sub(pattern, lambda m: f"{m.group(1)}{repl_str}{m.group(2)}", content, flags=re.DOTALL)
    return content


def _escape_markdown_table_cell(text):
    """Escapes characters that could break Markdown table formatting or inject raw HTML."""
    cleaned = str(text).replace("\r", " ").replace("\n", " ").strip()
    cleaned = html.escape(cleaned, quote=False)
    cleaned = cleaned.replace("|", "\\|").replace("[", "\\[").replace("]", "\\]")
    return cleaned


def _format_spotlight_markdown(utility_repos, now_utc):
    """Generates a deterministic daily rotating spotlight of up to 3 utility repositories."""
    utilities_with_desc = sorted(
        (r for r in utility_repos if r.get("description") and r.get("name")),
        key=lambda r: r.get("name", "").lower(),
    )
    if not utilities_with_desc:
        return None

    rng = random.Random(f"{now_utc.year}-{now_utc.timetuple().tm_yday}")
    spotlight_repos = rng.sample(utilities_with_desc, min(len(utilities_with_desc), 3))

    spotlight_md = "\n| Tool | Description |\n| :--- | :--- |\n"
    for repo in spotlight_repos:
        raw_name = repo.get("name", "").strip()
        encoded_name = urllib.parse.quote(raw_name, safe="")
        display_name = _escape_markdown_table_cell(raw_name)
        desc = _escape_markdown_table_cell(repo.get("description", ""))
        spotlight_md += f"| [🛠️ {display_name}](https://github.com/gbvkUtilities/{encoded_name}) | {desc} |\n"
    return spotlight_md


def _strip_self_pushed_at(repos, self_repo_name="gbvk312"):
    """Normalizes self-repo pushedAt so automated heartbeat pushes do not cause churn."""
    normalized = []
    for repo in repos:
        copy = dict(repo)
        if copy.get("name") == self_repo_name:
            copy.pop("pushedAt", None)
        normalized.append(copy)
    return normalized


def _save_repos_json_if_changed(filepath, repos, ignore_self_push=False):
    """Writes pretty-printed sorted JSON only if repository data meaningfully changed."""
    if os.path.exists(filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                existing = json.load(f)
            if ignore_self_push:
                if _strip_self_pushed_at(existing) == _strip_self_pushed_at(repos):
                    return False
            elif existing == repos:
                return False
        except Exception as exc:
            console.print(f"[warning]Could not compare existing {filepath}: {exc}[/warning]")

    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(repos, f, indent=2, sort_keys=True)
        f.write("\n")
    return True


def _clean_user_repos(repos):
    return [
        {
            "description": r.get("description") or "",
            "name": r.get("name"),
            "pushedAt": r.get("pushedAt"),
            "repositoryTopics": r.get("repositoryTopics") or [],
            "stargazerCount": r.get("stargazerCount", 0),
        }
        for r in repos
    ]


def _clean_org_repos(repos):
    return [
        {
            "description": r.get("description") or "",
            "name": r.get("name"),
            "stargazerCount": r.get("stargazerCount", 0),
        }
        for r in repos
    ]


def main():
    strict_security = "--strict-security" in sys.argv
    console.print(Panel(
        "[bold cyan]Profile Manager Pulse[/bold cyan]\n[dim]Updating dynamic README elements & metrics...[/dim]",
        border_style="cyan"
    ))

    try:
        # 1. Fetch repositories
        user_repos, user_source = fetch_repos_with_source(
            "gbvk312", "name,description,stargazerCount,pushedAt,repositoryTopics,isFork", is_org=False
        )
        telecom_repos, telecom_source = fetch_repos_with_source(
            "telecom-test-tools", "name,description,stargazerCount,isFork", is_org=True
        )
        utility_repos, utility_source = fetch_repos_with_source(
            "gbvkUtilities", "name,description,stargazerCount,isFork", is_org=True
        )

        all_sources_available = all(src != "none" for src in (user_source, telecom_source, utility_source))

        user_repo_count = len(user_repos)
        telecom_repo_count = len(telecom_repos)
        utility_repo_count = len(utility_repos)

        total_stars = (
            sum(r.get("stargazerCount", 0) for r in user_repos)
            + sum(r.get("stargazerCount", 0) for r in telecom_repos)
            + sum(r.get("stargazerCount", 0) for r in utility_repos)
        )

        console.print(
            f"[info]Stats: {user_repo_count} personal ({user_source}), "
            f"{telecom_repo_count} telecom ({telecom_source}), "
            f"{utility_repo_count} utility ({utility_source}) repos | {total_stars} total stars.[/info]"
        )

        # 2. Update JSON files in data/ only from live fetches (never overwrite cache with fallback/empty data)
        data_changed = False
        if user_source in ("api", "gh"):
            if _save_repos_json_if_changed("data/repos.json", _clean_user_repos(user_repos), ignore_self_push=True):
                data_changed = True
                console.print("[success]Updated data/repos.json[/success]")
            else:
                console.print("[info]data/repos.json unchanged.[/info]")
        else:
            console.print(f"[warning]Skipped overwriting data/repos.json (source={user_source}).[/warning]")

        if telecom_source in ("api", "gh"):
            if _save_repos_json_if_changed("data/telecom_repos.json", _clean_org_repos(telecom_repos)):
                data_changed = True
                console.print("[success]Updated data/telecom_repos.json[/success]")
            else:
                console.print("[info]data/telecom_repos.json unchanged.[/info]")
        else:
            console.print(f"[warning]Skipped overwriting data/telecom_repos.json (source={telecom_source}).[/warning]")

        if utility_source in ("api", "gh"):
            if _save_repos_json_if_changed("data/utility_repos.json", _clean_org_repos(utility_repos)):
                data_changed = True
                console.print("[success]Updated data/utility_repos.json[/success]")
            else:
                console.print("[info]data/utility_repos.json unchanged.[/info]")
        else:
            console.print(f"[warning]Skipped overwriting data/utility_repos.json (source={utility_source}).[/warning]")

        # 3. Update README.md
        with open("README.md", "r", encoding="utf-8") as f:
            original_readme = f.read()
        readme_content = original_readme

        if user_source != "none":
            badge_pattern = r"(<!-- REPO_BADGE_START -->\s*).*?(\s*<!-- REPO_BADGE_END -->)"
            new_badge_html = f'<a href="https://github.com/gbvk312?tab=repositories"><img src="https://img.shields.io/badge/Repositories-{user_repo_count}-0D1117?style=for-the-badge&logo=github&logoColor=white" /></a>'
            readme_content = safe_replace(badge_pattern, new_badge_html, readme_content)
            console.print("[success]Updated README repositories count badge.[/success]")
        else:
            console.print("[warning]Preserved existing personal repository badge (fetch unavailable).[/warning]")

        if telecom_source != "none":
            telecom_badge_pattern = r"(<!-- TELECOM_BADGE_START -->\s*).*?(\s*<!-- TELECOM_BADGE_END -->)"
            new_telecom_badge_html = f'<a href="https://github.com/telecom-test-tools"><img src="https://img.shields.io/badge/Telecom_Tools-{telecom_repo_count}-0066FF?style=for-the-badge&logo=github&logoColor=white" /></a>'
            readme_content = safe_replace(telecom_badge_pattern, new_telecom_badge_html, readme_content)
            console.print("[success]Updated README Telecom Tools count badge.[/success]")
        else:
            console.print("[warning]Preserved existing Telecom Tools badge (fetch unavailable).[/warning]")

        if utility_source != "none":
            utility_badge_pattern = r"(<!-- UTILITY_BADGE_START -->\s*).*?(\s*<!-- UTILITY_BADGE_END -->)"
            new_utility_badge_html = f'<a href="https://github.com/gbvkUtilities"><img src="https://img.shields.io/badge/Utilities-{utility_repo_count}-00F7FF?style=for-the-badge&logo=github&logoColor=0D1117" /></a>'
            readme_content = safe_replace(utility_badge_pattern, new_utility_badge_html, readme_content)
            console.print("[success]Updated README Utilities count badge.[/success]")
        else:
            console.print("[warning]Preserved existing Utilities badge (fetch unavailable).[/warning]")

        # Update Current Focus Tracker
        focus_pattern = r"(<!-- FOCUS_SECTION_START -->\s*).*?(\s*<!-- FOCUS_SECTION_END -->)"
        new_focus_html = fetch_current_focus_inner()
        readme_content = safe_replace(focus_pattern, new_focus_html, readme_content)
        console.print("[success]Updated README Current Focus section.[/success]")

        # Update Security Sentinel
        security_pattern = r"(<!-- SECURITY_SENTINEL_START -->\s*).*?(\s*<!-- SECURITY_SENTINEL_END -->)"
        new_security_html, security_report = _run_security_audit_with_report()
        readme_content = safe_replace(security_pattern, new_security_html, readme_content)
        console.print("[success]Updated README Security Sentinel section.[/success]")

        # Generate Rotating Spotlight
        now_utc = datetime.now(timezone.utc)
        spotlight_md = _format_spotlight_markdown(utility_repos, now_utc)
        if spotlight_md is not None:
            spotlight_pattern = r"(<!-- UTILITY_SPOTLIGHT_START -->\s*).*?(\s*<!-- UTILITY_SPOTLIGHT_END -->)"
            readme_content = safe_replace(spotlight_pattern, spotlight_md, readme_content)
            console.print("[success]Updated README Rotating Utility Spotlight section.[/success]")

        # Only bump System Pulse timestamp if README content or repository data actually changed
        # (prevents noisy daily timestamp-only commits when nothing changed).
        status_pattern = r"(<!-- SYSTEM_STATUS_START -->\s*).*?(\s*<!-- SYSTEM_STATUS_END -->)"
        if all_sources_available and (readme_content != original_readme or data_changed):
            current_time = now_utc.strftime("%Y-%m-%d %H:%M")
            new_status_html = f"<sub><i>Last System Pulse: {current_time} UTC • Total Portfolio Stars: ⭐ {total_stars} • Automated via Profile Manager</i></sub>"
            readme_content = safe_replace(status_pattern, new_status_html, readme_content)
            console.print("[success]Updated README System Pulse footer status.[/success]")
        else:
            console.print("[info]No substantive README/data changes; System Pulse timestamp preserved.[/info]")

        if readme_content != original_readme:
            with open("README.md", "w", encoding="utf-8") as f:
                f.write(readme_content)
            console.print("[success]Successfully updated README.md![/success]")
        else:
            console.print("[info]README.md unchanged.[/info]")

        if strict_security and (security_report is None or security_report.get("status") == "FAILING"):
            console.print("[danger]Strict security check failed; aborting with non-zero status.[/danger]", file=sys.stderr)
            sys.exit(1)

    except Exception as e:
        console.print(f"[danger]Error updating profile: {e}[/danger]", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
