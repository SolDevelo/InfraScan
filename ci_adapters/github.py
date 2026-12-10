"""GitHub Actions adapter: PR comments, step summary, inline annotations.

Moved out of cli.py so the
GitHub and Bitbucket adapters sit side by side behind the same call shape.
"""
import json
import logging
import os

import requests

from scanner.epss import epss_sort_value, format_epss

logger = logging.getLogger(__name__)


_GH_ANNOTATION_LIMIT = 10  # GitHub Actions' own hard cap: 10 errors, 10 warnings,
                           # 10 notices per step -- independent buckets, not a
                           # shared pool. Beyond that GitHub silently keeps only
                           # "a random subset" with no truncation notice, so
                           # without this cap which findings survive is
                           # arbitrary on any run with more than 10 per level.


def emit_annotations(report_dict: dict, baseline: dict, alert_on: str) -> None:
    """Emit GitHub Actions workflow commands for inline PR annotations.

    Security findings at or above alert_on threshold -> ::error/::warning.
    Resources that became more expensive vs baseline -> ::warning.

    Capped at _GH_ANNOTATION_LIMIT per level (error/warning/notice) to match
    GitHub's own per-step limit -- findings are already severity-sorted, so
    this deterministically keeps the most severe ones instead of leaving it
    to GitHub's undocumented, non-deterministic truncation. Doesn't affect
    grading, the PR comment, or the step summary -- only which findings get
    an inline annotation.
    """
    if not os.getenv('GITHUB_ACTIONS'):
        return

    findings = report_dict.get('findings', {})
    all_findings = (
        list(findings.get('security', [])) +
        list(findings.get('container', [])) +
        list(findings.get('cost', [])) +
        list(findings.get('dependencies', []))
    )

    # Map alert_on to severity levels
    alert_sevs = set()
    if alert_on == 'critical':
        alert_sevs = {'critical'}
    elif alert_on in ('critical_high', 'high'):  # critical_high is deprecated alias
        alert_sevs = {'critical', 'high'}
    elif alert_on == 'medium':
        alert_sevs = {'critical', 'high', 'medium'}
    elif alert_on == 'low':
        alert_sevs = {'critical', 'high', 'medium', 'low'}
    elif alert_on == 'any_new':
        alert_sevs = {'critical', 'high', 'medium', 'low', 'info'}
    # alert_on == 'none' -> alert_sevs stays empty

    # Create set of container findings for fast lookup
    container_findings = set(id(f) for f in findings.get('container', []))

    # Helper to identify container findings
    def _is_container(f: dict) -> bool:
        return id(f) in container_findings

    # Sort findings: by severity (critical first), then by type (IaC before
    # containers), then CVEs most likely to be exploited (EPSS) first
    severity_order = ['critical', 'high', 'medium', 'low', 'info']
    def _sort_key(f: dict) -> tuple:
        sev = f.get('severity', '').lower()
        try:
            sev_idx = severity_order.index(sev)
        except ValueError:
            sev_idx = 999
        type_idx = 1 if _is_container(f) else 0
        return (sev_idx, type_idx, epss_sort_value(f))
    all_findings.sort(key=_sort_key)

    level_counts = {'error': 0, 'warning': 0, 'notice': 0}

    for f in all_findings:
        sev = f.get('severity', '').lower()
        if sev not in alert_sevs:
            continue
        # Critical = error, High = warning, others = notice
        if sev == 'critical':
            level = 'error'
        elif sev == 'high':
            level = 'warning'
        else:
            level = 'notice'
        if level_counts[level] >= _GH_ANNOTATION_LIMIT:
            continue
        level_counts[level] += 1
        rid   = f.get('rule_id') or f.get('check_id', 'FINDING')
        fpath = f.get('file', '')
        line  = f.get('line', '')
        desc  = f.get('description', f.get('name', rid))
        epss  = format_epss(f)
        if epss:
            desc = f"{epss} · {desc}"
        loc   = f"file={fpath}" + (f",line={line}" if line else "")
        if f.get('scanner') == 'osv-scanner':
            package = f.get('package', 'Unknown')
            installed = f.get('package_version', 'Unknown')
            fixed = f.get('fix_version') or 'N/A'

            desc = (
                f"{package} | Installed: {installed} "
                f"| Fixed: {fixed} | {desc}"
            )

            def escape_command(value):
                return (
                    str(value)
                    .replace('%', '%25')
                    .replace('\r', '%0D')
                    .replace('\n', '%0A')
                )

            def escape_property(value):
                return (
                    escape_command(value)
                    .replace(':', '%3A')
                    .replace(',', '%2C')
                )

            fpath = escape_property(fpath)
            rid = escape_property(rid)
            desc = escape_command(desc)

            loc = f"file={fpath}" + (
                f",line={line}" if line else ""
            )

        print(f"::{level} {loc},title={rid}::{desc}")

    # Cost-increase annotations only when a baseline is present. These share
    # the same "warning" bucket/limit as HIGH-severity findings above (it's
    # GitHub's own per-step counter, not per-source), so actual HIGH findings
    # -- processed first -- take priority over cost deltas for the shared 10.
    if not baseline:
        return
    base_costs = {
        rc['resource_name']: rc['total_usd_month']
        for rc in baseline.get('metrics', {}).get('resource_costs', [])
    }
    for rc in report_dict.get('metrics', {}).get('resource_costs', []):
        base = base_costs.get(rc['resource_name'])
        if base is None:
            continue
        delta = round(rc['total_usd_month'] - base, 2)
        if delta > 1.0:
            if level_counts['warning'] >= _GH_ANNOTATION_LIMIT:
                continue
            level_counts['warning'] += 1
            fpath = rc.get('file', '')
            line  = rc.get('line', '')
            loc   = f"file={fpath}" + (f",line={line}" if line else "")
            print(f"::warning {loc},title=COST-DELTA::"
                  f"{rc['resource_name']} cost increased: "
                  f"${base:.2f}/mo → ${rc['total_usd_month']:.2f}/mo "
                  f"(+${delta:.2f}/mo)")


def post_pr_comment(body: str) -> None:
    """Post (or update) a PR comment via the GitHub REST API."""
    token      = os.getenv('GITHUB_TOKEN', '').strip()
    event_path = os.getenv('GITHUB_EVENT_PATH', '').strip()
    repo       = os.getenv('GITHUB_REPOSITORY', '').strip()
    if not (token and event_path and repo):
        return
    try:
        with open(event_path, 'r', encoding='utf-8') as f:
            event = json.load(f)
        pr_number = (
            event.get('pull_request', {}).get('number')
            or event.get('issue', {}).get('number')
        )
        if not pr_number:
            return
        marker   = '<!-- infrascan-cost-report -->'
        full_body = f"{marker}\n{body}"
        api_url  = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
        headers  = {
            'Authorization': f'Bearer {token}',
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
        }
        # Check for an existing comment with the marker to update rather than post duplicate.
        existing_resp = requests.get(api_url, headers=headers, timeout=10)
        if existing_resp.status_code == 200:
            for comment in existing_resp.json():
                if marker in comment.get('body', ''):
                    patch_url = comment['url']
                    requests.patch(patch_url, json={'body': full_body}, headers=headers, timeout=10)
                    return
        requests.post(api_url, json={'body': full_body}, headers=headers, timeout=10)
    except Exception as e:
        logger.warning(f"PR comment error: {e}")


def write_gh_step_summary(content: str) -> None:
    """Append *content* to the GitHub Actions step summary file."""
    summary_path = os.getenv('GITHUB_STEP_SUMMARY', '').strip()
    if not summary_path:
        return
    try:
        with open(summary_path, 'a', encoding='utf-8') as f:
            f.write(content + '\n')
    except Exception as e:
        logger.warning(f"Step summary write error: {e}")


def build_gh_actions_context() -> dict:
    """Extract GitHub Actions context from environment variables."""
    repo = os.getenv('GITHUB_REPOSITORY', '')
    server = os.getenv('GITHUB_SERVER_URL', 'https://github.com').rstrip('/')
    run_id = os.getenv('GITHUB_RUN_ID', '')
    workflow = os.getenv('GITHUB_WORKFLOW', '')
    ref_name = os.getenv('GITHUB_REF_NAME', '')
    actor = os.getenv('GITHUB_ACTOR', '')
    run_url = f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else ''
    return {
        'repo': repo,
        'workflow': workflow,
        'branch': ref_name,
        'actor': actor,
        'run_url': run_url,
    }
