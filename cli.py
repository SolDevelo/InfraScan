#!/usr/bin/env python3
import os
import sys
import argparse
import json
import logging
import time
import requests
try:
    from colorama import Fore, Style, init
except ImportError:
    # Minimal fallback for environments without colorama
    class MockColor:
        def __getattr__(self, name): return ""
    Fore = Style = MockColor()
    def init(*args, **kwargs): pass

from dotenv import load_dotenv
from scanner.epss import format_epss
from scanner.logs import format_duration, setup_logging, timed
from scanner.parser import scan_directory
from scanner.paths import excluding, normalize_excludes
from reporter.grading import ReportGenerator
from reporter.html_generator import generate_standalone_html
from reporter.cloud_tip import TIP_LINK_TEXT, TIP_TEXT, cloud_url
from ci_adapters import detect_platform
from ci_adapters.github import (
    emit_annotations,
    post_pr_comment,
    write_gh_step_summary,
    build_gh_actions_context,
)
from ci_adapters.bitbucket import (
    emit_bb_annotations,
    post_bb_pr_comment,
    upsert_bb_report,
    build_bb_pipelines_context,
)

__version__ = "1.2.5"

# Progress and problems go to stderr with timestamps (set up in main());
# stdout is reserved for the report itself.
logger = logging.getLogger("cli")

def load_baseline(path: str) -> dict:
    """Load a baseline report JSON; return empty dict if path is blank or missing."""
    if not path:
        return {}
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        logger.warning(f"Could not load baseline {path}: {e}")
        return {}


def collect_ci_limits(scanner_type: str) -> dict:
    """Return CI_SEVERITY_LIMITS per category, read from scanner class attributes."""
    from scanner.checkov_scanner import CheckovScanner
    from scanner.docker_scout_scanner import DockerScoutScanner
    from scanner.grype_scanner import GrypeScanner
    from scanner.dependency_scanner import DependencyScanner
    container_cls = DockerScoutScanner
    try:
        from scanner.parser import get_container_scanner
        if get_container_scanner() == 'grype':
            container_cls = GrypeScanner
    except Exception:
        pass
    return {
        'security':  dict(CheckovScanner.CI_SEVERITY_LIMITS),
        'container': dict(container_cls.CI_SEVERITY_LIMITS),
        'dependencies': dict(DependencyScanner.CI_SEVERITY_LIMITS),
        'cost':      {},  # cost rules use base Scanner defaults
    }


def send_slack_notification(message: str) -> None:
    """Send a Slack notification via webhook URL from environment variable."""
    webhook_url = os.getenv('SLACK_WEBHOOK_URL', '').strip()
    if not webhook_url:
        return
    try:
        response = requests.post(webhook_url, json={'text': message}, timeout=5)
        if response.status_code >= 400:
            logger.warning(f"Slack notification failed: {response.status_code} - {response.text}")
    except Exception as e:
        logger.warning(f"Slack notification error: {e}")

def setup_args():
    parser = argparse.ArgumentParser(
        description="InfraScan CLI - Open Source IaC Cost & Security Scanner"
    )
    
    parser.add_argument(
        "path",
        nargs="?",
        default="/scan",
        help="Path to the directory to scan (default: /scan when using Docker, or '.' for local use)"
    )
    
    parser.add_argument(
        "--scanner",
        default="comprehensive",
        help=(
            "Scanner type(s) to run (default: comprehensive). "
            "Support multiple scanners separated by comma "
            "(e.g., 'regex,dependencies'). "
            "Options: regex, checkov, containers, "
            "dependencies, comprehensive"
        )
    )
    
    parser.add_argument(
        "--format",
        choices=["text", "json", "html"],
        default="text",
        help="Output format (default: text)"
    )
    
    parser.add_argument(
        "--out",
        help="File path to save JSON output explicitly (e.g., infrascan-report.json)"
    )
    
    parser.add_argument(
        "--sbom",
        metavar="DIRECTORY",
        help="Generate a CycloneDX JSON SBOM for each container image "
             "and save it in the specified directory."
    )

    parser.add_argument(
        "--fail-on",
        choices=["never", "any", "high_critical", "grade_a", "grade_b", "grade_c", "grade_d", "grade_f",
                 "priority_critical", "priority_high", "priority_medium", "priority_low", "priority_info",
                 "new_any", "new_high_critical", "new_critical"],
        help="Exit with error code 1 if findings match criteria (default: never; any findings, high/critical findings, grade threshold, "
             "or priority threshold). new_* count only findings not in --baseline, and are skipped without one."
    )

    parser.add_argument(
        "--fail-on-unscanned-images",
        action="store_true",
        help="Exit with error code 1 if any container image could not be scanned (default: false)."
    )
    
    parser.add_argument(
        "--download-external-modules",
        action="store_true",
        help="Allow Checkov to download external modules (Terraform/etc)"
    )

    parser.add_argument(
        "--framework",
        default="smart",
        choices=["smart", "auto", "terraform", "kubernetes", "cloudformation", "helm", "ansible", "all"],
        help="IaC framework type (default: smart). 'smart' automatically uses 'all' for multi-framework projects"
    )

    parser.add_argument(
        "-f", "--include",
        action="append",
        dest="include",
        help="Select specific files or directories to scan. Can be used multiple times."
    )

    parser.add_argument(
        "-x", "--exclude",
        action="append",
        dest="exclude",
        help="Leave files or directories out of the scan, e.g. 'tests,docs' or 'modules/legacy'. "
             "A name without a slash matches at any depth, like .gitignore; wildcards allowed. "
             "Comma-separated or repeated."
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"InfraScan v{__version__}",
        help="Show version information and exit"
    )

    parser.add_argument(
        "--traffic-profile",
        choices=["auto", "small", "medium", "large"],
        default="auto",
        dest="traffic_profile",
        help="Usage-based cost scaling profile (default: auto — detected from infra size). "
             "small=10GB/d NAT, medium=100GB/d, large=1TB/d."
    )

    parser.add_argument(
        "--alert-on",
        choices=["critical", "high", "medium", "low", "any_new", "critical_high", "none"],
        default="any_new",
        dest="alert_on",
        help="Severity threshold for PR comments and annotations "
             "(critical | high | medium | low | any_new | none). Default: any_new. "
             "'critical_high' is deprecated, use 'high' instead."
    )

    parser.add_argument(
        "--min-cost-delta",
        type=float,
        default=0.0,
        dest="min_cost_delta",
        help="Minimum cost delta ($/month) to show in PR comments (default: 0 = any change). "
             "Cost changes below this threshold are not highlighted."
    )

    parser.add_argument(
        "--max-pr-findings",
        type=int,
        default=10,
        dest="max_pr_findings",
        help="Maximum total findings to show in PR comments, sorted by severity (default: 10). "
             "Shows the most important new findings across all severity levels."
    )

    parser.add_argument(
        "--max-annotations-per-image",
        type=int,
        default=10,
        dest="max_annotations_per_image",
        help="Maximum Bitbucket Code Insights annotations per container image, sorted by "
             "severity (default: 10, 0 = no cap). Keeps one noisy image from drowning out "
             "every other finding; doesn't affect grading, the PR comment, or the report."
    )

    parser.add_argument(
        "--baseline",
        default="",
        help="Path to a baseline InfraScan JSON for cost/finding delta comparison."
    )

    parser.add_argument(
        "--baseline-fingerprint",
        default="",
        dest="baseline_fingerprint",
        help=argparse.SUPPRESS,  # set by pipe/pipe.sh: identifies the source tree a --baseline-out was scanned from
    )

    parser.add_argument(
        "--baseline-out",
        default="",
        dest="baseline_out",
        help="Path to write the current scan result as JSON for use as a future baseline "
             "(written regardless of --format)."
    )

    parser.add_argument(
        "--pr-comment",
        default="true",
        dest="pr_comment",
        help="Post/update a PR comment when actionable (true|false)."
    )

    parser.add_argument(
        "--step-summary",
        default="true",
        dest="step_summary",
        help="Write results to the GitHub Actions step summary (true|false)."
    )

    parser.add_argument(
        "--force-comment",
        action="store_true",
        dest="force_comment",
        help="Force a PR comment even when posting rules would normally skip it."
    )

    parser.add_argument(
        "--no-tips",
        action="store_true",
        dest="no_tips",
        help="Leave out the line about InfraScan Cloud (console summary, GitHub step summary, HTML report footer)."
    )

    parser.add_argument(
        "--list-patterns",
        action="store_true",
        dest="list_patterns",
        help="Print trigger patterns for the requested scanner as JSON and exit."
    )

    args = parser.parse_args()

    if args.sbom is not None:
        selected_scanners = {
            scanner.strip()
            for scanner in args.scanner.split(",")
        }

        if not args.sbom.strip():
            parser.error("--sbom requires a non-empty output directory")

        if not selected_scanners.intersection(
            {"containers", "comprehensive", "both"}
        ):
            parser.error(
                "--sbom requires container scanning "
                "(--scanner containers or comprehensive)"
            )

    return args

def print_text_report(report_dict, resource_count, scanner_type):
    # Initialize colorama
    init(autoreset=True)
    
    overall = report_dict.get('overall', {})
    findings_dict = report_dict.get('findings', {})
    results = findings_dict.get('all', report_dict.get('results', []))
    
    # Header
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'=' * 60}")
    print(f"{Fore.CYAN}{Style.BRIGHT} InfraScan Report - {scanner_type.upper()} SCAN")
    print(f"{Fore.CYAN}{Style.BRIGHT}{'=' * 60}")
    
    # Summary Info
    target_path = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('--') else '.')
    print(f"{Style.BRIGHT}Path Scanned      :{Style.RESET_ALL} {target_path}")
    print(f"{Style.BRIGHT}Resources Found   :{Style.RESET_ALL} {resource_count}")
    print(f"{Style.BRIGHT}Total Findings    :{Style.RESET_ALL} {len(results)}")
    
    # Grades Section
    print(f"\n{Style.BRIGHT}GRADING SUMMARY:")
    print(f"{'-' * 30}")
    
    def get_grade_color(letter):
        if letter == 'A': return Fore.GREEN
        if letter == 'B': return Fore.GREEN
        if letter == 'C': return Fore.YELLOW
        if letter == 'D': return Fore.MAGENTA
        return Fore.RED

    def print_grade_line(name, grade):
        if not grade or (grade.get('max_score', 0) == 0 and grade.get('letter') != 'A'):
            return
        
        letter = grade.get('letter', '?')
        percentage = grade.get('percentage', 0)
        color = get_grade_color(letter)
        
        breakdown = grade.get('severity_breakdown', {})
        counts = [
            f"{Fore.RED}Crit:{breakdown.get('critical', 0)}{Style.RESET_ALL}",
            f"{Fore.LIGHTRED_EX}High:{breakdown.get('high', 0)}{Style.RESET_ALL}",
            f"{Fore.YELLOW}Med:{breakdown.get('medium', 0)}{Style.RESET_ALL}",
            f"{Fore.CYAN}Low:{breakdown.get('low', 0)}{Style.RESET_ALL}"
        ]
        br_str = f" [{' | '.join(counts)}]"
        print(f"{name:18}: {color}{Style.BRIGHT}{letter}{Style.RESET_ALL} ({percentage}%){br_str}")
        if grade.get('cap_reason'):
            print(f"{'':18}  {Style.DIM}{grade['cap_reason']}{Style.RESET_ALL}")

    print_grade_line("Overall Health", overall)
    
    selected_scanners = {
        scanner.strip()
        for scanner in scanner_type.split(',')
    }

    if selected_scanners & {'regex', 'comprehensive'}:
        print_grade_line("Cost Efficiency", report_dict.get('cost'))
        
    if selected_scanners & {'checkov', 'comprehensive'}:
        print_grade_line("IaC Security", report_dict.get('security'))
        
    if selected_scanners & {'containers', 'comprehensive'}:
        print_grade_line("Container Security", report_dict.get('container'))

    metadata = report_dict.get('metadata') or {}
    dependency_grade = report_dict.get('dependencies')

    dependency_total = metadata.get(
        'dependency_manifests_total', 0
    )

    dependency_scanned = metadata.get(
        'dependency_manifests_scanned', 0
    )

    if selected_scanners & {'dependencies', 'comprehensive'}:
        if dependency_grade:
            print_grade_line(
                "Dependency Security",
                dependency_grade,
            )
        elif 'dependencies' in selected_scanners or dependency_total:
            print("Dependency Security: N/A")

    if dependency_total:
        print(
            f"Manifests scanned : "
            f"{dependency_scanned}/{dependency_total}"
        )

    dependency_coverage = metadata.get(
        'dependency_coverage', []
    )

    if dependency_coverage:
        print(
            f"\n{Fore.YELLOW}{Style.BRIGHT}"
            "DEPENDENCY SCAN COVERAGE:"
            f"{Style.RESET_ALL}"
        )

        for entry in dependency_coverage:
            print(
                f"  [{entry.get('status', 'unknown').upper()}] "
                f"{entry.get('file', 'Unknown')}"
            )

            reason = " ".join(
                str(entry.get('reason', '')).split()
            )

            print(f"      {reason}")

    # Recommendations
    recs = report_dict.get('analysis', {}).get('recommendations', [])
    if recs:
        print(f"\n{Fore.GREEN}{Style.BRIGHT}RECOMMENDATIONS:")
        for rec in recs:
            print(f"  {Fore.GREEN}• {Style.BRIGHT}{rec}")
    
    # Findings Details
    if results:
        print(f"\n{Style.BRIGHT}FINDINGS DETAILS:")
        print(f"{'=' * 60}")
        
        # Categorize findings
        categories = []
        if findings_dict.get('cost'):
            categories.append(('Cost Optimization', findings_dict['cost']))
        if findings_dict.get('security'):
            categories.append(('IaC Security', findings_dict['security']))
        if findings_dict.get('container'):
            categories.append(('Container Security', findings_dict['container']))

        if findings_dict.get('dependencies'):
            categories.append((
                'Java Dependency Security',
                findings_dict['dependencies'],
            ))
            
        if not categories:
            categories = [('General Findings', results)]

        for cat_name, cat_findings in categories:
            if not cat_findings:
                continue
            
            print(f"\n{Style.BRIGHT}>>> {cat_name} ({len(cat_findings)})")
            
            # Limit display to 40 findings to avoid overwhelming CI logs
            display_limit = 40
            for i, res in enumerate(cat_findings):
                if i >= display_limit:
                    print(f"\n      {Fore.YELLOW}... and {len(cat_findings) - display_limit} more findings (see full report for details)")
                    break
                    
                severity = res.get('severity', 'UNKNOWN').upper()
                sev_color = Fore.WHITE
                if severity == 'CRITICAL': sev_color = Fore.RED + Style.BRIGHT
                elif severity == 'HIGH': sev_color = Fore.RED
                elif severity == 'MEDIUM': sev_color = Fore.YELLOW
                elif severity == 'LOW': sev_color = Fore.CYAN
                
                rule_id = res.get('rule_id', 'N/A')
                file_path = res.get('file', 'Unknown')
                line_str = f":{res.get('line')}" if res.get('line') else ""
                
                epss = format_epss(res)
                epss_str = f" {Fore.MAGENTA}({epss}){Style.RESET_ALL}" if epss else ""
                print(f"  {sev_color}[{severity}]{Style.RESET_ALL} {Style.BRIGHT}{rule_id}{Style.RESET_ALL}{epss_str}: {res.get('description', '')}")
                print(f"      {Fore.WHITE}at {file_path}{line_str}{Style.RESET_ALL}")
                if res.get('resource'):
                    print(f"      {Fore.WHITE}resource: {res.get('resource')}{Style.RESET_ALL}")

                if res.get('scanner') == 'osv-scanner':
                    print(
                        f"      Package: "
                        f"{res.get('package', 'Unknown')}"
                    )

                    print(
                        f"      Installed version: "
                        f"{res.get('package_version', 'Unknown')}"
                    )

                    print(
                        f"      Fixed version: "
                        f"{res.get('fix_version') or 'N/A'}"
                    )
    
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'=' * 60}\n")


def _print_savings_block(report_dict: dict) -> None:
    """Print the '💰 Estimated Savings' block after the grading summary."""
    init(autoreset=True)
    est = (report_dict.get('metrics') or {}).get('savings_estimate')
    if not est:
        return

    low   = est.get('low_usd_month', 0)
    high  = est.get('high_usd_month', 0)
    total = est.get('total_infra_cost_usd_month')
    pct_lo_det = est.get('savings_pct_of_detectable_low')
    pct_hi_det = est.get('savings_pct_of_detectable_high')
    pct_lo_tot = est.get('savings_pct_of_total_low')
    pct_hi_tot = est.get('savings_pct_of_total_high')
    profile    = (report_dict.get('metrics') or {}).get('traffic_profile', 'small')
    provider   = est.get('cost_provider', 'internal')

    print(f"\n{Fore.GREEN}{Style.BRIGHT}💰 ESTIMATED SAVINGS:")
    print(f"{'-' * 30}")

    if low == high:
        print(f"  Potential saving: {Fore.GREEN}{Style.BRIGHT}${low:,.2f}/month{Style.RESET_ALL}")
    else:
        print(f"  Potential saving: {Fore.GREEN}{Style.BRIGHT}${low:,.2f} – ${high:,.2f}/month{Style.RESET_ALL}")

    if pct_lo_tot is not None and pct_hi_tot is not None:
        print(f"  vs total infra cost: {Fore.YELLOW}{pct_lo_tot}% – {pct_hi_tot}%{Style.RESET_ALL}", end='')
        if total:
            print(f"  (total: ${total:,.0f}/mo)", end='')
        print()
    elif pct_lo_det is not None:
        print(f"  vs detectable resources: {Fore.YELLOW}{pct_lo_det}% – {pct_hi_det}%{Style.RESET_ALL}")

    print(f"  Traffic profile: {profile} | Pricing source: {provider}")

    per = sorted(
        est.get('per_finding', []),
        key=lambda f: f.get('saving_high', 0), reverse=True
    )[:3]
    if per:
        print(f"  {Style.BRIGHT}Top opportunities:{Style.RESET_ALL}")
        for pf in per:
            s_lo = pf.get('saving_low', 0)
            s_hi = pf.get('saving_high', 0)
            saving_str = f"${s_lo:,.2f}" if s_lo == s_hi else f"${s_lo:,.2f}–${s_hi:,.2f}"
            import os as _os
            fname = _os.path.basename(pf.get('file', ''))
            print(f"    • {pf.get('rule_id', '')}: {saving_str}/mo  ({fname}:{pf.get('line', '')})")


def _print_cloud_tip() -> None:
    """One dimmed line pointing at InfraScan Cloud. Turned off with --no-tips."""
    source = {'github': 'github-action', 'bitbucket': 'bitbucket-pipe'}.get(detect_platform(), 'cli')
    print(f"\n{Style.DIM}{TIP_TEXT}: {TIP_LINK_TEXT}, {cloud_url(source)}{Style.RESET_ALL}")

def should_fail_on_unscanned_images(args, report_dict):
    """Return whether unscanned container images should fail the scan."""
    if not args.fail_on_unscanned_images:
        return False

    unscanned_images = report_dict.get("metadata", {}).get("unscanned_images", [])

    if not unscanned_images:
        return False

    logger.error(
        f"Build failed: {len(unscanned_images)} container image(s) could not be "
        "scanned and --fail-on-unscanned-images specified."
    )

    for image in unscanned_images:
        logger.error(
            f"Image: {image['image']} | "
            f"File: {image['file']} | "
            f"Reason: {image['reason']}"
        )

    return True

def should_fail(args, report_dict, results, baseline=None):
    if not args.fail_on or args.fail_on == 'never':
        return False

    # new_*: only findings the baseline doesn't have (same identity as the PR
    # comment's "new findings"). No baseline -- a push to the default branch,
    # or a PR whose base couldn't be scanned -- means nothing to compare
    # against, so don't fail rather than treat every existing finding as new.
    if args.fail_on.startswith('new_'):
        if not baseline:
            logger.info(f"--fail-on={args.fail_on} not evaluated: no baseline to compare against "
                        "(expected on the default branch; on a PR it means the base branch couldn't be scanned).")
            return False
        from reporter.cost_estimator import finding_key, baseline_finding_keys
        base_keys = baseline_finding_keys(baseline)
        new = [r for r in results if finding_key(r) not in base_keys]
        if args.fail_on == 'new_high_critical':
            new = [r for r in new if r.get('severity', '').lower() in ('critical', 'high')]
        elif args.fail_on == 'new_critical':
            new = [r for r in new if r.get('severity', '').lower() == 'critical']
        if new:
            logger.error(f"Build failed: {len(new)} new finding(s) not in the baseline and --fail-on={args.fail_on} specified.")
            return True
        return False

    if args.fail_on == 'any' and len(results) > 0:
        logger.error("Build failed: Findings detected and --fail-on=any specified.")
        return True
        
    if args.fail_on == 'high_critical':
        critical_high_count = sum(1 for r in results if r.get('severity', '').lower() in ['critical', 'high'])
        if critical_high_count > 0:
            logger.error(f"Build failed: {critical_high_count} high/critical findings detected and --fail-on=high_critical specified.")
            return True
            
    if args.fail_on.startswith('grade_'):
        grade_order = ['A', 'B', 'C', 'D', 'F']
        fail_grade = args.fail_on.split('_')[1].upper()
        overall = report_dict.get('overall')

        if not overall:
            return False

        overall_letter = overall.get('letter', 'A')
        
        try:
            fail_idx = grade_order.index(fail_grade)
            current_idx = grade_order.index(overall_letter)
            
            if current_idx >= fail_idx:
                logger.error(f"Build failed: Overall grade is {overall_letter} and --fail-on={args.fail_on} specified (threshold: {fail_grade} or worse).")
                return True
        except ValueError:
            pass # Should not happen due to argparse choices
            
    if args.fail_on.startswith('priority_'):
        severity_weights = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0.5}
        fail_priority = args.fail_on.split('_')[1]
        threshold_weight = severity_weights.get(fail_priority, 0)
        
        findings_at_or_above = [
            r for r in results 
            if severity_weights.get(r.get('severity', 'info').lower(), 0.5) >= threshold_weight
        ]
        
        if findings_at_or_above:
            logger.error(f"Build failed: {len(findings_at_or_above)} findings with priority {fail_priority} or higher detected and --fail-on={args.fail_on} specified.")
            return True
            
    return False


def _finish(started: float, code: int) -> None:
    """Log the total run time (the line CI users look for) and exit."""
    logger.info(f"InfraScan finished in {format_duration(time.monotonic() - started)} (exit code {code})")
    sys.exit(code)


def main():
    load_dotenv()
    args = setup_args()

    # --list-patterns: print trigger patterns as JSON and exit
    if args.list_patterns:
        from scanner.checkov_scanner import CheckovScanner
        from scanner.docker_scout_scanner import DockerScoutScanner
        from scanner.grype_scanner import GrypeScanner
        from scanner.dependency_scanner import DependencyScanner

        scanner_map = {
            'checkov': CheckovScanner,
            'containers': DockerScoutScanner,
            'grype': GrypeScanner,
            'dependencies': DependencyScanner,
        }

        selected_scanners = {
            scanner.strip()
            for scanner in args.scanner.split(',')
        }

        if 'comprehensive' in selected_scanners:
            selected_scanners.update([
                'regex',
                'checkov',
                'containers',
                'grype',
                'dependencies',
            ])

        if 'both' in selected_scanners:
            selected_scanners.update([
                'regex',
                'checkov',
                'containers',
                'grype',
            ])

        if 'fast' in selected_scanners:
            selected_scanners.add('regex')

        patterns: list = []

        for name, cls in scanner_map.items():
            if name in selected_scanners:
                patterns.extend(cls.TRIGGER_PATTERNS)

        if 'regex' in selected_scanners:
            patterns.extend([
                r'\.tf$',
                r'\.tfvars$',
                r'\.hcl$',
            ])

        print(json.dumps({
            'scanner': args.scanner,
            'patterns': sorted(set(patterns)),
        }))

        sys.exit(0)

    setup_logging()
    started = time.monotonic()
    target_path = os.path.abspath(args.path)
    
    if not os.path.exists(target_path):
        logger.error(f"Path '{target_path}' does not exist.")
        sys.exit(1)
        
    try:
        logger.info(f"InfraScan v{__version__}: analyzing {target_path} with '{args.scanner}' scanner")
            
        # Run Scanners
        scan_info = {}
        scan_options = {}

        if getattr(args, "sbom", None) is not None:
            scan_options["sbom_output_dir"] = args.sbom
        excludes = normalize_excludes(args.exclude)
        if excludes:
            logger.info(f"Excluding: {', '.join(excludes)}")
        with excluding(excludes):
            results, resource_count, recommendations = scan_directory(
                target_path,
                scanner_type=args.scanner,
                framework=args.framework,
                download_external_modules=args.download_external_modules,
                included_paths=args.include,
                scan_info=scan_info,
                **scan_options,
            )

        # Generate Report (cost estimation walks the tree again, so it needs
        # the excludes too)
        report_generator = ReportGenerator()
        with timed(logger, "Report (grading, cost estimate)"), excluding(excludes):
            report = report_generator.generate_report(
                findings=results,
                resource_count=resource_count,
                scanner_type=args.scanner,
                extra_recommendations=recommendations,
                scan_path=target_path,
                traffic_profile=getattr(args, 'traffic_profile', 'auto'),
                container_image_count=scan_info.get('container_images_scanned'),
                cost_file_count=scan_info.get('cost_files_scanned'),
                dependency_manifest_count=scan_info.get('dependency_manifests_scanned'),
                dependency_coverage=scan_info.get('dependency_coverage'),
            )
        
        report_dict = report.to_dict()
        report_dict['results'] = results
        report_dict['summary'] = {
            'total': len(results),
            'scanner_used': args.scanner
        }
        report_dict['metadata'] = report_dict.get('metadata', {})
        if scan_info.get('unscanned_images'):
            report_dict['metadata']['unscanned_images'] = scan_info['unscanned_images']
            report_dict['metadata']['container_images_total'] = scan_info.get('container_images_total', 0)
        if scan_info.get('dependency_manifests_total'):
            report_dict.setdefault("dependencies", None)
            report_dict["findings"].setdefault("dependencies", [])
            report_dict['metadata'].update({
                'dependency_manifests_total': scan_info.get(
                    'dependency_manifests_total', 0
                ),
                'dependency_manifests_scanned': scan_info.get(
                    'dependency_manifests_scanned', 0
                ),
                'dependency_coverage': scan_info.get(
                    'dependency_coverage', []
                ),
            })
        if getattr(args, 'baseline_fingerprint', ''):
            report_dict['metadata']['baseline_fingerprint'] = args.baseline_fingerprint
        gh_ctx = build_gh_actions_context()
        bb_ctx = build_bb_pipelines_context()
        if gh_ctx['repo'] or gh_ctx['workflow'] or gh_ctx['run_url']:
            report_dict['metadata'].update({
                'scan_source': 'github_actions',
                'github_actions': gh_ctx,
            })
            if gh_ctx['repo'] and 'repository_url' not in report_dict['metadata']:
                report_dict['metadata']['repository_url'] = f"https://github.com/{gh_ctx['repo']}"
        elif bb_ctx['repo'] or bb_ctx['run_url']:
            report_dict['metadata'].update({
                'scan_source': 'bitbucket_pipelines',
                'bitbucket_pipelines': bb_ctx,
            })
            if bb_ctx['repo'] and 'repository_url' not in report_dict['metadata']:
                report_dict['metadata']['repository_url'] = f"https://bitbucket.org/{bb_ctx['repo']}"
        
        # Output Results to file/stdout
        if args.out:
            if args.format == 'json':
                with open(args.out, 'w') as f:
                    json.dump(report_dict, f, indent=2)
            elif args.format == 'html':
                html_output = generate_standalone_html(report_dict, tips=not args.no_tips)
                with open(args.out, 'w', encoding='utf-8') as f:
                    f.write(html_output)
            else: # text format
                # Default behavior for text mode with --out is to save JSON results
                with open(args.out, 'w') as f:
                    json.dump(report_dict, f, indent=2)

        # Write a JSON copy for use as a future baseline (independent of --format).
        # Non-fatal on failure (e.g. a stale cache file left behind with the
        # wrong owner/permissions by a previous run) -- losing the baseline
        # write should never fail the scan itself.
        if getattr(args, 'baseline_out', ''):
            try:
                with open(args.baseline_out, 'w') as f:
                    json.dump(report_dict, f, indent=2)
            except OSError as e:
                logger.warning(f"Could not write baseline {args.baseline_out}: {e}")

        # Handle console output
        if args.format == 'json' and not args.out:
            print(json.dumps(report_dict, indent=2))
        elif args.format == 'html' and not args.out:
            print(generate_standalone_html(report_dict, tips=not args.no_tips))
        else:
            # If format is text OR if output is saved to record/html/json
            # always show the text summary in the console
            print_text_report(report_dict, resource_count, args.scanner)
            _print_savings_block(report_dict)
            if args.out:
                 print(f"{Fore.GREEN}[v] Full {args.format.upper()} report saved to: {Fore.WHITE}{args.out}")
            if not args.no_tips:
                _print_cloud_tip()

        # ── CI output (step summary/report + PR comment + annotations) ───────
        baseline_dict = load_baseline(getattr(args, 'baseline', ''))
        alert_on      = getattr(args, 'alert_on', 'critical')
        do_summary    = getattr(args, 'step_summary', 'true').lower() != 'false'
        do_pr_comment = getattr(args, 'pr_comment', 'true').lower() != 'false'
        force_comment = getattr(args, 'force_comment', False)

        platform = detect_platform()
        ci_started = time.monotonic()
        gh_ctx   = build_gh_actions_context()
        bb_ctx   = build_bb_pipelines_context()
        run_url  = gh_ctx.get('run_url', '') or bb_ctx.get('run_url', '')

        if do_summary and platform == 'github' and os.getenv('GITHUB_STEP_SUMMARY'):
            from reporter.cost_estimator import format_ci_summary_md
            ci_limits = collect_ci_limits(args.scanner)
            summary_md = format_ci_summary_md(
                report_dict,
                ci_limits=ci_limits,
                baseline=baseline_dict or None,
                run_url=run_url,
                tips=not args.no_tips,
            )
            write_gh_step_summary(summary_md)
        elif do_summary and platform == 'bitbucket':
            upsert_bb_report(report_dict, baseline=baseline_dict or None, run_url=run_url)

        if do_pr_comment and platform == 'github' and os.getenv('GITHUB_TOKEN') and os.getenv('GITHUB_EVENT_PATH'):
            from reporter.cost_estimator import format_pr_comment_md
            min_cost_delta = getattr(args, 'min_cost_delta', 5.0)
            max_findings = getattr(args, 'max_pr_findings', 5)
            comment_md = format_pr_comment_md(
                report_dict,
                baseline=baseline_dict or None,
                alert_on=alert_on,
                run_url=run_url,
                min_cost_delta=min_cost_delta,
                max_findings=max_findings,
            )
            if comment_md or force_comment:
                post_pr_comment(comment_md or f"## 🔍 InfraScan\nNo actionable findings.")
        elif do_pr_comment and platform == 'bitbucket' and os.getenv('BITBUCKET_PR_ID'):
            from reporter.cost_estimator import format_pr_comment_md
            min_cost_delta = getattr(args, 'min_cost_delta', 5.0)
            max_findings = getattr(args, 'max_pr_findings', 5)
            comment_md = format_pr_comment_md(
                report_dict,
                baseline=baseline_dict or None,
                alert_on=alert_on,
                run_url=run_url,
                platform='bitbucket',
                min_cost_delta=min_cost_delta,
                max_findings=max_findings,
            )
            if comment_md or force_comment:
                post_bb_pr_comment(comment_md or f"## 🔍 InfraScan\nNo actionable findings.")

        max_annotations_per_image = getattr(args, 'max_annotations_per_image', 10)
        emit_annotations(report_dict, baseline_dict, alert_on)
        if platform == 'bitbucket':
            emit_bb_annotations(report_dict, baseline_dict, alert_on, max_annotations_per_image)
        if platform != 'none':
            logger.info(f"CI output (summary, PR comment, annotations) finished in "
                        f"{format_duration(time.monotonic() - ci_started)}")

        # ── Slack notification ────────────────────────────────────────────────
        webhook_url = os.getenv('SLACK_WEBHOOK_URL', '').strip()
        if webhook_url:
            overall = report_dict.get('overall', {})
            cost = report_dict.get('cost', {})
            security = report_dict.get('security', {})
            container = report_dict.get('container', {})

            total_findings = len(results)
            overall_grade = overall.get('letter', '?') if overall else '?'
            overall_pct = overall.get('percentage', 0) if overall else 0

            grades_parts = [f"Overall {overall_grade} ({overall_pct}%)"] 
            if cost and cost.get('max_score', 0) > 0:
                grades_parts.append(f"Cost {cost.get('letter','?')} ({cost.get('percentage',0)}%)")
            if security and security.get('max_score', 0) > 0:
                grades_parts.append(f"Security {security.get('letter','?')} ({security.get('percentage',0)}%)")
            if container and container.get('max_score', 0) > 0:
                grades_parts.append(f"Containers {container.get('letter','?')} ({container.get('percentage',0)}%)")
            grades_summary = " | ".join(grades_parts)

            platform_label = {'github': 'GitHub Actions', 'bitbucket': 'Bitbucket Pipelines'}.get(
                detect_platform(), 'CI'
            )
            ctx = build_gh_actions_context() if detect_platform() == 'github' else build_bb_pipelines_context()
            lines = [f"🤖 InfraScan used in *{platform_label}*"]
            if ctx['repo']:
                lines.append(f"Repo: *{ctx['repo']}*")
            if ctx['branch']:
                lines.append(f"Branch: `{ctx['branch']}`")
            if ctx['workflow']:
                lines.append(f"Workflow: _{ctx['workflow']}_")
            if ctx['actor']:
                lines.append(f"Triggered by: {ctx['actor']}")
            lines.append(f"Grades: {grades_summary}")
            lines.append(f"Findings: {total_findings} | Scanner: {args.scanner}")

            # Cost savings summary (if available)
            slack_savings = (report_dict.get('metrics') or {}).get('savings_estimate')
            if slack_savings:
                s_lo  = slack_savings.get('low_usd_month', 0)
                s_hi  = slack_savings.get('high_usd_month', 0)
                total_c = slack_savings.get('total_infra_cost_usd_month')
                if total_c:
                    lines.append(f"Infra cost: ~${total_c:,.0f}/mo | Potential savings: ${s_lo:,.0f}–${s_hi:,.0f}/mo")
                else:
                    lines.append(f"Potential savings: ${s_lo:,.0f}–${s_hi:,.0f}/mo")

            if ctx['run_url']:
                lines.append(f"<{ctx['run_url']}|View run>")

            with timed(logger, "Slack notification"):
                send_slack_notification(" | ".join(lines))

        # Determine Exit Code
        failed_on_findings = should_fail(
            args, report_dict, results, baseline_dict
        )

        failed_on_unscanned_images = should_fail_on_unscanned_images(
            args, report_dict
        )

        sbom_failures = scan_info.get("sbom_failures", [])
        failed_on_sbom = (
            getattr(args, "sbom", None) is not None
            and bool(sbom_failures)
        )

        if failed_on_sbom:
            logger.error(
                "SBOM generation failed for %d image(s).",
                len(sbom_failures),
            )

        if failed_on_findings or failed_on_unscanned_images or failed_on_sbom:
            _finish(started, 1)

        _finish(started, 0)
        
    except Exception as e:
        logger.error(f"An error occurred during scanning: {e}", exc_info=logger.isEnabledFor(logging.DEBUG))
        _finish(started, 1)

if __name__ == "__main__":
    main()
