"""Tests for Java dependency findings in CI reports."""

import pytest

from reporter.cost_estimator import (
    format_pr_comment_md,
    _dependency_coverage_md,
)
from reporter.grading import ReportGenerator


def make_finding(package="org.apache.logging.log4j:log4j-core"):
    return {
        "rule_id": "CVE-2021-44228",
        "rule_name": "Dependency vulnerability",
        "description": "Vulnerable Java dependency",
        "scanner": "osv-scanner",
        "severity": "Critical",
        "file": "pom.xml",
        "line": 9,
        "package": package,
        "package_version": "2.14.1",
        "fix_version": "2.15.0",
    }


def make_report(findings=None):
    if findings is None:
        findings = [make_finding()]

    report = ReportGenerator().generate_report(
        findings=findings,
        scanner_type="dependencies",
        dependency_manifest_count=1,
    ).to_dict()

    report["metadata"].update({
        "dependency_manifests_total": 1,
        "dependency_manifests_scanned": 1,
        "dependency_coverage": [],
    })

    return report


@pytest.mark.parametrize(
    "platform",
    ["github", "bitbucket"],
)
def test_dependency_pr_comment(platform):
    comment = format_pr_comment_md(
        make_report(),
        platform=platform,
        alert_on="critical",
    )

    assert "| Dependencies |" in comment
    assert "CVE-2021-44228" in comment
    assert "pom.xml:9" in comment
    assert "org.apache.logging.log4j:log4j-core" in comment
    assert "Installed: 2.14.1" in comment
    assert "Fixed: 2.15.0" in comment


def test_dependency_pr_comment_existing_finding():
    report = make_report()

    comment = format_pr_comment_md(
        report,
        baseline=report,
        alert_on="any_new",
        min_cost_delta=5,
    )

    assert "No new findings above threshold." in comment
    assert "### New findings" not in comment


def test_dependency_pr_comment_new_package():
    baseline = make_report([
        make_finding("org.example:first"),
    ])

    report = make_report([
        make_finding("org.example:second"),
    ])

    comment = format_pr_comment_md(
        report,
        baseline=baseline,
        alert_on="any_new",
    )

    assert "New findings (1)" in comment
    assert "org.example:second" in comment


def test_dependency_pr_comment_coverage_warning():
    report = make_report([])

    report["metadata"]["dependency_coverage"] = [{
        "file": "build.gradle",
        "status": "direct_only",
        "reason": "Transitive dependencies were not checked.",
    }]

    comment = format_pr_comment_md(report)

    assert "Dependency Scan Coverage" in comment
    assert "coverage is incomplete" in comment
    assert "build.gradle" in comment
    assert "direct&#95;only" in comment
    assert "Transitive dependencies were not checked." in comment


def test_dependency_pr_comment_no_grade():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=0,
    ).to_dict()

    comment = format_pr_comment_md(
        report,
        baseline=report,
    )

    assert "InfraScan: N/A" in comment


def test_dependency_coverage_without_manifests():
    assert _dependency_coverage_md({
        "metadata": {
            "dependency_manifests_total": 0,
        },
    }) == []


def test_dependency_coverage_escapes_html():
    report = make_report([])

    report["metadata"]["dependency_coverage"] = [{
        "file": "pom.xml",
        "status": "partial",
        "reason": "<script>alert(1)</script>",
    }]

    output = "\\n".join(_dependency_coverage_md(report))

    assert "<script>" not in output
    assert "&lt;script&gt;" in output


def test_dependency_pr_comment_finding_limit():
    report = make_report([
        make_finding("org.example:first"),
        make_finding("org.example:second"),
    ])

    comment = format_pr_comment_md(
        report,
        max_findings=1,
    )

    assert "New findings (2)" in comment
    assert "1 more findings" in comment


def test_dependency_step_summary():
    from reporter.cost_estimator import format_ci_summary_md

    summary = format_ci_summary_md(make_report())

    assert "| Dependencies |" in summary
    assert "CVE-2021-44228" in summary
    assert "pom.xml:9" in summary
    assert "Installed: 2.14.1" in summary
    assert "Fixed: 2.15.0" in summary
    assert "Dependency Scan Coverage" in summary


def test_dependency_step_summary_high_findings():
    from reporter.cost_estimator import format_ci_summary_md

    finding = make_finding()
    finding["severity"] = "High"

    summary = format_ci_summary_md(
        make_report([finding])
    )

    assert "HIGH findings" in summary
    assert "CVE-2021-44228" in summary


def test_dependency_step_summary_medium_limit():
    from reporter.cost_estimator import format_ci_summary_md

    findings = []

    for index in range(12):
        finding = make_finding(
            f"org.example:library-{index}"
        )

        finding["severity"] = "Medium"
        findings.append(finding)

    summary = format_ci_summary_md(
        make_report(findings),
        ci_limits={
            "dependencies": {
                "medium": 10,
            },
        },
    )

    assert "MEDIUM findings (10 of 12)" in summary


def test_dependency_step_summary_coverage():
    from reporter.cost_estimator import format_ci_summary_md

    report = make_report([])

    report["metadata"]["dependency_coverage"] = [{
        "file": "build.gradle",
        "status": "direct_only",
        "reason": "Transitive dependencies were not checked.",
    }]

    summary = format_ci_summary_md(report)

    assert "Dependency Scan Coverage" in summary
    assert "coverage is incomplete" in summary
    assert "build.gradle" in summary
