"""Prevent misleading grades when dependency coverage is incomplete."""

import pytest

from reporter.grading import ReportGenerator


@pytest.mark.parametrize("status", ["partial", "unscanned"])
def test_incomplete_dependency_scan_without_findings(status):
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=1,
        dependency_coverage=[
            {
                "file": "pom.xml",
                "status": status,
                "reason": "Dependency resolution failed",
            }
        ],
    )

    assert report.dependency_grade is None


def test_complete_dependency_scan_without_findings():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=1,
        dependency_coverage=[],
    )

    assert report.dependency_grade.letter == "A"


def test_direct_only_gradle_scan_without_findings():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=1,
        dependency_coverage=[
            {
                "file": "build.gradle",
                "status": "direct_only",
                "reason": "Transitive dependencies were not checked",
            }
        ],
    )

    assert report.dependency_grade.letter == "A"


def test_partial_scan_preserves_known_vulnerabilities():
    finding = {
        "scanner": "osv-scanner",
        "rule_id": "CVE-2021-44228",
        "rule_name": "Vulnerability in log4j-core",
        "severity": "Critical",
        "file": "pom.xml",
        "line": 10,
        "package": "org.apache.logging.log4j:log4j-core",
        "package_version": "2.14.1",
        "fix_version": "2.17.1",
        "description": "Remote code execution vulnerability",
        "remediation": "Update the vulnerable package",
        "occurrences": 1,
    }

    report = ReportGenerator().generate_report(
        findings=[finding],
        scanner_type="dependencies",
        dependency_manifest_count=1,
        dependency_coverage=[
            {
                "file": "pom.xml",
                "status": "partial",
                "reason": "Some dependencies could not be resolved",
            }
        ],
    )

    assert report.dependency_grade is not None
    assert report.dependency_grade.letter != "A"
    assert len(report.dependency_findings) == 1


def test_no_java_manifests_has_no_dependency_grade():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="comprehensive",
        dependency_manifest_count=0,
        dependency_coverage=[],
    )

    assert report.dependency_grade is None
