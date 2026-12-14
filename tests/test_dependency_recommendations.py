"""Regression tests for Java dependency recommendations."""

import pytest

from reporter.grading import ReportGenerator


CLEAN_RECOMMENDATION = "No significant security issues found"


@pytest.fixture
def generator():
    return ReportGenerator()


def generate_report(generator, findings=None, coverage=None):
    return generator.generate_report(
        findings=findings or [],
        resource_count=0,
        scanner_type="dependencies",
        dependency_manifest_count=1,
        dependency_coverage=coverage or [],
    )


def test_vulnerable_dependencies_do_not_report_clean(generator):
    finding = {
        "rule_id": "CVE-2021-44228",
        "rule_name": "Log4Shell",
        "scanner": "osv-scanner",
        "severity": "Critical",
        "file": "pom.xml",
        "line": 10,
        "package": "org.apache.logging.log4j:log4j-core",
        "package_version": "2.14.1",
        "fix_version": "2.17.1",
        "description": "Vulnerable Java dependency",
    }

    report = generate_report(generator, findings=[finding])

    assert not any(
        CLEAN_RECOMMENDATION in recommendation
        for recommendation in report.recommendations
    )

    assert any(
        "Review vulnerable Java dependencies" in recommendation
        for recommendation in report.recommendations
    )


@pytest.mark.parametrize("status", ["partial", "unscanned"])
def test_incomplete_dependency_scan_does_not_report_clean(
    generator, status
):
    report = generate_report(
        generator,
        coverage=[{
            "file": "pom.xml",
            "status": status,
            "reason": "Dependency resolution unavailable",
        }],
    )

    assert not any(
        CLEAN_RECOMMENDATION in recommendation
        for recommendation in report.recommendations
    )

    assert any(
        "Review incomplete Java dependency scan coverage"
        in recommendation
        for recommendation in report.recommendations
    )


def test_clean_dependency_scan_preserves_recommendation(generator):
    report = generate_report(generator)

    assert any(
        CLEAN_RECOMMENDATION in recommendation
        for recommendation in report.recommendations
    )


def test_repository_without_java_preserves_recommendation(generator):
    report = generator.generate_report(
        findings=[],
        resource_count=0,
        scanner_type="comprehensive",
    )

    assert any(
        CLEAN_RECOMMENDATION in recommendation
        for recommendation in report.recommendations
    )
