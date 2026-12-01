"""Preserve existing report structure without Java manifests."""

import pytest

from reporter.grading import ReportGenerator


@pytest.mark.parametrize(
    "scanner_type",
    [
        "regex",
        "fast",
        "checkov",
        "containers",
        "comprehensive",
        "both",
        "regex,checkov,containers",
    ],
)
def test_non_java_report_preserves_existing_structure(scanner_type):
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type=scanner_type,
        resource_count=5,
        cost_file_count=2,
        container_image_count=1,
        dependency_manifest_count=0,
    ).to_dict()

    assert set(report) == {
        "overall",
        "cost",
        "security",
        "container",
        "findings",
        "metadata",
        "analysis",
        "metrics",
    }

    assert set(report["findings"]) == {
        "cost",
        "security",
        "container",
        "all",
    }


def test_explicit_dependency_scan_without_manifests():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=0,
    ).to_dict()

    assert report["dependencies"] is None
    assert report["findings"]["dependencies"] == []


def test_comprehensive_with_clean_java_manifest():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="comprehensive",
        resource_count=0,
        cost_file_count=0,
        container_image_count=0,
        dependency_manifest_count=1,
    ).to_dict()

    assert report["dependencies"]["letter"] == "A"
    assert report["findings"]["dependencies"] == []


def test_combined_explicit_dependency_scan():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="regex,dependencies",
        dependency_manifest_count=0,
    ).to_dict()

    assert report["dependencies"] is None
    assert report["findings"]["dependencies"] == []
