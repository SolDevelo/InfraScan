"""Tests for dependency findings in CLI text reports."""

from cli import print_text_report
from reporter.grading import ReportGenerator


def make_dependency_report():
    finding = {
        "rule_id": "CVE-2021-44228",
        "rule_name": "Dependency vulnerability",
        "description": "Vulnerable Java dependency",
        "severity": "Critical",
        "scanner": "osv-scanner",
        "file": "pom.xml",
        "line": 9,
        "package": "org.apache.logging.log4j:log4j-core",
        "package_version": "2.14.1",
        "fix_version": "2.15.0",
    }

    report = ReportGenerator().generate_report(
        findings=[finding],
        scanner_type="dependencies",
        dependency_manifest_count=1,
    ).to_dict()

    report["metadata"].update({
        "dependency_manifests_total": 1,
        "dependency_manifests_scanned": 1,
        "dependency_coverage": [],
    })

    return report


def test_text_report_dependency_grade(capsys):
    report = make_dependency_report()

    print_text_report(report, 0, "dependencies")

    output = capsys.readouterr().out

    assert "Dependency Security" in output
    assert "Java Dependency Security" in output
    assert "1/1" in output


def test_text_report_dependency_package_details(capsys):
    report = make_dependency_report()

    print_text_report(report, 0, "dependencies")

    output = capsys.readouterr().out

    assert "CVE-2021-44228" in output
    assert "org.apache.logging.log4j:log4j-core" in output
    assert "Installed version: 2.14.1" in output
    assert "Fixed version: 2.15.0" in output
    assert "pom.xml:9" in output


def test_text_report_dependency_coverage(capsys):
    report = make_dependency_report()

    report["metadata"]["dependency_coverage"] = [{
        "file": "build.gradle",
        "status": "direct_only",
        "reason": "Transitive dependencies were not checked.",
    }]

    print_text_report(report, 0, "dependencies")

    output = capsys.readouterr().out

    assert "DEPENDENCY SCAN COVERAGE" in output
    assert "[DIRECT_ONLY]" in output
    assert "build.gradle" in output
    assert "Transitive dependencies were not checked." in output


def test_text_report_dependency_grade_not_applicable(capsys):
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=0,
    ).to_dict()

    print_text_report(report, 0, "dependencies")

    output = capsys.readouterr().out

    assert "Dependency Security: N/A" in output


def test_text_report_no_java_hides_dependency_section(capsys):
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="comprehensive",
        resource_count=1,
        dependency_manifest_count=0,
    ).to_dict()

    print_text_report(report, 1, "comprehensive")

    output = capsys.readouterr().out

    assert "Dependency Security" not in output
    assert "DEPENDENCY SCAN COVERAGE" not in output
