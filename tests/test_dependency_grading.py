"""Tests for Java dependency security grading."""

from reporter.grading import ReportGenerator


def make_finding(
    severity="Critical",
    package="org.apache.logging.log4j:log4j-core",
    file="pom.xml",
):
    return {
        "rule_id": "CVE-2021-44228",
        "rule_name": "Dependency vulnerability",
        "severity": severity,
        "scanner": "osv-scanner",
        "file": file,
        "package": package,
        "package_version": "2.14.1",
        "fix_version": "2.15.0",
    }


def test_dependency_grade_without_manifests():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=0,
    )

    assert report.dependency_grade is None
    assert report.overall_grade is None


def test_dependency_grade_clean_manifest():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="dependencies",
        dependency_manifest_count=1,
    )

    assert report.dependency_grade.letter == "A"
    assert report.overall_grade.letter == "A"
    assert report.dependency_grade.percentage == 100


def test_dependency_grade_critical_finding():
    report = ReportGenerator().generate_report(
        findings=[make_finding()],
        scanner_type="dependencies",
        dependency_manifest_count=1,
    )

    assert report.dependency_grade is not None
    assert report.dependency_grade.letter != "A"

    assert report.dependency_grade.violations == 1

    assert (
        report.dependency_grade.severity_breakdown["critical"]
        == 1
    )


def test_dependency_findings_separate_category():
    finding = make_finding()

    report = ReportGenerator().generate_report(
        findings=[finding],
        scanner_type="dependencies",
        dependency_manifest_count=1,
    )

    assert report.dependency_findings == [finding]
    assert report.security_findings == []
    assert report.container_findings == []
    assert report.cost_findings == []


def test_dependency_grade_serialization():
    finding = make_finding()

    report = ReportGenerator().generate_report(
        findings=[finding],
        scanner_type="dependencies",
        dependency_manifest_count=1,
    )

    data = report.to_dict()

    assert data["dependencies"] is not None
    assert data["findings"]["dependencies"] == [finding]
    assert data["findings"]["all"] == [finding]


def test_dependency_grade_disabled():
    report = ReportGenerator().generate_report(
        findings=[],
        scanner_type="regex",
        resource_count=1,
        dependency_manifest_count=1,
    )

    assert report.dependency_grade is None


def test_dependency_grade_groups_by_manifest():
    findings = [
        make_finding(severity="High"),
        make_finding(severity="Critical"),
        make_finding(
            severity="Medium",
            file="module/pom.xml",
        ),
    ]

    generator = ReportGenerator()

    scoring = generator._most_severe_per_dependency_manifest(
        findings
    )

    assert len(scoring) == 2

    assert any(
        finding["severity"] == "Critical"
        for finding in scoring
    )


def test_dependency_grade_counts_all_findings():
    findings = [
        make_finding(severity="Critical"),
        make_finding(severity="High"),
        make_finding(severity="Medium"),
    ]

    report = ReportGenerator().generate_report(
        findings=findings,
        scanner_type="dependencies",
        dependency_manifest_count=1,
    )

    grade = report.dependency_grade

    assert grade.violations == 3
    assert grade.severity_breakdown["critical"] == 1
    assert grade.severity_breakdown["high"] == 1
    assert grade.severity_breakdown["medium"] == 1


def test_comprehensive_java_only_grade():
    report = ReportGenerator().generate_report(
        findings=[make_finding()],
        scanner_type="comprehensive",
        resource_count=0,
        cost_file_count=0,
        container_image_count=0,
        dependency_manifest_count=1,
    )

    assert report.cost_grade is None
    assert report.security_grade is None
    assert report.container_grade is None
    assert report.dependency_grade is not None

    assert (
        report.overall_grade.letter
        == report.dependency_grade.letter
    )


def test_no_java_does_not_change_existing_grade():
    generator = ReportGenerator()

    original = generator.generate_report(
        findings=[],
        scanner_type="comprehensive",
        resource_count=5,
        cost_file_count=2,
        container_image_count=1,
    )

    updated = generator.generate_report(
        findings=[],
        scanner_type="comprehensive",
        resource_count=5,
        cost_file_count=2,
        container_image_count=1,
        dependency_manifest_count=0,
    )

    assert updated.dependency_grade is None

    assert (
        original.overall_grade.to_dict()
        == updated.overall_grade.to_dict()
    )