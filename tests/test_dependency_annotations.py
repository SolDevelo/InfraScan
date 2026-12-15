"""Tests for Java dependency annotations in CI."""

from unittest.mock import patch

from ci_adapters.github import emit_annotations
from ci_adapters.bitbucket import (
    _annotation_external_id,
    _report_data_fields,
    _report_details_text,
    emit_bb_annotations,
)
from reporter.grading import ReportGenerator


def make_finding(package="org.example:library"):
    return {
        "rule_id": "CVE-2021-44228",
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


def test_github_dependency_annotation(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    emit_annotations(make_report(), {}, "critical")

    output = capsys.readouterr().out

    assert "::error file=pom.xml,line=9" in output
    assert "CVE-2021-44228" in output
    assert "org.example:library" in output
    assert "Installed: 2.14.1" in output
    assert "Fixed: 2.15.0" in output


def test_github_dependency_annotation_without_line(
    monkeypatch, capsys
):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    finding = make_finding()
    finding["line"] = 0

    emit_annotations(
        make_report([finding]), {}, "critical"
    )

    output = capsys.readouterr().out

    assert "::error file=pom.xml,title=" in output
    assert "line=0" not in output


def test_github_dependency_annotation_escapes_newlines(
    monkeypatch, capsys
):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    cases = [
        (
            "First line" + chr(10) + "Second line",
            "First line%0ASecond line",
        ),
        (
            "First line" + chr(13) + chr(10) + "Second line",
            "First line%0D%0ASecond line",
        ),
        (
            "First line" + chr(13) + "Second line",
            "First line%0DSecond line",
        ),
        (
            "100% complete",
            "100%25 complete",
        ),
        (
            "First line" + chr(92) + "nSecond line",
            "First line" + chr(92) + "nSecond line",
        ),
    ]

    for description, expected in cases:
        finding = make_finding()
        finding["description"] = description

        emit_annotations(
            make_report([finding]), {}, "critical"
        )

        output = capsys.readouterr().out

        assert expected in output
        assert len(output.splitlines()) == 1


def test_github_dependency_annotation_escapes_properties(
    monkeypatch, capsys
):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    finding = make_finding()
    finding["file"] = "module,test:example/pom.xml"

    emit_annotations(
        make_report([finding]), {}, "critical"
    )

    output = capsys.readouterr().out

    assert "file=module%2Ctest%3Aexample/pom.xml" in output
    assert "line=9" in output


def test_bitbucket_dependency_annotation_identity():
    first = make_finding("org.example:first")
    second = make_finding("org.example:second")

    first_id = _annotation_external_id(
        first, False, "pom.xml"
    )

    second_id = _annotation_external_id(
        second, False, "pom.xml"
    )

    assert first_id != second_id
    assert first_id.startswith("infrascan-dependency-")


def test_bitbucket_dependency_annotation_stable_identity():
    finding = make_finding()

    original = _annotation_external_id(
        finding, False, "pom.xml"
    )

    finding["line"] = 25

    updated = _annotation_external_id(
        finding, False, "pom.xml"
    )

    assert original == updated


def test_bitbucket_dependency_report_fields():
    fields = _report_data_fields(make_report())

    values = {
        field["title"]: field["value"]
        for field in fields
    }

    assert "Dependency Security" in values
    assert values["Java manifests scanned"] == "1/1"


def test_bitbucket_dependency_report_details():
    details = _report_details_text(make_report())

    assert "Dependencies:" in details
    assert "Java manifests scanned: 1/1" in details


def test_bitbucket_dependency_report_coverage():
    report = make_report([])

    report["metadata"]["dependency_coverage"] = [{
        "file": "build.gradle",
        "status": "direct_only",
        "reason": "Transitive dependencies were not checked.",
    }]

    details = _report_details_text(report)

    assert "Dependency scan coverage is incomplete" in details
    assert "build.gradle" in details
    assert "direct_only" in details


def test_bitbucket_dependency_report_without_grade():
    report = {
        "overall": None,
        "dependencies": None,
        "metadata": {
            "dependency_manifests_total": 1,
            "dependency_manifests_scanned": 0,
        },
    }

    fields = _report_data_fields(report)

    assert any(
        field["title"] == "Dependency Security"
        and field["value"] == "N/A"
        for field in fields
    )


def test_bitbucket_dependency_annotations(monkeypatch):
    monkeypatch.setenv("BITBUCKET_COMMIT", "abc123")

    with patch(
        "ci_adapters.bitbucket._repo_context",
        return_value={
            "workspace": "example",
            "repo_slug": "project",
        },
    ), patch(
        "ci_adapters.bitbucket._reports_api_call",
    ) as api, patch(
        "ci_adapters.bitbucket._check_response",
    ):
        emit_bb_annotations(
            make_report(), {}, "critical"
        )

    api.assert_called_once()

    annotations = api.call_args.kwargs["json_body"]

    assert len(annotations) == 1

    annotation = annotations[0]

    assert annotation["path"] == "pom.xml"
    assert annotation["line"] == 9
    assert annotation["annotation_type"] == "VULNERABILITY"
    assert "org.example:library" in annotation["summary"]
    assert "Installed: 2.14.1" in annotation["summary"]
    assert "Fixed: 2.15.0" in annotation["summary"]
