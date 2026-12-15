"""Regression tests using recorded OSV-Scanner output."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from scanner.dependency_scanner import (
    DependencyScanError,
    find_unresolved_packages,
    get_scanned_coordinates,
    has_resolution_errors,
    parse_osv_output,
    scan_maven_manifest,
)


FIXTURE_DIRECTORY = (
    Path(__file__).parent / "fixtures" / "osv"
)


def load_osv_fixture(filename):
    """Load a recorded OSV-Scanner response."""
    path = FIXTURE_DIRECTORY / filename

    return json.loads(
        path.read_text(encoding="utf-8")
    )


@pytest.mark.parametrize(
    "fixture_name, manifest_name",
    [
        ("osv_maven_parent.json", "pom.xml"),
        ("osv_maven_direct.json", "pom.xml"),
        ("osv_gradle_lockfile.json", "gradle.lockfile"),
    ],
)
def test_recorded_osv_log4shell(
    tmp_path, fixture_name, manifest_name
):
    data = load_osv_fixture(fixture_name)

    findings = parse_osv_output(
        data,
        str(tmp_path / manifest_name),
        str(tmp_path),
    )

    matches = [
        finding
        for finding in findings
        if finding["rule_id"] == "CVE-2021-44228"
    ]

    assert len(matches) == 1

    finding = matches[0]

    assert finding["file"] == manifest_name
    assert finding["severity"] == "Critical"
    assert finding["scanner"] == "osv-scanner"
    assert finding["package"] == (
        "org.apache.logging.log4j:log4j-core"
    )
    assert finding["package_version"] == "2.14.1"


def test_recorded_maven_parent_resolved_dependency(tmp_path):
    data = load_osv_fixture("osv_maven_parent.json")

    findings = parse_osv_output(
        data,
        str(tmp_path / "pom.xml"),
        str(tmp_path),
    )

    spring_findings = [
        finding
        for finding in findings
        if finding["package"] == "org.springframework:spring-web"
    ]

    assert spring_findings

    assert all(
        finding["package_version"] == "5.3.7"
        for finding in spring_findings
    )


def test_recorded_maven_parent_complete_coverage():
    data = load_osv_fixture("osv_maven_parent.json")

    assert find_unresolved_packages(data) == []
    assert not has_resolution_errors(data)


def test_recorded_maven_direct_unresolved_dependency():
    data = load_osv_fixture("osv_maven_direct.json")

    assert find_unresolved_packages(data) == [
        "org.springframework:spring-web"
    ]


def test_recorded_gradle_scanned_coordinates():
    data = load_osv_fixture("osv_gradle_lockfile.json")

    assert get_scanned_coordinates(data) == {
        "org.apache.logging.log4j:log4j-core:2.14.1"
    }


def test_recorded_maven_fallback(tmp_path):
    manifest = str(tmp_path / "pom.xml")

    data = load_osv_fixture("osv_maven_direct.json")

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=[
            DependencyScanError("Maven resolution unavailable"),
            data,
        ],
    ) as mock_scan:
        result, coverage = scan_maven_manifest(manifest)

    assert result == data
    assert mock_scan.call_count == 2

    assert any(
        "Transitive dependencies were not checked" in reason
        for reason in coverage
    )

    assert any(
        "org.springframework:spring-web" in reason
        for reason in coverage
    )

def test_recorded_maven_bom_unresolved():
    data = load_osv_fixture("osv_maven_bom.json")

    assert find_unresolved_packages(data) == [
        "org.springframework:spring-web"
    ]

    assert not has_resolution_errors(data)


def test_recorded_maven_bom_mixed_resolved(tmp_path):
    data = load_osv_fixture("osv_maven_bom_mixed.json")

    findings = parse_osv_output(
        data,
        str(tmp_path / "pom.xml"),
        str(tmp_path),
    )

    assert find_unresolved_packages(data) == []

    assert any(
        finding["package"] == "org.springframework:spring-web"
        and finding["package_version"] == "5.3.7"
        for finding in findings
    )


def test_recorded_maven_bom_partial_coverage(tmp_path):
    data = load_osv_fixture("osv_maven_bom.json")

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        result, coverage = scan_maven_manifest(
            str(tmp_path / "pom.xml")
        )

    assert result == data

    assert any(
        "Unresolved dependency versions" in reason
        and "org.springframework:spring-web" in reason
        for reason in coverage
    )