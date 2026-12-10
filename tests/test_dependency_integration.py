"""Integration tests for Java dependency scanning."""

import re
from unittest.mock import patch

import pytest

from reporter.cost_estimator import (
    baseline_finding_keys,
    finding_key,
)
from scanner.base import ScanResult
from scanner.dependency_scanner import DependencyScanner
from scanner.parser import (
    resolve_included_paths,
    scan_directory,
)
from scanner.paths import excluding


@pytest.mark.parametrize(
    "filename",
    [
        "pom.xml",
        "module/pom.xml",
        "build.gradle",
        "module/build.gradle",
        "build.gradle.kts",
        "module/build.gradle.kts",
        "gradle.lockfile",
        "module/gradle.lockfile",
        "gradle/libs.versions.toml",
        "module/gradle/libs.versions.toml",
    ],
)
def test_dependency_trigger_patterns(filename):
    assert any(
        re.search(pattern, filename)
        for pattern in DependencyScanner.TRIGGER_PATTERNS
    )


@pytest.mark.parametrize(
    "filename",
    [
        "pom.xml.bak",
        "build.gradle.txt",
        "other.xml",
        "main.tf",
        "Dockerfile",
        "libs.versions.toml",
    ],
)
def test_dependency_trigger_patterns_ignore_other_files(filename):
    assert not any(
        re.search(pattern, filename)
        for pattern in DependencyScanner.TRIGGER_PATTERNS
    )


def test_resolve_included_java_manifest(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.touch()

    files = resolve_included_paths(
        str(tmp_path),
        ["pom.xml"],
        include_dependencies=True,
    )

    assert files == [str(manifest)]


def test_resolve_included_java_manifest_disabled(tmp_path):
    (tmp_path / "pom.xml").touch()

    with pytest.raises(ValueError):
        resolve_included_paths(
            str(tmp_path),
            ["pom.xml"],
        )


def test_dependency_scanner_parser_integration(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.touch()

    finding = {
        "rule_id": "CVE-2021-44228",
        "file": "pom.xml",
        "scanner": "osv-scanner",
        "package": "org.apache.logging.log4j:log4j-core",
        "severity": "Critical",
    }

    scan_info = {}

    with patch(
        "scanner.parser.DEPENDENCY_SCANNER.scan",
        return_value=ScanResult(
            findings=[finding],
            dependency_manifests_total=1,
            dependency_manifests_scanned=1,
        ),
    ) as mock_scan:
        results, _, _ = scan_directory(
            str(tmp_path),
            scanner_type="dependencies",
            included_paths=["pom.xml"],
            scan_info=scan_info,
        )

    assert results == [finding]

    assert scan_info["dependency_manifests_total"] == 1
    assert scan_info["dependency_manifests_scanned"] == 1

    mock_scan.assert_called_once_with(
        str(tmp_path),
        files=[str(manifest)],
    )


def test_dependency_scanner_respects_excludes(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.touch()

    with excluding(["pom.xml"]), patch(
        "scanner.parser.DEPENDENCY_SCANNER.scan"
    ) as mock_scan:
        results, _, _ = scan_directory(
            str(tmp_path),
            scanner_type="dependencies",
            included_paths=["pom.xml"],
        )

    assert results == []

    mock_scan.assert_not_called()


def test_dependency_baseline_identity():
    finding = {
        "rule_id": "CVE-2021-44228",
        "file": "pom.xml",
        "scanner": "osv-scanner",
        "package": "org.apache.logging.log4j:log4j-core",
    }

    assert finding_key(finding) == (
        "CVE-2021-44228",
        "pom.xml",
        "org.apache.logging.log4j:log4j-core",
    )


def test_dependency_baseline_distinguishes_packages():
    first = {
        "rule_id": "CVE-2021-44228",
        "file": "pom.xml",
        "scanner": "osv-scanner",
        "package": "org.example:first",
    }

    second = {
        **first,
        "package": "org.example:second",
    }

    assert finding_key(first) != finding_key(second)


def test_dependency_baseline_ignores_line_and_version():
    first = {
        "rule_id": "CVE-2021-44228",
        "file": "pom.xml",
        "scanner": "osv-scanner",
        "package": "org.apache.logging.log4j:log4j-core",
        "package_version": "2.14.0",
        "line": 10,
    }

    second = {
        **first,
        "package_version": "2.14.1",
        "line": 20,
    }

    assert finding_key(first) == finding_key(second)


def test_baseline_contains_dependency_findings():
    finding = {
        "rule_id": "CVE-2021-44228",
        "file": "pom.xml",
        "scanner": "osv-scanner",
        "package": "org.apache.logging.log4j:log4j-core",
    }

    baseline = {
        "findings": {
            "dependencies": [finding],
        }
    }

    assert baseline_finding_keys(baseline) == {
        finding_key(finding)
    }


def test_existing_baseline_identity_unchanged():
    finding = {
        "rule_id": "COST-001",
        "file": "main.tf",
        "scanner": "regex",
        "line": 10,
    }

    assert finding_key(finding) == (
        "COST-001",
        "main.tf",
    )