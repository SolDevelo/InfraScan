"""Tests for Maven dependency scanning without network access."""

import json
from pathlib import Path
from unittest.mock import call, patch

import pytest

from scanner.dependency_scanner import (
    DependencyScanError,
    DependencyScanner,
    scan_maven_manifest,
)


FIXTURES = Path(__file__).parent / "fixtures" / "osv"


def load_direct_results():
    return json.loads(
        (FIXTURES / "osv_maven_direct.json").read_text(
            encoding="utf-8"
        )
    )


def test_maven_offline_fallback(tmp_path):
    manifest = str(tmp_path / "pom.xml")
    data = load_direct_results()

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=[
            DependencyScanError("Network unavailable"),
            DependencyScanError("OSV API unavailable"),
            data,
        ],
    ) as scanner:
        result, coverage = scan_maven_manifest(manifest)

    assert result == data

    assert scanner.call_args_list == [
        call(manifest),
        call(manifest, direct_only=True),
        call(manifest, direct_only=True, offline=True),
    ]

    assert any(
        "cached OSV database" in reason
        for reason in coverage
    )

    assert any(
        "Transitive dependencies were not checked" in reason
        for reason in coverage
    )


def test_maven_offline_missing_database(tmp_path):
    manifest = str(tmp_path / "pom.xml")

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=[
            DependencyScanError("Network unavailable"),
            DependencyScanError("OSV API unavailable"),
            DependencyScanError("Local database missing"),
        ],
    ) as scanner:
        with pytest.raises(
            DependencyScanError,
            match="Offline fallback failed",
        ):
            scan_maven_manifest(manifest)

    assert scanner.call_count == 3


def test_maven_offline_findings_and_coverage(tmp_path):
    manifest = tmp_path / "pom.xml"

    manifest.write_text(
        "<project/>",
        encoding="utf-8",
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=[
            DependencyScanError("Network unavailable"),
            DependencyScanError("OSV API unavailable"),
            load_direct_results(),
        ],
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 1

    assert any(
        finding["rule_id"] == "CVE-2021-44228"
        for finding in result.findings
    )

    assert result.dependency_coverage

    assert result.dependency_coverage[0]["file"] == "pom.xml"

    assert "cached OSV database" in (
        result.dependency_coverage[0]["reason"]
    )


def test_maven_network_failure_does_not_abort_scan(tmp_path):
    manifest = tmp_path / "pom.xml"

    manifest.write_text(
        "<project/>",
        encoding="utf-8",
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=DependencyScanError(
            "Network and local database unavailable"
        ),
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 0

    assert result.dependency_coverage[0]["status"] == (
        "unscanned"
    )
