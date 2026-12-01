"""Regression tests for incomplete Maven dependency inventories."""

from unittest.mock import patch

import pytest

from scanner.dependency_scanner import (
    DependencyScanner,
    find_missing_maven_packages,
)


def write_manifest(tmp_path, dependencies):
    manifest = tmp_path / "pom.xml"

    entries = []

    for group, artifact in dependencies:
        entries.append(
            "<dependency>"
            f"<groupId>{group}</groupId>"
            f"<artifactId>{artifact}</artifactId>"
            "<version>1.0</version>"
            "</dependency>"
        )

    manifest.write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<dependencies>"
        + "".join(entries)
        + "</dependencies></project>",
        encoding="utf-8",
    )

    return manifest


def make_inventory(names):
    return {
        "results": [{
            "packages": [
                {
                    "package": {
                        "ecosystem": "Maven",
                        "name": name,
                        "version": "1.0",
                    },
                    "vulnerabilities": [],
                }
                for name in names
            ]
        }]
    }


def test_missing_direct_package(tmp_path):
    manifest = write_manifest(
        tmp_path,
        [
            ("org.example", "first"),
            ("org.example", "second"),
        ],
    )

    reasons = find_missing_maven_packages(
        str(manifest),
        make_inventory(["org.example:first"]),
    )

    assert reasons == [
        "Declared Maven dependencies missing from OSV results: "
        "org.example:second"
    ]


def test_all_direct_packages_returned(tmp_path):
    manifest = write_manifest(
        tmp_path,
        [
            ("org.example", "first"),
            ("org.example", "second"),
        ],
    )

    assert find_missing_maven_packages(
        str(manifest),
        make_inventory([
            "org.example:first",
            "org.example:second",
            "org.example:transitive",
        ]),
    ) == []


def test_duplicate_declarations_are_checked(tmp_path):
    manifest = write_manifest(
        tmp_path,
        [
            ("org.example", "library"),
            ("org.example", "library"),
        ],
    )

    reasons = find_missing_maven_packages(
        str(manifest),
        make_inventory(["org.example:another"]),
    )

    assert reasons == [
        "Declared Maven dependencies missing from OSV results: "
        "org.example:library"
    ]


def test_property_based_coordinates_are_not_guessed(tmp_path):
    manifest = write_manifest(
        tmp_path,
        [("org.example", "${library.name}")],
    )

    assert find_missing_maven_packages(
        str(manifest),
        make_inventory(["org.example:resolved"]),
    ) == []


def test_dependency_management_is_not_direct_dependency(tmp_path):
    manifest = tmp_path / "pom.xml"

    manifest.write_text(
        "<project><dependencyManagement><dependencies>"
        "<dependency>"
        "<groupId>org.example</groupId>"
        "<artifactId>managed</artifactId>"
        "<version>1.0</version>"
        "</dependency>"
        "</dependencies></dependencyManagement></project>",
        encoding="utf-8",
    )

    assert find_missing_maven_packages(
        str(manifest),
        make_inventory(["org.example:library"]),
    ) == []


@pytest.mark.parametrize("batch", [False, True])
def test_scanner_reports_missing_package(tmp_path, batch):
    manifest = write_manifest(
        tmp_path,
        [
            ("org.example", "first"),
            ("org.example", "second"),
        ],
    )

    data = make_inventory(["org.example:first"])

    batch_results = (
        {str(manifest): data} if batch else {}
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.scan_maven_batch",
        return_value=batch_results,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []

    assert any(
        entry["status"] == "partial"
        and "org.example:second" in entry["reason"]
        for entry in result.dependency_coverage
    )
