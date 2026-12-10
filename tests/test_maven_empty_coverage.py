"""Regression tests for empty Maven dependency inventories."""

from unittest.mock import patch

import pytest

from scanner.dependency_scanner import (
    DependencyScanner,
    check_maven_empty_results,
)


DIRECT_DEPENDENCIES = """
<dependencies>
    <dependency>
        <groupId>org.example</groupId>
        <artifactId>library</artifactId>
        <version>1.0</version>
    </dependency>
</dependencies>
"""

PARENT = """
<parent>
    <groupId>org.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0</version>
</parent>
"""


@pytest.mark.parametrize(
    "body",
    [
        DIRECT_DEPENDENCIES,
        "<profiles><profile>"
        + DIRECT_DEPENDENCIES
        + "</profile></profiles>",
    ],
)
def test_empty_inventory_with_possible_dependencies(
    tmp_path, body
):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        "<project>" + body + "</project>",
        encoding="utf-8",
    )

    reasons = check_maven_empty_results(
        str(manifest), {"results": []}
    )

    assert reasons
    assert "coverage could not be verified" in reasons[0]


@pytest.mark.parametrize(
    "content",
    [
        "<project/>",
        "<project><dependencies/></project>",
        "<project><packaging>pom</packaging></project>",
        "<project><dependencyManagement>"
        + DIRECT_DEPENDENCIES
        + "</dependencyManagement></project>",
    ],
)
def test_empty_inventory_without_declared_dependencies(
    tmp_path, content
):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(content, encoding="utf-8")

    assert check_maven_empty_results(
        str(manifest), {"results": []}
    ) == []


@pytest.mark.parametrize(
    "content",
    [
        "<project>",
        "",
        "<!DOCTYPE project><project/>",
    ],
)
def test_empty_inventory_with_invalid_manifest(
    tmp_path, content
):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(content, encoding="utf-8")

    assert check_maven_empty_results(
        str(manifest), {"results": []}
    )


def test_inventory_with_clean_package(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        "<project>" + DIRECT_DEPENDENCIES + "</project>",
        encoding="utf-8",
    )

    data = {
        "results": [{
            "packages": [{
                "package": {
                    "ecosystem": "Maven",
                    "name": "org.example:library",
                    "version": "1.0",
                },
                "vulnerabilities": [],
            }]
        }]
    }

    assert check_maven_empty_results(
        str(manifest), data
    ) == []


@pytest.mark.parametrize("batch", [False, True])
def test_scanner_reports_empty_maven_inventory(
    tmp_path, batch
):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        "<project>" + DIRECT_DEPENDENCIES + "</project>",
        encoding="utf-8",
    )

    data = {"results": []}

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
    assert result.dependency_manifests_total == 1

    assert any(
        entry["status"] == "partial"
        and entry["file"] == "pom.xml"
        for entry in result.dependency_coverage
    )


def test_empty_inventory_with_parent_only_is_complete(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        "<project>" + PARENT + "</project>",
        encoding="utf-8",
    )

    reasons = check_maven_empty_results(
        str(manifest), {"results": []}
    )

    assert reasons == []
