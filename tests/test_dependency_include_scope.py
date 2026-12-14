"""Regression tests for explicit Java manifest scan scope."""

from unittest.mock import patch

import pytest

from scanner.base import ScanResult
from scanner.parser import scan_directory


@pytest.mark.parametrize(
    "manifest_name",
    [
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "gradle.lockfile",
        "gradle/libs.versions.toml",
    ],
)
def test_java_only_include_does_not_scan_infrastructure(
    tmp_path, manifest_name
):
    manifest = tmp_path / manifest_name
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text("", encoding="utf-8")

    (tmp_path / "main.tf").write_text(
        'resource "aws_instance" "example" {}',
        encoding="utf-8",
    )

    scan_info = {}

    dependency_result = ScanResult(
        dependency_manifests_total=1,
        dependency_manifests_scanned=1,
    )

    with patch(
        "scanner.parser.DEPENDENCY_SCANNER.scan",
        return_value=dependency_result,
    ) as dependency_scan, patch(
        "scanner.parser.CHECKOV_SCANNER.is_available",
    ) as checkov_available, patch(
        "scanner.parser.get_container_scanner",
    ) as container_selection, patch(
        "scanner.parser.scan_file",
    ) as regex_scan, patch(
        "scanner.parser.scan_directory_level",
    ) as directory_scan, patch(
        "scanner.parser.detect_all_frameworks",
    ) as detect_frameworks, patch(
        "scanner.parser.count_resources",
    ) as count_resources:

        findings, resource_count, _ = scan_directory(
            str(tmp_path),
            scanner_type="comprehensive",
            framework="smart",
            included_paths=[manifest_name],
            scan_info=scan_info,
        )

    dependency_scan.assert_called_once_with(
        str(tmp_path),
        files=[str(manifest)],
    )

    checkov_available.assert_not_called()
    container_selection.assert_not_called()
    regex_scan.assert_not_called()
    directory_scan.assert_not_called()
    detect_frameworks.assert_not_called()
    count_resources.assert_not_called()

    assert findings == []
    assert resource_count == 0
    assert scan_info["cost_files_scanned"] == 0
    assert scan_info["container_images_total"] == 0
    assert scan_info["container_images_scanned"] == 0
    assert scan_info["dependency_manifests_total"] == 1
    assert scan_info["dependency_manifests_scanned"] == 1


def test_mixed_include_preserves_infrastructure_files(tmp_path):
    pom = tmp_path / "pom.xml"
    terraform = tmp_path / "main.tf"

    pom.write_text("<project/>", encoding="utf-8")
    terraform.write_text("", encoding="utf-8")

    with patch(
        "scanner.parser.DEPENDENCY_SCANNER.scan",
        return_value=ScanResult(),
    ) as dependency_scan, patch(
        "scanner.parser.count_resources",
        return_value=0,
    ) as count_resources:

        scan_directory(
            str(tmp_path),
            scanner_type="dependencies",
            framework="terraform",
            included_paths=["pom.xml", "main.tf"],
        )

    scanned_files = dependency_scan.call_args.kwargs["files"]
    infrastructure_files = count_resources.call_args.kwargs["files"]

    assert set(scanned_files) == {
        str(pom),
        str(terraform),
    }

    assert infrastructure_files == [str(terraform)]
