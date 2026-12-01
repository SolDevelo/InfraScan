"""Regression tests for real Gradle dependency lockfiles."""

from unittest.mock import patch

import pytest

from scanner.dependency_scanner import (
    DependencyScanner,
    find_gradle_lockfile_lines,
)


def test_gradle_lockfile_ignores_comments(tmp_path):
    lockfile = tmp_path / "gradle.lockfile"

    lockfile.write_text(
        "# This is a Gradle generated file.\n"
        "# To regenerate this file, run: ./gradlew :dependencies --write-locks\n"
        "  # org.example:ignored:1.0=runtimeClasspath\n"
        "\n"
        "org.example:library:1.0=runtimeClasspath\n"
        "empty=compileClasspath\n",
        encoding="utf-8",
    )

    assert find_gradle_lockfile_lines(str(lockfile)) == {
        "org.example:library:1.0": 5,
    }


def test_gradle_lockfile_ignores_lines_without_assignment(tmp_path):
    lockfile = tmp_path / "gradle.lockfile"

    lockfile.write_text(
        "org.example:invalid:1.0\n"
        "org.example:valid:2.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    assert find_gradle_lockfile_lines(str(lockfile)) == {
        "org.example:valid:2.0": 2,
    }


@pytest.mark.parametrize(
    "filename",
    ["build.gradle", "build.gradle.kts"],
)
def test_gradle_dynamic_versions_with_complete_lockfile(
    tmp_path, filename
):
    lockfile = tmp_path / "gradle.lockfile"

    lockfile.write_text(
        "# To regenerate this file, run: ./gradlew :dependencies --write-locks\n"
        "org.example:library:1.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    manifest = tmp_path / filename

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:latest.release")\n'
        "}\n",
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

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ) as mock_scan:
        result = DependencyScanner().scan(str(tmp_path))

    assert result.dependency_manifests_total == 2
    assert result.dependency_manifests_scanned == 2

    mock_scan.assert_called_once_with(str(lockfile))

    assert not any(
        entry["status"] in ("partial", "unscanned")
        for entry in result.dependency_coverage
    )

    assert any(
        "gradle.lockfile" in entry["reason"]
        for entry in result.dependency_coverage
    )


@pytest.mark.parametrize(
    "lockfile_exists",
    [False, True],
)
def test_gradle_dynamic_versions_without_complete_lockfile(
    tmp_path, lockfile_exists
):
    if lockfile_exists:
        (tmp_path / "gradle.lockfile").write_text(
            "org.example:library:1.0=runtimeClasspath\n",
            encoding="utf-8",
        )

    manifest = tmp_path / "build.gradle.kts"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:latest.release")\n'
        "}\n",
        encoding="utf-8",
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value={"results": []},
    ):
        result = DependencyScanner().scan(str(tmp_path))

    coverage = next(
        entry
        for entry in result.dependency_coverage
        if entry["file"] == "build.gradle.kts"
    )

    assert coverage["status"] == "unscanned"

    assert (
        "No explicitly versioned dependencies"
        in coverage["reason"]
    )
