import json
import subprocess
from unittest.mock import patch
import pytest
from scanner.dependency_scanner import scan_maven_batch
from scanner.dependency_scanner import get_scanned_coordinates
from scanner.dependency_scanner import (
    find_unresolved_packages,
    has_resolution_errors,
    scan_maven_manifest,
)
from scanner.dependency_scanner import scan_gradle_manifest
from scanner.dependency_scanner import DependencyScanner

from scanner.dependency_scanner import (
    DependencyScanError,
    is_osv_available,
    run_osv_scan,
)

from scanner.dependency_scanner import (
    find_java_manifests,
    is_java_manifest,
)

from scanner.dependency_scanner import (
    get_osv_fixed_version,
    get_osv_vulnerability_id,
    normalize_osv_severity,
    parse_osv_output,
)
from scanner.paths import excluding

from scanner.dependency_scanner import (
    find_maven_dependency_lines,
    find_gradle_lockfile_lines,
    assign_dependency_lines,
)

@pytest.mark.parametrize(
    "path",
    [
        "pom.xml",
        "module/pom.xml",
        "gradle.lockfile",
        "build.gradle",
        "build.gradle.kts",
        "gradle/libs.versions.toml",
        "module/gradle/libs.versions.toml",
    ],
)
def test_supported_java_manifest(path):
    assert is_java_manifest(path)


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "package.json",
        "requirements.txt",
        "settings.gradle",
        "settings.gradle.kts",
        "libs.versions.toml",
        "pom.xml.backup",
    ],
)
def test_unsupported_java_manifest(path):
    assert not is_java_manifest(path)


def test_find_java_manifests(tmp_path):
    (tmp_path / "pom.xml").touch()
    (tmp_path / "build.gradle").touch()
    (tmp_path / "gradle.lockfile").touch()
    (tmp_path / "README.md").touch()

    gradle_directory = tmp_path / "gradle"
    gradle_directory.mkdir()

    catalog = gradle_directory / "libs.versions.toml"
    catalog.touch()

    manifests = find_java_manifests(str(tmp_path))

    assert manifests == sorted(
        [
            str(tmp_path / "pom.xml"),
            str(tmp_path / "build.gradle"),
            str(tmp_path / "gradle.lockfile"),
            str(catalog),
        ]
    )


def test_find_java_manifests_respects_excludes(tmp_path):
    (tmp_path / "pom.xml").touch()

    excluded = tmp_path / "legacy"
    excluded.mkdir()
    (excluded / "pom.xml").touch()

    with excluding(["legacy"]):
        manifests = find_java_manifests(str(tmp_path))

    assert manifests == [str(tmp_path / "pom.xml")]


def test_find_java_manifests_respects_included_files(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.touch()

    gradle = tmp_path / "build.gradle"
    gradle.touch()

    manifests = find_java_manifests(
        str(tmp_path),
        files=[str(pom)],
    )

    assert manifests == [str(pom)]


def test_find_java_manifests_without_java_files(tmp_path):
    (tmp_path / "README.md").touch()

    assert find_java_manifests(str(tmp_path)) == []


def test_find_java_manifests_without_duplicates(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.touch()

    manifests = find_java_manifests(
        str(tmp_path),
        files=[str(pom), str(pom)],
    )

    assert manifests == [str(pom)]

@pytest.mark.parametrize("available", [True, False])
def test_is_osv_available(available):
    executable = "/usr/local/bin/osv-scanner" if available else None

    with patch(
        "scanner.dependency_scanner.shutil.which",
        return_value=executable,
    ):
        assert is_osv_available() is available


@pytest.mark.parametrize("returncode", [0, 1])
def test_run_osv_scan_success(tmp_path, returncode):
    manifest = tmp_path / "pom.xml"
    manifest.touch()

    output = {"results": []}

    completed = subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout=json.dumps(output),
        stderr="",
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ) as mock_run:
        result = run_osv_scan(str(manifest))

    assert result == {
        "results": [],
        "_scanner_diagnostics": "",
    }

    command = mock_run.call_args.args[0]

    assert command[0] == "osv-scanner"
    assert "--format" in command
    assert "json" in command
    assert str(manifest) in command
    assert "--no-resolve" not in command
    assert "--offline" not in command


def test_run_osv_scan_direct_only(tmp_path):
    completed = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout='{"results": []}',
        stderr="",
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ) as mock_run:
        run_osv_scan(
            str(tmp_path / "pom.xml"),
            direct_only=True,
        )

    command = mock_run.call_args.args[0]

    assert "--no-resolve" in command
    assert "--offline" not in command


def test_run_osv_scan_offline(tmp_path):
    completed = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout='{"results": []}',
        stderr="",
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ) as mock_run:
        run_osv_scan(
            str(tmp_path / "pom.xml"),
            offline=True,
        )

    command = mock_run.call_args.args[0]

    assert "--offline" in command
    assert "--no-resolve" in command


def test_run_osv_scan_failure(tmp_path):
    completed = subprocess.CompletedProcess(
        args=[],
        returncode=2,
        stdout="",
        stderr="Network request failed",
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ):
        with pytest.raises(
            DependencyScanError,
            match="Network request failed",
        ):
            run_osv_scan(str(tmp_path / "pom.xml"))


@pytest.mark.parametrize(
    "output",
    [
        "invalid JSON",
        "",
        "[]",
        "{}",
        '{"results": null}',
    ],
)
def test_run_osv_scan_invalid_output(tmp_path, output):
    completed = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=output,
        stderr="",
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ):
        with pytest.raises(DependencyScanError):
            run_osv_scan(str(tmp_path / "pom.xml"))


def test_run_osv_scan_timeout(tmp_path):
    with patch(
        "scanner.dependency_scanner.subprocess.run",
        side_effect=subprocess.TimeoutExpired(
            cmd="osv-scanner",
            timeout=300,
        ),
    ):
        with pytest.raises(
            DependencyScanError,
            match="timed out",
        ):
            run_osv_scan(str(tmp_path / "pom.xml"))


def test_run_osv_scan_missing_executable(tmp_path):
    with patch(
        "scanner.dependency_scanner.subprocess.run",
        side_effect=FileNotFoundError("osv-scanner"),
    ):
        with pytest.raises(
            DependencyScanError,
            match="Could not run OSV-Scanner",
        ):
            run_osv_scan(str(tmp_path / "pom.xml"))

@pytest.mark.parametrize(
    "score, expected",
    [
        ("10.0", "Critical"),
        ("9.0", "Critical"),
        ("8.1", "High"),
        ("7.0", "High"),
        ("6.5", "Medium"),
        ("4.0", "Medium"),
        ("3.5", "Low"),
        ("0.0", "Info"),
    ],
)
def test_normalize_osv_severity(score, expected):
    assert normalize_osv_severity(score, {}) == expected


def test_normalize_osv_severity_fallback():
    vulnerability = {
        "database_specific": {"severity": "HIGH"}
    }

    assert normalize_osv_severity(
        None, vulnerability
    ) == "High"


def test_normalize_osv_unknown_severity():
    assert normalize_osv_severity(None, {}) == "Info"


def test_get_osv_vulnerability_id_prefers_cve():
    vulnerability = {
        "id": "GHSA-jfh8-c2jp-5v3q",
        "aliases": ["CVE-2021-44228"],
    }

    assert get_osv_vulnerability_id(
        vulnerability, {}
    ) == "CVE-2021-44228"


def test_get_osv_vulnerability_id_without_cve():
    vulnerability = {
        "id": "GHSA-jfh8-c2jp-5v3q"
    }

    assert get_osv_vulnerability_id(
        vulnerability, {}
    ) == "GHSA-jfh8-c2jp-5v3q"


def test_get_osv_fixed_version():
    vulnerability = {
        "affected": [
            {
                "package": {
                    "name": "org.example:library",
                    "ecosystem": "Maven",
                },
                "versions": ["1.0.0"],
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.1.0"},
                        ],
                    }
                ],
            }
        ]
    }

    assert get_osv_fixed_version(
        vulnerability,
        "org.example:library",
        "1.0.0",
    ) == "1.1.0"


def test_get_osv_fixed_version_without_fix():
    assert get_osv_fixed_version(
        {},
        "org.example:library",
        "1.0.0",
    ) == "N/A"


def test_parse_osv_output_empty(tmp_path):
    assert parse_osv_output(
        {"results": []},
        str(tmp_path / "pom.xml"),
        str(tmp_path),
    ) == []


def test_parse_osv_output_normalizes_finding(tmp_path):
    data = {
        "results": [
            {
                "source": {
                    "path": "pom.xml",
                    "type": "lockfile",
                },
                "packages": [
                    {
                        "package": {
                            "name": "org.apache.logging.log4j:log4j-core",
                            "version": "2.14.1",
                            "ecosystem": "Maven",
                        },
                        "groups": [
                            {
                                "ids": ["GHSA-jfh8-c2jp-5v3q"],
                                "aliases": ["CVE-2021-44228"],
                                "max_severity": "10.0",
                            }
                        ],
                        "vulnerabilities": [
                            {
                                "id": "GHSA-jfh8-c2jp-5v3q",
                                "aliases": ["CVE-2021-44228"],
                                "summary": "Log4j vulnerability",
                                "affected": [
                                    {
                                        "package": {
                                            "name": (
                                                "org.apache.logging.log4j:"
                                                "log4j-core"
                                            ),
                                            "ecosystem": "Maven",
                                        },
                                        "versions": ["2.14.1"],
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "2.15.0"},
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }

    findings = parse_osv_output(
        data,
        str(tmp_path / "pom.xml"),
        str(tmp_path),
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding["rule_id"] == "CVE-2021-44228"
    assert finding["severity"] == "Critical"
    assert finding["file"] == "pom.xml"
    assert finding["scanner"] == "osv-scanner"
    assert finding["package_version"] == "2.14.1"
    assert finding["fix_version"] == "2.15.0"

def test_dependency_scanner_without_manifests(tmp_path):
    scanner = DependencyScanner()

    with patch(
        "scanner.dependency_scanner.is_osv_available"
    ) as mock_available:
        result = scanner.scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 0
    assert result.dependency_manifests_scanned == 0
    assert result.dependency_coverage == []

    mock_available.assert_not_called()


def test_dependency_scanner_unavailable(tmp_path):
    (tmp_path / "pom.xml").touch()

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=False,
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 0

    assert result.dependency_coverage == [{
        "file": "pom.xml",
        "status": "unscanned",
        "reason": "OSV-Scanner is not installed",
    }]


@pytest.mark.parametrize(
    "filename",
    ["pom.xml", "gradle.lockfile"],
)

def test_dependency_scanner_success(tmp_path, filename):
    manifest = tmp_path / filename
    if filename == "pom.xml":
        manifest.write_text("<project/>", encoding="utf-8")
    else:
        manifest.touch()

    findings = [{
        "rule_id": "CVE-2021-44228",
        "file": filename,
        "severity": "Critical",
        "scanner": "osv-scanner",
        "package": "org.apache.logging.log4j:log4j-core",
        "package_version": "2.14.1",
        "line": 0,
    }]

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value={"results": []},
    ) as mock_scan, patch(
        "scanner.dependency_scanner.parse_osv_output",
        return_value=findings,
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == findings
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 1
    assert result.dependency_coverage == []

    mock_scan.assert_called_once_with(str(manifest))


def test_dependency_scanner_scan_failure(tmp_path):
    (tmp_path / "pom.xml").touch()

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=DependencyScanError("Network unavailable"),
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 0

    assert len(result.dependency_coverage) == 1

    coverage = result.dependency_coverage[0]

    assert coverage["file"] == "pom.xml"
    assert coverage["status"] == "unscanned"
    assert "Network unavailable" in coverage["reason"]
    assert "Direct-only fallback failed" in coverage["reason"]


def test_dependency_scanner_continues_after_failure(tmp_path):
    (tmp_path / "pom.xml").write_text(
        "<project/>",
        encoding="utf-8",
    )
    (tmp_path / "gradle.lockfile").touch()

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=[
            DependencyScanError("Network unavailable"),
            {"results": []},
        ],
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.dependency_manifests_total == 2
    assert result.dependency_manifests_scanned == 1
    assert len(result.dependency_coverage) == 1
    assert result.dependency_coverage[0]["status"] == "unscanned"


@pytest.mark.parametrize(
    "filename, content",
    [
        (
            "build.gradle",
            "dependencies {\n"
            "    implementation 'org.example:library:1.0'\n"
            "}\n",
        ),
        (
            "build.gradle.kts",
            "dependencies {\n"
            '    implementation("org.example:library:1.0")\n'
            "}\n",
        ),
        (
            "gradle/libs.versions.toml",
            "[libraries]\n"
            'example = "org.example:library:1.0"\n',
        ),
    ],
)
def test_scan_gradle_manifest(tmp_path, filename, content):
    manifest = tmp_path / filename
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(content, encoding="utf-8")

    temporary_paths = []

    def fake_scan(lockfile, direct_only=False):
        from pathlib import Path

        path = Path(lockfile)
        temporary_paths.append(path)

        assert direct_only is True
        assert path.name == "gradle.lockfile"

        assert "org.example:library:1.0=" in (
            path.read_text(encoding="utf-8")
        )

        assert tmp_path not in path.parents

        return {"results": []}

    findings = [{
        "file": filename,
        "package": "org.example:library",
        "package_version": "1.0",
        "line": 0,
    }]

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=fake_scan,
    ), patch(
        "scanner.dependency_scanner.parse_osv_output",
        return_value=findings,
    ) as mock_parse:
        result = scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
        )

    assert result[0]["file"] == filename
    assert result[0]["line"] == 2

    mock_parse.assert_called_once_with(
        {"results": []},
        str(manifest),
        str(tmp_path),
    )

    assert not temporary_paths[0].exists()


@pytest.mark.parametrize(
    "filename",
    [
        "build.gradle",
        "build.gradle.kts",
        "gradle/libs.versions.toml",
    ],
)
def test_dependency_scanner_gradle_direct_only(
    tmp_path, filename
):
    manifest = tmp_path / filename
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.touch()

    findings = [{
        "rule_id": "CVE-2021-44228",
        "file": filename,
        "severity": "Critical",
    }]

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.scan_gradle_manifest",
        return_value=findings,
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == findings
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 1

    coverage = result.dependency_coverage[0]

    assert coverage["file"] == filename
    assert coverage["status"] == "direct_only"
    assert "Transitive dependencies" in coverage["reason"]
    assert "dependency locking" in coverage["reason"]


def test_scan_gradle_manifest_without_dependencies(tmp_path):
    manifest = tmp_path / "build.gradle"
    manifest.write_text("", encoding="utf-8")

    with patch(
        "scanner.dependency_scanner.run_osv_scan"
    ) as mock_scan:
        with pytest.raises(
            DependencyScanError,
            match="No explicitly versioned dependencies",
        ):
            scan_gradle_manifest(
                str(manifest),
                str(tmp_path),
            )

    mock_scan.assert_not_called()


def test_scan_gradle_manifest_invalid_toml(tmp_path):
    manifest = tmp_path / "libs.versions.toml"
    manifest.write_text("[invalid", encoding="utf-8")

    with pytest.raises(
        DependencyScanError,
        match="Could not parse Gradle manifest",
    ):
        scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
        )


def test_dependency_scanner_gradle_failure(tmp_path):
    manifest = tmp_path / "build.gradle"
    manifest.touch()

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.scan_gradle_manifest",
        side_effect=DependencyScanError("Network unavailable"),
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 0

    assert result.dependency_coverage == [{
        "file": "build.gradle",
        "status": "unscanned",
        "reason": "Network unavailable",
    }]

def test_find_maven_dependency_lines(tmp_path):
    manifest = tmp_path / "pom.xml"

    manifest.write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
        "    <dependencies>\n"
        "        <dependency>\n"
        "            <groupId>org.example</groupId>\n"
        "            <artifactId>library</artifactId>\n"
        "            <version>1.0</version>\n"
        "        </dependency>\n"
        "    </dependencies>\n"
        "</project>\n",
        encoding="utf-8",
    )

    assert find_maven_dependency_lines(str(manifest)) == {
        "org.example:library": 3,
    }


def test_find_maven_dependency_lines_invalid_xml(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.write_text("<project>", encoding="utf-8")

    assert find_maven_dependency_lines(str(manifest)) == {}


def test_find_maven_dependency_lines_rejects_doctype(tmp_path):
    manifest = tmp_path / "pom.xml"

    manifest.write_text(
        "<!DOCTYPE project><project/>",
        encoding="utf-8",
    )

    assert find_maven_dependency_lines(str(manifest)) == {}


def test_find_gradle_lockfile_lines(tmp_path):
    manifest = tmp_path / "gradle.lockfile"

    manifest.write_text(
        "# Gradle dependency lockfile\n"
        "org.example:first:1.0=runtimeClasspath\n"
        "org.example:second:2.0=runtimeClasspath\n"
        "empty=\n",
        encoding="utf-8",
    )

    assert find_gradle_lockfile_lines(str(manifest)) == {
        "org.example:first:1.0": 2,
        "org.example:second:2.0": 3,
    }


def test_assign_maven_dependency_lines(tmp_path):
    manifest = tmp_path / "pom.xml"

    manifest.write_text(
        "<project>\n"
        "    <dependencies>\n"
        "        <dependency>\n"
        "            <groupId>org.example</groupId>\n"
        "            <artifactId>direct</artifactId>\n"
        "            <version>1.0</version>\n"
        "        </dependency>\n"
        "    </dependencies>\n"
        "</project>\n",
        encoding="utf-8",
    )

    findings = [
        {
            "package": "org.example:direct",
            "package_version": "1.0",
            "line": 0,
        },
        {
            "package": "org.example:transitive",
            "package_version": "2.0",
            "line": 0,
        },
    ]

    assign_dependency_lines(findings, str(manifest))

    assert findings[0]["line"] == 3
    assert findings[1]["line"] == 0


def test_assign_gradle_lockfile_lines(tmp_path):
    manifest = tmp_path / "gradle.lockfile"

    manifest.write_text(
        "org.example:library:1.0=compileClasspath\n"
        "org.example:library:2.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    findings = [
        {
            "package": "org.example:library",
            "package_version": "2.0",
            "line": 0,
        },
    ]

    assign_dependency_lines(findings, str(manifest))

    assert findings[0]["line"] == 2

def test_find_unresolved_packages():
    data = {
        "results": [{
            "packages": [
                {
                    "package": {
                        "ecosystem": "Maven",
                        "name": "org.example:library",
                        "version": "",
                    }
                }
            ]
        }]
    }

    assert find_unresolved_packages(data) == [
        "org.example:library"
    ]


def test_find_unresolved_packages_resolved_later():
    data = {
        "results": [
            {
                "packages": [{
                    "package": {
                        "ecosystem": "Maven",
                        "name": "org.springframework:spring-web",
                        "version": "",
                    }
                }]
            },
            {
                "packages": [{
                    "package": {
                        "ecosystem": "Maven",
                        "name": "org.springframework:spring-web",
                        "version": "5.3.7",
                    }
                }]
            },
        ]
    }

    assert find_unresolved_packages(data) == []


@pytest.mark.parametrize(
    "diagnostics",
    [
        "failed resolution for pom.xml",
        "failed to merge parents",
        "Error during extraction",
        "Too many requests",
        "connection refused",
    ],
)
def test_has_resolution_errors(diagnostics):
    assert has_resolution_errors({
        "_scanner_diagnostics": diagnostics,
    })


@pytest.mark.parametrize(
    "diagnostics",
    [
        "",
        "Filtered 1 local/unscannable package/s from the scan.",
        "Warning: enricher transitivedependency/pomxml may be risky",
    ],
)
def test_has_no_resolution_errors(diagnostics):
    assert not has_resolution_errors({
        "_scanner_diagnostics": diagnostics,
    })


def test_scan_maven_manifest_success(tmp_path):
    manifest = str(tmp_path / "pom.xml")
    data = {"results": []}

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ) as mock_scan:
        result, coverage = scan_maven_manifest(manifest)

    assert result == data
    assert coverage == []

    mock_scan.assert_called_once_with(manifest)


def test_scan_maven_manifest_partial(tmp_path):
    data = {
        "results": [],
        "_scanner_diagnostics": "failed to merge parents",
    }

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        result, coverage = scan_maven_manifest(
            str(tmp_path / "pom.xml")
        )

    assert result == data
    assert len(coverage) == 1
    assert "resolution errors" in coverage[0]


def test_scan_maven_manifest_fallback(tmp_path):
    manifest = str(tmp_path / "pom.xml")
    data = {"results": []}

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=[
            DependencyScanError("Network unavailable"),
            data,
        ],
    ) as mock_scan:
        result, coverage = scan_maven_manifest(manifest)

    assert result == data
    assert len(coverage) == 2

    assert "Network unavailable" in coverage[0]
    assert "Transitive dependencies were not checked" in coverage[1]

    assert mock_scan.call_count == 2

    mock_scan.assert_called_with(
        manifest,
        direct_only=True,
    )


def test_scan_maven_manifest_fallback_failure(tmp_path):
    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=DependencyScanError("Network unavailable"),
    ):
        with pytest.raises(
            DependencyScanError,
            match="Direct-only fallback failed",
        ):
            scan_maven_manifest(
                str(tmp_path / "pom.xml")
            )
def test_scan_gradle_manifest_covered_dependencies(tmp_path):
    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
        "}\n",
        encoding="utf-8",
    )

    with patch(
        "scanner.dependency_scanner.run_osv_scan"
    ) as mock_scan:
        findings = scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
            covered_coordinates={"org.example:library:1.0"},
        )

    assert findings == []

    mock_scan.assert_not_called()


def test_scan_gradle_manifest_uncovered_dependencies(tmp_path):
    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:first:1.0")\n'
        '    implementation("org.example:second:2.0")\n'
        "}\n",
        encoding="utf-8",
    )

    def fake_scan(lockfile, direct_only=False):
        with open(lockfile, encoding="utf-8") as file:
            content = file.read()

        assert "org.example:first:1.0=" not in content
        assert "org.example:second:2.0=" in content
        assert direct_only is True

        return {"results": []}

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=fake_scan,
    ) as mock_scan:
        scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
            covered_coordinates={"org.example:first:1.0"},
        )

    mock_scan.assert_called_once()


def test_dependency_scanner_prefers_gradle_lockfile(tmp_path):
    lockfile = tmp_path / "gradle.lockfile"

    lockfile.write_text(
        "org.example:library:1.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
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
        entry["status"] == "partial"
        for entry in result.dependency_coverage
    )


def test_dependency_scanner_separate_gradle_modules(tmp_path):
    first_module = tmp_path / "first"
    second_module = tmp_path / "second"

    first_module.mkdir()
    second_module.mkdir()

    lockfile = first_module / "gradle.lockfile"

    lockfile.write_text(
        "org.example:library:1.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    manifest = second_module / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
        "}\n",
        encoding="utf-8",
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value={"results": []},
    ) as mock_scan:
        result = DependencyScanner().scan(str(tmp_path))

    assert result.dependency_manifests_total == 2
    assert result.dependency_manifests_scanned == 2
    assert mock_scan.call_count == 2

def test_get_scanned_coordinates():
    data = {
        "results": [{
            "packages": [
                {
                    "package": {
                        "ecosystem": "Maven",
                        "name": "org.example:first",
                        "version": "1.0",
                    }
                },
                {
                    "package": {
                        "ecosystem": "Maven",
                        "name": "org.example:second",
                        "version": "2.0",
                    }
                },
                {
                    "package": {
                        "ecosystem": "npm",
                        "name": "example",
                        "version": "1.0",
                    }
                },
            ]
        }]
    }

    assert get_scanned_coordinates(data) == {
        "org.example:first:1.0",
        "org.example:second:2.0",
    }


@pytest.mark.parametrize(
    "version",
    ["", None, "${library.version}", "unknown"],
)
def test_get_scanned_coordinates_unresolved(version):
    data = {
        "results": [{
            "packages": [{
                "package": {
                    "ecosystem": "Maven",
                    "name": "org.example:library",
                    "version": version,
                }
            }]
        }]
    }

    assert get_scanned_coordinates(data) == set()


def test_dependency_scanner_incomplete_gradle_lockfile(tmp_path):
    lockfile = tmp_path / "gradle.lockfile"

    lockfile.write_text(
        "org.example:library:1.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
        "}\n",
        encoding="utf-8",
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value={"results": []},
    ) as mock_scan:
        result = DependencyScanner().scan(str(tmp_path))

    assert mock_scan.call_count == 2

    coverage = next(
        entry
        for entry in result.dependency_coverage
        if entry["file"] == "gradle.lockfile"
    )

    assert coverage["status"] == "partial"
    assert "org.example:library:1.0" in coverage["reason"]


def test_dependency_scanner_gradle_resolution_error(tmp_path):
    lockfile = tmp_path / "gradle.lockfile"

    lockfile.write_text(
        "org.example:library:1.0=runtimeClasspath\n",
        encoding="utf-8",
    )

    data = {
        "results": [],
        "_scanner_diagnostics": "connection refused",
    }

    with patch(
        "scanner.dependency_scanner.is_osv_available",
        return_value=True,
    ), patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert len(result.dependency_coverage) == 1

    coverage = result.dependency_coverage[0]

    assert coverage["status"] == "partial"
    assert "scanning errors" in coverage["reason"]

def test_run_osv_scan_multiple_manifests(tmp_path):
    manifests = [
        str(tmp_path / "first/pom.xml"),
        str(tmp_path / "second/pom.xml"),
    ]

    completed = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout='{"results": []}',
        stderr="",
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ) as mock_run:
        run_osv_scan(manifests)

    command = mock_run.call_args.args[0]

    assert command.count("-L") == 2

    for manifest in manifests:
        assert manifest in command


def test_run_osv_scan_without_manifests():
    with pytest.raises(
        DependencyScanError,
        match="No manifests provided",
    ):
        run_osv_scan([])


def test_scan_maven_batch_single_manifest(tmp_path):
    manifest = str(tmp_path / "pom.xml")

    with patch(
        "scanner.dependency_scanner.run_osv_scan"
    ) as mock_scan:
        reports = scan_maven_batch([manifest])

    assert reports == {}

    mock_scan.assert_not_called()


def test_scan_maven_batch_separates_results(tmp_path):
    first = str(tmp_path / "first/pom.xml")
    second = str(tmp_path / "second/pom.xml")

    first_result = {
        "source": {"path": first, "type": "lockfile"},
        "packages": [],
    }

    second_result = {
        "source": {"path": second, "type": "lockfile"},
        "packages": [],
    }

    first_transitive = {
        "source": {"path": first, "type": "unknown"},
        "packages": [],
    }

    data = {
        "results": [
            first_result,
            second_result,
            first_transitive,
        ],
    }

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ) as mock_scan:
        reports = scan_maven_batch([first, second])

    assert reports[first]["results"] == [
        first_result,
        first_transitive,
    ]

    assert reports[second]["results"] == [
        second_result
    ]

    mock_scan.assert_called_once_with([first, second])


def test_scan_maven_batch_failure(tmp_path):
    manifests = [
        str(tmp_path / "first/pom.xml"),
        str(tmp_path / "second/pom.xml"),
    ]

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        side_effect=DependencyScanError("Network unavailable"),
    ):
        reports = scan_maven_batch(manifests)

    assert reports == {}


def test_scan_maven_batch_resolution_error(tmp_path):
    manifests = [
        str(tmp_path / "first/pom.xml"),
        str(tmp_path / "second/pom.xml"),
    ]

    data = {
        "results": [],
        "_scanner_diagnostics": "Failed to resolve Maven dependencies",
    }

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        reports = scan_maven_batch(manifests)

    assert reports == {}


def test_scan_maven_batch_missing_manifest(tmp_path):
    first = str(tmp_path / "first/pom.xml")
    second = str(tmp_path / "second/pom.xml")

    data = {
        "results": [{
            "source": {"path": first},
            "packages": [],
        }]
    }

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        reports = scan_maven_batch([first, second])

    assert first in reports
    assert second not in reports


def test_dependency_scanner_uses_maven_batch(tmp_path):
    first = tmp_path / "first/pom.xml"
    second = tmp_path / "second/pom.xml"

    for manifest in (first, second):
        manifest.parent.mkdir()
        manifest.write_text(
            "<project/>",
            encoding="utf-8",
        )

    data = {
        "results": [
            {
                "source": {"path": str(first)},
                "packages": [],
            },
            {
                "source": {"path": str(second)},
                "packages": [],
            },
        ]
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
    assert result.dependency_coverage == []

    mock_scan.assert_called_once_with([
        str(first),
        str(second),
    ])


def test_dependency_scanner_retries_failed_maven_batch(tmp_path):
    first = tmp_path / "first/pom.xml"
    second = tmp_path / "second/pom.xml"

    for manifest in (first, second):
        manifest.parent.mkdir()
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
            DependencyScanError("Batch scan failed"),
            {"results": []},
            {"results": []},
        ],
    ) as mock_scan:
        result = DependencyScanner().scan(str(tmp_path))

    assert result.dependency_manifests_scanned == 2
    assert result.dependency_coverage == []
    assert mock_scan.call_count == 3

def test_scan_gradle_manifest_complete_coverage(tmp_path):
    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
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

    coverage = []

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        findings = scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
            coverage_reasons=coverage,
        )

    assert findings == []
    assert coverage == []


def test_scan_gradle_manifest_missing_coordinates(tmp_path):
    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
        "}\n",
        encoding="utf-8",
    )

    coverage = []

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value={"results": []},
    ):
        scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
            coverage_reasons=coverage,
        )

    assert len(coverage) == 1

    assert "org.example:library:1.0" in coverage[0]


def test_scan_gradle_manifest_scanning_errors(tmp_path):
    manifest = tmp_path / "build.gradle.kts"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
        "}\n",
        encoding="utf-8",
    )

    data = {
        "results": [],
        "_scanner_diagnostics": "connection refused",
    }

    coverage = []

    with patch(
        "scanner.dependency_scanner.run_osv_scan",
        return_value=data,
    ):
        scan_gradle_manifest(
            str(manifest),
            str(tmp_path),
            coverage_reasons=coverage,
        )

    assert len(coverage) == 2

    assert any(
        "scanning errors" in reason
        for reason in coverage
    )


def test_dependency_scanner_partial_gradle_build(tmp_path):
    manifest = tmp_path / "build.gradle"

    manifest.write_text(
        "dependencies {\n"
        '    implementation("org.example:library:1.0")\n'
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

    assert result.dependency_manifests_total == 1
    assert len(result.dependency_coverage) == 1

    coverage = result.dependency_coverage[0]

    assert coverage["file"] == "build.gradle"
    assert coverage["status"] == "partial"
    assert "org.example:library:1.0" in coverage["reason"]
    assert "Transitive dependencies were not checked" in coverage["reason"]

@pytest.mark.parametrize("returncode", [0, 128])
@pytest.mark.parametrize(
    "body",
    [
        "",
        "<dependencies/>",
        (
            "<parent><groupId>org.example</groupId>"
            "<artifactId>parent</artifactId><version>1.0</version></parent>"
        ),
        (
            "<dependencyManagement><dependencies><dependency>"
            "<groupId>org.example</groupId><artifactId>library</artifactId>"
            "<version>1.0</version>"
            "</dependency></dependencies></dependencyManagement>"
        ),
        "<modules><module>child</module></modules>",
    ],
)
def test_empty_maven_pom_is_scanned(tmp_path, returncode, body):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        + body + "</project>",
        encoding="utf-8",
    )
    completed = subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout='{"results": []}' if returncode == 0 else "",
        stderr="No package sources found" if returncode == 128 else "",
    )

    with patch(
        "scanner.dependency_scanner.is_osv_available", return_value=True
    ), patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ) as mock_run:
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 1
    assert result.dependency_manifests_scanned == 1
    assert result.dependency_coverage == []
    mock_run.assert_called_once()


@pytest.mark.parametrize(
    "content",
    [
        "<project><dependencies><dependency/></dependencies></project>",
        "<project><profiles><profile><dependencies><dependency/>"
        "</dependencies></profile></profiles></project>",
        "<project>",
        "",
        "<not-a-project/>",
        "<!DOCTYPE project><project/>",
    ],
)
def test_maven_exit_128_does_not_hide_invalid_coverage(tmp_path, content):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(content, encoding="utf-8")
    completed = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="", stderr="No package sources found"
    )
    with patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ):
        with pytest.raises(DependencyScanError):
            run_osv_scan(str(manifest))


@pytest.mark.parametrize(
    "diagnostics",
    [
        "Failed to merge parents",
        "Failed to resolve Maven dependencies",
        "Failed to parse manifest",
        "Network request failed",
        "Error during extraction",
        "Unexpected scanner failure",
    ],
)
def test_maven_exit_128_preserves_scanner_errors(tmp_path, diagnostics):
    manifest = tmp_path / "pom.xml"
    manifest.write_text("<project/>", encoding="utf-8")
    completed = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="",
        stderr=(diagnostics if diagnostics == "Unexpected scanner failure"
                else diagnostics + "\nNo package sources found"),
    )
    with patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ):
        with pytest.raises(DependencyScanError):
            run_osv_scan(str(manifest))


def test_gradle_exit_128_remains_an_error(tmp_path):
    manifest = tmp_path / "gradle.lockfile"
    manifest.touch()
    completed = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="", stderr="No package sources found"
    )
    with patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ):
        with pytest.raises(DependencyScanError):
            run_osv_scan(str(manifest))


def test_empty_maven_batch_is_retried_individually(tmp_path):
    for name in ("first", "second"):
        module = tmp_path / name
        module.mkdir()
        (module / "pom.xml").write_text("<project/>", encoding="utf-8")
    completed = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="", stderr="No package sources found"
    )
    with patch(
        "scanner.dependency_scanner.is_osv_available", return_value=True
    ), patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ) as mock_run:
        result = DependencyScanner().scan(str(tmp_path))
    assert result.findings == []
    assert result.dependency_manifests_total == 2
    assert result.dependency_manifests_scanned == 2
    assert result.dependency_coverage == []
    assert mock_run.call_count == 3


def test_empty_maven_fallback_preserves_partial_coverage(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.write_text("<project/>", encoding="utf-8")
    failed = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="",
        stderr="Failed to merge parents\nNo package sources found",
    )
    fallback = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="", stderr="No package sources found"
    )
    with patch(
        "scanner.dependency_scanner.is_osv_available", return_value=True
    ), patch(
        "scanner.dependency_scanner.subprocess.run", side_effect=[failed, fallback]
    ):
        result = DependencyScanner().scan(str(tmp_path))
    assert result.dependency_manifests_scanned == 1
    assert len(result.dependency_coverage) == 1
    coverage = result.dependency_coverage[0]
    assert coverage["status"] == "partial"
    assert "Dependency resolution failed" in coverage["reason"]
    assert "Transitive dependencies were not checked" in coverage["reason"]


def test_declared_maven_dependencies_with_empty_inventory(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.example</groupId><artifactId>library</artifactId>"
        "<version>1.0</version></dependency></dependencies></project>",
        encoding="utf-8",
    )
    completed = subprocess.CompletedProcess(
        args=[], returncode=0, stdout='{"results": []}', stderr=""
    )
    with patch(
        "scanner.dependency_scanner.is_osv_available", return_value=True
    ), patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ):
        result = DependencyScanner().scan(str(tmp_path))
    assert result.dependency_manifests_scanned == 1
    assert len(result.dependency_coverage) == 1
    assert result.dependency_coverage[0]["status"] == "partial"
    assert "declared dependencies" in result.dependency_coverage[0]["reason"]


def test_maven_batch_with_six_empty_modules(tmp_path):
    parent = (
        "<parent><groupId>org.example</groupId>"
        "<artifactId>parent</artifactId><version>1.0</version></parent>"
    )
    dependency = (
        "<dependencies><dependency><groupId>org.example</groupId>"
        "<artifactId>library</artifactId><version>1.0</version>"
        "</dependency></dependencies>"
    )
    sources = []
    for index in range(22):
        module = tmp_path / f"module-{index:02}"
        module.mkdir()
        manifest = module / "pom.xml"
        manifest.write_text(
            "<project>" + parent + (dependency if index < 16 else "")
            + "</project>",
            encoding="utf-8",
        )
        if index < 16:
            sources.append({
                "source": {"path": str(manifest), "type": "lockfile"},
                "packages": [{"package": {
                    "name": "org.example:library",
                    "version": "1.0",
                    "ecosystem": "Maven",
                }}],
            })

    batch = subprocess.CompletedProcess(
        args=[], returncode=0, stdout=json.dumps({"results": sources}), stderr=""
    )
    empty = subprocess.CompletedProcess(
        args=[], returncode=128, stdout="", stderr="No package sources found"
    )
    with patch(
        "scanner.dependency_scanner.is_osv_available", return_value=True
    ), patch(
        "scanner.dependency_scanner.subprocess.run", side_effect=[batch] + [empty] * 6
    ) as mock_run:
        result = DependencyScanner().scan(str(tmp_path))

    assert result.findings == []
    assert result.dependency_manifests_total == 22
    assert result.dependency_manifests_scanned == 22
    assert result.dependency_coverage == []
    assert mock_run.call_count == 7


def test_maven_parent_only_pom_keeps_inherited_vulnerability(tmp_path):
    manifest = tmp_path / "pom.xml"
    manifest.write_text(
        "<project><parent><groupId>org.example</groupId>"
        "<artifactId>parent</artifactId><version>1.0</version>"
        "</parent></project>",
        encoding="utf-8",
    )
    data = {"results": [{
        "source": {"path": str(manifest), "type": "lockfile"},
        "packages": [{
            "package": {
                "name": "org.example:library", "version": "1.0", "ecosystem": "Maven"
            },
            "vulnerabilities": [{"id": "TEST-2026-1", "summary": "Test vulnerability"}],
            "groups": [{"ids": ["TEST-2026-1"], "max_severity": "8.0"}],
        }],
    }]}
    completed = subprocess.CompletedProcess(
        args=[], returncode=1, stdout=json.dumps(data), stderr=""
    )
    with patch(
        "scanner.dependency_scanner.is_osv_available", return_value=True
    ), patch(
        "scanner.dependency_scanner.subprocess.run", return_value=completed
    ):
        result = DependencyScanner().scan(str(tmp_path))

    assert result.dependency_manifests_scanned == 1
    assert result.dependency_coverage == []
    assert len(result.findings) == 1
    assert result.findings[0]["package"] == "org.example:library"
