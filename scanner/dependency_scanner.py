"""Java dependency vulnerability scanning with OSV-Scanner."""

import json
import logging
import os
import shutil
import subprocess
import re
import tempfile
from xml.parsers import expat

from scanner.base import Scanner, ScanResult
from typing import Any, Dict, List, Optional, Set, Union

from scanner.paths import is_excluded, walk

from scanner.gradle_parser import (
    parse_gradle_build,
    parse_gradle_catalog,
)


logger = logging.getLogger(__name__)


JAVA_MANIFEST_NAMES = {
    "pom.xml",
    "gradle.lockfile",
    "build.gradle",
    "build.gradle.kts",
}


def is_java_manifest(file_path: str) -> bool:
    """Check whether a path identifies a supported Java manifest."""
    normalized = file_path.replace("\\", "/")
    filename = os.path.basename(normalized)

    if filename in JAVA_MANIFEST_NAMES:
        return True

    return (
        normalized == "gradle/libs.versions.toml"
        or normalized.endswith("/gradle/libs.versions.toml")
    )


def find_java_manifests(
    directory_path: str,
    files: Optional[List[str]] = None,
) -> List[str]:
    """Find supported Java manifests while respecting scan exclusions."""
    base_path = os.path.abspath(directory_path)
    manifests = set()

    if files is None:
        candidates = [
            os.path.join(root, filename)
            for root, _, filenames in walk(base_path)
            for filename in filenames
        ]
    else:
        candidates = files

    for candidate in candidates:
        file_path = os.path.abspath(
            os.path.join(base_path, candidate)
        )
        relative_path = os.path.relpath(file_path, base_path)

        if relative_path == ".." or relative_path.startswith(".." + os.sep):
            continue

        if is_excluded(relative_path):
            continue

        if not is_java_manifest(relative_path):
            continue

        if not os.path.isfile(file_path):
            continue

        real_path = os.path.realpath(file_path)

        if os.path.commonpath(
            [os.path.realpath(base_path), real_path]
        ) != os.path.realpath(base_path):
            continue

        manifests.add(file_path)

    return sorted(manifests)

OSV_SCAN_TIMEOUT = 300


class DependencyScanError(Exception):
    """Raised when OSV-Scanner cannot complete a scan."""


def is_osv_available() -> bool:
    """Check whether OSV-Scanner is installed."""
    return shutil.which("osv-scanner") is not None


def summarize_osv_error(diagnostics: str) -> str:
    """Return a concise scanner error without raw diagnostic output."""
    message = diagnostics.lower()

    error_categories = [
        (
            (
                "rate limit",
                "too many requests",
                "429",
            ),
            "Remote service rate limit exceeded",
        ),
        (
            (
                "401 unauthorized",
                "403 forbidden",
                "status code 401",
                "status code 403",
                "status: 401",
                "status: 403",
            ),
            "Remote repository access denied",
        ),
        (
            (
                "network",
                "connection refused",
                "connection reset",
                "no such host",
                "deadline exceeded",
                "dial tcp",
                "dial udp",
            ),
            "Network request failed",
        ),
        (
            (
                "local database",
                "local db",
                "offline database",
            ),
            "Local vulnerability database unavailable",
        ),
        (
            (
                "parse error",
                "failed to parse",
                "could not parse",
                "invalid xml",
                "xml syntax",
            ),
            "Manifest parsing failed",
        ),
        (
            (
                "failed to resolve",
                "failed resolution",
                "failed to merge parents",
                "failed to load parent",
            ),
            "Dependency resolution failed",
        ),
    ]

    for patterns, reason in error_categories:
        if any(pattern in message for pattern in patterns):
            return reason

    return "OSV-Scanner could not complete the scan"


def run_osv_scan(
    manifest_path: Union[str, List[str]],
    direct_only: bool = False,
    offline: bool = False,
) -> Dict[str, Any]:
    """Run OSV-Scanner against one or more dependency manifests."""
    command = [
        "osv-scanner",
        "scan",
        "source",
        "--format",
        "json",
        "--all-packages",
        "--no-call-analysis=go",
        "--no-call-analysis=rust",
    ]

    if direct_only or offline:
        command.append("--no-resolve")

    if offline:
        command.append("--offline")

    manifests = (
        [manifest_path]
        if isinstance(manifest_path, str)
        else manifest_path
    )

    if not manifests:
        raise DependencyScanError(
            "No manifests provided for scanning"
        )

    for manifest in manifests:
        command.extend(["-L", os.path.abspath(manifest)])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=OSV_SCAN_TIMEOUT,
            check=False,
        )

    except subprocess.TimeoutExpired as exc:
        raise DependencyScanError(
            "OSV-Scanner timed out"
        ) from exc

    except OSError as exc:
        raise DependencyScanError(
            f"Could not run OSV-Scanner: {exc}"
        ) from exc

    if result.stderr:
        logger.debug(
            "OSV-Scanner output: %s",
            result.stderr,
        )

    # OSV reports no package sources for valid, dependency-free POMs.
    # Verify a single manifest rather than assuming an entire batch is empty.
    if (
        result.returncode == 128
        and len(manifests) == 1
        and os.path.basename(manifests[0]) == "pom.xml"
    ):
        diagnostics = result.stderr or ""
        empty_data = {
            "results": [],
            "_scanner_diagnostics": diagnostics,
        }

        if (
            "no package sources found" in diagnostics.lower()
            and not has_resolution_errors(empty_data)
            and summarize_osv_error(diagnostics)
            == "OSV-Scanner could not complete the scan"
            and not check_maven_empty_results(manifests[0], empty_data)
        ):
            return empty_data

    if result.returncode not in (0, 1):
        reason = summarize_osv_error(result.stderr or "")

        raise DependencyScanError(
            f"OSV-Scanner exited with code "
            f"{result.returncode}: {reason}"
        )

    try:
        data = json.loads(result.stdout)

    except json.JSONDecodeError as exc:
        raise DependencyScanError(
            "OSV-Scanner returned invalid JSON"
        ) from exc

    if not isinstance(data, dict):
        raise DependencyScanError(
            "Unexpected OSV-Scanner output format"
        )

    if not isinstance(data.get("results"), list):
        raise DependencyScanError(
            "OSV-Scanner output is missing valid results"
        )

    data["_scanner_diagnostics"] = result.stderr or ""

    return data

def normalize_osv_severity(
    score: Any,
    vulnerability: Dict[str, Any],
) -> str:
    """Convert OSV severity to the InfraScan severity format."""
    try:
        value = float(score)

        if 9.0 <= value <= 10.0:
            return "Critical"
        if 7.0 <= value < 9.0:
            return "High"
        if 4.0 <= value < 7.0:
            return "Medium"
        if 0.0 < value < 4.0:
            return "Low"
        if value == 0.0:
            return "Info"

    except (TypeError, ValueError):
        pass

    severity = (
        vulnerability.get("database_specific", {})
        .get("severity", "")
        .lower()
    )

    return {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "moderate": "Medium",
        "low": "Low",
    }.get(severity, "Info")


def get_osv_vulnerability_id(
    vulnerability: Dict[str, Any],
    group: Dict[str, Any],
) -> str:
    """Prefer a CVE identifier when one is available."""
    identifiers = set(vulnerability.get("aliases", []))
    identifiers.update(group.get("aliases", []))
    identifiers.update(group.get("ids", []))

    if vulnerability.get("id"):
        identifiers.add(vulnerability["id"])

    cve_ids = sorted(
        identifier
        for identifier in identifiers
        if identifier.startswith("CVE-")
    )

    if cve_ids:
        return cve_ids[0]

    return vulnerability.get("id", "UNKNOWN")


def get_osv_fixed_version(
    vulnerability: Dict[str, Any],
    package_name: str,
    installed_version: str,
) -> str:
    """Extract an unambiguous fixed version for the affected package."""
    affected = [
        entry
        for entry in vulnerability.get("affected", [])
        if entry.get("package", {}).get("name") == package_name
        and entry.get("package", {}).get("ecosystem") == "Maven"
    ]

    matching = [
        entry
        for entry in affected
        if installed_version in entry.get("versions", [])
    ]

    if not matching:
        matching = [
            entry
            for entry in affected
            if not entry.get("versions")
        ]

    fixed_versions = set()

    for entry in matching:
        for version_range in entry.get("ranges", []):
            for event in version_range.get("events", []):
                if event.get("fixed"):
                    fixed_versions.add(event["fixed"])

    if len(fixed_versions) == 1:
        return next(iter(fixed_versions))

    return "N/A"


def normalize_osv_finding(
    vulnerability: Dict[str, Any],
    package: Dict[str, Any],
    group: Dict[str, Any],
    manifest_path: str,
    base_path: str,
    line: int = 0,
) -> Dict[str, Any]:
    """Normalize an OSV vulnerability into an InfraScan finding."""
    package_name = package.get("name", "unknown")
    package_version = package.get("version", "unknown")

    vulnerability_id = get_osv_vulnerability_id(
        vulnerability,
        group,
    )

    severity = normalize_osv_severity(
        group.get("max_severity"),
        vulnerability,
    )

    fixed_version = get_osv_fixed_version(
        vulnerability,
        package_name,
        package_version,
    )

    description = (
        vulnerability.get("summary")
        or vulnerability.get("details")
        or "No description available"
    )

    if fixed_version != "N/A":
        remediation = (
            f"Update {package_name} from "
            f"{package_version} to {fixed_version}"
        )
    else:
        remediation = (
            f"Review {package_name}@{package_version} "
            f"and advisory {vulnerability_id} "
            "for available fixes"
        )

    return {
        "file": os.path.relpath(manifest_path, base_path),
        "rule_id": vulnerability_id,
        "rule_name": f"Vulnerability in {package_name}",
        "severity": severity,
        "description": description,
        "full_description": (
            vulnerability.get("details") or description
        ),
        "remediation": remediation,
        "estimated_savings": (
            f"Security risk mitigation ({severity})"
        ),
        "line": line,
        "match_content": (
            f"Package: {package_name}@{package_version} (Maven)"
        ),
        "scanner": "osv-scanner",
        "package": package_name,
        "package_version": package_version,
        "fix_version": fixed_version,
        "occurrences": 1,
    }

def find_maven_dependency_lines(
    manifest_path: str,
) -> Dict[str, int]:
    """Locate direct dependency declarations in a Maven POM."""
    lines = {}
    ambiguous = set()
    stack = []
    dependency = None
    current_field = None
    field_content = []

    parser = expat.ParserCreate(namespace_separator="}")

    def reject_doctype(*args):
        raise ValueError("DOCTYPE declarations are not supported")

    def start_element(name, attributes):
        nonlocal dependency, current_field, field_content

        name = name.rsplit("}", 1)[-1]
        stack.append(name)

        if stack == ["project", "dependencies", "dependency"]:
            dependency = {
                "line": parser.CurrentLineNumber,
            }

        elif dependency is not None and len(stack) == 4:
            if name in ("groupId", "artifactId"):
                current_field = name
                field_content = []

    def character_data(content):
        if current_field is not None:
            field_content.append(content)

    def end_element(name):
        nonlocal dependency, current_field, field_content

        name = name.rsplit("}", 1)[-1]

        if dependency is not None:
            if current_field == name and len(stack) == 4:
                dependency[name] = "".join(
                    field_content
                ).strip()

                current_field = None
                field_content = []

            if stack == ["project", "dependencies", "dependency"]:
                group = dependency.get("groupId")
                artifact = dependency.get("artifactId")

                if group and artifact:
                    package = f"{group}:{artifact}"

                    if package in lines:
                        ambiguous.add(package)
                    else:
                        lines[package] = dependency["line"]

                dependency = None

        stack.pop()

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = character_data
    parser.StartDoctypeDeclHandler = reject_doctype

    try:
        with open(manifest_path, "rb") as file:
            parser.ParseFile(file)

    except (OSError, ValueError, expat.ExpatError):
        return {}

    for package in ambiguous:
        lines.pop(package, None)

    return lines


def find_gradle_lockfile_lines(
    manifest_path: str,
) -> Dict[str, int]:
    """Locate exact package versions in a Gradle lockfile."""
    lines = {}

    try:
        with open(manifest_path, encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.strip()

                if not line or line.startswith("#"):
                    continue

                if "=" not in line:
                    continue

                coordinate = line.split("=", 1)[0]
                parts = coordinate.split(":")

                if len(parts) != 3:
                    continue

                if not all(parts):
                    continue

                lines.setdefault(coordinate, line_number)

    except (OSError, UnicodeError):
        return {}

    return lines


def assign_dependency_lines(
    findings: List[Dict[str, Any]],
    manifest_path: str,
) -> None:
    """Assign source lines when dependency declarations are known."""
    filename = os.path.basename(manifest_path)

    if filename == "pom.xml":
        lines = find_maven_dependency_lines(manifest_path)

        for finding in findings:
            finding["line"] = lines.get(
                finding["package"], 0
            )

    elif filename == "gradle.lockfile":
        lines = find_gradle_lockfile_lines(manifest_path)

        for finding in findings:
            coordinate = (
                f'{finding["package"]}:'
                f'{finding["package_version"]}'
            )

            finding["line"] = lines.get(coordinate, 0)

def parse_osv_output(
    data: Dict[str, Any],
    manifest_path: str,
    base_path: str,
) -> List[Dict[str, Any]]:
    """Parse OSV results and remove duplicate vulnerability findings."""
    findings = {}

    for result in data.get("results", []):
        for entry in result.get("packages", []):
            package = entry.get("package", {})

            if package.get("ecosystem") != "Maven":
                continue

            groups = entry.get("groups", [])

            for vulnerability in entry.get("vulnerabilities", []):
                vulnerability_id = vulnerability.get("id")

                group = next(
                    (
                        item
                        for item in groups
                        if vulnerability_id in item.get("ids", [])
                    ),
                    {},
                )

                finding = normalize_osv_finding(
                    vulnerability,
                    package,
                    group,
                    manifest_path,
                    base_path,
                )

                key = (
                    finding["rule_id"],
                    finding["file"],
                    finding["package"],
                    finding["package_version"],
                )

                if key not in findings:
                    findings[key] = finding

    return list(findings.values())

GRADLE_DIRECT_ONLY_REASON = (
    "Only explicitly versioned direct dependencies were checked. "
    "Transitive dependencies were not checked. "
    "Enable Gradle dependency locking and commit gradle.lockfile. "
    "See https://docs.gradle.org/current/userguide/dependency_locking.html"
)


def scan_gradle_manifest(
    manifest_path: str,
    base_path: str,
    covered_coordinates: Optional[Set[str]] = None,
    coverage_reasons: Optional[List[str]] = None,
    lockfile_scanned: bool = False,
) -> List[Dict[str, Any]]:
    """Scan literal Gradle dependencies without executing Gradle."""
    try:
        with open(manifest_path, encoding="utf-8") as file:
            content = file.read()

        if os.path.basename(manifest_path) == "libs.versions.toml":
            dependencies = parse_gradle_catalog(content)
        else:
            dependencies = parse_gradle_build(content)

    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise DependencyScanError(
            f"Could not parse Gradle manifest: {exc}"
        ) from exc

    dependencies = [
        dependency
        for dependency in dependencies
        if re.fullmatch(
            r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+",
            dependency["name"],
        )
    ]

    if not dependencies:
        if lockfile_scanned:
            return []

        raise DependencyScanError(
            "No explicitly versioned dependencies could be extracted"
        )

    coordinates = sorted({
        f'{dependency["name"]}:{dependency["version"]}'
        for dependency in dependencies
    } - (covered_coordinates or set()))

    if not coordinates:
        return []

    with tempfile.TemporaryDirectory(
        prefix="infrascan-gradle-"
    ) as temp_directory:
        lockfile = os.path.join(
            temp_directory,
            "gradle.lockfile",
        )

        with open(lockfile, "w", encoding="utf-8") as file:
            for coordinate in coordinates:
                file.write(
                    f"{coordinate}=compileClasspath,runtimeClasspath\n"
                )

            file.write("empty=\n")

        data = run_osv_scan(
            lockfile,
            direct_only=True,
        )

        scanned_coordinates = get_scanned_coordinates(data)

        missing_coordinates = (
            set(coordinates) - scanned_coordinates
        )

        reasons = []

        if has_resolution_errors(data):
            reasons.append(
                "OSV-Scanner reported scanning errors."
            )

        if missing_coordinates:
            reasons.append(
                "Dependencies missing from OSV results: "
                + ", ".join(sorted(missing_coordinates))
            )

        if reasons:
            logger.warning(
                "Incomplete Gradle dependency coverage in %s: %s",
                manifest_path,
                " ".join(reasons),
            )

            if coverage_reasons is not None:
                coverage_reasons.extend(reasons)

        findings = parse_osv_output(
            data,
            manifest_path,
            base_path,
        )

    dependency_lines = {}

    for dependency in dependencies:
        key = (
            dependency["name"],
            dependency["version"],
        )

        dependency_lines.setdefault(
            key,
            dependency["line"],
        )

    for finding in findings:
        key = (
            finding["package"],
            finding["package_version"],
        )

        finding["line"] = dependency_lines.get(key, 0)

    return findings

def find_unresolved_packages(
    data: Dict[str, Any],
) -> List[str]:
    """Find Maven packages without a resolved version."""
    unresolved = set()
    resolved = set()

    for result in data.get("results", []):
        for entry in result.get("packages", []):
            package = entry.get("package", {})

            if package.get("ecosystem") != "Maven":
                continue

            name = package.get("name")
            version = package.get("version")

            if not name:
                continue

            if (
                version
                and "${" not in version
                and version.lower() != "unknown"
            ):
                resolved.add(name)
            else:
                unresolved.add(name)

    return sorted(unresolved - resolved)


def has_resolution_errors(
    data: Dict[str, Any],
) -> bool:
    """Check OSV diagnostics for dependency resolution errors."""
    diagnostics = data.get(
        "_scanner_diagnostics", ""
    ).lower()

    error_patterns = (
        "failed resolution",
        "failed to resolve",
        "failed to merge parents",
        "failed to load parent",
        "error during extraction",
        "failed to fetch",
        "failed to get maven project",
        "rate limit",
        "too many requests",
        "connection refused",
        "connection reset",
        "deadline exceeded",
        "network is unreachable",
        "no such host",
    )

    return any(
        pattern in diagnostics
        for pattern in error_patterns
    )


def find_missing_maven_packages(
    manifest_path: str,
    data: Dict[str, Any],
) -> List[str]:
    """Find explicit direct Maven packages missing from OSV results."""
    expected = set()

    stack = []
    dependency = None
    current_field = None
    field_content = []

    parser = expat.ParserCreate(namespace_separator="}")

    def reject_doctype(*args):
        raise ValueError("DOCTYPE declarations are not supported")

    def start_element(name, attributes):
        nonlocal dependency, current_field, field_content

        name = name.rsplit("}", 1)[-1]
        stack.append(name)

        if stack == ["project", "dependencies", "dependency"]:
            dependency = {}

        elif dependency is not None and len(stack) == 4:
            if name in ("groupId", "artifactId"):
                current_field = name
                field_content = []

    def character_data(content):
        if current_field is not None:
            field_content.append(content)

    def end_element(name):
        nonlocal dependency, current_field, field_content

        name = name.rsplit("}", 1)[-1]

        if dependency is not None:
            if current_field == name and len(stack) == 4:
                dependency[name] = "".join(
                    field_content
                ).strip()

                current_field = None
                field_content = []

            if stack == ["project", "dependencies", "dependency"]:
                group = dependency.get("groupId", "")
                artifact = dependency.get("artifactId", "")

                if (
                    re.fullmatch(r"[A-Za-z0-9_.-]+", group)
                    and re.fullmatch(r"[A-Za-z0-9_.-]+", artifact)
                ):
                    expected.add(f"{group}:{artifact}")

                dependency = None

        stack.pop()

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = character_data
    parser.StartDoctypeDeclHandler = reject_doctype

    try:
        with open(manifest_path, "rb") as file:
            parser.ParseFile(file)

    except (OSError, ValueError, expat.ExpatError):
        return [
            "Could not verify declared Maven dependencies "
            "against OSV results."
        ]

    returned = {
        entry["package"]["name"]
        for result in data.get("results", [])
        for entry in result.get("packages", [])
        if entry.get("package", {}).get("ecosystem") == "Maven"
        and entry.get("package", {}).get("name")
    }

    missing = expected - returned

    if missing:
        return [
            "Declared Maven dependencies missing from OSV results: "
            + ", ".join(sorted(missing))
        ]

    return []


def check_maven_empty_results(
    manifest_path: str,
    data: Dict[str, Any],
) -> List[str]:
    """Detect empty OSV inventories for potentially nonempty Maven POMs."""
    if any(
        entry.get("package", {}).get("ecosystem") == "Maven"
        for result in data.get("results", [])
        for entry in result.get("packages", [])
    ):
        return []

    stack = []
    has_dependencies = False
    root_is_project = False

    parser = expat.ParserCreate(namespace_separator="}")

    def reject_doctype(*args):
        raise ValueError("DOCTYPE declarations are not supported")

    def start_element(name, attributes):
        nonlocal has_dependencies, root_is_project

        name = name.rsplit("}", 1)[-1]
        stack.append(name)

        if len(stack) == 1:
            root_is_project = name == "project"

        if (
            stack == ["project", "dependencies", "dependency"]
            or stack == [
                "project", "profiles", "profile",
                "dependencies", "dependency",
            ]
        ):
            has_dependencies = True

    def end_element(name):
        stack.pop()

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.StartDoctypeDeclHandler = reject_doctype

    try:
        with open(manifest_path, "rb") as file:
            parser.ParseFile(file)

    except (OSError, ValueError, expat.ExpatError):
        return [
            "Could not verify Maven manifest contents "
            "against the empty OSV inventory."
        ]

    if not root_is_project:
        return [
            "Could not verify Maven manifest contents "
            "against the empty OSV inventory."
        ]

    # A parent declaration alone is not evidence of missing dependencies.
    if has_dependencies:
        return [
            "OSV-Scanner returned no Maven packages despite "
            "declared dependencies. "
            "Dependency coverage could not be verified."
        ]

    return []


def scan_maven_manifest(
    manifest_path: str,
) -> tuple:
    """Scan Maven dependencies with online and offline fallbacks."""
    coverage_reasons = []

    try:
        data = run_osv_scan(manifest_path)

        if has_resolution_errors(data):
            coverage_reasons.append(
                "OSV-Scanner reported dependency resolution errors."
            )

    except DependencyScanError as exc:
        coverage_reasons.append(
            f"Full Maven dependency scan failed: {exc}"
        )

        logger.warning(
            "Retrying Maven scan without transitive resolution: %s",
            manifest_path,
        )

        try:
            data = run_osv_scan(
                manifest_path,
                direct_only=True,
            )

        except DependencyScanError as fallback_error:
            logger.warning(
                "Retrying Maven scan with the local OSV database: %s",
                manifest_path,
            )

            try:
                data = run_osv_scan(
                    manifest_path,
                    direct_only=True,
                    offline=True,
                )

            except DependencyScanError as offline_error:
                raise DependencyScanError(
                    f"Full Maven scan failed: {exc}. "
                    f"Direct-only fallback failed: {fallback_error}. "
                    f"Offline fallback failed: {offline_error}"
                ) from offline_error

            coverage_reasons.append(
                "Vulnerabilities were checked offline using "
                "the cached OSV database. "
                "The database may not contain the latest advisories."
            )

        coverage_reasons.append(
            "Only direct dependencies were checked. "
            "Transitive dependencies were not checked."
        )

    unresolved = find_unresolved_packages(data)

    if unresolved:
        coverage_reasons.append(
            "Unresolved dependency versions: "
            + ", ".join(unresolved)
        )

    return data, coverage_reasons


def scan_maven_batch(
    manifests: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Scan Maven manifests together and separate results by source."""
    if len(manifests) < 2:
        return {}

    try:
        data = run_osv_scan(manifests)

    except DependencyScanError as exc:
        logger.warning(
            "Batch Maven scan failed: %s. "
            "Retrying manifests individually.",
            exc,
        )

        return {}

    if has_resolution_errors(data):
        logger.warning(
            "Batch Maven scan reported resolution errors. "
            "Retrying manifests individually."
        )

        return {}

    requested_paths = {
        os.path.abspath(manifest)
        for manifest in manifests
    }

    reports = {}

    for source_result in data.get("results", []):
        source = source_result.get("source", {})
        source_path = source.get("path")

        if not source_path:
            continue

        source_path = os.path.abspath(source_path)

        if source_path not in requested_paths:
            continue

        if source_path not in reports:
            reports[source_path] = {
                "results": [],
                "_scanner_diagnostics": data.get(
                    "_scanner_diagnostics", ""
                ),
            }

        reports[source_path]["results"].append(
            source_result
        )

    return reports

def get_scanned_coordinates(
    data: Dict[str, Any],
) -> Set[str]:
    """Collect resolved Maven coordinates returned by OSV-Scanner."""
    coordinates = set()

    for result in data.get("results", []):
        for entry in result.get("packages", []):
            package = entry.get("package", {})

            if package.get("ecosystem") != "Maven":
                continue

            name = package.get("name")
            version = package.get("version")

            if not name or not version:
                continue

            if "${" in version or version.lower() == "unknown":
                continue

            coordinates.add(f"{name}:{version}")

    return coordinates

class DependencyScanner(Scanner):
    """Scan Java dependencies for known vulnerabilities."""

    name = "osv-scanner"

    TRIGGER_PATTERNS = [
        r"(^|/)pom\.xml$",
        r"(^|/)gradle\.lockfile$",
        r"(^|/)build\.gradle$",
        r"(^|/)build\.gradle\.kts$",
        r"(^|/)gradle/libs\.versions\.toml$",
    ]

    def is_available(self) -> bool:
        """Check whether OSV-Scanner is available."""
        return is_osv_available()

    def scan(
        self,
        directory_path: str,
        files: Optional[List[str]] = None,
        **options,
    ) -> ScanResult:
        """Discover and scan supported Java dependency manifests."""
        manifests = find_java_manifests(directory_path, files)

        result = ScanResult(
            dependency_manifests_total=len(manifests),
            dependency_manifests_scanned=0,
        )

        if not manifests:
            return result

        if not self.is_available():
            logger.warning("OSV-Scanner is not installed")

            for manifest in manifests:
                result.dependency_coverage.append({
                    "file": os.path.relpath(
                        manifest, directory_path
                    ),
                    "status": "unscanned",
                    "reason": "OSV-Scanner is not installed",
                })

            return result

        maven_manifests = [
            manifest
            for manifest in manifests
            if os.path.basename(manifest) == "pom.xml"
        ]

        maven_reports = scan_maven_batch(maven_manifests)

        covered_gradle_coordinates = {}
        complete_gradle_lockfiles = set()

        manifests.sort(
            key=lambda path: (
                os.path.basename(path) != "gradle.lockfile",
                path,
            )
        )

        for manifest in manifests:
            relative_path = os.path.relpath(
                manifest, directory_path
            )

            filename = os.path.basename(manifest)

            logger.info(
                "Scanning Java dependencies in %s",
                relative_path,
            )

            try:
                if filename in ("pom.xml", "gradle.lockfile"):
                    if filename == "pom.xml":
                        if manifest in maven_reports:
                            data = maven_reports[manifest]
                            coverage_reasons = []

                            unresolved = find_unresolved_packages(
                                data
                            )

                            if unresolved:
                                coverage_reasons.append(
                                    "Unresolved dependency versions: "
                                    + ", ".join(unresolved)
                                )

                        else:
                            data, coverage_reasons = (
                                scan_maven_manifest(manifest)
                            )

                        empty_inventory_reasons = (
                            check_maven_empty_results(manifest, data)
                        )

                        coverage_reasons.extend(
                            empty_inventory_reasons
                        )

                        if not empty_inventory_reasons:
                            coverage_reasons.extend(
                                find_missing_maven_packages(
                                    manifest, data
                                )
                            )

                        if coverage_reasons:
                            result.dependency_coverage.append({
                                "file": relative_path,
                                "status": "partial",
                                "reason": " ".join(
                                    coverage_reasons
                                ),
                            })

                    else:
                        data = run_osv_scan(manifest)

                    findings = parse_osv_output(
                        data,
                        manifest,
                        directory_path,
                    )

                    assign_dependency_lines(
                        findings,
                        manifest,
                    )

                    if filename == "gradle.lockfile":
                        expected_coordinates = set(
                            find_gradle_lockfile_lines(manifest)
                        )

                        scanned_coordinates = (
                            get_scanned_coordinates(data)
                        )

                        missing_coordinates = (
                            expected_coordinates - scanned_coordinates
                        )

                        resolution_errors = has_resolution_errors(data)

                        if (
                            expected_coordinates
                            and not missing_coordinates
                            and not resolution_errors
                        ):
                            complete_gradle_lockfiles.add(
                                os.path.dirname(manifest)
                            )

                        if not resolution_errors:
                            covered_gradle_coordinates[
                                os.path.dirname(manifest)
                            ] = (
                                expected_coordinates
                                & scanned_coordinates
                            )

                        coverage_reasons = []

                        if resolution_errors:
                            coverage_reasons.append(
                                "OSV-Scanner reported scanning errors."
                            )

                        if missing_coordinates:
                            coverage_reasons.append(
                                "Dependencies missing from OSV results: "
                                + ", ".join(
                                    sorted(missing_coordinates)
                                )
                            )

                        if coverage_reasons:
                            result.dependency_coverage.append({
                                "file": relative_path,
                                "status": "partial",
                                "reason": " ".join(coverage_reasons),
                            })

                else:
                    module_path = os.path.dirname(manifest)

                    if filename == "libs.versions.toml":
                        module_path = os.path.dirname(module_path)

                    covered = covered_gradle_coordinates.get(
                        module_path, set()
                    )

                    coverage_reasons = []

                    lockfile_scanned = (
                        module_path in complete_gradle_lockfiles
                        and filename != "libs.versions.toml"
                    )

                    findings = scan_gradle_manifest(
                        manifest,
                        directory_path,
                        covered_coordinates=covered,
                        coverage_reasons=coverage_reasons,
                        lockfile_scanned=lockfile_scanned,
                    )

                    if lockfile_scanned and not coverage_reasons:
                        reason = (
                            "Resolved dependencies were scanned using "
                            "the module's gradle.lockfile. Supported "
                            "literal declarations outside the lockfile "
                            "were checked separately. Coverage depends "
                            "on the configurations recorded in the lockfile."
                        )
                    else:
                        reason = " ".join([
                            GRADLE_DIRECT_ONLY_REASON,
                            *coverage_reasons,
                        ])

                    result.dependency_coverage.append({
                        "file": relative_path,
                        "status": (
                            "partial"
                            if coverage_reasons
                            else "direct_only"
                        ),
                        "reason": reason,
                    })

            except DependencyScanError as exc:
                logger.warning(
                    "Could not scan %s: %s",
                    relative_path,
                    exc,
                )

                result.dependency_coverage.append({
                    "file": relative_path,
                    "status": "unscanned",
                    "reason": str(exc),
                })

                continue

            result.findings.extend(findings)
            result.dependency_manifests_scanned += 1

            logger.info(
                "Found %d dependency vulnerabilities in %s",
                len(findings),
                relative_path,
            )

        return result