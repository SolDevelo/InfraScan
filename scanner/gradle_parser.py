"""Extract explicitly versioned Java dependencies from Gradle manifests."""

import re
from typing import Dict, List

try:
    import tomllib
except ImportError:
    import tomli as tomllib


GRADLE_DEPENDENCY_PATTERN = re.compile(
    r"""^\s*(?:\w*[Ii]mplementation|\w*[Aa]pi|"""
    r"""\w*[Cc]ompileOnly|\w*[Rr]untimeOnly|"""
    r"""annotationProcessor|kapt|ksp|classpath)"""
    r"""\s*\(?\s*["']([^"'\s]+)["']""",
    re.MULTILINE,
)

LITERAL_VERSION_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
)


def is_literal_version(version: str) -> bool:
    """Check whether a dependency has an explicit, fixed version."""
    if not isinstance(version, str):
        return False

    if not LITERAL_VERSION_PATTERN.fullmatch(version):
        return False

    if version.lower().startswith("latest."):
        return False

    return True


def remove_gradle_comments(content: str) -> str:
    """Remove comments while preserving source line numbers."""
    pattern = re.compile(
        r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
        r"""|(/\*[\s\S]*?\*/|//[^\n]*)"""
    )

    def replace(match):
        if match.group(1):
            return match.group(1)

        return "".join(
            "\n" if character == "\n" else " "
            for character in match.group(0)
        )

    return pattern.sub(replace, content)


def parse_gradle_build(content: str) -> List[Dict]:
    """Extract literal dependency coordinates from Gradle build files."""
    dependencies = []
    content = remove_gradle_comments(content)

    for match in GRADLE_DEPENDENCY_PATTERN.finditer(content):
        coordinate = match.group(1)
        parts = coordinate.split(":")

        if len(parts) != 3:
            continue

        group, artifact, version = parts

        if not group or not artifact:
            continue

        if not is_literal_version(version):
            continue

        dependencies.append({
            "name": f"{group}:{artifact}",
            "version": version,
            "line": content.count("\n", 0, match.start(1)) + 1,
        })

    return dependencies


def find_catalog_line(content: str, alias: str) -> int:
    """Locate a library declaration in the TOML version catalog."""
    in_libraries = False

    for line_number, line in enumerate(
        content.splitlines(), start=1
    ):
        stripped = line.strip()

        if stripped.startswith("["):
            in_libraries = stripped == "[libraries]"
            continue

        if not in_libraries:
            continue

        pattern = (
            r"^\s*[\"']?"
            + re.escape(alias)
            + r"[\"']?\s*="
        )

        if re.match(pattern, line):
            return line_number

    return 0


def parse_gradle_catalog(content: str) -> List[Dict]:
    """Extract explicitly versioned libraries from a Gradle catalog."""
    data = tomllib.loads(content)

    versions = data.get("versions", {})
    libraries = data.get("libraries", {})

    dependencies = []

    for alias, library in libraries.items():
        name = None
        version = None

        if isinstance(library, str):
            parts = library.split(":")

            if len(parts) == 3:
                group, artifact, version = parts
                name = f"{group}:{artifact}"

        elif isinstance(library, dict):
            name = library.get("module")

            if not name:
                group = library.get("group")
                artifact = library.get("name")

                if group and artifact:
                    name = f"{group}:{artifact}"

            version = library.get("version")

            if isinstance(version, dict):
                reference = version.get("ref")

                if reference:
                    version = versions.get(reference)

        if not isinstance(name, str):
            continue

        parts = name.split(":")

        if len(parts) != 2 or not all(parts):
            continue

        if not is_literal_version(version):
            continue

        dependencies.append({
            "name": name,
            "version": version,
            "line": find_catalog_line(content, alias),
        })

    return dependencies