"""Tests for Java manifest detection in CI integrations."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]

JAVA_MANIFESTS = [
    "pom.xml",
    "module/pom.xml",
    "gradle.lockfile",
    "module/gradle.lockfile",
    "build.gradle",
    "module/build.gradle",
    "build.gradle.kts",
    "module/build.gradle.kts",
    "gradle/libs.versions.toml",
    "module/gradle/libs.versions.toml",
]


@pytest.fixture(scope="module")
def dependency_patterns():
    output = subprocess.check_output(
        [
            sys.executable,
            str(ROOT / "cli.py"),
            "--list-patterns",
            "--scanner",
            "dependencies",
        ],
        text=True,
        cwd=ROOT,
    )

    return json.loads(output)["patterns"]


@pytest.mark.parametrize("filename", JAVA_MANIFESTS)
def test_github_java_manifest_detection(
    dependency_patterns, filename
):
    result = subprocess.run(
        [
            "grep",
            "-qE",
            "|".join(dependency_patterns),
        ],
        input=filename + "\n",
        text=True,
    )

    assert result.returncode == 0


@pytest.mark.parametrize("filename", JAVA_MANIFESTS)
def test_bitbucket_java_manifest_detection(
    dependency_patterns, filename
):
    listing = f"100644 blob abc123\t{filename}\n"

    result = subprocess.run(
        [
            "awk",
            "-F\t",
            '$2 ~ ENVIRON["INFRASCAN_RE"]',
        ],
        input=listing,
        text=True,
        capture_output=True,
        check=True,
        env={
            **os.environ,
            "INFRASCAN_RE": "|".join(
                dependency_patterns
            ),
        },
    )

    assert result.stdout == listing


@pytest.mark.parametrize(
    "filename",
    [
        "README.md",
        "pom.xml.bak",
        "build.gradle.old",
        "gradle.lockfile.backup",
    ],
)
def test_unrelated_files_do_not_trigger(
    dependency_patterns, filename
):
    result = subprocess.run(
        [
            "grep",
            "-qE",
            "|".join(dependency_patterns),
        ],
        input=filename + "\n",
        text=True,
    )

    assert result.returncode == 1


@pytest.mark.parametrize(
    "docker_command",
    [
        "return 1",
        "printf 'invalid JSON'",
        """printf '{"patterns":[]}'""",
    ],
)
def test_github_pattern_failure_does_not_skip(
    tmp_path, docker_command
):
    action = yaml.safe_load(
        (ROOT / "action.yml").read_text(
            encoding="utf-8"
        )
    )

    step = next(
        step
        for step in action["runs"]["steps"]
        if step.get("id") == "check-files"
    )

    script = step["run"]

    script = script[script.index(
        "# Never skip a scan"
    ):]

    script = script.replace(
        "${{ steps.image.outputs.ref }}",
        "infrascan:test",
    ).replace(
        "${{ inputs.scanner }}",
        "dependencies",
    )

    script = (
        "docker() { " + docker_command + "; }\n"
        "CHANGED=pom.xml\n"
        + script
    )

    output = tmp_path / "github-output"

    subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script],
        check=True,
        env={
            **os.environ,
            "GITHUB_OUTPUT": str(output),
        },
    )

    assert "skip=false" in output.read_text()


def test_github_action_documents_dependency_scanner():
    action = yaml.safe_load(
        (ROOT / "action.yml").read_text(
            encoding="utf-8"
        )
    )

    assert "dependencies" in (
        action["inputs"]["scanner"]["description"]
    )


def test_bitbucket_pipe_documents_dependency_scanner():
    pipe = yaml.safe_load(
        (ROOT / "pipe/pipe.yml").read_text(
            encoding="utf-8"
        )
    )

    scanner = next(
        variable
        for variable in pipe["variables"]
        if variable["name"] == "SCANNER"
    )

    assert "dependencies" in scanner["description"]
