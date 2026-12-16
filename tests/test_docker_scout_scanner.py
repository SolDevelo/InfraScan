import json
import subprocess

import pytest

from scanner import docker_scout_scanner as scout


@pytest.fixture(autouse=True)
def _image_scanner_through_subprocess_run(monkeypatch):
    """The scanner runs its image scans through image_utils.run_image_scanner (SIGTERM on a timeout, tested in
    test_image_utils.py); these tests fake subprocess.run, so route the helper through it."""
    monkeypatch.setattr(
        scout,
        "run_image_scanner",
        lambda cmd, timeout: subprocess.run(cmd, capture_output=True, text=True, timeout=timeout),
    )


def test_extract_package_from_purl():
    package, version = scout.extract_package_from_purl(
        "Package: pkg:golang/github.com/example/library@1.2.3"
    )

    assert package == "library"
    assert version == "1.2.3"


def test_extract_package_from_purl_missing():
    package, version = scout.extract_package_from_purl(
        "No package URL available"
    )

    assert package is None
    assert version is None


@pytest.mark.parametrize(
    "description, expected",
    [
        ("Fixed version: 1.2.3", "1.2.3"),
        ("Fixed version: none", None),
        ("Fixed version: N/A", None),
        ("No fix available", None),
    ],
)
def test_extract_fix_version_from_text(description, expected):
    assert scout.extract_fix_version_from_text(description) == expected


def test_extract_fix_version_from_sarif_properties():
    result = scout.extract_fix_version_from_sarif(
        {"fixedVersion": "2.0.0"},
        {},
    )

    assert result == "2.0.0"


def test_extract_fix_version_from_sarif_result():
    result = scout.extract_fix_version_from_sarif(
        {},
        {"fixes": [{"version": "3.0.0"}]},
    )

    assert result == "3.0.0"


def test_normalize_fix_version():
    assert scout.normalize_fix_version("1.5.0") == "1.5.0"
    assert scout.normalize_fix_version(
        None,
        "Fixed version: 2.0.0",
    ) == "2.0.0"
    assert scout.normalize_fix_version(None) is None


def test_image_recommendation_bitnami():
    recommendation = scout.get_image_recommendation(
        "bitnami/redis:latest"
    )

    assert recommendation is not None
    assert "Soldevelo" in recommendation


def test_image_recommendation_other_image():
    assert scout.get_image_recommendation("nginx:latest") is None

@pytest.mark.parametrize(
    "returncode, output, stderr, expected_auth, expected_error",
    [
        (
            0,
            '{"vulnerabilities": []}',
            "",
            False,
            None,
        ),
        (
            0,
            '{"$schema": "sarif", "runs": [{"results": []}]}',
            "",
            False,
            None,
        ),
        (
            1,
            "",
            "manifest unknown",
            False,
            "manifest unknown",
        ),
        (
            1,
            "ERROR: Failed to pull image",
            "",
            False,
            "Failed to pull image",
        ),
        (
            1,
            "",
            "Log in with your Docker ID",
            True,
            "Docker Hub authentication required",
        ),
        (
            0,
            "",
            "",
            False,
            "empty output",
        ),
        (
            0,
            "invalid JSON",
            "",
            False,
            "Failed to parse Docker Scout output",
        ),
        (
            0,
            "{}",
            "",
            False,
            "Unrecognized Docker Scout output format",
        ),
        (
            0,
            '{"$schema": "sarif", "runs": [null]}',
            "",
            False,
            "NoneType",
        ),
    ],
)
def test_scan_image_result(
    monkeypatch,
    tmp_path,
    returncode,
    output,
    stderr,
    expected_auth,
    expected_error,
):
    monkeypatch.setattr(
        scout,
        "check_image_exists",
        lambda image: False,
    )

    monkeypatch.setattr(
        scout.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=args,
            returncode=returncode,
            stdout=output,
            stderr=stderr,
        ),
    )

    findings, auth_failed, error_reason = scout.scan_image(
        "example/test:latest",
        str(tmp_path / "docker-compose.yml"),
        str(tmp_path),
    )

    assert findings == []
    assert auth_failed is expected_auth

    if expected_error is None:
        assert error_reason is None
    else:
        assert expected_error in error_reason

def test_scan_image_exit_code_two_is_success(monkeypatch, tmp_path):
    scout_output = {
        "vulnerabilities": [
            {
                "id": "CVE-2025-0001",
                "severity": "HIGH",
                "description": "Example vulnerability",
                "packages": [
                    {
                        "name": "example-package",
                        "version": "1.0.0",
                        "fixedBy": "1.0.1",
                    }
                ],
            }
        ]
    }

    monkeypatch.setattr(
        scout,
        "check_image_exists",
        lambda image: False,
    )

    monkeypatch.setattr(
        scout.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args=args,
            returncode=2,
            stdout=json.dumps(scout_output),
            stderr="",
        ),
    )

    findings, auth_failed, error_reason = scout.scan_image(
        "example/test:latest",
        str(tmp_path / "docker-compose.yml"),
        str(tmp_path),
    )

    assert auth_failed is False
    assert error_reason is None
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "CVE-2025-0001"

def test_scan_image_timeout(monkeypatch, tmp_path):
    monkeypatch.setattr(
        scout,
        "check_image_exists",
        lambda image: False,
    )

    def raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd="docker-scout",
            timeout=30,
        )

    monkeypatch.setattr(
        scout.subprocess,
        "run",
        raise_timeout,
    )

    findings, auth_failed, error_reason = scout.scan_image(
        "example/test:latest",
        str(tmp_path / "docker-compose.yml"),
        str(tmp_path),
    )

    assert findings == []
    assert auth_failed is False
    assert error_reason == "Image scan timed out"

def test_scan_records_unscanned_images_and_ignores_excluded_images(
    monkeypatch,
    tmp_path,
):
    compose_file = tmp_path / "docker-compose.yml"

    compose_file.write_text(
        "services:\n"
        "  valid:\n"
        "    image: example/valid:latest\n"
        "  missing:\n"
        "    image: example/missing:latest\n"
        "  ignored:\n"
        "    image: example/ignored:latest\n",
        encoding="utf-8",
    )

    monkeypatch.setenv(
        "CONTAINER_IGNORE_IMAGES",
        "^example/ignored:",
    )

    monkeypatch.setenv(
        "CLEANUP_SCANNED_IMAGES",
        "false",
    )

    monkeypatch.setattr(
        scout.DockerScoutScanner,
        "is_available",
        lambda self: True,
    )

    monkeypatch.setattr(
        scout,
        "perform_all_logins",
        lambda images: None,
    )

    monkeypatch.setattr(
        scout,
        "check_image_exists",
        lambda image: False,
    )

    scanned_images = []

    def fake_run(cmd, **kwargs):
        image = cmd[2]
        scanned_images.append(image)

        if image == "example/missing:latest":
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout="",
                stderr="Image not found",
            )

        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout='{"vulnerabilities": []}',
            stderr="",
        )

    monkeypatch.setattr(
        scout.subprocess,
        "run",
        fake_run,
    )

    result = scout.DockerScoutScanner().scan(
        str(tmp_path),
        files=[str(compose_file)],
    )

    assert result.images_total == 2
    assert result.images_scanned == 1
    assert result.auth_failed is False
    assert result.findings == []

    assert len(result.unscanned_images) == 1

    unscanned = result.unscanned_images[0]

    assert unscanned["image"] == "example/missing:latest"
    assert unscanned["file"] == "docker-compose.yml"
    assert "Image not found" in unscanned["reason"]

    assert set(scanned_images) == {
        "example/valid:latest",
        "example/missing:latest",
    }
def test_scan_records_remaining_images_after_auth_failure(
    monkeypatch,
    tmp_path,
):
    compose_file = tmp_path / "docker-compose.yml"

    compose_file.write_text(
        "services:\n"
        "  first:\n"
        "    image: example/first:latest\n"
        "  second:\n"
        "    image: example/second:latest\n"
        "  third:\n"
        "    image: example/third:latest\n",
        encoding="utf-8",
    )

    monkeypatch.delenv("CONTAINER_IGNORE_IMAGES", raising=False)
    monkeypatch.setenv("CLEANUP_SCANNED_IMAGES", "false")

    monkeypatch.setattr(
        scout.DockerScoutScanner,
        "is_available",
        lambda self: True,
    )

    monkeypatch.setattr(
        scout,
        "perform_all_logins",
        lambda images: None,
    )

    monkeypatch.setattr(
        scout,
        "check_image_exists",
        lambda image: False,
    )

    attempted_images = []

    def fake_run(cmd, **kwargs):
        attempted_images.append(cmd[2])

        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="Log in with your Docker ID",
        )

    monkeypatch.setattr(scout.subprocess, "run", fake_run)

    result = scout.DockerScoutScanner().scan(
        str(tmp_path),
        files=[str(compose_file)],
    )

    assert result.auth_failed is True
    assert result.images_total == 3
    assert result.images_scanned == 0
    assert result.findings == []
    assert len(result.unscanned_images) == 3
    assert len(attempted_images) == 1

    assert {
        entry["image"] for entry in result.unscanned_images
    } == {
        "example/first:latest",
        "example/second:latest",
        "example/third:latest",
    }

    assert result.unscanned_images[0]["reason"] == (
        "Docker Hub authentication required"
    )

    for entry in result.unscanned_images[1:]:
        assert "not attempted" in entry["reason"]


def test_scan_records_unresolved_image(monkeypatch, tmp_path):
    compose_file = tmp_path / "docker-compose.yml"

    compose_file.write_text(
        "services:\n"
        "  app:\n"
        "    image: nginx:${INFRASCAN_TEST_MISSING_TAG}\n",
        encoding="utf-8",
    )

    monkeypatch.delenv(
        "INFRASCAN_TEST_MISSING_TAG",
        raising=False,
    )

    monkeypatch.delenv("CONTAINER_IGNORE_IMAGES", raising=False)

    monkeypatch.setattr(
        scout.DockerScoutScanner,
        "is_available",
        lambda self: True,
    )

    monkeypatch.setattr(
        scout,
        "perform_all_logins",
        lambda images: None,
    )

    def unexpected_scan(*args, **kwargs):
        pytest.fail("An unresolved image must not be scanned")

    monkeypatch.setattr(
        scout,
        "scan_image",
        unexpected_scan,
    )

    monkeypatch.setattr(
        scout,
        "check_image_exists",
        unexpected_scan,
    )

    result = scout.DockerScoutScanner().scan(
        str(tmp_path),
        files=[str(compose_file)],
    )

    assert result.images_total == 1
    assert result.images_scanned == 0
    assert result.auth_failed is False
    assert result.findings == []
    assert len(result.unscanned_images) == 1

    entry = result.unscanned_images[0]

    assert entry["image"].startswith("nginx:")
    assert entry["file"] == "docker-compose.yml"
    assert entry["reason"]


def test_scan_cleans_up_image_after_failure(monkeypatch, tmp_path):
    compose_file = tmp_path / "docker-compose.yml"

    compose_file.write_text(
        "services:\n"
        "  app:\n"
        "    image: example/test:latest\n",
        encoding="utf-8",
    )

    monkeypatch.delenv("CONTAINER_IGNORE_IMAGES", raising=False)
    monkeypatch.setenv("CLEANUP_SCANNED_IMAGES", "true")

    monkeypatch.setattr(
        scout.DockerScoutScanner,
        "is_available",
        lambda self: True,
    )

    monkeypatch.setattr(
        scout,
        "perform_all_logins",
        lambda images: None,
    )

    local_images = set()
    cleaned_images = []

    monkeypatch.setattr(
        scout,
        "check_image_exists",
        lambda image: image in local_images,
    )

    def fake_run(cmd, **kwargs):
        local_images.add(cmd[2])

        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="Scanner failed after pulling image",
        )

    def fake_cleanup(image):
        cleaned_images.append(image)
        local_images.remove(image)

    monkeypatch.setattr(scout.subprocess, "run", fake_run)
    monkeypatch.setattr(scout, "cleanup_image", fake_cleanup)

    result = scout.DockerScoutScanner().scan(
        str(tmp_path),
        files=[str(compose_file)],
    )

    assert result.images_total == 1
    assert result.images_scanned == 0
    assert len(result.unscanned_images) == 1
    assert cleaned_images == ["example/test:latest"]
    assert not local_images