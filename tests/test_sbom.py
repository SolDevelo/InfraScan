import json
import stat
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from scanner import sbom


def sample_sbom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "zlib",
                "version": "1.3.2",
                "licenses": [
                    {"license": {"id": "Zlib"}}
                ],
            }
        ],
    }


def mock_syft(monkeypatch, data):
    run = Mock(return_value=subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=json.dumps(data),
        stderr="",
    ))
    monkeypatch.setattr(sbom.subprocess, "run", run)
    return run


def test_filename_is_safe():
    filename = sbom.sbom_filename(
        "registry.example.com:5000/project/image:latest"
    )
    assert "/" not in filename
    assert ":" not in filename
    assert filename.endswith(".cdx.json")


def test_filename_is_deterministic():
    assert (
        sbom.sbom_filename("alpine:3.22")
        == sbom.sbom_filename("alpine:3.22")
    )


def test_filename_avoids_normalization_collisions():
    assert (
        sbom.sbom_filename("project/image:latest")
        != sbom.sbom_filename("project_image:latest")
    )


def test_filename_length_is_bounded():
    filename = sbom.sbom_filename("a" * 1000)
    assert len(filename) < 255


def test_generate_image_sbom(tmp_path, monkeypatch):
    data = sample_sbom()
    run = mock_syft(monkeypatch, data)

    path = sbom.generate_image_sbom("alpine:3.22", tmp_path)

    assert path.is_file()
    assert json.loads(path.read_text(encoding="utf-8")) == data
    assert run.call_args.args[0] == [
        "syft",
        "scan",
        "--from", "docker",
        "--from", "registry",
        "-o", "cyclonedx-json",
        "--", "alpine:3.22",
    ]
    assert run.call_args.kwargs["timeout"] > 0
    env = run.call_args.kwargs["env"]
    assert env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    assert env["TMPDIR"] == env["SYFT_CACHE_DIR"]
    assert not Path(env["SYFT_CACHE_DIR"]).exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_empty_component_list_is_valid(tmp_path, monkeypatch):
    data = sample_sbom()
    data["components"] = []
    mock_syft(monkeypatch, data)

    path = sbom.generate_image_sbom("scratch", tmp_path)

    assert json.loads(path.read_text())["components"] == []


@pytest.mark.parametrize("data", [
    {},
    [],
    {"bomFormat": "SPDX"},
    {"bomFormat": "CycloneDX"},
    {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": {},
    },
])
def test_invalid_sbom_is_not_saved(tmp_path, monkeypatch, data):
    mock_syft(monkeypatch, data)

    with pytest.raises(sbom.SbomError, match="invalid CycloneDX"):
        sbom.generate_image_sbom("alpine:3.22", tmp_path)

    assert not list(tmp_path.iterdir())


def test_invalid_json_is_not_saved(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sbom.subprocess,
        "run",
        Mock(return_value=subprocess.CompletedProcess(
            [], 0, "not json", ""
        )),
    )

    with pytest.raises(sbom.SbomError, match="invalid JSON"):
        sbom.generate_image_sbom("alpine:3.22", tmp_path)

    assert not list(tmp_path.iterdir())


def test_missing_syft(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sbom.subprocess,
        "run",
        Mock(side_effect=FileNotFoundError()),
    )

    with pytest.raises(sbom.SbomError, match="not installed"):
        sbom.generate_image_sbom("alpine:3.22", tmp_path)


def test_generation_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sbom.subprocess,
        "run",
        Mock(side_effect=subprocess.TimeoutExpired([], 300)),
    )

    with pytest.raises(sbom.SbomError, match="timed out"):
        sbom.generate_image_sbom("alpine:3.22", tmp_path)


def test_generation_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sbom.subprocess,
        "run",
        Mock(return_value=subprocess.CompletedProcess(
            [], 1, "", "image not found"
        )),
    )

    with pytest.raises(sbom.SbomError, match="image not found"):
        sbom.generate_image_sbom("missing:latest", tmp_path)

    assert not list(tmp_path.iterdir())


def test_unresolved_image_is_not_scanned(tmp_path, monkeypatch):
    run = Mock()
    monkeypatch.setattr(sbom.subprocess, "run", run)

    with pytest.raises(sbom.SbomError, match="unresolved"):
        sbom.generate_image_sbom(
            "${MISSING_IMAGE}:latest", tmp_path
        )

    run.assert_not_called()


def test_collect_images_deduplicates_references(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("CONTAINER_IGNORE_IMAGES", raising=False)

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  first:\n"
        "    image: alpine:3.22\n"
        "  second:\n"
        "    image: alpine:3.22\n"
    )

    (tmp_path / "deployment.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Pod\n"
        "spec:\n"
        "  containers:\n"
        "    - name: test\n"
        "      image: alpine:3.22\n"
    )

    images = sbom.collect_images(str(tmp_path))

    assert list(images) == ["alpine:3.22"]
    assert len(images["alpine:3.22"]) == 3


def test_explicit_empty_selection(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  test:\n"
        "    image: alpine:3.22\n"
    )

    assert sbom.collect_images(str(tmp_path), files=[]) == {}


def test_ignored_images(tmp_path, monkeypatch):
    monkeypatch.setenv("CONTAINER_IGNORE_IMAGES", "^ignored:")

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  first:\n"
        "    image: ignored:latest\n"
        "  second:\n"
        "    image: alpine:3.22\n"
    )

    images = sbom.collect_images(str(tmp_path))

    assert list(images) == ["alpine:3.22"]


def test_generate_one_file_per_unique_image(tmp_path, monkeypatch):
    monkeypatch.delenv("CONTAINER_IGNORE_IMAGES", raising=False)

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  first:\n"
        "    image: alpine:3.22\n"
        "  duplicate:\n"
        "    image: alpine:3.22\n"
        "  second:\n"
        "    image: redis:7\n"
    )

    login = Mock()
    monkeypatch.setattr(sbom, "perform_all_logins", login)
    run = mock_syft(monkeypatch, sample_sbom())

    output = tmp_path / "sbom"

    failures = sbom.generate_sboms(str(tmp_path), str(output))

    assert failures == []
    assert len(list(output.glob("*.cdx.json"))) == 2
    assert run.call_count == 2
    login.assert_called_once_with(["alpine:3.22", "redis:7"])


def test_generation_continues_after_failure(tmp_path, monkeypatch):
    monkeypatch.delenv("CONTAINER_IGNORE_IMAGES", raising=False)

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  first:\n"
        "    image: missing:latest\n"
        "  second:\n"
        "    image: alpine:3.22\n"
    )

    monkeypatch.setattr(sbom, "perform_all_logins", Mock())
    monkeypatch.setattr(
        sbom.subprocess,
        "run",
        Mock(side_effect=[
            subprocess.CompletedProcess(
                [], 1, "", "image not found"
            ),
            subprocess.CompletedProcess(
                [], 0, json.dumps(sample_sbom()), ""
            ),
        ]),
    )

    output = tmp_path / "sbom"

    failures = sbom.generate_sboms(str(tmp_path), str(output))

    assert len(failures) == 1
    assert failures[0]["image"] == "missing:latest"
    assert failures[0]["file"] == "docker-compose.yml"
    assert len(list(output.glob("*.cdx.json"))) == 1


def test_no_images_does_not_call_syft(tmp_path, monkeypatch):
    login = Mock()
    run = Mock()

    monkeypatch.setattr(sbom, "perform_all_logins", login)
    monkeypatch.setattr(sbom.subprocess, "run", run)

    failures = sbom.generate_sboms(
        str(tmp_path), str(tmp_path / "sbom")
    )

    assert failures == []
    login.assert_not_called()
    run.assert_not_called()


@pytest.mark.parametrize("existing_file", [False, True])
def test_sbom_is_readable_by_other_users(tmp_path, monkeypatch, existing_file):
    mock_syft(monkeypatch, sample_sbom())
    image = "alpine:3.22"
    destination = tmp_path / sbom.sbom_filename(image)
    if existing_file:
        destination.write_text("old content", encoding="utf-8")
        destination.chmod(0o600)

    result = sbom.generate_image_sbom(image, tmp_path)

    assert result == destination
    assert stat.S_IMODE(result.stat().st_mode) == 0o644
    assert json.loads(result.read_text(encoding="utf-8")) == sample_sbom()
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("stderr, returncode, expected", [
    ("image not found: " + "details " * 80 + "end", 1,
     "image not found: " + "details " * 80 + "end"),
    ('{"level":"error","msg":"registry unavailable"}\n'
     '{"message":"authentication failed"}', 1,
     "registry unavailable\nauthentication failed"),
    ("could not resolve image:\n  - registry: no such host", 1,
     "could not resolve image:\n- registry: no such host"),
    ('{"msg": broken JSON', 1, '{"msg": broken JSON'),
    (" \n", 7, "Syft exited with code 7"),
])
def test_generation_preserves_error_details(tmp_path, monkeypatch, stderr,
                                            returncode, expected):
    monkeypatch.setattr(
        sbom.subprocess, "run",
        Mock(return_value=subprocess.CompletedProcess([], returncode, "", stderr)),
    )
    with pytest.raises(sbom.SbomError) as error:
        sbom.generate_image_sbom("missing:latest", tmp_path)
    assert str(error.value) == expected
    assert not list(tmp_path.iterdir())


def test_generation_redacts_credentials(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCKER_HUB_PASSWORD", "example-secret-value")
    stderr = (
        "authentication failed: example-secret-value\n"
        "https://user:private-password@registry.example/v2/?token=private-token\n"
        "Authorization: Bearer private-bearer"
    )
    monkeypatch.setattr(
        sbom.subprocess, "run",
        Mock(return_value=subprocess.CompletedProcess([], 1, "", stderr)),
    )
    with pytest.raises(sbom.SbomError) as error:
        sbom.generate_image_sbom("missing:latest", tmp_path)
    reason = str(error.value)
    assert "authentication failed" in reason
    assert "registry.example" in reason
    for secret in ("example-secret-value", "private-password", "private-token",
                   "private-bearer"):
        assert secret not in reason
    assert "[REDACTED]" in reason
