
import pytest

from scanner import parser
from scanner.base import ScanResult

def test_detect_terraform_framework(tmp_path):
    terraform_file = tmp_path / "main.tf"
    terraform_file.write_text(
        'resource "aws_instance" "example" {}\n',
        encoding="utf-8",
    )

    assert parser.detect_framework(path=str(tmp_path)) == "terraform"
    assert parser.detect_all_frameworks(path=str(tmp_path)) == [
        "terraform"
    ]


def test_detect_kubernetes_framework(tmp_path):
    manifest = tmp_path / "deployment.yaml"
    manifest.write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: example\n",
        encoding="utf-8",
    )

    assert parser.detect_framework(path=str(tmp_path)) == "kubernetes"


def test_detect_multiple_frameworks(tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_instance" "example" {}\n',
        encoding="utf-8",
    )

    (tmp_path / "deployment.yaml").write_text(
        "apiVersion: v1\nkind: Pod\n",
        encoding="utf-8",
    )

    assert parser.detect_framework(path=str(tmp_path)) == "all"
    assert set(parser.detect_all_frameworks(path=str(tmp_path))) == {
        "terraform",
        "kubernetes",
    }


def test_detect_framework_empty_directory(tmp_path):
    assert parser.detect_framework(path=str(tmp_path)) == "all"
    assert parser.detect_all_frameworks(path=str(tmp_path)) == ["all"]


def test_count_terraform_resources(tmp_path):
    terraform_file = tmp_path / "main.tf"
    terraform_file.write_text(
        'resource "aws_instance" "web" {}\n'
        'resource "aws_s3_bucket" "storage" {}\n',
        encoding="utf-8",
    )

    assert parser.count_resources(
        path=str(tmp_path),
        framework="terraform",
    ) == 2


def test_count_kubernetes_resources(tmp_path):
    manifest = tmp_path / "resources.yaml"
    manifest.write_text(
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "metadata:\n"
        "  name: settings\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Service\n"
        "metadata:\n"
        "  name: web\n",
        encoding="utf-8",
    )

    assert parser.count_resources(
        framework="kubernetes",
        files=[str(manifest)],
    ) == 2


def test_count_compose_services(tmp_path):
    compose_file = tmp_path / "compose.yml"
    compose_file.write_text(
        "services:\n"
        "  web:\n"
        "    image: nginx\n"
        "  api:\n"
        "    image: python\n",
        encoding="utf-8",
    )

    assert parser.count_resources(
        framework="containers",
        files=[str(compose_file)],
    ) == 2


def test_resolve_included_paths(tmp_path):
    terraform_file = tmp_path / "main.tf"
    terraform_file.write_text("", encoding="utf-8")

    result = parser.resolve_included_paths(
        str(tmp_path),
        ["main.tf"],
    )

    assert result == [str(terraform_file)]


def test_resolve_included_paths_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        parser.resolve_included_paths(
            str(tmp_path),
            ["missing.tf"],
        )


def test_resolve_included_paths_invalid_extension(tmp_path):
    text_file = tmp_path / "notes.txt"
    text_file.write_text("example", encoding="utf-8")

    with pytest.raises(ValueError):
        parser.resolve_included_paths(
            str(tmp_path),
            ["notes.txt"],
        )


def test_is_root_module_with_resource(tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_instance" "web" {}\n',
        encoding="utf-8",
    )

    assert parser.is_root_module(str(tmp_path)) is True


def test_is_root_module_required_providers_only(tmp_path):
    (tmp_path / "versions.tf").write_text(
        'terraform {\n'
        '  required_providers {\n'
        '    aws = {\n'
        '      source = "hashicorp/aws"\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    assert parser.is_root_module(str(tmp_path)) is False

@pytest.mark.parametrize(
    "fallback_outcome",
    ["success", "partial", "exception", "unavailable"],
)
def test_container_scan_fallback_coverage(
    monkeypatch,
    tmp_path,
    fallback_outcome,
):
    scout_unscanned = [
        {
            "image": "example/first:latest",
            "file": "docker-compose.yml",
            "reason": "Docker Hub authentication required",
        },
        {
            "image": "example/second:latest",
            "file": "docker-compose.yml",
            "reason": "not attempted",
        },
    ]

    grype_unscanned = [
        {
            "image": "example/second:latest",
            "file": "docker-compose.yml",
            "reason": "Image not found",
        }
    ]

    scout_result = ScanResult(
        auth_failed=True,
        unscanned_images=scout_unscanned,
        images_total=2,
        images_scanned=0,
    )

    monkeypatch.setattr(
        parser,
        "get_container_scanner",
        lambda: "docker-scout",
    )

    monkeypatch.setattr(
        parser,
        "docker_hub_credentials_available",
        lambda: True,
    )

    monkeypatch.setattr(
        parser.DOCKER_SCOUT_SCANNER,
        "is_available",
        lambda: True,
    )

    monkeypatch.setattr(
        parser.DOCKER_SCOUT_SCANNER,
        "scan",
        lambda *args, **kwargs: scout_result,
    )

    monkeypatch.setattr(
        parser.GRYPE_SCANNER,
        "is_available",
        lambda: fallback_outcome != "unavailable",
    )

    fallback_calls = []

    def fake_grype_scan(*args, **kwargs):
        fallback_calls.append(True)

        if fallback_outcome == "exception":
            raise RuntimeError("Grype fallback failed")

        if fallback_outcome == "partial":
            return ScanResult(
                unscanned_images=grype_unscanned,
                images_total=2,
                images_scanned=1,
            )

        return ScanResult(
            images_total=2,
            images_scanned=2,
        )

    monkeypatch.setattr(
        parser.GRYPE_SCANNER,
        "scan",
        fake_grype_scan,
    )

    scan_info = {}

    parser.scan_directory(
        str(tmp_path),
        scanner_type="containers",
        framework="all",
        scan_info=scan_info,
    )

    assert scan_info["container_images_total"] == 2

    if fallback_outcome == "success":
        assert scan_info["unscanned_images"] == []
        assert scan_info["container_images_scanned"] == 2

    elif fallback_outcome == "partial":
        assert scan_info["unscanned_images"] == grype_unscanned
        assert scan_info["container_images_scanned"] == 1

    else:
        assert scan_info["unscanned_images"] == scout_unscanned
        assert scan_info["container_images_scanned"] == 0

    assert len(fallback_calls) == (
        0 if fallback_outcome == "unavailable" else 1
    )

@pytest.mark.parametrize(
    "scanner_name, available",
    [
        ("grype", False),
        ("grype", True),
        ("docker-scout", False),
        ("docker-scout", True),
    ],
)
def test_container_scanner_failure_records_unscanned_images(
    monkeypatch,
    tmp_path,
    scanner_name,
    available,
):
    compose_file = tmp_path / "docker-compose.yml"

    compose_file.write_text(
        "services:\n"
        "  app:\n"
        "    image: example/app:latest\n"
        "  ignored:\n"
        "    image: example/ignored:latest\n",
        encoding="utf-8",
    )

    monkeypatch.setenv(
        "CONTAINER_IGNORE_IMAGES",
        "^example/ignored:",
    )

    monkeypatch.setattr(
        parser,
        "get_container_scanner",
        lambda: scanner_name,
    )

    monkeypatch.setattr(
        parser,
        "docker_hub_credentials_available",
        lambda: True,
    )

    monkeypatch.setattr(
        parser.GRYPE_SCANNER,
        "is_available",
        lambda: available and scanner_name == "grype",
    )

    monkeypatch.setattr(
        parser.DOCKER_SCOUT_SCANNER,
        "is_available",
        lambda: available and scanner_name == "docker-scout",
    )

    def failed_scan(*args, **kwargs):
        raise RuntimeError("Scanner execution failed")

    monkeypatch.setattr(
        parser.GRYPE_SCANNER,
        "scan",
        failed_scan,
    )

    monkeypatch.setattr(
        parser.DOCKER_SCOUT_SCANNER,
        "scan",
        failed_scan,
    )

    scan_info = {}

    parser.scan_directory(
        str(tmp_path),
        scanner_type="containers",
        framework="all",
        scan_info=scan_info,
    )

    assert scan_info["container_images_total"] == 1
    assert scan_info["container_images_scanned"] == 0

    unscanned = scan_info["unscanned_images"]

    assert len(unscanned) == 1
    assert unscanned[0]["image"] == "example/app:latest"
    assert unscanned[0]["file"] == "docker-compose.yml"
    assert unscanned[0]["reason"]