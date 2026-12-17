import sys
from unittest.mock import Mock

import pytest

import cli
from scanner import parser
from scanner.base import ScanResult
from scanner.paths import excluding


@pytest.fixture
def container_scan(monkeypatch):
    monkeypatch.setattr(
        parser, "get_container_scanner", lambda: "grype"
    )

    scanner = Mock()
    scanner.is_available.return_value = True
    scanner.scan.return_value = ScanResult(
        images_total=1,
        images_scanned=1,
    )

    monkeypatch.setattr(parser, "GRYPE_SCANNER", scanner)
    monkeypatch.setattr(parser, "count_resources", lambda *a, **k: 0)

    return scanner


def test_sbom_is_disabled_by_default(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["cli.py", "."])

    assert cli.setup_args().sbom is None


@pytest.mark.parametrize("scanner", [
    "containers",
    "comprehensive",
    "both",
    "regex,containers",
])
def test_sbom_argument(monkeypatch, scanner):
    monkeypatch.setattr(sys, "argv", [
        "cli.py", ".",
        "--scanner", scanner,
        "--sbom", "output/sbom",
    ])

    assert cli.setup_args().sbom == "output/sbom"


@pytest.mark.parametrize("scanner", [
    "regex",
    "checkov",
    "dependencies",
])
def test_sbom_requires_container_scanning(monkeypatch, scanner):
    monkeypatch.setattr(sys, "argv", [
        "cli.py", ".",
        "--scanner", scanner,
        "--sbom", "sbom",
    ])

    with pytest.raises(SystemExit) as error:
        cli.setup_args()

    assert error.value.code == 2


def test_sbom_requires_directory_argument(monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "cli.py", ".",
        "--scanner", "containers",
        "--sbom",
    ])

    with pytest.raises(SystemExit) as error:
        cli.setup_args()

    assert error.value.code == 2


def test_sbom_rejects_empty_directory(monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "cli.py", ".",
        "--scanner", "containers",
        "--sbom", "",
    ])

    with pytest.raises(SystemExit) as error:
        cli.setup_args()

    assert error.value.code == 2


def test_normal_scan_does_not_generate_sbom(
    tmp_path, monkeypatch, container_scan
):
    generate = Mock()
    monkeypatch.setattr(parser, "generate_sboms", generate)

    scan_info = {}

    parser.scan_directory(
        str(tmp_path),
        scanner_type="containers",
        scan_info=scan_info,
    )

    generate.assert_not_called()
    container_scan.scan.assert_called_once()

    assert "sbom_failures" not in scan_info


def test_container_scan_generates_sbom(
    tmp_path, monkeypatch, container_scan
):
    generate = Mock(return_value=[])
    monkeypatch.setattr(parser, "generate_sboms", generate)

    scan_info = {}
    output = str(tmp_path / "sbom")

    parser.scan_directory(
        str(tmp_path),
        scanner_type="containers",
        scan_info=scan_info,
        sbom_output_dir=output,
    )

    generate.assert_called_once_with(
        str(tmp_path), output, files=None
    )

    container_scan.scan.assert_called_once()

    assert scan_info["sbom_failures"] == []
    assert scan_info["container_images_scanned"] == 1


def test_sbom_failures_do_not_change_scan_coverage(
    tmp_path, monkeypatch, container_scan
):
    failures = [{
        "image": "alpine:3.22",
        "file": "compose.yml",
        "reason": "SBOM generation failed",
    }]

    monkeypatch.setattr(
        parser, "generate_sboms", Mock(return_value=failures)
    )

    scan_info = {}

    parser.scan_directory(
        str(tmp_path),
        scanner_type="containers",
        scan_info=scan_info,
        sbom_output_dir=str(tmp_path / "sbom"),
    )

    assert scan_info["sbom_failures"] == failures
    assert scan_info["unscanned_images"] == []
    assert scan_info["container_images_scanned"] == 1

    container_scan.scan.assert_called_once()


def test_sbom_respects_included_files(
    tmp_path, monkeypatch, container_scan
):
    included = tmp_path / "compose.yml"
    included.write_text(
        "services:\n  app:\n    image: alpine:3.22\n",
        encoding="utf-8",
    )

    other = tmp_path / "compose.other.yml"
    other.write_text(
        "services:\n  app:\n    image: redis:7\n",
        encoding="utf-8",
    )

    generate = Mock(return_value=[])
    monkeypatch.setattr(parser, "generate_sboms", generate)

    parser.scan_directory(
        str(tmp_path),
        scanner_type="containers",
        included_paths=["compose.yml"],
        sbom_output_dir=str(tmp_path / "sbom"),
    )

    assert generate.call_args.kwargs["files"] == [str(included)]


def test_sbom_respects_excluded_files(
    tmp_path, monkeypatch, container_scan
):
    included = tmp_path / "compose.yml"
    included.write_text(
        "services:\n  app:\n    image: alpine:3.22\n",
        encoding="utf-8",
    )

    ignored = tmp_path / "compose.ignored.yml"
    ignored.write_text(
        "services:\n  app:\n    image: redis:7\n",
        encoding="utf-8",
    )

    generate = Mock(return_value=[])
    monkeypatch.setattr(parser, "generate_sboms", generate)

    with excluding(["compose.ignored.yml"]):
        parser.scan_directory(
            str(tmp_path),
            scanner_type="containers",
            included_paths=[
                "compose.yml",
                "compose.ignored.yml",
            ],
            sbom_output_dir=str(tmp_path / "sbom"),
        )

    assert generate.call_args.kwargs["files"] == [str(included)]


def test_sbom_is_not_generated_for_empty_selection(
    tmp_path, monkeypatch, container_scan
):
    compose_file = tmp_path / "compose.yml"
    compose_file.write_text(
        "services:\n  app:\n    image: alpine:3.22\n",
        encoding="utf-8",
    )

    generate = Mock()
    monkeypatch.setattr(parser, "generate_sboms", generate)

    with excluding(["compose.yml"]):
        parser.scan_directory(
            str(tmp_path),
            scanner_type="containers",
            included_paths=["compose.yml"],
            sbom_output_dir=str(tmp_path / "sbom"),
        )

    generate.assert_not_called()
    container_scan.scan.assert_not_called()


def test_sbom_preserves_missing_include_error(
    tmp_path, monkeypatch, container_scan
):
    generate = Mock()
    monkeypatch.setattr(parser, "generate_sboms", generate)

    with pytest.raises(FileNotFoundError, match="missing.yml"):
        parser.scan_directory(
            str(tmp_path),
            scanner_type="containers",
            included_paths=["missing.yml"],
            sbom_output_dir=str(tmp_path / "sbom"),
        )

    generate.assert_not_called()
    container_scan.scan.assert_not_called()


def test_parser_rejects_sbom_without_container_scanning(tmp_path):
    with pytest.raises(ValueError, match="requires container"):
        parser.scan_directory(
            str(tmp_path),
            scanner_type="regex",
            sbom_output_dir=str(tmp_path / "sbom"),
        )


@pytest.mark.parametrize(
    "enabled, failures, expected_exit_code",
    [
        (False, [], 0),
        (True, [], 0),
        (
            True,
            [{
                "image": "alpine:3.22",
                "file": "compose.yml",
                "reason": "SBOM generation failed",
            }],
            0,
        ),
        (
            True,
            [
                {"image": "missing:first", "file": "compose.yml",
                 "reason": "image not found"},
                {"image": "missing:second", "file": "compose.yml",
                 "reason": "authentication failed"},
            ],
            0,
        ),
    ],
)
@pytest.mark.parametrize("extra_args", [
    [], ["--fail-on-unscanned-images"], ["--fail-on", "any"],
])
def test_cli_sbom_exit_code(
    tmp_path,
    monkeypatch,
    container_scan,
    enabled,
    failures,
    expected_exit_code,
    extra_args,
):
    import json

    generate = Mock(return_value=failures)
    monkeypatch.setattr(parser, "generate_sboms", generate)

    monkeypatch.setattr(cli, "load_dotenv", Mock())
    monkeypatch.setattr(cli, "setup_logging", Mock())
    monkeypatch.setattr(cli, "detect_platform", lambda: "none")
    monkeypatch.setattr(cli, "emit_annotations", Mock())
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

    report_path = tmp_path / "report.json"
    output_dir = tmp_path / "sbom"

    arguments = [
        "cli.py",
        str(tmp_path),
        "--scanner", "containers",
        "--format", "json",
        "--out", str(report_path),
        "--fail-on", "never",
        "--pr-comment", "false",
        "--step-summary", "false",
        "--no-tips",
    ]

    arguments.extend(extra_args)
    if enabled:
        arguments.extend(["--sbom", str(output_dir)])

    monkeypatch.setattr(sys, "argv", arguments)

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == expected_exit_code
    assert report_path.is_file()

    report = json.loads(
        report_path.read_text(encoding="utf-8")
    )

    assert report["summary"]["total"] == 0
    assert not report["metadata"].get("unscanned_images")

    if enabled:
        generate.assert_called_once_with(
            str(tmp_path),
            str(output_dir),
            files=None,
        )
    else:
        generate.assert_not_called()

    container_scan.scan.assert_called_once()


def test_invalid_sbom_output_directory(
    tmp_path, monkeypatch, container_scan
):
    monkeypatch.setattr(cli, "load_dotenv", Mock())
    monkeypatch.setattr(cli, "setup_logging", Mock())
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

    output = tmp_path / "existing-file"
    output.write_text("Existing content", encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "cli.py",
        str(tmp_path),
        "--scanner", "containers",
        "--sbom", str(output),
        "--no-tips",
    ])

    with pytest.raises(SystemExit) as error:
        cli.main()

    assert error.value.code == 1
    assert output.read_text(encoding="utf-8") == "Existing content"
