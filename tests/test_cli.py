import json
import sys
from types import SimpleNamespace

import pytest

import cli
from cli import should_fail, should_fail_on_unscanned_images


def make_args(fail_on):
    return SimpleNamespace(fail_on=fail_on)


def make_finding(rule_id, severity, file="main.tf", line=1):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "file": file,
        "line": line,
    }

def make_report(letter="A"):
    return {"overall": {"letter": letter}}

def make_baseline(security=(), container=(), cost=()):
    """Create a baseline matching the stored JSON report structure."""
    return {
        "overall": {"letter": "B"},
        "findings": {
            "security": list(security),
            "container": list(container),
            "cost": list(cost),
        },
    }


REPORT = make_report()

BASELINE = make_baseline(
    security=[
        make_finding("CKV_AWS_19", "High", "main.tf", line=10)
    ],
    container=[
        make_finding("CVE-2025-0001", "Critical", "compose.yml", line=3)
    ],
    cost=[
        make_finding("COST-009", "Medium", "storage.tf", line=7)
    ],
)


@pytest.mark.parametrize("findings", [
    [],
    [make_finding("TEST-001", "Critical")],
])
def test_fail_on_never(findings):
    result = should_fail(
        make_args("never"),
        make_report("F"),
        findings,
    )

    assert result is False


@pytest.mark.parametrize("findings, expected", [
    ([], False),
    ([make_finding("TEST-001", "Low")], True),
])
def test_fail_on_any(findings, expected):
    result = should_fail(
        make_args("any"),
        make_report(),
        findings,
    )

    assert result is expected


@pytest.mark.parametrize("severity, expected", [
    ("Critical", True),
    ("High", True),
    ("Medium", False),
    ("Low", False),
    ("Info", False),
])
def test_fail_on_high_critical(severity, expected):
    findings = [make_finding("TEST-001", severity)]

    result = should_fail(
        make_args("high_critical"),
        make_report(),
        findings,
    )

    assert result is expected


@pytest.mark.parametrize("fail_on, letter, expected", [
    ("grade_a", "A", True),
    ("grade_b", "A", False),
    ("grade_b", "B", True),
    ("grade_b", "C", True),
    ("grade_c", "B", False),
    ("grade_c", "C", True),
    ("grade_c", "D", True),
    ("grade_d", "C", False),
    ("grade_d", "D", True),
    ("grade_f", "D", False),
    ("grade_f", "F", True),
])
def test_fail_on_grade(fail_on, letter, expected):
    result = should_fail(
        make_args(fail_on),
        make_report(letter),
        [],
    )

    assert result is expected


@pytest.mark.parametrize("fail_on", [
    "new_any",
    "new_high_critical",
    "new_critical",
])
def test_fail_on_new_without_baseline(fail_on):
    findings = [make_finding("NEW-001", "Critical")]

    result = should_fail(
        make_args(fail_on),
        make_report(),
        findings,
        baseline=None,
    )

    assert result is False


@pytest.mark.parametrize(
    "fail_on, finding, expected",
    [
        # Same rule and file: not new, even if the line changed.
        (
            "new_any",
            make_finding("CKV_AWS_19", "High", "main.tf", line=42),
            False,
        ),

        # Existing findings in other report categories.
        (
            "new_any",
            make_finding("CVE-2025-0001", "Critical", "compose.yml"),
            False,
        ),
        (
            "new_any",
            make_finding("COST-009", "Medium", "storage.tf"),
            False,
        ),

        # Same rule in a different file is a new finding.
        (
            "new_any",
            make_finding("CKV_AWS_19", "High", "other.tf"),
            True,
        ),

        # Unknown rule in an existing file is a new finding.
        (
            "new_any",
            make_finding("CKV_AWS_20", "Low", "main.tf"),
            True,
        ),

        # Severity thresholds apply to new findings.
        (
            "new_high_critical",
            make_finding("CKV_AWS_20", "Medium", "main.tf"),
            False,
        ),
        (
            "new_high_critical",
            make_finding("CKV_AWS_20", "HIGH", "main.tf"),
            True,
        ),
        (
            "new_critical",
            make_finding("CKV_AWS_20", "High", "main.tf"),
            False,
        ),
        (
            "new_critical",
            make_finding("CKV_AWS_20", "critical", "main.tf"),
            True,
        ),

        # An existing critical finding must not fail new_critical.
        (
            "new_critical",
            make_finding("CVE-2025-0001", "Critical", "compose.yml"),
            False,
        ),
    ],
)
def test_fail_on_new_findings(fail_on, finding, expected):
    result = should_fail(
        make_args(fail_on),
        REPORT,
        [finding],
        baseline=BASELINE,
    )

    assert result is expected


def test_fail_on_new_uses_check_id_when_rule_id_missing():
    baseline = make_baseline(
        security=[
            {
                "check_id": "CKV_AWS_19",
                "file": "main.tf",
            }
        ]
    )

    finding = {
        "check_id": "CKV_AWS_19",
        "file": "main.tf",
        "severity": "Critical",
    }

    result = should_fail(
        make_args("new_any"),
        REPORT,
        [finding],
        baseline=baseline,
    )

    assert result is False


def test_fail_on_new_with_clean_baseline_treats_everything_as_new():
    finding = make_finding("CKV_AWS_19", "Low")

    result = should_fail(
        make_args("new_any"),
        REPORT,
        [finding],
        baseline=make_baseline(),
    )

    assert result is True

@pytest.mark.parametrize("severity, expected", [
    ("Critical", True),
    ("High", True),
    ("Medium", False),
    ("Low", False),
    ("Info", False),
])
def test_fail_on_priority_high(severity, expected):
    findings = [make_finding("TEST-001", severity)]

    result = should_fail(
        make_args("priority_high"),
        make_report(),
        findings,
    )

    assert result is expected


def test_fail_on_empty_results():
    result = should_fail(
        make_args("any"),
        make_report("A"),
        [],
    )

    assert result is False

@pytest.mark.parametrize(
    "enabled, unscanned, expected",
    [
        (False, [], False),
        (
            False,
            [
                {
                    "image": "example/missing:latest",
                    "file": "docker-compose.yml",
                    "reason": "Image not found",
                }
            ],
            False,
        ),
        (True, [], False),
        (
            True,
            [
                {
                    "image": "example/missing:latest",
                    "file": "docker-compose.yml",
                    "reason": "Image not found",
                }
            ],
            True,
        ),
    ],
)
def test_fail_on_unscanned_images(enabled, unscanned, expected):
    args = SimpleNamespace(
        fail_on_unscanned_images=enabled
    )

    report = {
        "metadata": {
            "unscanned_images": unscanned
        }
    }

    result = should_fail_on_unscanned_images(args, report)

    assert result is expected


@pytest.mark.parametrize(
    "report",
    [
        {},
        {"metadata": {}},
    ],
)
def test_fail_on_unscanned_images_missing_metadata(report):
    args = SimpleNamespace(
        fail_on_unscanned_images=True
    )

    assert should_fail_on_unscanned_images(args, report) is False


def test_fail_on_unscanned_images_logs_each_image(caplog):
    args = SimpleNamespace(
        fail_on_unscanned_images=True
    )

    unscanned = [
        {
            "image": "example/missing:latest",
            "file": "docker-compose.yml",
            "reason": "Image not found",
        },
        {
            "image": "example/private:latest",
            "file": "deployment.yaml",
            "reason": "Authentication failed",
        },
    ]

    report = {
        "metadata": {
            "unscanned_images": unscanned
        }
    }

    with caplog.at_level("ERROR"):
        result = should_fail_on_unscanned_images(args, report)

    assert result is True

    for image in unscanned:
        assert any(
            record.levelname == "ERROR"
            and image["image"] in record.getMessage()
            and image["file"] in record.getMessage()
            and image["reason"] in record.getMessage()
            for record in caplog.records
        )


def test_fail_on_unscanned_images_disabled_does_not_log_error(caplog):
    args = SimpleNamespace(
        fail_on_unscanned_images=False
    )

    report = {
        "metadata": {
            "unscanned_images": [
                {
                    "image": "example/missing:latest",
                    "file": "docker-compose.yml",
                    "reason": "Image not found",
                }
            ]
        }
    }

    with caplog.at_level("ERROR"):
        result = should_fail_on_unscanned_images(args, report)

    assert result is False
    assert not caplog.records

@pytest.mark.parametrize("enabled", [False, True])
def test_setup_args_fail_on_unscanned_images(
    monkeypatch,
    enabled,
):
    argv = ["infrascan", "--fail-on", "never"]

    if enabled:
        argv.append("--fail-on-unscanned-images")

    monkeypatch.setattr(sys, "argv", argv)

    args = cli.setup_args()

    assert args.fail_on_unscanned_images is enabled
    assert args.fail_on == "never"
@pytest.mark.parametrize(
    "enabled, has_unscanned, expected_exit",
    [
        (False, False, 0),
        (False, True, 0),
        (True, False, 0),
        (True, True, 1),
    ],
)
def test_main_unscanned_images_exit_code_and_report(
    monkeypatch,
    tmp_path,
    enabled,
    has_unscanned,
    expected_exit,
):
    report_path = tmp_path / "report.json"

    unscanned = [
        {
            "image": "example/missing:latest",
            "file": "docker-compose.yml",
            "reason": "Image not found",
        }
    ] if has_unscanned else []

    argv = [
        "infrascan",
        str(tmp_path),
        "--scanner", "containers",
        "--framework", "all",
        "--format", "json",
        "--out", str(report_path),
        "--fail-on", "never",
        "--pr-comment", "false",
        "--step-summary", "false",
        "--no-tips",
    ]

    if enabled:
        argv.append("--fail-on-unscanned-images")

    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(cli, "load_dotenv", lambda: None)
    monkeypatch.setattr(cli, "setup_logging", lambda: None)
    monkeypatch.setattr(cli, "detect_platform", lambda: "none")

    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)

    monkeypatch.setattr(
        cli,
        "emit_annotations",
        lambda *args, **kwargs: None,
    )

    def fake_scan_directory(path, **kwargs):
        kwargs["scan_info"].update({
            "unscanned_images": unscanned,
            "container_images_total": 1,
            "container_images_scanned": 0 if has_unscanned else 1,
        })

        return [], 1, []

    monkeypatch.setattr(
        cli,
        "scan_directory",
        fake_scan_directory,
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == expected_exit
    assert report_path.is_file()

    report = json.loads(
        report_path.read_text(encoding="utf-8")
    )

    assert report["metadata"].get(
        "unscanned_images", []
    ) == unscanned