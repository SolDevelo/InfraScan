"""Tests for concise OSV-Scanner error reporting."""

import subprocess
from unittest.mock import patch

import pytest

from scanner.dependency_scanner import (
    DependencyScanError,
    run_osv_scan,
    summarize_osv_error,
)


@pytest.mark.parametrize(
    "diagnostics, expected",
    [
        (
            "Network request failed",
            "Network request failed",
        ),
        (
            "dial tcp: network is unreachable",
            "Network request failed",
        ),
        (
            "HTTP 429 Too Many Requests",
            "Remote service rate limit exceeded",
        ),
        (
            "HTTP 401 Unauthorized",
            "Remote repository access denied",
        ),
        (
            "HTTP 403 Forbidden",
            "Remote repository access denied",
        ),
        (
            "Local database missing",
            "Local vulnerability database unavailable",
        ),
        (
            "Failed to parse XML",
            "Manifest parsing failed",
        ),
        (
            "failed to merge parents",
            "Dependency resolution failed",
        ),
        (
            "",
            "OSV-Scanner could not complete the scan",
        ),
        (
            "Unexpected internal error",
            "OSV-Scanner could not complete the scan",
        ),
    ],
)
def test_summarize_osv_error(diagnostics, expected):
    assert summarize_osv_error(diagnostics) == expected


def test_osv_error_does_not_expose_raw_diagnostics(tmp_path):
    diagnostics = (
        "Starting filesystem walk" + chr(10)
        + "Network request failed" + chr(10)
        + "Private repository diagnostic details"
    )

    completed = subprocess.CompletedProcess(
        args=[],
        returncode=127,
        stdout="",
        stderr=diagnostics,
    )

    with patch(
        "scanner.dependency_scanner.subprocess.run",
        return_value=completed,
    ):
        with pytest.raises(DependencyScanError) as error:
            run_osv_scan(str(tmp_path / "pom.xml"))

    message = str(error.value)

    assert "Network request failed" in message
    assert "127" in message
    assert "Starting filesystem walk" not in message
    assert "Private repository diagnostic details" not in message
    assert chr(10) not in message
