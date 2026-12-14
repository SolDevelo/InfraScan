"""Tests for dependency vulnerability failure thresholds."""

from argparse import Namespace

import pytest

from cli import should_fail


def make_finding(severity="Critical", package="org.example:library"):
    return {
        "rule_id": "CVE-2021-44228",
        "file": "pom.xml",
        "scanner": "osv-scanner",
        "package": package,
        "package_version": "2.14.1",
        "severity": severity,
    }


@pytest.mark.parametrize(
    "threshold",
    [
        "new_any",
        "new_high_critical",
        "new_critical",
    ],
)
def test_new_dependency_finding_fails(threshold):
    finding = make_finding()

    baseline = {
        "findings": {
            "dependencies": [],
        },
    }

    assert should_fail(
        Namespace(fail_on=threshold),
        {},
        [finding],
        baseline=baseline,
    )


@pytest.mark.parametrize(
    "threshold",
    [
        "new_any",
        "new_high_critical",
        "new_critical",
    ],
)
def test_existing_dependency_finding_does_not_fail(threshold):
    finding = make_finding()

    baseline = {
        "findings": {
            "dependencies": [finding],
        },
    }

    assert not should_fail(
        Namespace(fail_on=threshold),
        {},
        [finding],
        baseline=baseline,
    )


def test_dependency_finding_different_package_is_new():
    original = make_finding(
        package="org.example:first",
    )

    current = make_finding(
        package="org.example:second",
    )

    baseline = {
        "findings": {
            "dependencies": [original],
        },
    }

    assert should_fail(
        Namespace(fail_on="new_any"),
        {},
        [current],
        baseline=baseline,
    )


def test_dependency_medium_finding_does_not_fail_high_threshold():
    finding = make_finding(severity="Medium")

    baseline = {
        "findings": {
            "dependencies": [],
        },
    }

    assert not should_fail(
        Namespace(fail_on="new_high_critical"),
        {},
        [finding],
        baseline=baseline,
    )


def test_dependency_new_finding_without_baseline():
    assert not should_fail(
        Namespace(fail_on="new_any"),
        {},
        [make_finding()],
        baseline=None,
    )


def test_dependency_grade_not_applicable_does_not_fail():
    assert not should_fail(
        Namespace(fail_on="grade_b"),
        {"overall": None},
        [],
    )


def test_dependency_critical_finding_fails_high_threshold():
    assert should_fail(
        Namespace(fail_on="high_critical"),
        {},
        [make_finding()],
    )
