"""Tests for conservative OSV fixed version extraction."""

import pytest

from scanner.dependency_scanner import get_osv_fixed_version


PACKAGE = "org.example:library"


def make_affected(events, name=PACKAGE, versions=None):
    return {
        "package": {
            "name": name,
            "ecosystem": "Maven",
        },
        "versions": versions or [],
        "ranges": [{
            "type": "ECOSYSTEM",
            "events": events,
        }],
    }


@pytest.mark.parametrize(
    "events,expected",
    [
        (
            [{"introduced": "0"}, {"fixed": "2.0"}],
            "2.0",
        ),
        (
            [{"introduced": "0"}],
            "N/A",
        ),
        (
            [{"introduced": "0"}, {"last_affected": "1.5"}],
            "N/A",
        ),
        (
            [
                {"introduced": "0"},
                {"fixed": "2.0"},
                {"introduced": "3.0"},
                {"fixed": "4.0"},
            ],
            "N/A",
        ),
    ],
)
def test_fixed_version_ranges(events, expected):
    vulnerability = {
        "affected": [make_affected(events)]
    }

    assert get_osv_fixed_version(
        vulnerability, PACKAGE, "1.0"
    ) == expected


def test_fixed_version_ignores_other_packages():
    vulnerability = {
        "affected": [
            make_affected([
                {"introduced": "0"},
                {"fixed": "2.0"},
            ]),
            make_affected(
                [
                    {"introduced": "0"},
                    {"fixed": "3.0"},
                ],
                name="org.example:another",
            ),
        ]
    }

    assert get_osv_fixed_version(
        vulnerability, PACKAGE, "1.0"
    ) == "2.0"


def test_fixed_version_prefers_matching_affected_entry():
    vulnerability = {
        "affected": [
            make_affected(
                [
                    {"introduced": "0"},
                    {"fixed": "2.0"},
                ],
                versions=["1.0"],
            ),
            make_affected(
                [
                    {"introduced": "3.0"},
                    {"fixed": "4.0"},
                ],
                versions=["3.0"],
            ),
        ]
    }

    assert get_osv_fixed_version(
        vulnerability, PACKAGE, "1.0"
    ) == "2.0"
