from html.parser import HTMLParser

import base64
import json
import re

import pytest

from reporter.grading import ReportGenerator
from reporter.html_generator import generate_standalone_html


def create_test_report(with_findings):
    findings = []

    if with_findings:
        findings = [
            {
                "rule_id": "CKV_AWS_19",
                "rule_name": "EBS encryption check",
                "severity": "High",
                "scanner": "checkov",
                "file": "main.tf",
                "line": 5,
                "resource": "aws_ebs_volume.test",
                "description": "EBS volume is not encrypted",
            }
        ]

    generator = ReportGenerator()

    report = generator.generate_report(
        findings=findings,
        resource_count=1 if with_findings else 0,
        scanner_type="checkov",
    )

    return report, report.to_dict()

@pytest.mark.parametrize("with_findings", [False, True])
def test_html_report(tmp_path, with_findings):
    report, report_dict = create_test_report(with_findings)

    html = generate_standalone_html(report_dict)

    output_file = tmp_path / "report.html"
    output_file.write_text(html, encoding="utf-8")

    saved_html = output_file.read_text(encoding="utf-8")

    assert "<html" in saved_html.lower()
    assert "Error generating HTML report" not in saved_html

    match = re.search(
        r'window\.CLI_INJECTED_DATA_B64\s*=\s*"([^"]+)"',
        saved_html,
    )

    assert match is not None

    encoded_data = match.group(1)
    decoded_data = base64.b64decode(encoded_data).decode("utf-8")
    embedded_report = json.loads(decoded_data)

    assert embedded_report == report_dict
    assert len(report.security_findings) == int(with_findings)

    if with_findings:
        assert "CKV_AWS_19" in decoded_data
        assert "main.tf" in decoded_data
    else:
        assert "CKV_AWS_19" not in decoded_data


class ReportHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


@pytest.mark.parametrize("with_findings", [False, True])
def test_html_report_has_no_external_resources(with_findings):
    _, report_dict = create_test_report(with_findings)
    html = generate_standalone_html(report_dict)

    parser = ReportHTMLParser()
    parser.feed(html)

    assert any(tag == "style" for tag, _ in parser.tags)
    assert any(tag == "script" for tag, _ in parser.tags)

    images = [
        attrs.get("src", "")
        for tag, attrs in parser.tags
        if tag == "img"
    ]

    # The report has no images today; any added later must be embedded.
    assert all(
        src.startswith("data:image/png;base64,")
        for src in images
    )

    for tag, attrs in parser.tags:
        if tag == "script":
            assert "src" not in attrs

        if tag == "link":
            assert "href" not in attrs

        if tag in {"iframe", "embed", "object"}:
            pytest.fail(f"Unexpected external resource: {tag}")

    # No web fonts or other files pulled in from the stylesheet either.
    assert "@import" not in html
    assert "url(http" not in html


def test_html_report_contains_no_application_controls():
    _, report_dict = create_test_report(True)
    html = generate_standalone_html(report_dict)

    parser = ReportHTMLParser()
    parser.feed(html)

    element_ids = {
        attrs.get("id")
        for _, attrs in parser.tags
    }

    removed_controls = {
        "scan-repo-btn",
        "scan-input-container",
        "new-scan-btn",
        "share-btn",
        "recent-scans-tab",
        "newsletter-modal",
        "feedback-modal",
        "repo-url",
        "branch-select",
    }

    assert element_ids.isdisjoint(removed_controls)
    assert "results-area" in element_ids
    assert "results-content" in element_ids
    assert "export-pdf-btn" in element_ids

    assert "/api/" not in html
    assert "fetch(" not in html
    assert "buildPdfDocument" in html


@pytest.mark.parametrize("tips", [False, True])
def test_html_report_cloud_tip(tips):
    from reporter.cloud_tip import cloud_url

    _, report_dict = create_test_report(True)
    html = generate_standalone_html(report_dict, tips=tips)

    assert (cloud_url("html-report") in html) == tips


def test_html_report_preserves_special_characters():
    _, report_dict = create_test_report(True)

    special_text = (
        "Zażółć gęślą jaźń "
        "日本語 </script> {{ example }} {% example %}"
    )

    report_dict["metadata"] = {
        **(report_dict.get("metadata") or {}),
        "repository_name": special_text,
    }

    html = generate_standalone_html(report_dict)

    match = re.search(
        r'window\.CLI_INJECTED_DATA_B64\s*=\s*"([^"]+)"',
        html,
    )

    assert match is not None

    decoded = base64.b64decode(match.group(1)).decode("utf-8")
    embedded_report = json.loads(decoded)

    assert embedded_report == report_dict
    assert embedded_report["metadata"]["repository_name"] == special_text
    assert special_text not in html
