import io
import json
import urllib.error
from types import SimpleNamespace

import pytest

from ci_adapters import bitbucket, github
from reporter.cost_estimator import format_ci_summary_md, format_pr_comment_md
from scanner import epss
from scanner.docker_scout_scanner import create_finding_dict, normalize_docker_scout_finding
from scanner.grype_scanner import parse_grype_output
from scanner.parser import prioritize_container_findings


def grype_match(vuln_id, severity="High", epss_entries=None, related=None, package="openssl"):
    vuln = {"id": vuln_id, "severity": severity, "description": "desc", "fix": {"versions": []}}
    if epss_entries is not None:
        vuln["epss"] = epss_entries
    match = {"vulnerability": vuln, "artifact": {"name": package, "version": "1.0", "type": "deb"}}
    if related is not None:
        match["relatedVulnerabilities"] = related
    return match


def container_finding(rule_id, severity, score=None, image="nginx:1.25", scanner="docker-scout"):
    f = {"rule_id": rule_id, "severity": severity, "file": "compose.yml", "line": 3,
         "description": f"{rule_id} description", "image": image, "package": "openssl",
         "package_version": "1.0", "fix_version": "N/A", "scanner": scanner}
    return epss.set_epss(f, score, 0.9 if score is not None else None, "2026-12-06" if score is not None else None)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def first_api(monkeypatch):
    """Stand-in for api.first.org: answers from `scores`, records requested URLs."""
    calls = []
    scores = {}

    def fake_urlopen(req, timeout=None):
        url = req.full_url
        calls.append(url)
        cves = url.split("cve=", 1)[1].split(",")
        data = [{"cve": c, "epss": str(scores[c]), "percentile": "0.5", "date": "2026-12-07"}
                for c in cves if c in scores]
        return FakeResponse(json.dumps({"status": "OK", "data": data}).encode())

    monkeypatch.setattr(epss.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.delenv("EPSS_LOOKUP", raising=False)
    return calls, scores


# --- Grype -------------------------------------------------------------------

def test_grype_finding_carries_epss():
    data = {"matches": [grype_match("CVE-2025-6965", epss_entries=[
        {"cve": "CVE-2025-6965", "epss": 0.60542, "percentile": 0.99166, "date": "2026-12-06"}])]}

    [finding] = parse_grype_output(data, "python:3.9", "/p/compose.yml", "/p")

    assert finding["epss_score"] == pytest.approx(0.60542)
    assert finding["epss_percentile"] == pytest.approx(0.99166)
    assert finding["epss_date"] == "2026-12-06"


def test_grype_ghsa_uses_related_cve_epss():
    related = [{"id": "CVE-2022-40897", "epss": [
        {"cve": "CVE-2022-40897", "epss": 0.02645, "percentile": 0.86, "date": "2026-12-06"}]}]
    data = {"matches": [grype_match("GHSA-r9hx-vwmv-q579", related=related)]}

    [finding] = parse_grype_output(data, "python:3.9", "/p/compose.yml", "/p")

    assert finding["rule_id"] == "GHSA-r9hx-vwmv-q579"
    assert finding["epss_score"] == pytest.approx(0.02645)


def test_grype_keeps_highest_epss_across_matches_of_one_vulnerability():
    data = {"matches": [
        grype_match("CVE-2024-1", package="libssl", epss_entries=[{"epss": 0.01, "percentile": 0.5, "date": "d"}]),
        grype_match("CVE-2024-1", package="openssl", epss_entries=[{"epss": 0.2, "percentile": 0.9, "date": "d"}]),
    ]}

    [finding] = parse_grype_output(data, "img", "/p/compose.yml", "/p")

    assert finding["epss_score"] == pytest.approx(0.2)
    assert finding["occurrences"] == 2


def test_grype_finding_without_epss_has_null_keys():
    [finding] = parse_grype_output({"matches": [grype_match("CVE-2024-2")]}, "img", "/p/compose.yml", "/p")

    assert finding["epss_score"] is None
    assert finding["epss_percentile"] is None
    assert finding["epss_date"] is None


# --- Docker Scout -------------------------------------------------------------

def test_scout_native_json_epss_is_a_field_not_description_text():
    vuln = {"id": "CVE-2024-3", "severity": "HIGH", "description": "desc",
            "epss": {"score": 0.42, "percentile": 0.97}}

    finding = normalize_docker_scout_finding(vuln, {"name": "zlib", "version": "1.2"}, "img",
                                             "/p/compose.yml", "/p")

    assert finding["epss_score"] == pytest.approx(0.42)
    assert finding["epss_percentile"] == pytest.approx(0.97)
    assert "EPSS" not in finding["description"]


def test_scout_sarif_finding_has_null_epss_keys():
    finding = create_finding_dict("compose.yml", "CVE-2024-4", "zlib", "1.2", "High", "desc", None, "img")

    assert finding["epss_score"] is None and finding["epss_date"] is None


# --- FIRST.org lookup ---------------------------------------------------------

def test_lookup_fills_only_missing_cve_scores(first_api):
    calls, scores = first_api
    scores.update({"CVE-2024-1010": 0.33, "CVE-2024-1011": 0.9})
    findings = [
        container_finding("CVE-2024-1010", "High"),
        container_finding("CVE-2024-1011", "High", score=0.05),  # already scored by the scanner: kept
        container_finding("GHSA-xxxx-yyyy-zzzz", "High"),       # not a CVE id: not sent
        {"rule_id": "CVE-2024-1012", "severity": "Low"},          # no EPSS keys yet, unknown to FIRST
    ]

    filled = epss.enrich_with_epss(findings)

    assert filled == 1
    assert len(calls) == 1
    assert calls[0].endswith("cve=CVE-2024-1010,CVE-2024-1012")
    assert findings[0]["epss_score"] == pytest.approx(0.33)
    assert findings[0]["epss_date"] == "2026-12-07"
    assert findings[1]["epss_score"] == pytest.approx(0.05)
    assert findings[2]["epss_score"] is None
    assert findings[3]["epss_score"] is None and "epss_percentile" in findings[3]


def test_grype_findings_are_not_looked_up(first_api):
    calls, scores = first_api
    scores["CVE-2026-9999"] = 0.5
    findings = [container_finding("CVE-2026-9999", "High", scanner="grype")]

    assert epss.enrich_with_epss(findings) == 0
    assert calls == []
    assert findings[0]["epss_score"] is None


def test_lookup_is_batched(first_api):
    calls, _ = first_api
    findings = [container_finding(f"CVE-2024-{1000 + i}", "Medium") for i in range(250)]

    epss.enrich_with_epss(findings)

    assert len(calls) == 3


@pytest.mark.parametrize("value", ["false", "0", "off", "NO"])
def test_lookup_can_be_switched_off(first_api, monkeypatch, value):
    calls, _ = first_api
    monkeypatch.setenv("EPSS_LOOKUP", value)
    findings = [container_finding("CVE-2024-1010", "High")]

    assert epss.enrich_with_epss(findings) == 0
    assert calls == []
    assert findings[0]["epss_score"] is None


def test_lookup_failure_does_not_fail_the_scan(monkeypatch):
    def offline(req, timeout=None):
        raise urllib.error.URLError("no route to host")

    warnings = []
    monkeypatch.setattr(epss.urllib.request, "urlopen", offline)
    monkeypatch.setattr(epss.logger, "warning", warnings.append)
    monkeypatch.delenv("EPSS_LOOKUP", raising=False)
    findings = [container_finding("CVE-2024-1010", "High")]

    assert epss.enrich_with_epss(findings) == 0
    assert findings[0]["epss_score"] is None
    assert "EPSS lookup failed" in warnings[0]


def test_scores_outside_0_1_are_ignored():
    f = epss.set_epss({}, "1.5", "0.2", "2026-12-06")
    assert f["epss_score"] is None and f["epss_percentile"] is None and f["epss_date"] is None


# --- Ordering and display -----------------------------------------------------

def test_container_findings_ordered_by_severity_then_epss(first_api):
    findings = [
        container_finding("CVE-1", "High", 0.001),
        container_finding("CVE-2", "Critical", 0.0004),
        container_finding("CVE-3", "High"),          # unknown EPSS: last of its severity
        container_finding("CVE-4", "High", 0.6),
        container_finding("CVE-5", "Critical", 0.48),
    ]

    ordered = prioritize_container_findings(findings)

    assert [f["rule_id"] for f in ordered] == ["CVE-5", "CVE-2", "CVE-4", "CVE-1", "CVE-3"]


@pytest.mark.parametrize("score,text", [(0.60542, "EPSS 60.5%"), (0.0004, "EPSS 0.04%"),
                                        (0.012, "EPSS 1.2%"), (0.99998, "EPSS >99.9%"),
                                        (1.0, "EPSS 100.0%"), (None, "")])
def test_format_epss(score, text):
    assert epss.format_epss({"epss_score": score}) == text


def test_github_annotations_show_epss_and_order_by_it(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    report = {"findings": {"security": [], "cost": [], "container": [
        container_finding("CVE-LOW-EPSS", "High", 0.001),
        container_finding("CVE-HIGH-EPSS", "High", 0.6),
    ]}}

    github.emit_annotations(report, None, "high")

    out = capsys.readouterr().out
    assert out.index("CVE-HIGH-EPSS") < out.index("CVE-LOW-EPSS")
    assert "EPSS 60.0% · CVE-HIGH-EPSS description" in out


def test_bitbucket_annotation_summary_shows_epss(monkeypatch):
    monkeypatch.setenv("BITBUCKET_WORKSPACE", "example")
    monkeypatch.setenv("BITBUCKET_REPO_SLUG", "repository")
    monkeypatch.setenv("BITBUCKET_COMMIT", "abc123")
    calls = []

    def fake_api_call(method, path, json_body=None, timeout=15):
        calls.append(json_body)
        return SimpleNamespace(status_code=200, text="")

    monkeypatch.setattr(bitbucket, "_reports_api_call", fake_api_call)
    report = {"findings": {"security": [], "cost": [], "container": [container_finding("CVE-9", "Critical", 0.2)]}}

    bitbucket.emit_bb_annotations(report, baseline=None, alert_on="high")

    assert calls[0][0]["summary"].startswith("CVE-9 (EPSS 20.0%): ")


def test_pr_comment_rows_show_epss_highest_first():
    report = {"findings": {"security": [], "cost": [], "container": [
        container_finding("CVE-A", "Critical", 0.0004),
        container_finding("CVE-B", "Critical", 0.48),
    ]}}

    md = format_pr_comment_md(report, alert_on="critical")

    assert "CVE-B (EPSS 48.0%)" in md
    assert md.index("CVE-B") < md.index("CVE-A")


def test_step_summary_high_cap_keeps_highest_epss():
    container = [container_finding(f"CVE-LOW-{i}", "High", 0.0001) for i in range(12)]
    container.append(container_finding("CVE-TOP", "High", 0.6))
    report = {"findings": {"security": [], "cost": [], "container": container}}

    md = format_ci_summary_md(report, ci_limits={"container": {"high": 10}})

    assert "CVE-TOP (EPSS 60.0%)" in md
