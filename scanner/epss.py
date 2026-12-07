"""
EPSS (Exploit Prediction Scoring System, https://www.first.org/epss/) for
container vulnerabilities.

Severity says how bad a CVE would be if exploited; EPSS says how likely it is
to be exploited in the next 30 days (a probability, 0-1, updated daily by
FIRST.org from observed exploitation activity). Most Critical/High CVEs in a
typical base image have an EPSS well under 1%, so within a severity the
findings are ordered by EPSS and the reports show it next to each CVE.

Where the score comes from:
- Grype ships EPSS in its vulnerability DB and reports it per match (also for
  GHSA ids, via the related CVE), so a Grype scan needs no extra network call.
- Docker Scout's SARIF output carries none, so its CVEs are looked up in
  FIRST.org's public API (only the CVE ids are sent). Grype findings are not
  looked up: a CVE missing from Grype's daily DB is too new for FIRST to
  score either. Set EPSS_LOOKUP=false to skip the lookup (offline runners);
  those findings then just have no EPSS.

Every container finding gets three keys: epss_score and epss_percentile
(floats 0-1) and epss_date (YYYY-MM-DD of the EPSS model run), all None when
unknown.
"""

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

EPSS_API_URL = "https://api.first.org/data/v1/epss"
# FIRST.org returns at most 100 rows per request; CVE ids are short enough that
# 100 of them stay well under URL length limits.
EPSS_BATCH_SIZE = 100
EPSS_TIMEOUT_SECONDS = 15

# What the reports call "likely to be exploited" (EPSS >= 10%). Only used for
# highlighting and summary counts, never for grading or --fail-on.
EPSS_NOTABLE = 0.1

EPSS_KEYS = ('epss_score', 'epss_percentile', 'epss_date')

_CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$', re.IGNORECASE)

# Scanners whose output already carries EPSS: their unscored CVEs aren't looked up.
SCANNERS_WITH_EPSS = frozenset({'grype'})


def _to_float(value: Any) -> Optional[float]:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if 0.0 <= f <= 1.0 else None


def set_epss(finding: Dict[str, Any], score: Any = None, percentile: Any = None,
             date: Any = None) -> Dict[str, Any]:
    """Set the three EPSS keys on a finding (None when unknown)."""
    s = _to_float(score)
    finding['epss_score'] = s
    finding['epss_percentile'] = _to_float(percentile) if s is not None else None
    finding['epss_date'] = str(date) if (s is not None and date) else None
    return finding


def best_epss(entries: Iterable[Any]) -> Optional[Dict[str, Any]]:
    """The highest-scoring entry of a list like Grype's
    [{"cve": ..., "epss": 0.6, "percentile": 0.99, "date": "..."}]."""
    best = None
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        s = _to_float(e.get('epss'))
        if s is None:
            continue
        if best is None or s > best['score']:
            best = {'score': s, 'percentile': _to_float(e.get('percentile')), 'date': e.get('date')}
    return best


def from_grype_match(match: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """EPSS of a Grype match: the vulnerability's own entry, else (GHSA and
    other non-CVE ids on older DBs) the related CVEs' highest."""
    vuln = match.get('vulnerability') or {}
    own = best_epss(vuln.get('epss') or [])
    if own:
        return own
    related = []
    for r in match.get('relatedVulnerabilities') or []:
        if isinstance(r, dict):
            related.extend(r.get('epss') or [])
    return best_epss(related)


def lookup_enabled() -> bool:
    return os.environ.get('EPSS_LOOKUP', 'true').strip().lower() not in ('0', 'false', 'no', 'off')


def fetch_epss(cve_ids: List[str], timeout: int = EPSS_TIMEOUT_SECONDS) -> Dict[str, Dict[str, Any]]:
    """EPSS for these CVE ids from FIRST.org: {CVE-ID (upper): {score, percentile, date}}.

    Best effort: a failed batch is logged and skipped, never raised -- EPSS
    adds context to a scan, it must not fail one.
    """
    ids = sorted({c.upper() for c in cve_ids if c and _CVE_RE.match(c)})
    out: Dict[str, Dict[str, Any]] = {}
    for i in range(0, len(ids), EPSS_BATCH_SIZE):
        batch = ids[i:i + EPSS_BATCH_SIZE]
        url = f"{EPSS_API_URL}?{urllib.parse.urlencode({'cve': ','.join(batch)}, safe=',')}"
        try:
            req = urllib.request.Request(url, headers={'Accept': 'application/json',
                                                       'User-Agent': 'InfraScan (https://github.com/SolDevelo/InfraScan)'})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode('utf-8'))
        except (urllib.error.URLError, OSError, ValueError) as e:
            logger.warning(f"EPSS lookup failed ({e}); {len(ids) - i} CVE(s) left without an EPSS score. "
                           f"Set EPSS_LOOKUP=false to skip the lookup on offline runners.")
            break
        for row in payload.get('data') or []:
            cve = str(row.get('cve', '')).upper()
            s = _to_float(row.get('epss'))
            if cve and s is not None:
                out[cve] = {'score': s, 'percentile': _to_float(row.get('percentile')), 'date': row.get('date')}
    return out


def enrich_with_epss(findings: List[Dict[str, Any]]) -> int:
    """Make sure every finding has the EPSS keys; look up the CVEs still
    missing a score in FIRST.org's API (unless EPSS_LOOKUP=false or the
    scanner already provides EPSS).

    Returns how many findings got a score from the lookup.
    """
    missing = []
    for f in findings:
        if not all(k in f for k in EPSS_KEYS):
            set_epss(f, f.get('epss_score'), f.get('epss_percentile'), f.get('epss_date'))
        if (f['epss_score'] is None and f.get('scanner') not in SCANNERS_WITH_EPSS
                and _CVE_RE.match(str(f.get('rule_id', '')))):
            missing.append(f)
    if not missing or not lookup_enabled():
        return 0
    scores = fetch_epss([f['rule_id'] for f in missing])
    filled = 0
    for f in missing:
        hit = scores.get(str(f['rule_id']).upper())
        if hit:
            set_epss(f, hit['score'], hit['percentile'], hit['date'])
            filled += 1
    logger.info(f"EPSS: looked up {len({f['rule_id'] for f in missing})} CVE(s) at FIRST.org, "
                f"scored {filled} of {len(missing)} finding(s)")
    return filled


def epss_sort_value(finding: Dict[str, Any]) -> float:
    """Ascending sort key part: higher EPSS first, unknown last, e.g.
    key=lambda f: (severity_index, epss_sort_value(f))."""
    s = finding.get('epss_score')
    return -s if isinstance(s, (int, float)) else 1.0


def format_epss(finding: Dict[str, Any]) -> str:
    """'EPSS 60.5%' / 'EPSS 0.04%' or '' when unknown."""
    s = finding.get('epss_score')
    if not isinstance(s, (int, float)):
        return ''
    pct = s * 100
    if pct >= 99.95 and s < 1:
        return "EPSS >99.9%"
    return f"EPSS {pct:.1f}%" if pct >= 1 else f"EPSS {pct:.2f}%"
