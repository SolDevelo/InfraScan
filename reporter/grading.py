"""
Grading and Reporting System for InfraScan.

Provides extensible scoring for Cost Optimization, IaC Security, and Container Security,
with easy configuration for adding new metrics and scores.

GRADING FORMULAS:

Cost Grade:
  - Weighted Score = Σ(severity_weight × count) for all cost findings
  - Max Score = (resource_count + unique_rules) × max_severity_weight
  - Percentage = 100 - (Weighted Score / Max Score × 100)
  - Letter Grade = Based on percentage thresholds (A: 95+, B: 85+, C: 70+, D: 55+, F: <55)

IaC Security Grade:
  - Only most severe finding per resource is scored (avoids overweighting multiple checks per resource)
  - Max Score = resource_count × max_severity_weight
  - Percentage calculation same as cost
  - Letter Grade = Based on percentage thresholds

Container Security Grade:
  - Aggregated by container image - only worst severity per image is scored
  - Groups by 'image' field rather than 'file' for accurate per-container assessment
  - Uses CONTAINER_SEVERITY_WEIGHTS: Medium/Low weigh far less than for IaC, since
    nearly every real image carries some Medium/Low CVEs (often with no fix available)
  - CVEs with no fix available are graded one severity level lower (Critical as High,
    High as Medium, ...) -- the report and --fail-on keep their real severity
  - Severity breakdown shows total vulnerability counts (matches the findings table)
  - Max Score = scanned_image_count × max_severity_weight (clean images included)
  - Example: 3 images with 2 Critical and 1 Medium = 2×4 + 1×0.5 = 8.5 score, max = 3×4 = 12
  - Percentage calculation same as IaC security
  - Letter Grade = Based on percentage thresholds

Severity Weights:
  - Critical: 4, High: 3, Medium: 2, Low: 1, Info: 0.5
  - Containers: Critical: 4, High: 3, Medium: 0.5, Low: 0.1, Info: 0

Severity Caps:
  - Critical findings cap grade at C
  - High findings cap grade at B
  - Applied per category and to the overall grade; GradeInfo.cap_reason says when one kicked in
  - Ensures realistic grades even with high violation counts

Overall Grade:
  - Weighted average: ~33% Cost + ~33% IaC Security + ~33% Container Security (when all scanners used)
  - Categories with nothing to check (no Terraform for cost, no IaC resources, no images)
    are not applicable: graded None and left out of the overall grade
"""

from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict, field

SEVERITY_WEIGHTS = {
    'critical': 4,
    'high': 3,
    'medium': 2,
    'low': 1,
    'info': 0.5,
}

# Container images almost always carry some Medium/Low CVEs (base-distro and
# language-runtime packages, often without an upstream fix), so weighing them
# like IaC misconfigurations made a B unreachable for any real stack. Critical
# and High keep full weight; with these, an image whose worst finding is Medium
# still lands around B, and Low-only images around A.
CONTAINER_SEVERITY_WEIGHTS = {
    'critical': 4,
    'high': 3,
    'medium': 0.5,
    'low': 0.1,
    'info': 0,
}

def normalize_severity(severity: str) -> str:
    """Normalize severity to lowercase."""
    return str(severity).lower() if severity else 'medium'

SEVERITY_ONE_LEVEL_DOWN = {
    'critical': 'high',
    'high': 'medium',
    'medium': 'low',
    'low': 'info',
    'info': 'info',
}

def container_grading_view(finding: Dict[str, Any]) -> Dict[str, Any]:
    """The finding as the container grade sees it: one severity level lower
    when no fix is available.

    Nothing the user can upgrade to shouldn't weigh like something they can,
    but it still counts -- an image full of unfixable Criticals is often an
    abandoned or EOL base image worth replacing. Findings without a
    'fix_version' key (fix status unknown) are left alone.
    """
    if 'fix_version' not in finding:
        return finding
    fix = str(finding.get('fix_version') or '').strip()
    if fix and fix not in ('N/A', 'None', 'null'):
        return finding
    sev = normalize_severity(finding.get('severity'))
    return {**finding, 'severity': SEVERITY_ONE_LEVEL_DOWN.get(sev, sev)}

GRADE_THRESHOLDS = {
    'A': 95,
    'B': 85,
    'C': 70,
    'D': 55,
    'F': 0
}

RISK_LEVELS = {
    'A': 'Low',
    'B': 'Medium',
    'C': 'Medium-High',
    'D': 'High',
    'F': 'Critical'
}

# Weights for overall score calculation
SCORE_WEIGHTS = {
    'cost': 0.34,
    'security': 0.33,
    'container': 0.33,
    'dependencies': 0.33,
}


@dataclass
class GradeInfo:
    """Grade information for a specific category."""
    letter: str
    percentage: float
    score: int
    max_score: int
    risk_level: str
    violations: int
    severity_breakdown: Dict[str, int]
    # Set when a severity cap lowered the letter, e.g. "High-severity findings cap the grade at B"
    cap_reason: Optional[str] = None
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        return asdict(self)
    
    @staticmethod
    def empty() -> 'GradeInfo':
        """Create empty perfect grade."""
        return GradeInfo(
            letter='A', percentage=100.0, score=0, max_score=0,
            risk_level='Low', violations=0,
            severity_breakdown={'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        )


@dataclass
class ScanReport:
    """Complete scan report with grades and findings."""

    # Overall metrics
    overall_grade: GradeInfo
    cost_grade: GradeInfo
    security_grade: GradeInfo
    container_grade: GradeInfo

    # Findings
    cost_findings: List[Dict[str, Any]]
    security_findings: List[Dict[str, Any]]
    container_findings: List[Dict[str, Any]]
    all_findings: List[Dict[str, Any]]

    # Metadata
    resource_count: int
    scanner_type: str
    total_violations: int

    # Analysis
    recommendations: List[str]
    top_issues: List[Dict[str, Any]]

    # Extensible fields
    metrics: Optional[Dict[str, Any]] = None

    dependency_grade: Optional[GradeInfo] = None
    dependency_findings: List[Dict[str, Any]] = field(
        default_factory=list
    )

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        report = {
            'overall': (
                self.overall_grade.to_dict()
                if self.overall_grade else None
            ),
            'cost': (
                self.cost_grade.to_dict()
                if self.cost_grade else None
            ),
            'security': (
                self.security_grade.to_dict()
                if self.security_grade else None
            ),
            'container': (
                self.container_grade.to_dict()
                if self.container_grade else None
            ),
            'findings': {
                'cost': self.cost_findings,
                'security': self.security_findings,
                'container': self.container_findings,
                'all': self.all_findings,
            },
            'metadata': {
                'resource_count': self.resource_count,
                'scanner_type': self.scanner_type,
                'total_violations': self.total_violations,
            },
            'analysis': {
                'recommendations': self.recommendations,
                'top_issues': self.top_issues,
            },
            'metrics': self.metrics or {},
        }

        selected_scanners = {
            scanner.strip()
            for scanner in self.scanner_type.split(",")
        }

        if (
            self.dependency_grade is not None
            or self.dependency_findings
            or "dependencies" in selected_scanners
        ):
            report["dependencies"] = (
                self.dependency_grade.to_dict()
                if self.dependency_grade else None
            )
            report["findings"]["dependencies"] = (
                self.dependency_findings
            )

        return report


class GradeCalculator:
    """Calculates grades with configurable weights and thresholds."""
    
    def __init__(self, severity_weights: Dict[str, float] = None,
                 grade_thresholds: Dict[str, int] = None):
        """
        Initialize calculator with custom weights/thresholds.
        
        Args:
            severity_weights: Custom severity weights (optional)
            grade_thresholds: Custom grade thresholds (optional)
        """
        self.severity_weights = severity_weights or SEVERITY_WEIGHTS
        self.grade_thresholds = grade_thresholds or GRADE_THRESHOLDS
    
    def calculate_weighted_score(self, findings: List[Dict[str, Any]],
                                 severity_weights: Dict[str, float] = None) -> tuple:
        """
        Calculate weighted score based on severity.

        Args:
            severity_weights: Overrides the calculator's weights (e.g. for containers)
        
        Returns:
            Tuple of (total_score, severity_breakdown_dict)
        """
        weights = severity_weights or self.severity_weights
        total_score = 0
        severity_breakdown = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        for finding in findings:
            sev = normalize_severity(finding.get('severity', 'medium'))
            total_score += weights.get(sev, 2)
            if sev in severity_breakdown:
                severity_breakdown[sev] += 1
        
        return total_score, severity_breakdown
    
    def calculate_severity_breakdown(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        Calculate severity breakdown from findings.
        
        Returns:
            Dict with counts per severity level
        """
        severity_breakdown = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        for finding in findings:
            sev = normalize_severity(finding.get('severity', 'medium'))
            if sev in severity_breakdown:
                severity_breakdown[sev] += 1
        
        return severity_breakdown
    
    def get_letter_grade(self, percentage: float) -> str:
        """Convert percentage to letter grade."""
        for letter in ['A', 'B', 'C', 'D', 'F']:
            if percentage >= self.grade_thresholds[letter]:
                return letter
        return 'F'

    def apply_severity_caps(self, findings: List[Dict[str, Any]],
                            percentage: float, letter_grade: str) -> tuple:
        """Cap grades based on critical/high severity findings.

        Returns:
            Tuple of (percentage, letter_grade, cap_reason) -- cap_reason is None
            unless the cap actually lowered the grade.
        """
        if not findings:
            return percentage, letter_grade, None

        severities = {normalize_severity(f.get('severity', '')) for f in findings}
        cap_letter = 'C' if 'critical' in severities else 'B' if 'high' in severities else None
        
        if not cap_letter:
            return percentage, letter_grade, None

        order = ['A', 'B', 'C', 'D', 'F']
        if order.index(letter_grade) >= order.index(cap_letter):
            return percentage, letter_grade, None

        # Clamp percentage to cap grade's upper bound
        cap_idx = order.index(cap_letter)
        max_pct = 100.0 if cap_idx == 0 else self.grade_thresholds[order[cap_idx - 1]] - 0.1
        level = 'Critical' if cap_letter == 'C' else 'High'
        return min(percentage, max_pct), cap_letter, f"{level}-severity findings cap the grade at {cap_letter}"
    
    def _build_grade_info(self, findings: List[Dict[str, Any]], 
                         weighted_score: int, max_score: int,
                         severity_breakdown: Dict,
                         violations: int = None,
                         all_findings: List[Dict[str, Any]] = None) -> GradeInfo:
        """Build GradeInfo from calculated scores."""
        percentage = max(0, 100 - ((weighted_score / max_score) * 100))
        letter_grade = self.get_letter_grade(percentage)
        percentage, letter_grade, cap_reason = self.apply_severity_caps(findings, percentage, letter_grade)
        
        # If all_findings provided, use it for severity breakdown (for security/container grades)
        if all_findings is not None:
            severity_breakdown = self.calculate_severity_breakdown(all_findings)
        
        return GradeInfo(
            letter=letter_grade,
            percentage=round(percentage, 1),
            score=round(weighted_score, 2),
            max_score=int(max_score),
            risk_level=RISK_LEVELS.get(letter_grade, 'Unknown'),
            violations=violations if violations is not None else len(findings),
            severity_breakdown=severity_breakdown,
            cap_reason=cap_reason
        )
    
    def calculate_grade(self, findings: List[Dict[str, Any]], 
                       resource_count: int = None) -> GradeInfo:
        """Calculate grade based on findings and resource count."""
        if not findings:
            return GradeInfo.empty()
        
        weighted_score, severity_breakdown = self.calculate_weighted_score(findings)
        
        # Auto-calculate resource count if not provided
        if not resource_count:
            resource_count = len(set(f.get('file', f.get('resource', '')) for f in findings))
        
        # Scale max score by scope (resources + rule diversity)
        unique_rules = len(set(f.get('rule_id', 'unknown') for f in findings))
        scope_size = max(resource_count, 1) + max(unique_rules, 1)
        max_score = scope_size * max(self.severity_weights.values())
        
        return self._build_grade_info(findings, weighted_score, max_score, severity_breakdown)

    def calculate_grade_with_max(self, findings: List[Dict[str, Any]], max_score: int, 
                                violations: int = None, all_findings: List[Dict[str, Any]] = None,
                                severity_weights: Dict[str, float] = None) -> GradeInfo:
        """Calculate grade with explicit max score."""
        if not findings:
            return GradeInfo.empty()

        weighted_score, severity_breakdown = self.calculate_weighted_score(findings, severity_weights)
        return self._build_grade_info(findings, weighted_score, max(max_score, 1), 
                                     severity_breakdown, violations, all_findings)


class ReportGenerator:
    """Generates comprehensive scan reports with grades and findings."""
    
    def __init__(self, calculator: GradeCalculator = None):
        """
        Initialize report generator.
        
        Args:
            calculator: Custom grade calculator (optional)
        """
        self.calculator = calculator or GradeCalculator()
    
    def generate_report(
        self,
        findings: List[Dict[str, Any]],
        resource_count: int = 0,
        scanner_type: str = 'comprehensive',
        extra_recommendations: List[str] = None,
        scan_path: str = None,
        traffic_profile: str = None,
        container_image_count: int = None,
        cost_file_count: int = None,
        dependency_manifest_count: int = None,
        dependency_coverage: Optional[List[Dict[str, str]]] = None,
    ) -> ScanReport:
        """
        Generate complete scan report.
        
        Args:
            findings: All scan findings
            resource_count: Number of resources scanned
            scanner_type: Type of scanner used
            extra_recommendations: Additional recommendations to include
            container_image_count: Number of images the container scanner actually
                scanned, clean ones included (the container grade's denominator)
            cost_file_count: Number of Terraform files the cost scanner looked at;
                0 makes the cost grade not applicable
            
        Returns:
            Complete ScanReport object
        """
        scanner_set = set(s.strip() for s in scanner_type.split(','))
        
        enabled_scanners = []
        
        if scanner_set & {'regex', 'comprehensive'}:
            enabled_scanners.append('cost')
        
        if scanner_set & {'checkov', 'comprehensive'}:
            enabled_scanners.append('security')
        
        if scanner_set & {'containers', 'comprehensive'}:
            enabled_scanners.append('container')
        if scanner_set & {'dependencies', 'comprehensive'}:
            enabled_scanners.append('dependencies')
        # Separate findings by scanner type
        cost_findings = [f for f in findings if f.get('scanner') == 'regex']
        security_findings = [f for f in findings if f.get('scanner') == 'checkov']
        container_findings = [f for f in findings if f.get('scanner') in ['docker-scout', 'grype']]
        dependency_findings = [
            finding
            for finding in findings
            if finding.get('scanner') == 'osv-scanner'
        ]

        # For security and container, score only the most severe finding per resource
        security_scoring_findings = self._most_severe_per_resource(security_findings)
        
        # For containers, group by image (not by file) for better aggregation.
        # Grading (score, caps, recommendations) uses the no-fix-downgraded view;
        # the report itself keeps container_findings with their real severity.
        container_graded = [container_grading_view(f) for f in container_findings]
        container_scoring_findings = self._most_severe_per_container_image(container_graded)

        # Calculate individual grades
        cost_grade = (
            self.calculator.calculate_grade(cost_findings, resource_count)
            if 'cost' in enabled_scanners
            else None
        )

        # Security uses resource-based max score to avoid overweighting many checks per resource
        max_severity_weight = max(self.calculator.severity_weights.values())
        base_resource_count = resource_count if resource_count and resource_count > 0 else 0
        security_resource_count = max(base_resource_count, len(security_scoring_findings), 1)
        security_max_score = security_resource_count * max_severity_weight
        security_grade = (
            self.calculator.calculate_grade_with_max(
                security_scoring_findings,
                security_max_score,
                violations=len(security_findings),
                all_findings=security_findings
            )
            if 'security' in enabled_scanners
            else None
        )
        
        # Container security grading (aggregated by image)
        # Use scoring_findings for the grade/score, but all container_findings
        # for the severity breakdown so the summary counts match the findings table.
        # Denominator is the number of scanned images (not IaC resources) --
        # falls back to the images that have findings when the scanner didn't
        # report a count.
        container_image_total = max(container_image_count or 0, len(container_scoring_findings), 1)
        container_max_score = container_image_total * max_severity_weight
        container_grade = (
            self.calculator.calculate_grade_with_max(
                container_scoring_findings,
                container_max_score,
                violations=len(container_findings),
                all_findings=container_findings,
                severity_weights=CONTAINER_SEVERITY_WEIGHTS
            )
            if 'container' in enabled_scanners
            else None
        )

        dependency_scoring_findings = (
            self._most_severe_per_dependency_manifest(
                dependency_findings
            )
        )

        dependency_total = max(
            dependency_manifest_count or 0,
            len(dependency_scoring_findings),
        )

        dependency_grade = None

        incomplete_dependency_scan = any(
            entry.get("status") in ("partial", "unscanned")
            for entry in (dependency_coverage or [])
        )

        if (
            'dependencies' in enabled_scanners
            and dependency_total > 0
            and (
                dependency_findings
                or not incomplete_dependency_scan
            )
        ):
            dependency_grade = (
                self.calculator.calculate_grade_with_max(
                    dependency_scoring_findings,
                    dependency_total * max_severity_weight,
                    violations=len(dependency_findings),
                    all_findings=dependency_findings,
                )
            )

        # A category with nothing to check would otherwise score a free A and
        # inflate the overall grade -- grade it None (not applicable) instead,
        # unless that would leave no grade at all.
        not_applicable = {
            'cost': cost_file_count == 0 and not cost_findings,
            'security': base_resource_count == 0 and not security_findings,
            'container': container_image_count == 0 and not container_findings,
        }

        grades = {
            'cost': cost_grade,
            'security': security_grade,
            'container': container_grade,
        }

        if dependency_grade or any(
            grade and not not_applicable[category]
            for category, grade in grades.items()
        ):
            cost_grade, security_grade, container_grade = (
                None if not_applicable[category] else grade
                for category, grade in grades.items()
            )

        # Calculate overall grade
        overall_grade = self._calculate_overall_grade(
            cost_grade,
            security_grade,
            container_grade,
            cost_findings,
            security_findings,
            container_graded,
            dependency_grade=dependency_grade,
            dependency_findings=dependency_findings,
        )
        
        # Generate analysis
        recommendations = self._generate_recommendations(
            cost_grade, security_grade, container_grade, cost_findings, security_findings, container_graded
        )

        incomplete_dependency_coverage = any(
            entry.get("status") in ("partial", "unscanned")
            for entry in (dependency_coverage or [])
        )

        if dependency_findings or incomplete_dependency_coverage:
            recommendations = [
                recommendation
                for recommendation in recommendations
                if recommendation != "✅ No significant security issues found"
            ]

        if dependency_findings:
            recommendations.append(
                "Review vulnerable Java dependencies and upgrade "
                "affected packages to supported fixed versions."
            )

        if incomplete_dependency_coverage:
            recommendations.append(
                "Review incomplete Java dependency scan coverage "
                "before treating the project as free of known vulnerabilities."
            )
        
        # Add extra recommendations if provided
        if extra_recommendations:
            recommendations.extend(extra_recommendations)
        
        top_issues = self._identify_top_issues(findings)
        
        # Additional metrics (extensible)
        metrics = self._calculate_additional_metrics(findings, resource_count)

        # ── Cost estimation (Phases 1 + 2) ───────────────────────────────────
        if scan_path and 'cost' in enabled_scanners:
            try:
                from reporter.cost_estimator import (
                    load_pricing, extract_all_blocks, detect_traffic_profile,
                    scale_usage_defaults, USAGE_DEFAULTS,
                    estimate_savings, estimate_total_cost,
                )
                from dataclasses import asdict as _asdict
                pricing = load_pricing()
                blocks  = extract_all_blocks(scan_path)

                # Auto-detect traffic profile when not explicitly supplied.
                effective_profile = traffic_profile
                if not effective_profile or effective_profile == 'auto':
                    effective_profile = detect_traffic_profile(blocks)

                usage    = scale_usage_defaults(USAGE_DEFAULTS, effective_profile, blocks)
                savings  = estimate_savings(cost_findings, blocks, pricing, usage)
                rc_list  = estimate_total_cost(blocks, pricing, usage)

                total_cost = sum(rc.total_usd_month for rc in rc_list)
                savings['total_infra_cost_usd_month'] = round(total_cost, 2)
                if total_cost > 0:
                    # Per-block capping handles most overlap, but fleet-level rules
                    # (e.g. COST-012) can still push the total above 100% when their
                    # fleet before_usd exceeds individual block costs.  Final safety net:
                    lo = min(savings['low_usd_month'],  total_cost)
                    hi = min(savings['high_usd_month'], total_cost)
                    savings['low_usd_month']  = round(lo, 2)
                    savings['high_usd_month'] = round(hi, 2)
                    savings['savings_pct_of_total_low']  = round(lo / total_cost * 100, 1)
                    savings['savings_pct_of_total_high'] = round(hi / total_cost * 100, 1)

                metrics['savings_estimate']  = savings
                metrics['resource_costs']    = [_asdict(rc) for rc in rc_list]
                metrics['traffic_profile']   = effective_profile
            except Exception as _ce:
                import logging as _logging
                _logging.getLogger(__name__).warning('Cost estimation failed: %s', _ce)
        # ─────────────────────────────────────────────────────────────────────

        single_scanner_mode = len(enabled_scanners) == 1
        
        return ScanReport(
            overall_grade=overall_grade,
            cost_grade=cost_grade,
            security_grade=security_grade,
            container_grade=container_grade,
            cost_findings=cost_findings,
            security_findings=security_findings,
            container_findings=container_findings,
            dependency_grade=dependency_grade,
            dependency_findings=dependency_findings,
            all_findings=findings,
            resource_count=resource_count,
            scanner_type=scanner_type,
            total_violations=len(findings),
            recommendations=recommendations,
            top_issues=top_issues,
            metrics={
                **(metrics or {}),
                'single_scanner_mode': single_scanner_mode
            }
        )

    def _most_severe_per_resource(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Return only the most severe finding per resource."""
        by_resource: Dict[str, Dict[str, Any]] = {}
        for f in findings:
            resource = f.get('resource') or f.get('file') or 'unknown'
            sev_weight = self.calculator.severity_weights.get(normalize_severity(f.get('severity')), 2)
            
            if resource not in by_resource or sev_weight > self.calculator.severity_weights.get(
                normalize_severity(by_resource[resource].get('severity')), 2):
                by_resource[resource] = f
        
        return list(by_resource.values())
    
    def _most_severe_per_container_image(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Return only the most severe finding per container image.
        For container findings, group by 'image' field instead of 'file'.
        """
        by_image: Dict[str, Dict[str, Any]] = {}
        for f in findings:
            image = f.get('image') or f.get('file') or 'unknown'
            sev_weight = self.calculator.severity_weights.get(normalize_severity(f.get('severity')), 2)
            
            if image not in by_image or sev_weight > self.calculator.severity_weights.get(
                normalize_severity(by_image[image].get('severity')), 2):
                by_image[image] = f
        
        return list(by_image.values())


    def _most_severe_per_dependency_manifest(
        self,
        findings: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Return the most severe finding per dependency manifest."""
        by_manifest = {}

        for finding in findings:
            manifest = finding.get('file') or 'unknown'

            severity = normalize_severity(
                finding.get('severity')
            )

            weight = self.calculator.severity_weights.get(
                severity, 2
            )

            if manifest not in by_manifest:
                by_manifest[manifest] = finding
                continue

            previous = by_manifest[manifest]

            previous_weight = (
                self.calculator.severity_weights.get(
                    normalize_severity(
                        previous.get('severity')
                    ),
                    2,
                )
            )

            if weight > previous_weight:
                by_manifest[manifest] = finding

        return list(by_manifest.values())

    def _calculate_overall_grade(
        self,
        cost_grade: GradeInfo,
        security_grade: GradeInfo,
        container_grade: GradeInfo,
        cost_findings: List,
        security_findings: List,
        container_findings: List,
        dependency_grade: Optional[GradeInfo] = None,
        dependency_findings: Optional[List] = None,
    ) -> Optional[GradeInfo]:
        """Calculate the overall grade from applicable categories."""
        categories = {
            'cost': (cost_grade, cost_findings),
            'security': (security_grade, security_findings),
            'container': (container_grade, container_findings),
            'dependencies': (
                dependency_grade,
                dependency_findings or [],
            ),
        }

        active_categories = {
            name: (grade, findings)
            for name, (grade, findings) in categories.items()
            if grade is not None
        }

        if not active_categories:
            return None

        grades = [
            grade
            for grade, _ in active_categories.values()
        ]

        if len(active_categories) == 1:
            overall_percentage = grades[0].percentage
        else:
            total_weight = sum(
                SCORE_WEIGHTS[name]
                for name in active_categories
            )

            overall_percentage = sum(
                grade.percentage * SCORE_WEIGHTS[name]
                for name, (grade, _) in active_categories.items()
            ) / total_weight

        combined_score = sum(
            grade.score for grade in grades
        )

        max_combined = sum(
            grade.max_score for grade in grades
        )

        letter = self.calculator.get_letter_grade(
            overall_percentage
        )

        graded_findings = [
            finding
            for _, findings in active_categories.values()
            for finding in findings
        ]

        overall_percentage, letter, cap_reason = (
            self.calculator.apply_severity_caps(
                graded_findings,
                overall_percentage,
                letter,
            )
        )

        combined_breakdown = {
            severity: sum(
                grade.severity_breakdown[severity]
                for grade in grades
            )
            for severity in (
                'critical',
                'high',
                'medium',
                'low',
                'info',
            )
        }

        return GradeInfo(
            letter=letter,
            percentage=round(overall_percentage, 1),
            score=combined_score,
            max_score=max_combined,
            risk_level=RISK_LEVELS.get(letter, 'Unknown'),
            violations=sum(
                grade.violations for grade in grades
            ),
            severity_breakdown=combined_breakdown,
            cap_reason=cap_reason,
        )
    
    def _generate_recommendations(self, cost_grade: GradeInfo, 
                                 security_grade: GradeInfo,
                                 container_grade: GradeInfo,
                                 cost_findings: List, 
                                 security_findings: List,
                                 container_findings: List) -> List[str]:
        """Generate actionable recommendations - max 1 per category."""
        recommendations = []
        
        # IaC Security - show most critical issue only
        iac_critical = (
            security_grade.severity_breakdown.get('critical', 0)
            if security_grade else 0
        )
        iac_high = (
            security_grade.severity_breakdown.get('high', 0)
            if security_grade else 0
        )
        if iac_critical > 0:
            recommendations.append(
                f"🔥 URGENT: Fix {iac_critical} critical-severity "
                f"IaC security {'issue' if iac_critical == 1 else 'issues'} immediately"
            )
        elif iac_high > 0:
            recommendations.append(
                f"🔒 Priority: Fix {iac_high} high-severity "
                f"IaC security {'issue' if iac_high == 1 else 'issues'} before deployment"
            )
        
        # Container Security - show most critical issue only. Count images by
        # their worst finding (severity_breakdown counts vulnerabilities).
        worst_per_image = [
            normalize_severity(f.get('severity'))
            for f in self._most_severe_per_container_image(container_findings)
        ] if container_grade else []
        container_critical = worst_per_image.count('critical')
        container_high = worst_per_image.count('high')
        if container_critical > 0:
            recommendations.append(
                f"🔥 URGENT: Address {container_critical} {'image with' if container_critical == 1 else 'images with'} critical "
                f"vulnerabilities - update base images or rebuild containers with patched packages"
            )
        elif container_high > 0:
            recommendations.append(
                f"🐳 Priority: Address {container_high} {'image with' if container_high == 1 else 'images with'} high-severity "
                f"vulnerabilities - update container images or patch affected packages"
            )
        
        # Cost - removed: the savings panel in the UI owns this story now
        
        # Overall assessment - max 1
        available_letters = [
            g.letter for g in [cost_grade, security_grade, container_grade]
            if g
        ]

        worst_grade = max(available_letters) if available_letters else 'A'
        total_findings = len(cost_findings) + len(security_findings) + len(container_findings)
        
        if worst_grade in ['D', 'F']:
            recommendations.append(
                "⚠️ Infrastructure needs significant improvement - consider a professional review"
            )
        
        return recommendations or ["✅ No significant security issues found"]
    
    def _identify_top_issues(self, findings: List[Dict[str, Any]], 
                           top_n: int = 5) -> List[Dict[str, Any]]:
        """Identify most common/severe issues."""
        rule_counts = {}
        for f in findings:
            rule_id = f.get('rule_id', 'unknown')
            if rule_id not in rule_counts:
                rule_counts[rule_id] = {
                    'rule_id': rule_id,
                    'rule_name': f.get('rule_name', 'Unknown'),
                    'severity': f.get('severity', 'Medium'),
                    'count': 0,
                    'estimated_savings': f.get('estimated_savings', 'N/A')
                }
            rule_counts[rule_id]['count'] += 1
        
        return sorted(
            rule_counts.values(),
            key=lambda x: SEVERITY_WEIGHTS.get(normalize_severity(x['severity']), 2) * x['count'],
            reverse=True
        )[:top_n]
    
    def _calculate_additional_metrics(self, findings: List[Dict[str, Any]], 
                                     resource_count: int) -> Dict[str, Any]:
        """Calculate additional metrics for dashboard (extensible)."""
        metrics = {
            'findings_per_resource': round(len(findings) / max(resource_count, 1), 2),
            'unique_rules_triggered': len(set(f.get('rule_id') for f in findings)),
            'files_affected': len(set(f.get('file') for f in findings if f.get('file'))),
        }
        return metrics
