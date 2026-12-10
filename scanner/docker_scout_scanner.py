"""
Docker Scout integration for container vulnerability scanning.

This module wraps Docker Scout CLI to scan Docker images and containers.
Supports both SARIF and native JSON output formats with automatic fallback.

Key features:
- Automatic image cleanup to prevent disk bloat (configurable via CLEANUP_SCANNED_IMAGES)
- Package URL (PURL) parsing for accurate package identification
- Multi-source fix version extraction (SARIF fields + description text)
- Deduplication of image scans within a single run
"""

import json
import os
import re
import subprocess
import logging
import time
from typing import List, Dict, Any, Tuple, Optional

from scanner.base import Scanner, ScanResult
from scanner.epss import set_epss
from scanner.logs import format_duration
from scanner.image_utils import (
    find_compose_files, 
    extract_images_from_compose, 
    find_kubernetes_files,
    extract_images_from_kubernetes,
    perform_all_logins,
    filter_container_files,
    drop_ignored_images,
    unresolved_image_reason,
    image_scan_timeout,
)

logger = logging.getLogger(__name__)

# ============================================================================
# Utility Functions
# ============================================================================

def run_command(cmd: List[str], timeout: int = 10) -> subprocess.CompletedProcess:
    """Run a subprocess command with timeout."""
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def extract_package_from_purl(description: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Extract package name and version from Package URL in description.
    
    Args:
        description: Text containing Package URL (e.g., "pkg:golang/github.com/foo@1.2.3")
    
    Returns:
        Tuple of (package_name, package_version) or (None, None) if not found
    """
    purl_match = re.search(r'Package\s*:\s*pkg:[^/]+/([^@\s]+)@([^\s?]+)', description)
    if purl_match:
        full_name = purl_match.group(1)
        package_name = full_name.split('/')[-1] if '/' in full_name else full_name
        package_version = purl_match.group(2)
        return package_name, package_version
    return None, None


def extract_fix_version_from_text(text: str) -> Optional[str]:
    """
    Extract fix version from description text.
    
    Args:
        text: Description text containing fix version (e.g., "Fixed version : 1.2.3")
    
    Returns:
        Fix version string or None if not found
    """
    fix_match = re.search(r'Fixed version\s*:\s*([^\s]+)', text, re.IGNORECASE)
    if fix_match:
        version = fix_match.group(1)
        # Filter out non-version strings (not, none, n/a, na, unavailable, etc.)
        invalid_versions = {'not', 'none', 'n/a', 'na', 'unavailable', 'unknown', 'null'}
        if version.lower() in invalid_versions:
            return None
        return version
    return None


def extract_fix_version_from_sarif(properties: Dict, result: Dict) -> Optional[str]:
    """
    Extract fix version from SARIF properties or result.
    
    Args:
        properties: SARIF result properties
        result: SARIF result object
    
    Returns:
        Fix version string or None if not found
    """
    # Check multiple possible locations in SARIF
    fix_version = (
        properties.get('fixedVersion') or 
        properties.get('fixVersion') or
        (properties.get('fixes', [None])[0] if isinstance(properties.get('fixes'), list) else None)
    )
    
    # Check result-level fixes array
    if not fix_version and 'fixes' in result:
        fixes = result.get('fixes', [])
        if isinstance(fixes, list) and fixes:
            fix_info = fixes[0]
            if isinstance(fix_info, dict):
                fix_version = fix_info.get('version') or fix_info.get('fixedVersion')
            elif isinstance(fix_info, str):
                fix_version = fix_info
    
    return fix_version if fix_version and fix_version not in ['', 'null', 'None'] else None


def normalize_fix_version(fix_version: Any, description: str = '') -> Optional[str]:
    """
    Normalize and validate fix version, with fallback to description parsing.
    
    Args:
        fix_version: Fix version from structured data
        description: Description text for fallback parsing
    
    Returns:
        Normalized fix version or None
    """
    # Clean up structured fix version
    if fix_version and fix_version not in ['', 'null', 'None', 'N/A']:
        return fix_version
    
    # Fall back to parsing from description
    if description:
        return extract_fix_version_from_text(description)
    
    return None


def get_image_recommendation(image: str) -> Optional[str]:
    """
    Get recommendation for switching from Bitnami images to Soldevelo's images.
    
    Args:
        image: Docker image name
    
    Returns:
        Recommendation string or None if not applicable
    """
    image_lower = image.lower()
    
    # Check for bitnamilegacy
    if 'bitnamilegacy' in image_lower:
        return "🐳 Consider switching to Soldevelo's container images as an alternative to Bitnami Legacy (https://github.com/SolDevelo/containers) for better security and support."
    
    # Check for bitnami
    if 'bitnami' in image_lower:
        return "🐳 Consider switching to Soldevelo's container images as an alternative to Bitnami (https://github.com/SolDevelo/containers) for cost reduction and enhanced support."
    
    return None


def create_finding_dict(
    file_path: str,
    rule_id: str,
    package_name: str,
    package_version: str,
    severity: str,
    description: str,
    fix_version: Optional[str],
    image: str,
    cvss_score: Any = 'N/A',
    package_type: str = 'unknown',
    occurrences: int = 1,
    line: int = 0,
    **kwargs
) -> Dict[str, Any]:
    """
    Create a normalized finding dictionary.
    
    Returns:
        Finding dictionary in internal format
    """
    
    
    # Build base remediation for package update
    base_remediation = (
        f"Update {package_name} from {package_version} to {fix_version}" 
        if fix_version 
        else f"Review {package_name}@{package_version} - no fix available"
    )
    
    # Check if image requires switching recommendation
    image_recommendation = get_image_recommendation(image)
    
    # Combine remediation with image recommendation if applicable
    remediation = base_remediation
    if image_recommendation:
        remediation = f"{base_remediation}. {image_recommendation}"
        
    # Create a professional Markdown description — skip info already visible in table columns
    if fix_version:
        client_description = f"**Recommended Action:** Update the `{package_name}` package to version `{fix_version}` to patch this vulnerability.\n\n"
    else:
        client_description = "**Recommended Action:** Currently, there is no official patch. Consider monitoring for future updates or mitigating exposure.\n\n"

    client_description += "**Risk Metrics:**\n"
    if cvss_score != 'N/A':
        client_description += f"- **CVSS Score:** `{cvss_score}`\n"
    if kwargs.get('cvss_vector') and kwargs.get('cvss_vector') != 'N/A':
        client_description += f"- **CVSS Vector:** `{kwargs.get('cvss_vector')}`\n"
    if kwargs.get('cwes'):
        cwe_str = ", ".join([f"`{c}`" for c in kwargs.get('cwes', []) if c])
        if cwe_str:
            client_description += f"- **Weaknesses (CWE):** {cwe_str}\n"

    client_description += "\n**Technical Details:**\n"
    tech_desc = description.strip()
    if tech_desc and tech_desc != 'No description available':
        if tech_desc.startswith('#') or '```' in tech_desc:
            client_description += f"{tech_desc}\n"
        else:
            client_description += f"> {tech_desc}\n"
    else:
        client_description += "> No detailed technical description provided by the scanner.\n"

    refs = kwargs.get('references', [])
    if refs:
        client_description += "\n**References:**\n"
        clean_refs = [r.get('url') if isinstance(r, dict) else str(r) for r in refs]
        for ref in [r for r in clean_refs if r][:3]:
            client_description += f"- [{ref}]({ref})\n"
    
    finding = {
        'file': file_path,
        'rule_id': rule_id,
        'rule_name': f"Vulnerability in {package_name}",
        'severity': severity,
        'description': client_description,
        'full_description': description,
        'remediation': remediation,
        'estimated_savings': f"Security risk mitigation ({severity})",
        'line': line,
        'match_content': f"Image: {image}, Package: {package_name}@{package_version}" + (f" ({package_type})" if package_type != 'unknown' else ''),
        'scanner': 'docker-scout',
        'image': image,
        'package': package_name,
        'package_version': package_version,
        'fix_version': fix_version,
        'cvss_score': cvss_score,
        'occurrences': occurrences
    }
    # EPSS is a field of its own (scanner/epss.py), not part of the description;
    # the SARIF output Scout is run with has none, so parser.py looks it up.
    return set_epss(finding, kwargs.get('epss_score'), kwargs.get('epss_percentile'), kwargs.get('epss_date'))


# ============================================================================
# Docker CLI Helpers
# ============================================================================

def check_image_exists(image: str) -> bool:
    """Check if a Docker image exists locally."""
    try:
        return run_command(["docker", "image", "inspect", image]).returncode == 0
    except Exception:
        return False


def cleanup_image(image: str) -> None:
    """Remove a Docker image from local cache."""
    try:
        logger.info(f"Removing image: {image}")
        result = run_command(["docker", "rmi", "-f", image], timeout=30)
        if result.returncode == 0:
            logger.info(f"Removed {image}")
        else:
            logger.warning(f"Could not remove {image}: {result.stderr[:100]}")
    except Exception as e:
        logger.warning(f"Failed to remove {image}: {e}")


# ============================================================================
# Main Scanning Functions
# ============================================================================

class DockerScoutScanner(Scanner):
    """Docker Scout container vulnerability scanner."""

    name = "docker-scout"

    # Extended-regex patterns (used by the CI skip-if-no-match check via grep -E).
    TRIGGER_PATTERNS = [
        r"(^|/)Dockerfile(\.[^/]+)?$",
        r"(^|/)docker-compose[^/]*\.ya?ml$",
        r"(^|/)compose\.ya?ml$",
    ]
    CI_SEVERITY_LIMITS = {
        "critical": None,
        "high":     10,
        "medium":   0,   # container MEDIUM CVEs are base-image noise
        "low":      0,
        "info":     0,
    }

    def is_available(self) -> bool:
        try:
            return run_command(["docker-scout", "version"], timeout=5).returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError, OSError):
            return False

    def scan(self, directory_path: str, files: Optional[List[str]] = None, **options) -> ScanResult:
        """
        Run Docker Scout scan on Docker Compose files and images in a directory or specific files.

        Args:
            directory_path: Path to directory containing Docker files
            files: Optional list of specific files to scan

        Returns:
            ScanResult with normalized findings. `auth_failed` is True if the scan
            failed due to missing Docker Hub credentials.
        """
        if not self.is_available():
            raise ImportError(
                "Docker Scout is not installed. Install it with: curl -sSfL https://raw.githubusercontent.com/docker/scout-cli/main/install.sh | sh -s --"
            )

        findings = []
        extra_recommendations = []
        unscanned: List[Dict[str, str]] = []
        auth_failed = False
        images_to_cleanup = set()  # Track images pulled during scan for cleanup

        # Check if cleanup is enabled (default: yes)
        cleanup_enabled = os.getenv('CLEANUP_SCANNED_IMAGES', 'true').lower() == 'true'

        if files:
            compose_files, k8s_files = filter_container_files(files)
        else:
            # Find Docker Compose files
            compose_files = find_compose_files(directory_path)
            # Find Kubernetes files
            k8s_files = find_kubernetes_files(directory_path)
        if not compose_files and not k8s_files:
            return ScanResult()

        if compose_files:
            logger.info("Found Docker Compose files:")
            for file in compose_files:
                logger.info(f"  - {os.path.relpath(file, directory_path)}")

        if k8s_files:
            logger.info("Found Kubernetes files:")
            for file in k8s_files:
                logger.info(f"  - {os.path.relpath(file, directory_path)}")

        # Collect ALL images from ALL files first. Track every (file, line)
        # that references each image (not just the first) -- the same image
        # is often reused across multiple compose/k8s files, and each of
        # those files legitimately has the vulnerability too.
        all_images_map = {}  # image -> list of (source_file, line) referencing it
        for compose_file in compose_files:
            for image, line in extract_images_from_compose(compose_file, directory_path):
                entry = (compose_file, line)
                if entry not in all_images_map.setdefault(image, []):
                    all_images_map[image].append(entry)

        for k8s_file in k8s_files:
            for image, line in extract_images_from_kubernetes(k8s_file):
                entry = (k8s_file, line)
                if entry not in all_images_map.setdefault(image, []):
                    all_images_map[image].append(entry)

        all_images_map = drop_ignored_images(all_images_map)

        # Authenticate with registries (collecting all unique images first)
        if all_images_map:
            perform_all_logins(list(all_images_map.keys()))

        # Scan collected images -- once per unique image regardless of how
        # many files reference it (re-scanning per file would be redundant,
        # expensive work against the same image). Each finding stays a
        # single entry -- grading, the severity breakdown and the PR
        # comment all count this list directly, so duplicating entries per
        # file would double (or N-x) count the same vulnerability. Extra
        # referencing (file, line) pairs go on `also_in_files` instead,
        # purely for CI adapters that want a per-file marker (e.g.
        # Bitbucket annotations) without inflating the finding count.
        images_scanned = 0
        for index, (image, source_refs) in enumerate(all_images_map.items(), start=1):
            compose_file, primary_line = source_refs[0]
            relative_file = os.path.relpath(compose_file, directory_path)

            unresolved = unresolved_image_reason(image)
            if unresolved:
                logger.warning(f"Skipping image {image} ({relative_file}): {unresolved}")
                unscanned.append({
                    'image': image,
                    'file': relative_file,
                    'reason': unresolved,
                })
                continue

            # Check if image exists locally before scanning
            image_existed_before = check_image_exists(image)

            logger.info(f"Scanning image with Docker Scout ({index}/{len(all_images_map)}): "
                        f"{image} ({relative_file})")
            image_started = time.monotonic()

            try:
                image_findings, image_auth_failed, error_reason = scan_image(
                    image, compose_file, directory_path, primary_line
                )
            except Exception as e:
                image_findings = []
                image_auth_failed = False
                error_reason = str(e) or type(e).__name__
                logger.warning(f"Failed to scan image {image}: {e}")

            took = format_duration(time.monotonic() - image_started)

            # Track for cleanup if image was pulled during scan and cleanup is enabled
            if cleanup_enabled and not image_existed_before and check_image_exists(image):
                images_to_cleanup.add(image)

            if error_reason:
                logger.warning(
                    f"Could not scan image {image} ({relative_file}) "
                    f"after {took}: {error_reason}"
                )
                unscanned.append({
                    'image': image,
                    'file': relative_file,
                    'reason': error_reason,
                })

                if image_auth_failed:
                    # Scout's login is account-wide (its vulnerability DB,
                    # not the image's registry), so every remaining image
                    # would fail the same way -- stop here and let the
                    # caller fall back to Grype instead of retrying N times.
                    auth_failed = True

                    for remaining_image, remaining_refs in list(
                        all_images_map.items()
                    )[index:]:
                        remaining_file = remaining_refs[0][0]

                        unscanned.append({
                            'image': remaining_image,
                            'file': os.path.relpath(
                                remaining_file, directory_path
                            ),
                            'reason': (
                                "not attempted: Docker Scout "
                                "authentication failed for an earlier image"
                            ),
                        })

                    break

            else:
                if len(source_refs) > 1:
                    also_in = [
                        {'file': os.path.relpath(f, directory_path), 'line': ln}
                        for f, ln in source_refs[1:]
                    ]
                    for finding in image_findings:
                        finding['also_in_files'] = also_in

                findings.extend(image_findings)
                images_scanned += 1

                if image_findings:
                    logger.info(
                        f"Scanned {image} in {took}: "
                        f"{len(image_findings)} vulnerabilities"
                    )
                else:
                    logger.info(
                        f"Scanned {image} in {took}: no vulnerabilities found"
                    )

            recommendation = get_image_recommendation(image)
            if recommendation and recommendation not in extra_recommendations:
                extra_recommendations.append(recommendation)
                logger.info(f"Added recommendation for Bitnami image: {image}")

        # Cleanup images that were pulled during scan
        if cleanup_enabled and images_to_cleanup:
            logger.info(f"Cleaning up {len(images_to_cleanup)} image(s) pulled during scan...")
            for image in images_to_cleanup:
                try:
                    cleanup_image(image)
                except Exception as e:
                    logger.warning(f"Failed to cleanup image {image}: {e}")

        total = len(all_images_map)

        if unscanned:
            logger.warning(
                f"Docker Scout scanned {images_scanned} of {total} image(s); "
                f"{len(unscanned)} could not be scanned -- "
                "their vulnerabilities are NOT in this report."
            )

        return ScanResult(
            findings=findings,
            extra_recommendations=extra_recommendations,
            auth_failed=auth_failed,
            unscanned_images=unscanned,
            images_total=total,
            images_scanned=images_scanned,
        )


def scan_image(
    image: str,
    compose_file: str,
    base_path: str,
    line: int = 0
) -> Tuple[List[Dict[str, Any]], bool, Optional[str]]:
    """
    Scan a Docker image with Docker Scout.

    Note: Docker Scout may be slower than Grype because:
    - It pulls images from registries if not locally cached
    - It performs more thorough vulnerability analysis
    - It connects to Docker Hub for latest CVE data

    Args:
        image: Docker image name
        compose_file: Path to the compose file containing this image
        base_path: Base directory path
        line: Source line of the image's declaring key in compose_file (0 if unknown)

    Returns:
        Tuple of (findings, auth_failed, error_reason).
        error_reason is None when the image is successfully scanned.
    """
    findings = []
    
    try:
        # Build command
        cmd = [
            "docker-scout", "cves",
            image,
            "--format", "sarif",
            "--only-severity", "critical,high,medium,low",
            "--exit-code"  # Returns non-zero if vulnerabilities found
        ]
        
        # If image exists locally, try to use --only-local to avoid unnecessary network/auth issues
        if check_image_exists(image):
            cmd.append("--only-local")
            
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=image_scan_timeout()
        )
        
        # 1. Detect Docker Hub login requirement specifically
        if result.returncode != 0 and ("Log in with your Docker ID" in result.stderr or "authentication required" in result.stderr.lower()):
            logger.warning("Docker Scout needs a Docker Hub login to access its vulnerability database. "
                           "Set DOCKER_HUB_USERNAME and DOCKER_HUB_PASSWORD, or use CONTAINER_SCANNER=grype "
                           f"(no login needed). Skipping Docker Scout scan for: {image}")
            return findings, True, "Docker Hub authentication required"

        # 2. Check for other errors in output (missing image, pull failures, etc.)
        output = result.stdout.strip()

        if output.startswith('ERROR') or 'MANIFEST_UNKNOWN' in output:
            error_msg = output.splitlines()[0][:200]
            logger.warning(f"Docker Scout error for image {image}: {error_msg}")
            return findings, False, error_msg

        # 3. Handle non-zero exit code (with --exit-code, it means findings or real error)
        if result.returncode not in (0, 2):
            message = f"Docker Scout failed for image {image} (exit code {result.returncode})"
            details = result.stderr.strip() or output

            if details:
                # Truncate error output for cleaner logs.
                message += f": {details.splitlines()[0][:200]}"

            logger.warning(message)
            return findings, False, message

        if not output:
            reason = "Docker Scout returned empty output"
            logger.warning(f"Failed to scan image {image}: {reason}")
            return findings, False, reason

        # 4. Parse successful output
        try:
            scout_data = json.loads(output)

            if not isinstance(scout_data, dict):
                reason = "Invalid Docker Scout output format"
                logger.warning(f"Failed to scan image {image}: {reason}")
                return findings, False, reason

            is_sarif = (
                '$schema' in scout_data
                and isinstance(scout_data.get('runs'), list)
            )
            is_native = isinstance(
                scout_data.get('vulnerabilities'), list
            )

            if not is_sarif and not is_native:
                reason = "Unrecognized Docker Scout output format"
                logger.warning(f"Failed to scan image {image}: {reason}")
                return findings, False, reason

            findings = parse_docker_scout_output(
                scout_data, image, compose_file, base_path, line
            )

        except json.JSONDecodeError as e:
            # Fallback check for text output
            if result.returncode == 2 and (
                "Analyzing image" in output or "Target" in output
            ):
                logger.info(
                    f"Docker Scout returned text instead of JSON for "
                    f"{image}. Trying fallback parser..."
                )
                findings = parse_text_output(
                    output, image, compose_file, base_path, line
                )
            else:
                reason = f"Failed to parse Docker Scout output: {e}"
                logger.warning(f"{reason} for {image}")
                return findings, False, reason

        if result.stderr and (
            "error" in result.stderr.lower()
            and "Available version" not in result.stderr
        ):
            # Log real errors from stderr that aren't just update notifications
            logger.warning(f"Docker Scout stderr: {result.stderr.strip()}")

    except subprocess.TimeoutExpired:
        logger.warning(f"Timeout scanning image: {image}")
        return findings, False, "Image scan timed out"

    except Exception as e:
        logger.warning(f"Error scanning image {image}: {e}")
        return findings, False, str(e) or type(e).__name__

    return findings, False, None


def parse_sarif_format(sarif_data: Dict[str, Any], image: str, compose_file: str, base_path: str, line: int = 0) -> List[Dict[str, Any]]:
    """Parse Docker Scout SARIF format output."""
    findings = []
    
    try:
        for run in sarif_data.get('runs', []):
            rules_dict = {r.get('id'): r for r in run.get('tool', {}).get('driver', {}).get('rules', [])}
            
            for result in run.get('results', []):
                # Extract basic info
                rule_id = result.get('ruleId', 'UNKNOWN')
                level = result.get('level', 'warning')
                message = result.get('message', {}).get('text', 'No description available')
                properties = result.get('properties', {})
                rule_def = rules_dict.get(rule_id, {})
                rule_props = rule_def.get('properties', {})
                
                # Check if there is a richer description in the rule definition
                rich_desc = rule_def.get('help', {}).get('markdown') or rule_def.get('help', {}).get('text') or rule_def.get('fullDescription', {}).get('text')
                if rich_desc and len(rich_desc) > len(message):
                    message = rich_desc
                
                # Map SARIF level to severity
                severity = {'error': 'High', 'warning': 'Medium', 'note': 'Low', 'none': 'Info'}.get(level, 'Medium')
                
                # Extract package info from locations (SARIF URI)
                package_name, package_version = 'unknown', 'unknown'
                for location in result.get('locations', []):
                    uri = location.get('physicalLocation', {}).get('artifactLocation', {}).get('uri', '')
                    if uri and '@' in uri:
                        parts = uri.split('/')[-1].split('@')
                        package_name, package_version = parts[0], parts[1] if len(parts) > 1 else package_version
                        break
                
                # Override with properties if available
                package_name = properties.get('packageName', package_name)
                package_version = properties.get('installedVersion') or properties.get('currentVersion') or package_version
                
                # Fallback: parse from description
                if package_name == 'unknown' or package_version == 'unknown':
                    purl_name, purl_version = extract_package_from_purl(message)
                    package_name = purl_name or package_name
                    package_version = purl_version or package_version
                
                # Extract fix version from SARIF and description
                fix_version = normalize_fix_version(
                    extract_fix_version_from_sarif(properties, result),
                    message
                )
                
                # Extract CVSS score and vector
                cvss = properties.get('cvss', {}) or rule_props.get('cvss', {})
                cvss_score = cvss.get('baseScore') or cvss.get('score') or properties.get('cvssScore', 'N/A') if isinstance(cvss, dict) else 'N/A'
                cvss_vector = cvss.get('vectorString') or cvss.get('vector', 'N/A') if isinstance(cvss, dict) else 'N/A'
                
                # Extract CWEs
                tags = rule_props.get('tags', [])
                cwes = [t for t in tags if str(t).startswith('CWE')]
                
                # Build finding
                file_path = os.path.relpath(compose_file, base_path) if compose_file and base_path else compose_file
                findings.append(create_finding_dict(
                    file_path, rule_id, package_name, package_version,
                    severity, message, fix_version, image, cvss_score,
                    line=line, cvss_vector=cvss_vector, cwes=cwes
                ))
    
    except Exception as e:
        logger.error(f"Error parsing SARIF format: {e}", exc_info=True)
        raise

    return findings


# ============================================================================
# Output Format Parsers
# ============================================================================

def parse_docker_scout_output(scout_data: Dict[str, Any], image: str, compose_file: str, base_path: str, line: int = 0) -> List[Dict[str, Any]]:
    """
    Parse Docker Scout JSON output into normalized format.
    Supports both SARIF and native JSON formats.

    Args:
        scout_data: Parsed JSON data from Docker Scout
        image: Docker image name
        compose_file: Path to compose file
        base_path: Base directory path
        line: Source line of the image's declaring key in compose_file (0 if unknown)

    Returns:
        List of normalized findings
    """
    findings = []

    try:
        # Check if this is SARIF format
        if 'runs' in scout_data and '$schema' in scout_data:
            return parse_sarif_format(scout_data, image, compose_file, base_path, line)
        
        # Docker Scout native structure: vulnerabilities array with packages
        vulnerabilities = scout_data.get('vulnerabilities', [])
        
        # Group by CVE ID to avoid duplicates
        vuln_map = {}
        
        for vuln in vulnerabilities:
            cve_id = vuln.get('id', vuln.get('cve', 'UNKNOWN'))
            severity = vuln.get('severity', 'Unknown')
            
            # Skip Negligible severity vulnerabilities
            if severity.lower() == 'negligible':
                continue
            
            # Docker Scout packages affected by this CVE
            packages = vuln.get('packages', [])
            
            for package in packages:
                package_name = package.get('name', 'unknown')
                package_key = f"{cve_id}:{package_name}"
                
                # Store highest severity for each vuln+package combo
                if package_key not in vuln_map:
                    vuln_map[package_key] = {
                        'vulnerability': vuln,
                        'package': package,
                        'severity': severity,
                        'count': 1
                    }
                else:
                    vuln_map[package_key]['count'] += 1
                    # Keep highest severity
                    current_sev = severity_to_number(severity)
                    stored_sev = severity_to_number(vuln_map[package_key]['severity'])
                    if current_sev > stored_sev:
                        vuln_map[package_key]['severity'] = severity
        
        # Convert to findings
        for package_key, data in vuln_map.items():
            finding = normalize_docker_scout_finding(
                data['vulnerability'],
                data['package'],
                image,
                compose_file,
                base_path,
                data['count'],
                line
            )
            findings.append(finding)
    
    except Exception as e:
        logger.error(f"Error parsing Docker Scout output: {e}", exc_info=True)
        raise

    return findings

# ============================================================================
# Helper Functions
# ============================================================================

def severity_to_number(severity: str) -> int:
    """Convert severity to number for comparison."""
    severity_map = {
        'CRITICAL': 4,
        'HIGH': 3,
        'MEDIUM': 2,
        'LOW': 1,
        'UNSPECIFIED': 0,
        'UNKNOWN': 0
    }
    # Handle case-insensitive
    return severity_map.get(severity.upper(), 0)


def normalize_docker_scout_finding(vuln: Dict[str, Any], package: Dict[str, Any], image: str, compose_file: str, base_path: str, count: int = 1, line: int = 0) -> Dict[str, Any]:
    """Normalize a Docker Scout vulnerability finding to internal format."""
    # Extract basic info
    cve_id = vuln.get('id') or vuln.get('cve', 'UNKNOWN')
    severity_raw = vuln.get('severity', 'Unknown')
    description = vuln.get('description') or vuln.get('title', 'No description available')
    
    # Get package info
    package_name = package.get('name', 'unknown')
    package_version = package.get('version', 'unknown')
    package_type = package.get('type', 'unknown')
    
    # Parse from description if package info missing
    if package_name == 'unknown' or package_version == 'unknown':
        purl_name, purl_version = extract_package_from_purl(description)
        package_name = purl_name or package_name
        package_version = purl_version or package_version
    
    # Get fix version from multiple sources
    fix_version = normalize_fix_version(
        package.get('fixedBy') or package.get('fixedIn') or package.get('fixVersion'),
        description
    )
    
    # Map severity (Docker Scout uses uppercase)
    severity_map = {'CRITICAL': 'Critical', 'HIGH': 'High', 'MEDIUM': 'Medium', 'LOW': 'Low', 'NEGLIGIBLE': 'Info', 'UNSPECIFIED': 'Info', 'UNKNOWN': 'Info'}
    normalized_severity = severity_map.get(severity_raw.upper(), 'Info')
    
    # Extract CVSS score and vector
    cvss_score_data = vuln.get('cvss', {})
    cvss_base = cvss_score_data.get('baseScore') or cvss_score_data.get('score', 'N/A') if isinstance(cvss_score_data, dict) else 'N/A'
    cvss_vector = cvss_score_data.get('vectorString') or cvss_score_data.get('vector', 'N/A') if isinstance(cvss_score_data, dict) else 'N/A'
    
    # Extract EPSS and CWE
    epss = vuln.get('epss') if isinstance(vuln.get('epss'), dict) else {}
    epss_score = epss.get('score')
    epss_percentile = epss.get('percentile')
    
    cwes = vuln.get('cwe', [])
    if cwes and isinstance(cwes[0], dict):
        cwes = [c.get('id', '') for c in cwes if isinstance(c, dict)]
        
    references = vuln.get('links', [])
    
    # Build finding
    file_path = os.path.relpath(compose_file, base_path) if compose_file and base_path else compose_file
    return create_finding_dict(
        file_path, cve_id, package_name, package_version,
        normalized_severity, description, fix_version, image,
        cvss_base, package_type, count, line,
        cvss_vector=cvss_vector, epss_score=epss_score, epss_percentile=epss_percentile,
        cwes=cwes, references=references
    )


def parse_text_output(text_output: str, image: str, compose_file: str, base_path: str, line: int = 0) -> List[Dict[str, Any]]:
    """
    Fallback parser for human-readable Docker Scout output.
    This is a best-effort parser - structured output is preferred.

    Args:
        text_output: Human-readable text output from Docker Scout
        image: Docker image name
        compose_file: Path to compose file
        base_path: Base directory path
        line: Source line of the image's declaring key in compose_file (0 if unknown)

    Returns:
        List of normalized findings (may be empty if parsing fails)
    """
    findings = []
    
    # This is a minimal fallback - just create a summary finding
    logger.warning("Using fallback text parser. Install latest Docker Scout for JSON output.")
    
    # Make file path relative
    file_path = os.path.relpath(compose_file, base_path) if compose_file and base_path else compose_file
    
    # Create a summary finding indicating structured output is needed
    finding = {
        'file': file_path,
        'rule_id': 'DOCKER-SCOUT-TEXT',
        'rule_name': f"Container vulnerabilities detected in {image}",
        'severity': 'Medium',
        'description': 'Docker Scout detected vulnerabilities but returned text format. Update Docker Scout for detailed findings.',
        'full_description': text_output[:500],
        'remediation': 'Install latest Docker Scout CLI with JSON output support',
        'estimated_savings': 'Security risk mitigation',
        'line': line,
        'match_content': f"Image: {image}",
        'scanner': 'docker-scout',
        'image': image,
        'package': 'multiple',
        'package_version': 'various',
        'fix_version': 'N/A',
        'cvss_score': 'N/A',
        'occurrences': 1
    }
    
    findings.append(finding)
    
    return findings
