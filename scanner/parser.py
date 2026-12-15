import logging
import os
import re
import time
from rules.definitions import check_rules
from scanner.logs import format_duration
from scanner.paths import excluding, is_excluded, walk

logger = logging.getLogger(__name__)

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".terraform", ".terragrunt-cache",
    "scripts", "node_modules", "__pycache__",
}


def is_root_module(directory_path: str) -> bool:
    """Return True if *directory_path* looks like a deployable Terraform root module.

    A cost-eligible Terraform directory has at least one of:
    - A ``provider "..." { }`` block declaration (not a resource-level provider attribute)
    - A ``terraform { backend "..." { } }`` block (state backend = deployed environment)
    - A ``resource "..." "..." { }`` block (module-style project)

    Sub-module libraries typically have only ``terraform { required_providers {} }``
    which is intentionally *not* matched here.
    """
    import glob as _glob_mod
    for tf_file in _glob_mod.glob(os.path.join(directory_path, "*.tf")):
        try:
            # Prefer HCL parsing for robust top-level block detection.
            try:
                import hcl2  # noqa: PLC0415
                with open(tf_file, encoding='utf-8', errors='replace') as fh:
                    data = hcl2.load(fh)
                # Top-level provider blocks make this a root module.
                if data.get("provider"):
                    return True
                # Top-level terraform block with backend makes this a root module.
                for tf_block in data.get("terraform", []):
                    if isinstance(tf_block, dict) and tf_block.get("backend"):
                        return True
                # Module-style directories with resources are also cost-eligible.
                if data.get("resource"):
                    return True
            except Exception:
                # Fall back to regex heuristics for files hcl2 cannot parse.
                pass

            with open(tf_file, encoding='utf-8', errors='replace') as fh:
                content = fh.read()
            # provider "aws" { — top-level provider declaration
            if re.search(r'^\s*provider\s+"[^"]+"\s*\{', content, re.MULTILINE):
                return True
            # terraform { ... backend "..." { — contains a backend config
            if re.search(r'^\s*terraform\s*\{', content, re.MULTILINE):
                if re.search(r'^\s*backend\s+"', content, re.MULTILINE):
                    return True
            # Module-style directories with resources are also cost-eligible.
            if re.search(r'^\s*resource\s+"[^"]+"\s+"[^"]+"\s*\{', content, re.MULTILINE):
                return True
        except Exception:
            pass
    return False
from scanner.checkov_scanner import CheckovScanner
from scanner.docker_scout_scanner import DockerScoutScanner
from scanner.grype_scanner import GrypeScanner
from scanner.dependency_scanner import (
    DependencyScanner,
    is_java_manifest,
)
from scanner.image_utils import (
    docker_hub_credentials_available,
    find_compose_files,
    find_kubernetes_files,
    filter_container_files,
    extract_images_from_compose,
    extract_images_from_kubernetes,
    drop_ignored_images,
)
from scanner.base import ScanResult
from scanner.sbom import generate_sboms
from scanner.epss import enrich_with_epss, epss_sort_value

CHECKOV_SCANNER = CheckovScanner()
DOCKER_SCOUT_SCANNER = DockerScoutScanner()
GRYPE_SCANNER = GrypeScanner()
DEPENDENCY_SCANNER = DependencyScanner()

_CONTAINER_SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}

# Get container scanner preference from environment
def get_container_scanner():
    """Get the configured container scanner (docker-scout or grype)."""
    return os.getenv('CONTAINER_SCANNER', 'docker-scout').lower()

def is_container_scanner_available():
    """Check if the configured container scanner is available."""
    scanner = get_container_scanner()
    if scanner == 'grype':
        return GRYPE_SCANNER.is_available()
    else:  # docker-scout (default)
        return DOCKER_SCOUT_SCANNER.is_available()

def detect_all_frameworks(path: str = None, files: list = None) -> list:
    """
    Detect ALL IaC frameworks present in the directory or list of files.
    Returns a list of detected frameworks.
    
    Returns:
    - List of detected frameworks (e.g., ['terraform', 'kubernetes', 'ansible'])
    """
    detected = []
    
    scan_files = []
    if files:
        scan_files = files
    elif path:
        for root, dirs, f_list in walk(path):
            for file in f_list:
                scan_files.append(os.path.join(root, file))
    
    tf_files = 0
    k8s_files = 0
    cfn_files = 0
    helm_files = 0
    ansible_files = 0
    
    for full_path in scan_files:
        file = os.path.basename(full_path)
        if file.endswith('.tf'):
            tf_files += 1
        elif file == 'Chart.yaml' or file == 'Chart.yml':
            helm_files += 1
        elif file.endswith(('.yml', '.yaml')):
            try:
                with open(full_path, 'r', encoding='utf-8') as f:
                    head = f.read(1024)
                    if 'apiVersion:' in head and 'kind:' in head:
                        k8s_files += 1
                    elif 'AWSTemplateFormatVersion' in head:
                        cfn_files += 1
                    elif ('hosts:' in head or '- hosts:' in head) and ('tasks:' in head or 'roles:' in head or 'play' in head):
                        ansible_files += 1
            except Exception:
                continue
    
    # Build list of detected frameworks
    if tf_files > 0:
        detected.append('terraform')
    if k8s_files > 0:
        detected.append('kubernetes')
    if cfn_files > 0:
        detected.append('cloudformation')
    if helm_files > 0:
        detected.append('helm')
    if ansible_files > 0:
        detected.append('ansible')
    
    return detected if detected else ['all']

def detect_framework(path: str = None, files: list = None) -> str:
    """
    Detect the IaC framework used in the directory or list of files.
    
    Returns:
    - 'terraform' (default)
    - 'kubernetes'
    - 'cloudformation'
    - 'helm'
    - 'ansible'
    - 'all' (when multiple frameworks are detected, or fallback for Docker/secrets/actions/etc.)
    """
    tf_files = 0
    k8s_files = 0
    cfn_files = 0
    helm_files = 0
    ansible_files = 0
    
    scan_files = []
    if files:
        scan_files = files
    elif path:
        for root, dirs, f_list in walk(path):
            for file in f_list:
                scan_files.append(os.path.join(root, file))
    
    for full_path in scan_files:
        file = os.path.basename(full_path)
        if file.endswith('.tf'):
            tf_files += 1
        elif file == 'Chart.yaml' or file == 'Chart.yml':
            helm_files += 1
        elif file.endswith(('.yml', '.yaml')):
            # Check file content for better detection
            try:
                with open(full_path, 'r', encoding='utf-8') as f:
                    head = f.read(1024)
                    if 'apiVersion:' in head and 'kind:' in head:
                        k8s_files += 1
                    elif 'AWSTemplateFormatVersion' in head:
                        cfn_files += 1
                    elif ('hosts:' in head or '- hosts:' in head) and ('tasks:' in head or 'roles:' in head or 'play' in head):
                        # Ansible playbook detection
                        ansible_files += 1
            except Exception:
                continue
    
    # Count how many frameworks were detected
    framework_count = sum([1 for x in [tf_files, k8s_files, cfn_files, helm_files, ansible_files] if x > 0])
    
    # If multiple frameworks detected - return 'all' for comprehensive scanning
    if framework_count > 1:
        return 'all'
    
    # If only one framework - return the specific one
    if ansible_files > 0:
        return 'ansible'
    if k8s_files > 0:
        return 'kubernetes'
    if cfn_files > 0:
        return 'cloudformation'
    if helm_files > 0:
        return 'helm'
    if tf_files > 0:
        return 'terraform'
    
    return 'all'

def count_resources(path=None, framework='terraform', files=None):
    """
    Count total resources in IaC files.
    
    Args:
        path: Directory path to scan
        framework: IaC framework type
        files: Optional list of specific files to scan
        
    Returns:
        Number of resources found
    """
    resource_count = 0
    
    scan_files = []
    if files:
        scan_files = files
    elif path:
        for root, dirs, f_list in walk(path):
            for file in f_list:
                scan_files.append(os.path.join(root, file))

    if framework in ('terraform', 'all'):
        for full_path in scan_files:
            if full_path.endswith('.tf'):
                try:
                    with open(full_path, 'r', encoding='utf-8') as f:
                        content = f.read()
                        # Count resource blocks: resource "type" "name" {
                        pattern = r'^\s*resource\s+"[^"]+"\s+"[^"]+"'
                        matches = re.findall(pattern, content, re.MULTILINE)
                        resource_count += len(matches)
                except Exception:
                    continue
                    
    if framework in ('kubernetes', 'all'):
        from scanner.image_utils import find_kubernetes_files
        if files:
            k8s_files = [f for f in files if f.endswith(('.yml', '.yaml'))]
            # Further filter for K8s content if needed, but find_kubernetes_files usually does that
        else:
            k8s_files = find_kubernetes_files(path)
            
        for k8s_file in k8s_files:
            try:
                import yaml
                with open(k8s_file, 'r', encoding='utf-8') as f:
                    docs = yaml.safe_load_all(f)
                    for doc in docs:
                        if doc and isinstance(doc, dict) and 'kind' in doc:
                            resource_count += 1
            except Exception:
                continue
                
    if framework in ('containers', 'all'):
        from scanner.image_utils import find_compose_files
        if files:
            from scanner.image_utils import filter_container_files
            compose_files, _ = filter_container_files(files)
        else:
            compose_files = find_compose_files(path)
            
        for compose_file in compose_files:
            try:
                import yaml
                with open(compose_file, 'r', encoding='utf-8') as f:
                    compose_data = yaml.safe_load(f)
                    if compose_data and isinstance(compose_data, dict) and 'services' in compose_data:
                        services = compose_data['services']
                        if isinstance(services, dict):
                            resource_count += len(services)
            except Exception:
                continue
    
    if framework in ('ansible', 'all'):
        import yaml
        scan_files_ansible = []
        if files:
            scan_files_ansible = [f for f in files if f.endswith(('.yml', '.yaml'))]
        else:
            for root, dirs, f_list in walk(path):
                for file in f_list:
                    if file.endswith(('.yml', '.yaml')):
                        scan_files_ansible.append(os.path.join(root, file))
        
        for ansible_file in scan_files_ansible:
            try:
                with open(ansible_file, 'r', encoding='utf-8') as f:
                    # Count plays and tasks in Ansible playbooks
                    docs = yaml.safe_load_all(f)
                    for doc in docs:
                        if doc and isinstance(doc, list):
                            # Ansible playbooks are lists of plays
                            for play in doc:
                                if isinstance(play, dict):
                                    # Count tasks in each play
                                    if 'tasks' in play and isinstance(play['tasks'], list):
                                        resource_count += len(play['tasks'])
                                    # Count handlers in each play
                                    if 'handlers' in play and isinstance(play['handlers'], list):
                                        resource_count += len(play['handlers'])
                        elif doc and isinstance(doc, dict) and 'tasks' in doc:
                            # Single play format
                            if isinstance(doc['tasks'], list):
                                resource_count += len(doc['tasks'])
                            if 'handlers' in doc and isinstance(doc['handlers'], list):
                                resource_count += len(doc['handlers'])
            except Exception:
                continue
    
    return resource_count

def resolve_included_paths(
    base_path,
    included_paths,
    include_dependencies=False,
):
    """Resolve included files and directories into scannable files."""
    resolved_files = []

    valid_extensions = (
        '.tf',
        '.yml',
        '.yaml',
        '.json',
        'Dockerfile',
    )

    compose_patterns = (
        'docker-compose.yml',
        'docker-compose.yaml',
        'compose.yml',
        'compose.yaml',
    )

    for path_item in included_paths:
        full_path = (
            os.path.join(base_path, path_item)
            if not os.path.isabs(path_item)
            else path_item
        )

        if not os.path.exists(full_path):
            raise FileNotFoundError(
                f"Path '{path_item}' does not exist."
            )

        if os.path.isfile(full_path):
            is_valid = (
                full_path.endswith(valid_extensions)
                or any(
                    pattern in os.path.basename(full_path)
                    for pattern in compose_patterns
                )
                or (
                    include_dependencies
                    and is_java_manifest(full_path)
                )
            )

            if not is_valid:
                raise ValueError(
                    f"File '{path_item}' is not a recognized "
                    "IaC, container or enabled dependency file "
                    "for scanning."
                )

            resolved_files.append(full_path)

        elif os.path.isdir(full_path):
            for root, dirs, files in os.walk(full_path):
                for filename in files:
                    file_path = os.path.join(root, filename)

                    if (
                        filename.endswith(valid_extensions)
                        or filename.startswith('docker-compose')
                        or filename.startswith('compose')
                        or (
                            include_dependencies
                            and is_java_manifest(file_path)
                        )
                    ):
                        resolved_files.append(file_path)

    return list(set(resolved_files))

def _unscanned_container_result(path, files, reason):
    """Record discovered images when the container scanner cannot run."""
    if files:
        compose_files, k8s_files = filter_container_files(files)
    else:
        compose_files = find_compose_files(path)
        k8s_files = find_kubernetes_files(path)

    images = {}

    for file in compose_files:
        for image, line in extract_images_from_compose(file, path):
            images.setdefault(image, file)

    for file in k8s_files:
        for image, line in extract_images_from_kubernetes(file):
            images.setdefault(image, file)

    images = drop_ignored_images(images)

    unscanned = [
        {
            "image": image,
            "file": os.path.relpath(file, path),
            "reason": reason,
        }
        for image, file in images.items()
    ]

    return ScanResult(
        unscanned_images=unscanned,
        images_total=len(images),
        images_scanned=0,
    )

def scan_directory(path, scanner_type='regex', framework='terraform', download_external_modules=False, included_paths=None, scan_info=None, sbom_output_dir=None):
    """
    Scan a directory for IaC issues.
    
    Args:
        path: Directory path to scan
        scanner_type: Scanner selection
            - 'fast' or 'regex': Cost-focused regex scanner only
            - 'containers': Container vulnerability scanning only (Docker Scout or Grype)
            - 'checkov': Checkov IaC security only
            - 'dependencies': Java dependency vulnerability scanning
            - 'comprehensive': All scanners (regex, Checkov, containers, dependencies)
        framework: IaC framework type (terraform, kubernetes, cloudformation, auto)
        download_external_modules: Whether to download external modules
        included_paths: Optional list of specific files or directories to scan
        sbom_output_dir: Optional directory for container SBOM documents.
        scan_info: Optional dict filled with container-scan coverage --
            'unscanned_images' (list of {image, file, reason}) and
            'container_images_total', plus 'container_images_scanned' (the
            container grade's denominator) and 'cost_files_scanned'. Kept out of the return tuple so
            existing callers don't change.
    
    Returns:
        Tuple of (findings_list, resource_count, extra_recommendations)
    """
    results = []
    
    # Handle multiple scanners if provided (e.g. "regex,containers")
    if isinstance(scanner_type, str) and ',' in scanner_type:
        scanners = [s.strip() for s in scanner_type.split(',')]
    elif isinstance(scanner_type, list):
        scanners = scanner_type
    else:
        scanners = [scanner_type]

    # Normalize and expand scanners
    normalized_scanners = []
    for s in scanners:
        if s in ['fast', 'regex']:
            normalized_scanners.append('regex')
        elif s == 'comprehensive':
            normalized_scanners.extend([
                'regex',
                'checkov',
                'containers',
                'dependencies',
            ])
        elif s == 'both':
            normalized_scanners.extend([
                'regex',
                'checkov',
                'containers',
            ])
        else:
            normalized_scanners.append(s)
    
    # Use set to avoid duplicates
    active_scanners = set(normalized_scanners)

    if sbom_output_dir is not None and 'containers' not in active_scanners:
        raise ValueError("SBOM generation requires container scanning")

    if sbom_output_dir is not None and scan_info is not None:
        scan_info['sbom_failures'] = []
    
    # Resolve included paths if provided
    resolved_files = None
    if included_paths:
        resolved_files = resolve_included_paths(
            path,
            included_paths,
            include_dependencies=(
                'dependencies' in active_scanners
            ),
        )
        resolved_files = [f for f in resolved_files if not is_excluded(os.path.relpath(f, path))]
        if not resolved_files:
            logger.warning(f"No valid files found in included paths: {included_paths}")
            return [], 0, []

    dependency_files = resolved_files

    if resolved_files is not None:
        resolved_files = [
            file
            for file in resolved_files
            if not is_java_manifest(file)
        ]

    # An empty explicit file selection must not trigger a full scan.
    scan_infrastructure = (
        resolved_files is None or bool(resolved_files)
    )

    if not scan_infrastructure and scan_info is not None:
        if 'regex' in active_scanners:
            scan_info['cost_files_scanned'] = 0

        if 'containers' in active_scanners:
            scan_info['container_images_total'] = 0
            scan_info['container_images_scanned'] = 0
            scan_info['unscanned_images'] = []

    # Auto-detect framework if needed
    if scan_infrastructure and (
        framework == 'smart'
        or framework == 'auto'
        or not framework
    ):
        all_frameworks = detect_all_frameworks(path, files=resolved_files)
        
        # For 'smart' mode: detect all frameworks and use 'all' if multiple are found
        if framework == 'smart':
            if len(all_frameworks) > 1:
                framework = 'all'
                logger.info(f"Multiple IaC frameworks detected: {', '.join(all_frameworks)}; "
                            "scanning all of them")
            else:
                framework = all_frameworks[0] if all_frameworks else 'all'
                logger.info(f"Detected framework: {framework}")
        else:
            # For 'auto' mode: traditional behavior - pick the dominant one
            # Don't use detect_framework() directly as it returns 'all' for multiple frameworks
            # Instead, manually pick the dominant one
            framework_counts = {
                'terraform': 0,
                'kubernetes': 0,
                'ansible': 0,
                'cloudformation': 0,
                'helm': 0
            }
            for fw in all_frameworks:
                framework_counts[fw] = 1
            
            # Pick the one that was detected (or first one if tie)
            dominant = max(all_frameworks, key=lambda x: (framework_counts[x], all_frameworks.index(x)), default='all')
            framework = dominant
            logger.info(f"Detected framework: {framework}")
            
            # Show warning if multiple frameworks exist but only one is being scanned
            if len(all_frameworks) > 1:
                ignored = [f for f in all_frameworks if f != framework]
                logger.warning(f"Detected {len(all_frameworks)} framework types: {', '.join(all_frameworks)}. "
                               f"Only scanning {framework}, ignoring {', '.join(ignored)}. "
                               "To scan all frameworks, use: --framework all")

    # Count resources for reporting
    resource_count = (
        count_resources(path, framework, files=resolved_files)
        if scan_infrastructure
        else 0
    )
    # Log discovered files
    if resolved_files:
        logger.info("Files to scan:")
        for file in resolved_files:
            logger.info(f"  - {os.path.relpath(file, path)}")
    
    # Run cost-focused regex scanner
    if 'regex' in active_scanners and scan_infrastructure:
        stage_started, findings_before = time.monotonic(), len(results)
        logger.info("Cost rules (regex) scan...")
        # Run regex-based scanner
        all_files = []
        if resolved_files is not None:
            all_files = [f for f in resolved_files if f.endswith(".tf")]
        else:
            for root, dirs, files in walk(path):
                for file in files:
                    if file.endswith(".tf"):
                        full_path = os.path.join(root, file)
                        all_files.append(full_path)

        if scan_info is not None:
            scan_info['cost_files_scanned'] = len(all_files)

        def _is_cost_eligible_dir(dir_path: str) -> bool:
            """True when a directory should participate in COST-* scanning.

            Mirrors the estimator scope: skip excluded/hidden path segments,
            then require a root Terraform module.
            """
            rel = os.path.relpath(dir_path, path)
            parts = [p for p in rel.split(os.sep) if p and p != "."]
            if any(p in DEFAULT_EXCLUDED_DIRS or p.startswith(".") for p in parts):
                return False
            return is_root_module(dir_path)
        
        # Scan all files and collect file-level rule results.
        # Security rules run everywhere; COST-* rules are restricted to
        # cost-eligible directories only.
        _root_cache: dict = {}
        for file_path in all_files:
            logger.info(f"Scanning Terraform file: {os.path.relpath(file_path, path)}")
            dir_path = os.path.dirname(file_path)
            if dir_path not in _root_cache:
                _root_cache[dir_path] = _is_cost_eligible_dir(dir_path)
            file_results = scan_file(file_path)
            if file_results:
                if not _root_cache[dir_path]:
                    file_results = [r for r in file_results if not str(r.get('rule_id', '')).startswith('COST-')]
                results.extend(file_results)
        
        # Run directory-level checks (InverseRegex / CompoundInverse).
        # Non-cost directory checks run across all files; COST-* directory checks
        # run only within cost-eligible module directories.
        from rules.definitions import RULES
        non_cost_rules = [r for r in RULES if not str(getattr(r, 'id', '')).startswith('COST-')]
        cost_rules = [r for r in RULES if str(getattr(r, 'id', '')).startswith('COST-')]

        if non_cost_rules:
            results.extend(scan_directory_level(path, all_files, non_cost_rules))

        eligible_dirs = sorted({os.path.dirname(f) for f in all_files if _root_cache.get(os.path.dirname(f), False)})
        for dir_path in eligible_dirs:
            dir_files = [f for f in all_files if os.path.dirname(f) == dir_path]
            if dir_files and cost_rules:
                results.extend(scan_directory_level(dir_path, dir_files, cost_rules))
        _log_stage_done("Cost rules (regex) scan", stage_started, len(results) - findings_before,
                        f"{len(all_files)} file(s)")
    
    # Run IaC security scanner (Checkov)
    if 'checkov' in active_scanners and scan_infrastructure:
        if CHECKOV_SCANNER.is_available():
            stage_started, findings_before = time.monotonic(), len(results)
            logger.info(f"Checkov scan ({framework})...")
            try:
                checkov_result = CHECKOV_SCANNER.scan(
                    path,
                    files=resolved_files,
                    framework=framework,
                    download_external_modules=download_external_modules,
                )
                results.extend(checkov_result.findings)
            except Exception as e:
                logger.warning(f"Checkov scan failed: {e}")
            _log_stage_done("Checkov scan", stage_started, len(results) - findings_before)
        else:
            logger.warning("Checkov is not installed. Install with: pip install checkov")

    # Run container security scanner (Docker Scout or Grype based on config)
    extra_recommendations = []  # Track extra recommendations from container scanner
    if 'containers' in active_scanners and scan_infrastructure:
        stage_started, findings_before = time.monotonic(), len(results)
        if sbom_output_dir is not None:
            logger.info("Container SBOM generation...")

            sbom_failures = generate_sboms(
                path,
                sbom_output_dir,
                files=resolved_files,
            )

            if scan_info is not None:
                scan_info['sbom_failures'] = sbom_failures

        logger.info("Container image scan...")
        container_scanner = get_container_scanner()

        def _record_coverage(result):
            if scan_info is not None:
                scan_info['unscanned_images'] = result.unscanned_images
                scan_info['container_images_total'] = result.images_total
                scan_info['container_images_scanned'] = result.images_scanned

        # Scout gives fewer false positives, but needs a Docker Hub login
        # even on a free account -- without one every image fails auth, so
        # go straight to Grype rather than paying for a doomed Scout attempt.
        if (container_scanner != 'grype' and not docker_hub_credentials_available()
                and GRYPE_SCANNER.is_available()):
            logger.info("No Docker Hub credentials found (DOCKER_HUB_USERNAME/DOCKER_HUB_PASSWORD) -- "
                        "using Grype instead of Docker Scout. Set them to use Docker Scout (fewer false positives).")
            container_scanner = 'grype'

        if container_scanner == 'grype':
            if GRYPE_SCANNER.is_available():
                try:
                    grype_result = GRYPE_SCANNER.scan(path, files=resolved_files)
                    results.extend(grype_result.findings)
                    _record_coverage(grype_result)
                except Exception as e:
                    logger.warning(f"Grype scan failed: {e}")
                    _record_coverage(
                        _unscanned_container_result(
                            path, resolved_files, f"Grype scan failed: {e}"
                        )
                    )
            else:
                logger.warning("Grype is not installed. See https://github.com/anchore/grype for installation")
                _record_coverage(
                    _unscanned_container_result(
                        path, resolved_files, "Grype is not available"
                    )
                )
        else:  # docker-scout (default)
            if DOCKER_SCOUT_SCANNER.is_available():
                try:
                    scout_result = DOCKER_SCOUT_SCANNER.scan(path, files=resolved_files)

                    if scout_result.auth_failed and GRYPE_SCANNER.is_available() and not scout_result.findings:
                        logger.info("Falling back to Grype scanner (no Docker Hub login detected)...")
                        try:
                            grype_result = GRYPE_SCANNER.scan(path, files=resolved_files)
                            results.extend(grype_result.findings)
                            _record_coverage(grype_result)
                            logger.info(f"Grype scan completed with {len(grype_result.findings)} findings.")
                        except Exception as grype_e:
                            logger.warning(f"Grype fallback failed: {grype_e}")
                            _record_coverage(scout_result)
                    else:
                        results.extend(scout_result.findings)
                        extra_recommendations.extend(scout_result.extra_recommendations)
                        _record_coverage(scout_result)
                except Exception as e:
                    logger.warning(f"Docker Scout scan failed: {e}")
                    _record_coverage(
                        _unscanned_container_result(
                            path, resolved_files, f"Docker Scout scan failed: {e}"
                        )
                    )
            elif GRYPE_SCANNER.is_available():
                logger.info("Docker Scout is not installed, falling back to Grype scanner...")
                try:
                    grype_result = GRYPE_SCANNER.scan(path, files=resolved_files)
                    results.extend(grype_result.findings)
                    _record_coverage(grype_result)
                    logger.info(f"Grype scan completed with {len(grype_result.findings)} findings.")
                except Exception as grype_e:
                    logger.warning(f"Grype fallback failed: {grype_e}")
                    _record_coverage(
                        _unscanned_container_result(
                            path, resolved_files, f"Grype fallback failed: {grype_e}"
                        )
                    )
            else:
                logger.warning("Docker Scout is not installed. See https://docs.docker.com/scout/ for installation")
                _record_coverage(
                    _unscanned_container_result(
                        path, resolved_files,
                        "Neither Docker Scout nor Grype is available"
                    )
                )
        results[findings_before:] = prioritize_container_findings(results[findings_before:])
        _log_stage_done("Container image scan", stage_started, len(results) - findings_before)

    # Run Java dependency vulnerability scanner
    if 'dependencies' in active_scanners:
        stage_started = time.monotonic()
        findings_before = len(results)

        dependency_result = DEPENDENCY_SCANNER.scan(
            path,
            files=dependency_files,
        )

        results.extend(dependency_result.findings)

        extra_recommendations.extend(
            dependency_result.extra_recommendations
        )

        if scan_info is not None:
            scan_info['dependency_manifests_total'] = (
                dependency_result.dependency_manifests_total
            )

            scan_info['dependency_manifests_scanned'] = (
                dependency_result.dependency_manifests_scanned
            )

            scan_info['dependency_coverage'] = (
                dependency_result.dependency_coverage
            )

        if dependency_result.dependency_manifests_total:
            _log_stage_done(
                "Java dependency scan",
                stage_started,
                len(results) - findings_before,
                (
                    f"{dependency_result.dependency_manifests_scanned}/"
                    f"{dependency_result.dependency_manifests_total} "
                    "manifest(s)"
                ),
            )
    
    # Add scanner tag to regex results and normalize paths
    for result in results:
        if 'scanner' not in result:
            result['scanner'] = 'regex'
        
        # Normalize paths to be relative to the scan root
        if 'file' in result and os.path.isabs(result['file']):
            try:
                result['file'] = os.path.relpath(result['file'], path)
            except ValueError:
                # Fallback if path is on a different drive or something
                pass

    # The walks already skip excluded paths; this also catches findings a
    # scanner reports for a file it reached some other way (e.g. a module
    # Checkov followed into an excluded directory).
    results = [r for r in results if not is_excluded(r.get('file', ''))]

    return results, resource_count, extra_recommendations

def prioritize_container_findings(findings):
    """Add EPSS to container findings (scanner/epss.py) and order them worst
    severity first, and within a severity the CVEs most likely to be
    exploited (highest EPSS) first. The text report, PR comments and JSON all
    keep this order."""
    if not findings:
        return findings
    enrich_with_epss(findings)
    return sorted(findings, key=lambda f: (-_CONTAINER_SEVERITY_ORDER.get(str(f.get('severity', '')).lower(), 0),
                                           epss_sort_value(f)))


def _log_stage_done(stage, started, finding_count, detail=None):
    """`<stage> finished in 1m 05s: 12 finding(s)`, so the slow stage stands out in CI logs."""
    extra = f", {detail}" if detail else ""
    logger.info(f"{stage} finished in {format_duration(time.monotonic() - started)}: "
                f"{finding_count} finding(s){extra}")


def scan_file(filepath):
    """
    Scan a single file using regex-based rules.
    
    Args:
        filepath: Path to the file to scan
    
    Returns:
        List of findings
    """
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
            
        # We pass the raw content to the rules engine
        # In a more advanced version, we would parse HCL here
        findings = check_rules(filepath, content)
    except Exception as e:
        logger.warning(f"Could not read file {filepath}: {e}")
    
    return findings

def scan_directory_level(directory, file_paths, rules):
    """
    Run directory-level scans for rules that check across all files.
    This is used for InverseRegexRules that check if something is missing.
    
    Args:
        directory: Directory being scanned
        file_paths: List of all file paths in the directory
        rules: List of all rules to check
    
    Returns:
        List of findings
    """
    from rules.definitions import InverseRegexRule, CompoundInverseRule
    findings = []
    
    # Read all files into a dictionary to keep track of content per file
    file_contents = {}
    all_content = ""
    
    for filepath in file_paths:
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
                file_contents[filepath] = content
                all_content += content + "\n"
        except Exception as e:
            continue
    
    # Only run InverseRegexRules at directory level
    for rule in rules:
        if isinstance(rule, InverseRegexRule):
            # Logic:
            # 1. Check if the required pattern exists GLOBALLY (in all_content)
            # 2. If it exists, then the rule is satisfied.
            # 3. If it does NOT exist, we need to find which files contain the "resource" 
            #    that requires this pattern (e.g., "aws_instance" requires "spot_price")
            
            pattern_found_globally = False
            if rule.pattern:
                pattern_found_globally = re.search(rule.pattern, all_content, re.MULTILINE | re.DOTALL)
            
            if not pattern_found_globally:
                # The required pattern is missing globally.
                # Now find which files contain the resource pattern (trigger).
                if rule.resource_pattern:
                    for filepath, content in file_contents.items():
                        resource_found = re.search(rule.resource_pattern, content, re.MULTILINE | re.DOTALL)
                        if resource_found:
                            # This file has the resource but the required pattern is missing globally.
                            # Find the line number of the resource in this file
                            for i, line in enumerate(content.splitlines()):
                                if re.search(rule.resource_pattern, line):
                                    findings.append({
                                        "file": filepath,
                                        "rule_id": rule.id,
                                        "rule_name": rule.name,
                                        "severity": rule.severity,
                                        "description": rule.description,
                                        "remediation": rule.remediation,
                                        "estimated_savings": rule.estimated_savings,
                                        "line": i + 1,
                                        "match_content": line.strip()
                                    })
                                    break
        elif isinstance(rule, CompoundInverseRule):
            # All required_patterns must be present AND absent_pattern must be missing.
            absent_found = bool(re.search(rule.absent_pattern, all_content, re.MULTILINE | re.DOTALL))
            if absent_found:
                continue
            all_required = all(
                re.search(p, all_content, re.MULTILINE | re.DOTALL)
                for p in rule.required_patterns
            )
            if not all_required:
                continue
            # Conditions met — attach the finding to the first file matching any required pattern.
            for filepath, content in file_contents.items():
                for p in rule.required_patterns:
                    resource_match = re.search(p, content, re.MULTILINE | re.DOTALL)
                    if resource_match:
                        for i, line in enumerate(content.splitlines()):
                            if re.search(p, line):
                                findings.append({
                                    "file": filepath,
                                    "rule_id": rule.id,
                                    "rule_name": rule.name,
                                    "severity": rule.severity,
                                    "description": rule.description,
                                    "remediation": rule.remediation,
                                    "estimated_savings": rule.estimated_savings,
                                    "line": i + 1,
                                    "match_content": line.strip()
                                })
                                break
                        break
                break

    return findings
