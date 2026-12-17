"""Generate CycloneDX SBOMs for container images using Syft."""

import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from scanner.image_utils import (
    drop_ignored_images,
    extract_images_from_compose,
    extract_images_from_kubernetes,
    filter_container_files,
    find_compose_files,
    find_kubernetes_files,
    image_scan_timeout,
    perform_all_logins,
    unresolved_image_reason,
)

logger = logging.getLogger(__name__)


class SbomError(RuntimeError):
    """Raised when an image SBOM cannot be generated."""


def sbom_filename(image: str) -> str:
    """Return a safe and deterministic filename for an image reference."""
    name = re.sub(r"[^a-zA-Z0-9._-]+", "_", image)
    name = name.strip("._-")[:150] or "image"
    digest = hashlib.sha256(image.encode("utf-8")).hexdigest()[:16]
    return f"{name}-{digest}.cdx.json"


def collect_images(
    directory_path: str,
    files: Optional[List[str]] = None,
) -> Dict[str, List[tuple]]:
    """Collect unique container images and their source references."""
    if files is not None:
        compose_files, k8s_files = filter_container_files(files)
    else:
        compose_files = find_compose_files(directory_path)
        k8s_files = find_kubernetes_files(directory_path)

    images = {}

    for source_file in compose_files:
        for image, line in extract_images_from_compose(
            source_file, directory_path
        ):
            entry = (source_file, line)
            if entry not in images.setdefault(image, []):
                images[image].append(entry)

    for source_file in k8s_files:
        for image, line in extract_images_from_kubernetes(source_file):
            entry = (source_file, line)
            if entry not in images.setdefault(image, []):
                images[image].append(entry)

    return drop_ignored_images(images)


def _format_syft_error(stderr: str, returncode: int) -> str:
    """Preserve diagnostic messages while removing common credential values."""
    messages = []
    for line in stderr.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            messages.append(line)
            continue
        if isinstance(record, dict):
            for key in ("msg", "message", "error", "reason", "detail"):
                value = record.get(key)
                if isinstance(value, str) and value.strip():
                    messages.append(value.strip())
                    break
        else:
            messages.append(line)

    reason = "\n".join(messages) or f"Syft exited with code {returncode}"
    secrets = {
        value for key, value in os.environ.items()
        if value and re.search(
            r"(?:PASSWORD|PASSWD|TOKEN|SECRET|API_KEY|ACCESS_KEY|AUTHORIZATION)",
            key, re.IGNORECASE,
        )
    }
    for secret in sorted(secrets, key=len, reverse=True):
        reason = reason.replace(secret, "[REDACTED]")
    reason = re.sub(r"(?i)(https?://)[^/\s@]+@", r"\1[REDACTED]@", reason)
    reason = re.sub(
        r"(?i)([?&](?:access_token|token|password|api_key|signature)=)[^&\s\"']+",
        r"\1[REDACTED]", reason,
    )
    reason = re.sub(
        r"(?i)(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+",
        r"\1[REDACTED]", reason,
    )
    return reason


def generate_image_sbom(image: str, output_dir: Path) -> Path:
    """Generate and atomically save a CycloneDX JSON document."""
    reason = unresolved_image_reason(image)
    if reason:
        raise SbomError(reason)

    timeout = image_scan_timeout()

    command = [
        "syft",
        "scan",
        "--from", "docker",
        "--from", "registry",
        "-o", "cyclonedx-json",
        "--", image,
    ]

    try:
        with tempfile.TemporaryDirectory(prefix="infrascan-syft-") as cache_dir:
            env = os.environ.copy()
            env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
            env["SYFT_CACHE_DIR"] = cache_dir
            env["TMPDIR"] = cache_dir
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout,
                env=env,
            )
    except FileNotFoundError as error:
        raise SbomError("Syft is not installed") from error
    except subprocess.TimeoutExpired as error:
        raise SbomError(
            f"SBOM generation timed out after {timeout}s"
        ) from error

    if result.returncode != 0:
        raise SbomError(_format_syft_error(result.stderr, result.returncode))

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise SbomError("Syft returned invalid JSON") from error

    if (
        not isinstance(data, dict)
        or data.get("bomFormat") != "CycloneDX"
        or not isinstance(data.get("specVersion"), str)
        or not data["specVersion"]
        or not isinstance(data.get("components", []), list)
    ):
        raise SbomError("Syft returned an invalid CycloneDX document")

    destination = output_dir / sbom_filename(image)
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_dir,
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            json.dump(data, temporary, ensure_ascii=False, indent=2)
            temporary.write("\n")

        os.chmod(temporary_path, 0o644)
        os.replace(temporary_path, destination)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

    return destination


def generate_sboms(
    directory_path: str,
    output_dir: str,
    files: Optional[List[str]] = None,
) -> List[Dict[str, str]]:
    """Generate one SBOM per unique image and return generation failures."""
    images = collect_images(directory_path, files)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)

    if not images:
        logger.info("No container images found for SBOM generation.")
        return []

    resolved_images = [
        image for image in images
        if not unresolved_image_reason(image)
    ]

    if resolved_images:
        perform_all_logins(resolved_images)

    failures = []

    for index, (image, references) in enumerate(images.items(), start=1):
        source_file = os.path.relpath(references[0][0], directory_path)

        logger.info(
            "Generating SBOM (%s/%s): %s (%s)",
            index, len(images), image, source_file,
        )

        try:
            path = generate_image_sbom(image, destination)
        except (SbomError, OSError, UnicodeError) as error:
            reason = str(error) or type(error).__name__

            failures.append({
                "image": image,
                "file": source_file,
                "reason": reason,
            })

            logger.warning(
                "Could not generate SBOM for %s (%s): %s",
                image, source_file, reason,
            )
            continue

        logger.info("SBOM saved to: %s", path)

    logger.info(
        "SBOM generation completed: %s/%s image(s).",
        len(images) - len(failures), len(images),
    )

    return failures
