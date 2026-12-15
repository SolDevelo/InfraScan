"""Common interface implemented by all security/vulnerability scanners."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, List, Optional


@dataclass
class ScanResult:
    """Normalized output of a Scanner.scan() call."""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    extra_recommendations: List[str] = field(default_factory=list)
    auth_failed: bool = False
    # Container scanners: images that were found but couldn't be scanned
    # ({'image', 'file', 'reason'}), and how many images there were in total --
    # a failed pull otherwise looks exactly like a clean image.
    unscanned_images: List[Dict[str, str]] = field(default_factory=list)
    images_total: int = 0
    # How many images were actually scanned (clean ones included) -- the
    # container grade's denominator. None when the scanner doesn't track it.
    images_scanned: Optional[int] = None
    # Dependency scanner coverage information.
    dependency_manifests_total: int = 0
    dependency_manifests_scanned: Optional[int] = None
    dependency_coverage: List[Dict[str, str]] = field(default_factory=list)

class Scanner(ABC):
    """Common interface for all scanners (Checkov, Grype, Docker Scout, ...)."""

    name: str

    TRIGGER_PATTERNS: ClassVar[List[str]] = []
    """Glob patterns (repo-relative) whose presence in a PR diff triggers this scanner."""

    CI_SEVERITY_LIMITS: ClassVar[Dict[str, Optional[int]]] = {
        # Maximum findings to surface per severity in step summary / PR comment.
        # None = show all.  0 = omit the severity entirely from CI output.
        "critical": None,
        "high":     None,
        "medium":   10,
        "low":      0,
        "info":     0,
    }
    """Per-severity display limits for CI output channels.

    Subclasses override only the keys that differ from these defaults.
    The formatter (format_ci_summary_md) reads these values — nothing is
    hardcoded in the formatter itself.
    """

    @abstractmethod
    def is_available(self) -> bool:
        """Check if the scanner's underlying tool is installed and available."""

    @abstractmethod
    def scan(self, directory_path: str, files: Optional[List[str]] = None, **options) -> ScanResult:
        """Run the scan and return normalized findings."""
