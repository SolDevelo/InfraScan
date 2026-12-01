# InfraScan Unreleased Release Notes

## Java dependency vulnerability scanning (ISE-709)

- Added the `dependencies` scanner for Java libraries using
  OSV-Scanner 2.7.1, with checksum-verified installation in Docker.
- Included Java dependency scanning in `comprehensive`.
- Added Maven POM and Gradle lockfile scanning, plus static
  extraction of supported dependencies from Gradle build files
  and version catalogs.
- Added Maven direct-only and offline fallbacks, using a local
  vulnerability database bundled in the Docker image.
- Added explicit reporting of partial, direct-only and unscanned
  dependency coverage.
- Added a Dependency Security grade, normalized vulnerability
  findings, baseline comparison and existing failure thresholds.
- Integrated dependency findings into CLI reports, GitHub Actions
  and Bitbucket Code Insights.
- Updated scanner trigger patterns and the GitHub baseline
  cache namespace to account for Java dependency scanning.
- Added regression tests and recorded OSV response fixtures.

## Limitations

- Maven dependencies whose versions are supplied exclusively by
  an imported BOM may remain unresolved in OSV-Scanner 2.7.1.
- Gradle scans without lockfiles cover supported explicitly
  versioned direct dependencies only.
- Offline scans use a database snapshot that may be older than
  the current online vulnerability database.
- Maven resolution can contact repositories declared in POM files.
- Existing explicit baselines should be regenerated before
  comparing Java dependency findings.

Maven and Gradle build scripts are not executed.
Other dependency ecosystems are outside the scope of this change.
