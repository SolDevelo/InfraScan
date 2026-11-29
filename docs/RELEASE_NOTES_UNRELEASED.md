# InfraScan Unreleased Notes

## Highlights

- **Optional failure on unscanned container images (#52).** Added the `--fail-on-unscanned-images` CLI flag, `fail-on-unscanned-images` GitHub Action input and `FAIL_ON_UNSCANNED_IMAGES` Bitbucket pipe variable. When enabled, InfraScan generates the report, logs each unscanned image with its source file and failure reason, and exits with code 1. The option works independently of `--fail-on`. The existing warning-only behavior remains the default for backward compatibility. Both Grype and Docker Scout are supported, and intentionally ignored images do not count as unscanned.