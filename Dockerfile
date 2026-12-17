# InfraScan Unified Docker Image
# This image can run as both a Web App and a CLI tool.
# Usage (Web): docker run -p 5000:5000 soldevelo/infrascan
# Usage (CLI): docker run -v $(pwd):/scan soldevelo/infrascan [cli-args]

FROM python:3.9-slim

# Install the pinned Syft release for container SBOM generation.
COPY --from=anchore/syft:v1.54.0@sha256:0356562f495d432056237fbea5cbc2d4839c9c75cd500784a66de2e7cc95ca7c /syft /usr/local/bin/syft

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV DEBIAN_FRONTEND=noninteractive

# Set work directory
WORKDIR /opt/infrascan

# Install system dependencies including Docker CLI
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    unzip \
    ca-certificates \
    gnupg \
    lsb-release \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(lsb_release -cs) stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null \
    && apt-get update \
    && apt-get install -y --no-install-recommends docker-ce-cli \
    && curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip" \
    && unzip awscliv2.zip \
    && rm awscliv2.zip \
    && mv aws /aws \
    && /aws/install \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root user and add to docker group.
# chmod o+rX /home/appuser: traversable/readable by any uid, not just
# appuser's own (1000). A caller running this image with `-u <other-uid>`
# (e.g. to make output written to a bind-mounted /scan come out owned by
# their own host user rather than root) otherwise can't reach anything
# under here at all, including grype and docker-scout in .local/bin below,
# and both container scanners then fail with a bare "not installed" with
# no indication the real cause is a directory traversal denial rather than
# the tools being missing. No write bit added; the arbitrary uid only
# needs to read and execute what's already here.
RUN useradd -m appuser && chown -R appuser /opt/infrascan \
    && groupadd -f docker \
    && usermod -aG docker appuser \
    && chmod o+rX /home/appuser

# Install container vulnerability scanners (both Docker Scout and Grype)
RUN mkdir -p /home/appuser/.local/bin && \
    curl -sSfL https://raw.githubusercontent.com/docker/scout-cli/main/install.sh | sh -s -- -b /home/appuser/.local/bin && \
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /home/appuser/.local/bin && \
    chown -R appuser:appuser /home/appuser/.local

# Install OSV-Scanner for dependency vulnerability scanning
ARG OSV_SCANNER_VERSION=2.7.1

RUN set -eu; \
    ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in \
        amd64) CHECKSUM="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8" ;; \
        arm64) CHECKSUM="983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81" ;; \
        *) echo "Unsupported OSV-Scanner architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${ARCH}" \
        -o /tmp/osv-scanner; \
    echo "${CHECKSUM}  /tmp/osv-scanner" | sha256sum -c -; \
    install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner; \
    rm /tmp/osv-scanner

# Prepare a local Maven vulnerability database for offline fallback.
# Online scans remain the default. The bundled database is a snapshot
# from image build time and may not include the latest advisories.
ENV OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/osv-cache

RUN set -eu; \
    mkdir -p /opt/osv-cache /tmp/osv-bootstrap; \
    printf '%s\n' \
        'org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath' \
        'empty=' \
        > /tmp/osv-bootstrap/gradle.lockfile; \
    status=0; \
    osv-scanner scan source \
        --format json \
        --all-packages \
        --no-resolve \
        --offline-vulnerabilities \
        --download-offline-databases \
        -L /tmp/osv-bootstrap/gradle.lockfile \
        > /tmp/osv-bootstrap/result.json \
        || status=$?; \
    case "$status" in \
        0|1) ;; \
        *) exit "$status" ;; \
    esac; \
    test -s /opt/osv-cache/osv-scalibr/Maven/all.zip; \
    chmod -R a+rX /opt/osv-cache; \
    rm -rf /tmp/osv-bootstrap

# Install Python dependencies
COPY --chown=appuser:appuser requirements.txt /opt/infrascan/
RUN pip install --no-cache-dir -r requirements.txt && \
    pip uninstall -y pyston-lite pyston-lite-autoload || true && \
    find /usr/local/lib/python3.9/site-packages/ -name "*pyston*.pth" -delete || true

# Copy project files
COPY --chown=appuser:appuser . /opt/infrascan/

# Add local bin to path for appuser
ENV PATH="/home/appuser/.local/bin:${PATH}"

# Prepare entrypoint script and install CLI launcher
RUN chmod +x /opt/infrascan/entrypoint.sh && chown appuser:appuser /opt/infrascan/entrypoint.sh && \
    chmod +x /opt/infrascan/pipe/pipe.sh && chown appuser:appuser /opt/infrascan/pipe/pipe.sh && \
    printf '#!/bin/bash\npython /opt/infrascan/cli.py "$@"\n' > /usr/local/bin/infrascan && \
    chmod +x /usr/local/bin/infrascan

# Mount point for user code when running as CLI
VOLUME ["/scan"]

# Default port for web mode
EXPOSE 5000

# Use non-root user for security. (A Bitbucket pipe container runs in its
# own isolated user namespace, separate from the one regular Bitbucket
# script steps run in -- confirmed live: a pre-provisioned `caches:`
# directory that regular steps see as root:root shows up owned by the
# unmapped overflow identity (65534/nobody) from inside a pipe, and even
# uid=0 there gets "Operation not permitted" trying to chmod it. Root has no
# special privilege outside its own namespace's mapped UID range, so running
# this image as root buys pipes nothing -- the actual fix lives in the
# calling bitbucket-pipelines.yml, not here. See docs/BITBUCKET_PIPELINE.md.)
USER appuser

# Entrypoint handles switching between web and cli
ENTRYPOINT ["/opt/infrascan/entrypoint.sh"]

# Default command for entrypoint (starts CLI scan)
CMD ["cli"]
