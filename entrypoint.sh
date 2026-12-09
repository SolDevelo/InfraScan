#!/bin/bash
set -e

# InfraScan Entrypoint Script

# Explicit CLI mode.
if [ "$1" = "cli" ]; then
    shift
    if [ $# -eq 0 ] && [ -n "$BITBUCKET_CLONE_DIR" ]; then
        # Bitbucket invokes the image with its default CMD and
        # provides pipe configuration through environment variables.
        exec /opt/infrascan/pipe/pipe.sh
    fi
    exec python /opt/infrascan/cli.py "$@"
fi

# Explicit pipe mode.
if [ "$1" = "pipe" ]; then
    shift
    exec /opt/infrascan/pipe/pipe.sh "$@"
fi

# Allow existing system commands.
if command -v "$1" >/dev/null 2>&1; then
    exec "$@"
fi

# Default CLI execution.
if [ $# -eq 0 ] && [ -n "$BITBUCKET_CLONE_DIR" ]; then
    exec /opt/infrascan/pipe/pipe.sh
fi

echo "Running InfraScan CLI..."
exec python /opt/infrascan/cli.py "$@"
