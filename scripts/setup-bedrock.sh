#!/usr/bin/env bash
#
# Pack a smite workload image into an initramfs for bedrock.
#
# Usage: ./scripts/setup-bedrock.sh <docker-image> <out.cpio.gz>
#
# Example:
#   ./scripts/setup-bedrock.sh smite-ldk-ir /tmp/smite-ldk-ir.cpio.gz
#
# The image's whole filesystem becomes the guest's root, and the guest boots
# its /bedrock-init (smite-bedrock-sys/guest/init.c), which runs /init.sh. The
# image must be built from this tree's workloads/<target>/Dockerfile.

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <docker-image> <out.cpio.gz>"
    exit 1
fi

DOCKER_IMAGE="$1"
OUT="$2"

if ! docker image inspect "$DOCKER_IMAGE" > /dev/null 2>&1; then
    echo "Error: Docker image '$DOCKER_IMAGE' not found."
    echo "Build it first with: smitebot build --target <target> --scenario <scenario>"
    exit 1
fi

CONTAINER=$(docker create "$DOCKER_IMAGE")
trap 'docker rm -f "$CONTAINER" > /dev/null' EXIT

if ! docker cp "$CONTAINER:/bedrock-init" - > /dev/null 2>&1; then
    echo "Error: $DOCKER_IMAGE has no /bedrock-init; rebuild it from this tree."
    exit 1
fi

docker export "$CONTAINER" | "$(dirname "$0")/tar2cpio.py" | gzip -1 > "$OUT"
echo "$OUT: $(du -h "$OUT" | cut -f1)"
