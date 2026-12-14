#!/usr/bin/env bash
#
# Create a bedrock sharedir from a smite workload image.
#
# Usage: ./scripts/setup-bedrock.sh <sharedir> <docker-image> <vmlinux>
#
# Environment Variables:
#   BEDROCK_MEM_MB: Guest memory in MB (default: 4096).
#
# Example:
#   ./scripts/setup-bedrock.sh /tmp/smite-ldk-bedrock smite-ldk-ir ~/bedrock/result/vmlinux
#
# Writes <sharedir>/initramfs.cpio.gz, the image's whole filesystem, and
# <sharedir>/bedrock.json, the guest config that smite-bedrock-libnyx and
# `smitebot bench-exec` read. The guest boots the image's /bedrock-init
# (smite-bedrock-sys/guest/init.c), which runs /init.sh, so the image must be
# built from this tree's workloads/<target>/Dockerfile. vmlinux is bedrock's
# patched guest kernel.

set -euo pipefail

if [ $# -ne 3 ]; then
    echo "Usage: $0 <sharedir> <docker-image> <vmlinux>"
    exit 1
fi

SHAREDIR="$1"
DOCKER_IMAGE="$2"
VMLINUX="$3"
MEM_MB="${BEDROCK_MEM_MB:-4096}"

if [ ! -f "$VMLINUX" ]; then
    echo "Error: guest kernel '$VMLINUX' not found."
    exit 1
fi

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

# The guest's clock counts its instructions and its RNG seed is fixed, but the
# kernel spends a different number of instructions decompressing and unpacking
# different initramfs bytes, which moves every later clock reading, timer
# interrupt and thread switch: a crash input found with one build may not crash
# with another. docker create stamps the entries it adds with the current time,
# so clamp mtimes to the image's creation time and keep gzip's header free of
# names and times.
EPOCH=$(date -d "$(docker image inspect -f '{{.Created}}' "$DOCKER_IMAGE")" +%s)

mkdir -p "$SHAREDIR"
docker export "$CONTAINER" | SOURCE_DATE_EPOCH="$EPOCH" "$(dirname "$0")/tar2cpio.py" \
    | gzip -1 -n > "$SHAREDIR/initramfs.cpio.gz"
cat > "$SHAREDIR/bedrock.json" << EOF
{
  "vmlinux": "$(realpath "$VMLINUX")",
  "initramfs": "initramfs.cpio.gz",
  "memory_mb": $MEM_MB,
  "setup_timeout_secs": 600
}
EOF
echo "$SHAREDIR: initramfs $(du -h "$SHAREDIR/initramfs.cpio.gz" | cut -f1), ${MEM_MB} MB guest"
