#!/bin/sh

# This script is executed inside the VM by the Nyx fuzzer, or by
# /bedrock-init under bedrock, which sets SMITE_BEDROCK and SMITE_LOG.

set -eu

# Run the LDK fuzzing harness
export PATH=$PATH:/usr/local/bin

# Nyx's crash handler reports crashes via hypercalls. Bedrock has none, so it
# uses the local handler, whose crash log the scenario reports. Set here since
# the bedrock image comes from `docker export`, which drops the image's ENV.
if [ -n "${SMITE_BEDROCK:-}" ]; then
    export SMITE_CRASH_HANDLER=/crash-handler.so
else
    export SMITE_NYX=1
    export SMITE_CRASH_HANDLER=/nyx-crash-handler.so
fi

/ldk-scenario > "${SMITE_LOG:-/init.log}" 2>&1
