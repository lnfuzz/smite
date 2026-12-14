#!/bin/sh

# This script is executed inside the VM by the Nyx fuzzer, or by
# /bedrock-init under bedrock, which sets SMITE_BEDROCK and SMITE_LOG.

set -eu

# Run the CLN fuzzing harness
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

# ASan options for CLN binaries (instrumented with -fsanitize=address):
#   abort_on_error=1  - call abort() on errors, triggering the crash handler
#   log_path          - write error details to file for crash handler to read
#   symbolize=0       - skip symbolization to maximize the chances of winning
#                       the race against snapshot reset. llvm-symbolizer can
#                       take hundreds of ms to run, which would likely cause the
#                       snapshot to reset before the crash is reported.
export ASAN_OPTIONS=abort_on_error=1:log_path=/tmp/asan.log:symbolize=0

/cln-scenario > "${SMITE_LOG:-/init.log}" 2>&1
