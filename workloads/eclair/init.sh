#!/bin/sh

# This script is executed inside the VM by the Nyx fuzzer, or by
# /bedrock-init under bedrock, which sets SMITE_BEDROCK and SMITE_LOG.

set -eu

# Run the Eclair fuzzing harness
export JAVA_HOME=/opt/java/openjdk
export PATH=$PATH:/usr/local/bin:/opt/eclair/bin:$JAVA_HOME/bin

# Nyx's crash handler reports crashes via hypercalls. Bedrock has none, so it
# uses the local handler, whose crash log the scenario reports. Set here since
# the bedrock image comes from `docker export`, which drops the image's ENV.
if [ -n "${SMITE_BEDROCK:-}" ]; then
    export SMITE_CRASH_HANDLER=/jvm-crash-handler.so
else
    export SMITE_NYX=1
    export SMITE_CRASH_HANDLER=/nyx-jvm-crash-handler.so
fi

# JVM tuning for Nyx fuzzing performance. JAVA_OPTS is picked up by
# eclair-node.sh and passed to the JVM.
#
# -XX:TieredStopAtLevel=1: Use only the C1 JIT compiler, skipping C2 compilation
#   entirely. C2 runs expensive optimizations in background threads which get
#   repeated every time we restore the VM snapshot, reducing fuzzing speed.
#
# -javaagent: Coverage agent that instruments bytecode and writes edge counters
#   to AFL shared memory via JNI.
export JAVA_OPTS="-XX:TieredStopAtLevel=1 -javaagent:/eclair-sancov.jar -Djava.library.path=/usr/local/lib"

/eclair-scenario > "${SMITE_LOG:-/init.log}" 2>&1
