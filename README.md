# Smite

Smite is a coverage-guided fuzzing framework for Lightning Network implementations, derived from [fuzzamoto](https://github.com/dergoegge/fuzzamoto).

## Supported Targets

- [LND](https://github.com/lightningnetwork/lnd)
- [LDK](https://github.com/lightningdevkit/ldk-node)
- [CLN](https://github.com/ElementsProject/lightning)
- [Eclair](https://github.com/ACINQ/eclair)

## Prerequisites

- x86_64 architecture
- Modern Linux operating system
- Docker
- Rust toolchain
- tmux
- [AFL++](https://github.com/AFLplusplus/AFLplusplus) built from source with Nyx mode

## Quick Start

Fuzzing campaigns are managed with [`smitebot`](smitebot/README.md). Run the commands below from the root of the smite repository.

```bash
# Install smitebot
cargo install --path smitebot

# Enable the KVM VMware backdoor (required for Nyx)
./scripts/enable-vmware-backdoor.sh
```

Create a campaign config, choosing a target (`lnd`, `ldk`, `cln`, or `eclair`) and a scenario (`encrypted_bytes`, `noise`, `init`, or `ir`):

```toml
# campaign.toml
target = "lnd"
scenario = "encrypted_bytes"
aflpp_path = "/home/user/AFLplusplus"
smite_dir = "."
runners = 8
output_dir = "/tmp/smite-out"
sharedir = "/tmp/smite-nyx"
```

See [`smitebot/sample-campaign.toml`](smitebot/sample-campaign.toml) for all config options.

```bash
# Check host prerequisites
smitebot doctor campaign.toml

# Build the Docker image, create the Nyx sharedir, and start fuzzing
smitebot start campaign.toml
```

`smitebot start` launches one AFL++ instance per runner in a tmux session and prints the campaign ID (e.g., `lnd-encrypted_bytes-1767225600`) used by the other commands:

```bash
# Show the campaign's live dashboard
smitebot status <campaign-id>

# Stop the campaign
smitebot stop <campaign-id>
```

### IR Scenario

The `ir` scenario uses structured IR programs instead of raw byte inputs, with a custom AFL++ mutator. `smitebot` automatically sets the needed flags and environment variables for this scenario.

To print an IR input in readable form:

```bash
smitebot print-ir <input>
```

## Running Modes

### Nyx Mode

Uses the [Nyx hypervisor](https://nyx-fuzz.com/) for fast snapshot-based fuzzing.
AFL++ manages the fuzzing loop and coverage feedback. This is the mode `smitebot start` runs.

### Bedrock Mode (experimental)

Runs scenarios under [bedrock](https://github.com/oss-garage/bedrock), a deterministic hypervisor that forks a copy-on-write VM from the snapshot for every input, so a run always behaves the same.
It needs a bare-metal Intel host with `bedrock.ko` loaded and bedrock's patched guest `vmlinux`.

```bash
smitebot build --target ldk --scenario ir
./scripts/setup-bedrock.sh /tmp/smite-ldk-bedrock smite-ldk-ir <bedrock>/result-guest-kernel/vmlinux
cargo build --release -p smite-bedrock -p smite-bedrock-libnyx -p smite-ir-mutator
```

`smite-bedrock` replays inputs, checks that repeated runs agree, and reports execs/s:

```bash
./target/release/smite-bedrock --repeat 3 /tmp/smite-ldk-bedrock /tmp/smite-out/0/queue
```

`smite-bedrock-libnyx` builds a `libnyx.so` that runs the sharedir under bedrock, so AFL++'s Nyx mode fuzzes it unchanged once `AFL_PATH` points at it:

```bash
AFL_PATH=$PWD/target/release \
AFL_CUSTOM_MUTATOR_LIBRARY=$PWD/target/release/libsmite_ir_mutator.so \
AFL_CUSTOM_MUTATOR_ONLY=1 AFL_FRAMESHIFT_DISABLE=1 \
    afl-fuzz -X -t 2000 -i <seeds> -o /tmp/smite-out -- /tmp/smite-ldk-bedrock
```

`-t` is guest virtual time. For a full campaign, add a `[bedrock]` table to the config and run `smitebot start` as for Nyx; see [smitebot/README.md](smitebot/README.md#bedrock).

### Local Mode

This mode runs without a hypervisor and is used to reproduce and debug crashes.

#### Reproducing Crashes

When AFL++ finds a crash, replay it against the campaign's Docker image:

```bash
smitebot reproduce <campaign-id> -i /tmp/smite-out/<runner>/crashes/<crashing-input>
```

### Coverage Report Mode

Generate an HTML coverage report showing which parts of the target were exercised by a fuzzing corpus:

```bash
# Merge and minimize the corpora of all runners
smitebot corpus minimize <campaign-id> -o /tmp/smite-corpus

# Generate coverage report
./scripts/coverage-report.sh lnd encrypted_bytes /tmp/smite-corpus

# View the report
firefox ./lnd-encrypted_bytes-coverage-report/html/index.html
```

Minimizing keeps only inputs that add AFL++ edge coverage, which makes the report much faster to generate. To report on the full corpus instead, use `smitebot corpus merge <campaign-id> -o /tmp/smite-corpus`.

## Project Structure

```
smite/              # Core Rust library (runners, scenarios, noise protocol, BOLT messages)
smitebot/           # Automation CLI for fuzzing campaign orchestration
smite-ir/           # IR types, generators, and mutators for structured fuzzing programs
smite-ir-mutator/   # AFL++ custom mutator cdylib for IR programs
smite-nyx-sys/      # Nyx FFI bindings
smite-bedrock-sys/  # Bedrock guest agent and init
smite-bedrock/      # Boots a workload image under bedrock and replays inputs
smite-bedrock-libnyx/ # libnyx.so for AFL++'s Nyx mode, backed by bedrock
smite-scenarios/    # Scenario implementations and target binaries
workloads/
  lnd/              # LND fuzzing workload (Dockerfile, init script)
  ldk/              # LDK fuzzing workload (Dockerfile, init script, ldk-node wrapper)
  cln/              # CLN fuzzing workload (Dockerfile, init script)
  eclair/           # Eclair fuzzing workload (Dockerfile, init script, instrumentation agent)
scripts/
  setup-nyx.sh              # Helper to create Nyx sharedirs
  setup-bedrock.sh          # Create a bedrock sharedir from a workload image
  tar2cpio.py               # Convert a tar stream to an initramfs cpio, keeping hard links
  enable-vmware-backdoor.sh # Enable KVM VMware backdoor for Nyx
  coverage-report.sh        # Generate a coverage report for any scenario
  symbolize-crash.sh        # Symbolize CLN crash report stack traces
```
