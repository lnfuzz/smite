# smitebot

`smitebot` is the Smite automation CLI. It orchestrates fuzzing campaigns against Lightning Network implementations using AFL++ under Nyx or bedrock, reducing multi-step manual workflows to single commands.

## Install

```bash
cargo install --path smitebot
```

## Configuration

Campaign settings are stored in a TOML file. See [`sample-campaign.toml`](sample-campaign.toml) for a complete example.

| Field          | Required | Description                                                                               |
| -------------- | -------- | ----------------------------------------------------------------------------------------- |
| `target`       | yes      | Lightning implementation to fuzz (`lnd`, `cln`, `ldk`, or `eclair`).                      |
| `scenario`     | yes      | Scenario binary selected by the workload Dockerfile.                                      |
| `aflpp_path`   | yes      | Path to the AFL++ source tree.                                                            |
| `smite_dir`    | yes      | Path to the smite repository root.                                                        |
| `runners`      | yes      | Number of parallel AFL++ instances to launch (must be at least 1).                        |
| `seed_dir`     | no       | Directory containing seed inputs; omit to start from an empty corpus.                     |
| `output_dir`   | yes      | AFL++ output directory for findings and stats.                                            |
| `sharedir`     | yes      | Nyx or bedrock shared directory path; created automatically by `smitebot start`.          |
| `image`        | no       | Docker image tag override; defaults to `smite-<target>-<scenario>`.                       |
| `tmux_session` | no       | Custom tmux session name; defaults to the campaign ID. Must not contain `:`, `.`, or `#`. |
| `afl_env`      | no       | Extra environment variables passed to AFL++ instances.                                    |
| `afl_flags`    | no       | Extra CLI flags appended to `afl-fuzz`.                                                   |
| `nyx_log`      | no       | Write each runner's Nyx hprintf output to `<output_dir>/<id>/nyx.log` (default `false`).  |
| `[bedrock]`    | no       | Fuzz under bedrock instead of Nyx; see [Bedrock](#bedrock).                               |

Only runner 0 boots the VM and runs the scenario setup. The other runners start from its snapshot. With only `nyx_log` set, runner 0's `nyx.log` has the boot and Nyx agent init output, and the scenario's output if setup fails. The other runners' logs stay empty unless a scenario process dies without reporting to Nyx.

To log the scenario too, export `SMITE_NYX_LOG=1` in the workload's `init.sh`. Runner 0 then logs setup and fuzzing, and the other runners log fuzzing.

### Bedrock

A `[bedrock]` table runs the campaign under [bedrock](https://github.com/oss-garage/bedrock), a deterministic hypervisor, instead of Nyx. It needs a bare-metal Intel host with `bedrock.ko` loaded; `smitebot doctor campaign.toml` checks it.

| Field       | Required | Description                                                                 |
| ----------- | -------- | --------------------------------------------------------------------------- |
| `vmlinux`   | yes      | bedrock's patched guest kernel.                                             |
| `memory_mb` | no       | Guest memory per runner in MB; defaults to 4096, or 8192 for `eclair`.      |

```toml
[bedrock]
vmlinux = "/home/user/bedrock/result/vmlinux"
```

The runners are the same `afl-fuzz -Y` processes as under Nyx: `smitebot start` builds `smite-bedrock-libnyx` and sets `AFL_PATH` so AFL++ loads it in place of its own `libnyx.so`, and prepares the sharedir with `scripts/setup-bedrock.sh`. A bedrock checkpoint can't be shared across processes, so every runner boots its own guest and reserves its `memory_mb` of RAM up front; `start` refuses a campaign whose runners don't fit in available memory. `-t` timeouts count guest virtual time. `nyx_log` gets the guest console, with the scenario's logs included.

## Commands

### smitebot start

Launches a fuzzing campaign. Builds the Docker image, sets up the Nyx or bedrock sharedir, spawns parallel AFL++ instances inside a tmux session (one window per runner), and attaches to the session.

```bash
smitebot start campaign.toml
```

Each runner gets a deterministic strategy distribution. The primary runner (0)
runs AFL++'s default schedule with no modifiers; secondaries carry the schedule
and mutation modifiers below. The power schedule is round-robin by index; the
remaining modifiers are spread across secondaries by a fixed hash of the runner
index, so a given runner always draws the same flags:
- Power schedule (`-p`, secondaries only): round-robin across `explore`, `fast`, `coe`, `lin`, `quad`, `exploit`, `rare`
- `-a binary`: ~70% of secondaries (wire messages are binary; hints AFL++ to use binary mutation strategies)
- `-P` (fixed mutation strategy): `explore` ~40% / `exploit` ~20% of secondaries
- `-L 0` (MOpt mode): ~10% of secondaries; skipped when a custom mutator is set (incompatible with MOpt)
- `-Z` (sequential queue selection): ~10% of secondaries
- `AFL_DISABLE_TRIM`: ~60% of secondary runners
- `AFL_FINAL_SYNC`: primary runner only
- `AFL_IMPORT_FIRST`: enabled when runner count < 16
- `AFL_TESTCACHE_SIZE`: auto-sized from available RAM

For IR scenarios (scenario names starting with `ir`), the required AFL++ custom mutator environment variables are injected automatically. User `afl_env` values override strategy defaults.

`start` begins fresh campaigns only. If `output_dir` already holds a prior run's `fuzzer_stats`, it exits with an error instead of resuming (resume is not yet supported).

After spawning, startup is verified by polling for `fuzzer_stats` files. Because AFL++ writes `fuzzer_stats` only after calibrating every seed (minutes under Nyx), a runner is reported as failed the moment its tmux window exits rather than after a fixed timeout; the poll otherwise waits up to a generous ceiling (10 min) for a runner that stays alive but never starts. On failure, the tmux session is preserved with `remain-on-exit` so error output can be inspected.

Campaign state is saved to `~/.smitebot/runs/<campaign-id>/state.json` for use by future `stop` and `status` commands.

### smitebot stop

Stops a running campaign: reaps every runner's process group — afl-fuzz and its Nyx QEMU child, which shares the group; a bedrock VM runs inside afl-fuzz itself — tears down the tmux session, and records the stop time in `state.json`.

```bash
smitebot stop <campaign-id>
```

`<campaign-id>` is the directory name under `~/.smitebot/runs` (printed by `smitebot start`). 

### smitebot status

Reports the status of a campaign. Detects whether the campaign is still running (its tmux session is alive) and adapts:

```bash
smitebot status <campaign-id>
smitebot status <campaign-id> --summary
```

- `--summary`: Print a one-shot text summary to the terminal instead of attaching to the live dashboard.
- `<campaign-id>` is the directory name under `~/.smitebot/runs` (printed by `smitebot start`).

### smitebot bench-exec

Benchmarks Nyx execution speed by running a single input through the target's VM many times. Each execution is a snapshot restore plus one target run, so the results isolate VM/snapshot and target speed from AFL++'s mutation and scheduling overhead.

```bash
smitebot bench-exec campaign.toml
smitebot bench-exec campaign.toml --input testcase.bin --iterations 5000
```

- `--input`: Input file to execute repeatedly. Defaults to a single `0x00` byte. The default is handy for quickly measuring performance gains that come from the target itself rather than a specific test case: every exec still does the live-target ping-pong the executor uses to confirm the VM is up, so it exercises that path. It's a fast way to check improvements like JVM warmup/optimization.
- `-n`, `--iterations`: Number of timed executions per run (default `1000`).
- `-r`, `--repeat`: Number of full boot+measure runs to average over (default `1`). Each run boots a fresh VM, so repeats capture boot- and snapshot-level variance a single run cannot.
- `--worker-id`: Nyx worker id, which namespaces the VM's workdir files (default `0`).
- `--cpu`: CPU to pin the benchmark and its VM to (defaults to `--worker-id`). libnyx does no CPU binding of its own, so `bench-exec` sets its own affinity before booting and QEMU inherits it, the same way `afl-fuzz` does. On a hybrid CPU, pin to a core of the type you mean to measure: a P-core and an E-core give materially different numbers.
- `--max-input-size`: Input buffer size in bytes for the VM, which must be a multiple of 4096 (QEMU-Nyx asserts the payload buffer is page-aligned). Defaults to `1048576`, AFL++'s `MAX_FILE` and therefore the buffer a real campaign runs with.
- `-t`, `--timeout`: Per-execution timeout in seconds; an exec that runs longer is counted as timed out (default `2`).
- `--no-build`: Skip building the image and setting up the sharedir; reuse an existing one.

Like `start`, `bench-exec` builds the Docker image and sets up the Nyx sharedir before running, so it works from a clean checkout. Pass `--no-build` to skip that and reuse an already-prepared sharedir (`sharedir/config.ron`) from a prior `start`, `bench-exec`, or `scripts/setup-nyx.sh`. Either way it needs `libnyx.so` under `aflpp_path`, which it loads at runtime the same way `afl-fuzz` does.

Booting the VM is what pays for target init and root snapshot creation: libnyx does not return from boot until the guest has reached its ready-to-fuzz state, so that cost is timed on its own. Every execution after that is a snapshot restore plus one target run; they are all timed together and reported as steady-state throughput:

```
Smite Nyx benchmark
  target:      ldk/ir
  sharedir:    /tmp/smite-nyx
  input size:  406 bytes
  input buffer:1048576 bytes
  iterations:  100
  repeats:     1

  boot + snapshot creation: 4.056 s
  steady-state (snapshot restore + target run):
    execs/sec: 8.8
    exec time: 11.324 s
    latency:   min 106.16 ms  mean 113.24 ms  median 113.84 ms  p99 116.02 ms  max 116.06 ms
    input execution: mean 109.35 ms  median 110.31 ms   (guest runtime)
    nyx overhead:    mean 3.89 ms  median 4.00 ms   (restore + reset + ipc; 4045 dirty pages/exec)
    failed iterations: 0 / 100
    coverage determinism: 84.8% stable (2808 / 18456 edges fluctuated)
```

Each per-exec latency is split into two parts read from libnyx's auxiliary buffer:

- **input execution** is the guest runtime the target actually spent processing the input, measured inside the VM. This is the "true" cost of the input; use it to tell whether a change made the target's own work faster.
- **nyx overhead** is the wall time minus that guest runtime: snapshot restore/reset plus hypercall round-trips. `dirty pages/exec` is the number of pages restored each execution, the main driver of that overhead, so a change that dirties more memory (e.g. spawning a process per block) shows up as both higher overhead and more dirty pages.

`coverage determinism` reports how reproducible the target's edge coverage is across the identical executions. Each execution's AFL coverage bitmap is captured and its per-edge hit counts are bucketed with AFL's count classes; an edge whose bucketed count is not identical across all executions is counted as fluctuated, and the denominator is the edges hit at least once. High determinism (close to 100%) means the same input reliably reaches the same code; fluctuation points to nondeterminism (uninitialized memory, timing-dependent branches, ASLR, background threads) that adds noise to the fuzzer's coverage signal. Bucketing means benign loop-trip jitter is not counted.

With a `[bedrock]` table, `bench-exec` boots a bedrock guest instead, and every execution runs in a fresh fork of its checkpoint:

```
Smite bedrock benchmark
  target:      ldk/ir
  sharedir:    /home/erick/smite-bedrock-test/sd-ldk
  input size:  1 bytes
  iterations:  1000
  repeats:     1

  boot + checkpoint: 2.986 s wall, 7.008 s virtual
  steady-state (fork + target run):
    execs/sec: 242.4
    exec time: 4.125 s
    latency:    min 3.82 ms  mean 4.13 ms  median 3.95 ms  p99 5.67 ms  max 23.38 ms
    guest time: min 122.2 µs  mean 122.2 µs  median 122.2 µs  p99 122.2 µs  max 122.2 µs
      (guest time: virtual, retired instructions at the emulated TSC rate)
    failed iterations: 0 / 1000
    coverage determinism: 100.0% stable (0 / 2457 edges fluctuated)
```

In place of Nyx's input execution and overhead split, which comes from QEMU-Nyx's aux buffer, it reports **guest time**: bedrock's virtual clock, which counts retired instructions at its emulated TSC rate, so it measures the target's own work without host noise. `--timeout` is virtual time too, `--max-input-size` does not apply (the guest sizes its own buffer), and `--worker-id` only picks the default `--cpu`.

With `--repeat` greater than 1 each run is reported separately, followed by an aggregate (mean, stddev, and range of execs/sec across runs; coverage determinism is pooled over all runs).

`failed iterations` counts executions that ended in a crash, timeout, or error rather than a clean run; a non-zero count means the input is not a clean steady-state case and the numbers are skewed.

### smitebot config

Validates a campaign configuration file, reports the resolved settings, and checks that referenced paths exist on disk.

```bash
smitebot config campaign.toml
smitebot config campaign.toml --json
```

- `--json`: Emit machine-readable JSON output. Both success and error paths produce valid JSON.

### smitebot build

Builds Smite workload Docker images. Accepts a campaign config file or standalone CLI flags. When both are provided, CLI flags override config values.

```bash
smitebot build --target lnd --scenario encrypted_bytes
smitebot build campaign.toml
smitebot build campaign.toml --target cln
smitebot build campaign.toml --coverage --no-cache
```

- `--target`: Target implementation to build. Required when no config file is provided.
- `--scenario`: Scenario binary for the workload Dockerfile. Required when no config file is provided.
- `--smite-dir`: Path to the smite repository root; defaults to `.` when no config file is provided.
- `--coverage`: Build a coverage-instrumented image.
- `--image`: Docker image tag; overrides the config value and the default naming convention.
- `--no-cache`: Perform a clean rebuild without using cached Docker layers.

Image tags follow the Smite convention: `smite-<target>-<scenario>` or `smite-<target>-<scenario>-coverage`.

### smitebot doctor

Validates host prerequisites before running Smite campaigns. Accepts a campaign config file or standalone CLI flags. When both are provided, CLI flags override config values.

```bash
smitebot doctor --aflpp-path ~/AFLplusplus
smitebot doctor campaign.toml
smitebot doctor campaign.toml --json
smitebot doctor campaign.toml --aflpp-path ~/other-aflpp
```

- `--aflpp-path`: Path to AFL++ source tree. Required when no config file is provided.
- `--smite-dir`: Path to the smite repository root; overrides the config value.
- `--bedrock`: Check bedrock prerequisites instead of Nyx's; implied by a config with a `[bedrock]` table.
- `--json`: Emit machine-readable JSON output.

Checks performed for Nyx:

- `x86_64` architecture
- CPU virtualization enabled (`vmx` or `svm`)
- `/dev/kvm` is present and openable
- Docker daemon is reachable (`docker version`)
- AFL++ built with Nyx support (`libnyx.so` and Nyx packer available under `--aflpp-path`)
- VMware backdoor is enabled
- AFL++ tools (`afl-fuzz`, `afl-cmin`, `afl-tmin`, `afl-whatsup`) are executable
- Required host tools (`bash`, `python`, `python3`, `tmux`)
- Required Smite scripts are present and executable
- Required workload Dockerfiles are present

For bedrock, the hypervisor checks become: Intel VT-x (`vmx`), `/dev/bedrock` openable, and the configured guest kernel present. The Nyx-only checks (`/dev/kvm`, `libnyx.so` and packer, VMware backdoor, `python`, `setup-nyx.sh`, `enable-vmware-backdoor.sh`) give way to `scripts/setup-bedrock.sh` and `scripts/tar2cpio.py`.

JSON output example:

```json
{
  "checks": [
    { "name": "x86_64 architecture", "passed": true },
    { "name": "Docker daemon reachable", "passed": false, "reason": "docker version: exit status: 1" }
  ],
  "overall": false
}
```

### smitebot print-ir

Decodes a serialized IR program and prints it to standard output. IR programs are opaque postcard-encoded `Program`s, the same form the fuzzing loop serializes them in; point it at one to see what it actually does.

```bash
smitebot print-ir <path>
smitebot print-ir output/default/crashes/id:000000,sig:06,...
```

`<path>` is a path to a postcard-encoded IR program.

The program is printed using the IR's `Display` format, the same textual form the `smite-ir` mutator emits in its trim logs. An empty program prints `(empty program)`.

### smitebot corpus merge

Collects all queue files from one or more campaign runner directories, deduplicates by content, and writes unique files to an output directory. Accepts multiple campaign IDs to merge corpora across independent runs.

```bash
smitebot corpus merge <campaign-id> -o <output-dir>
smitebot corpus merge <campaign-id-1> <campaign-id-2> ... -o <output-dir>
```

- `<campaign-id>`: directory name(s) under `~/.smitebot/runs`
- `-o, --output <output-dir>`: output directory for the merged corpus (required)

### smitebot corpus minimize

Removes corpus inputs that do not contribute new coverage, using `afl-cmin` in Nyx mode (`-X`). Reads `sharedir` and `aflpp_path` from the campaign's `state.json`; no live campaign required.

```bash
smitebot corpus minimize <campaign-id>
smitebot corpus minimize <campaign-id> [-i <dir>]... [-o <output-dir>] [--aflpp-path <path>]
```

- `<campaign-id>`: directory name under `~/.smitebot/runs`
- `-i, --input <dir>`: One input directory to minimize. If multiple `-i` flags are present, all specified directories are merged before minimizing. If omitted, the campaign's runner queues are merged and minimized.
- `-o, --output <output-dir>`: output directory; defaults to `~/.smitebot/runs/<id>/corpus-min/`
- `--aflpp-path <path>`: AFL++ source tree, overriding the `aflpp_path` stored in `state.json` (useful when the checkout has moved)

### smitebot reproduce

Replays a single input against a campaign's target and scenario, logging output to the terminal.

```bash
smitebot reproduce <campaign-id> -i <input>
```

- `<campaign-id>`: directory name under `~/.smitebot/runs`
- `-i, --input <input>`: input file to replay, e.g. a crash from a runner's `crashes/` directory

If the image's digest no longer matches the one recorded for the campaign (e.g. it was rebuilt under the same tag), a warning is logged.
