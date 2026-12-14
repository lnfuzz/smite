//! Runs smite scenarios in a bedrock VM.
//!
//! [`Guest::boot`] boots a workload image from a sharedir prepared by
//! `scripts/setup-bedrock.sh` and checkpoints where the scenario asks for its
//! first input.
//! [`Guest::exec`] runs each input in a fresh copy-on-write fork of that
//! checkpoint, so every input starts from the same bits.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bedrock_lab::{
    Checkpoint, Event, EventSink, FuzzOutcome, LabOpts, RngMode, RunOutcome, VirtDuration, VirtTime,
};
use bedrock_vm::{ExitKind, LinuxBootConfig, VmBuilder, load_kernel};
use serde::Deserialize;

/// The guest config in a sharedir, written by `scripts/setup-bedrock.sh`.
pub const SHAREDIR_CONFIG: &str = "bedrock.json";

/// `rdinit` starts smite-bedrock-sys's init from the image. The UART is the
/// only console: the image has no `bedrock-console.ko`.
const CMDLINE: &str = "console=ttyS0 nopti nokaslr mitigations=off audit=0 rdinit=/bedrock-init";

/// Seeds RDRAND, RDSEED and the guest's getrandom, so every boot is the same.
const RNG_SEED: u64 = 0x5317_e5ee_d000_0001;

/// Id the agent registers its coverage map under (`bedrock-agent.c`).
const COVERAGE_ID: &[u8] = b"cov-afl";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to {action}: {source}")]
    Bedrock {
        action: &'static str,
        source: BoxError,
    },
    #[error("failed to parse {}: {source}", path.display())]
    Config {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("{reason}\n--- guest console ---\n{console}")]
    Setup { reason: String, console: String },
    #[error("test case ended with an unexpected VM exit: {0:?}")]
    UnexpectedExit(RunOutcome),
    #[error("agent reported unknown status {0} for the test case")]
    UnknownStatus(u64),
}

/// Wraps a bedrock error with what we were doing.
fn bedrock<E: Into<BoxError>>(action: &'static str) -> impl FnOnce(E) -> Error {
    move |source| Error::Bedrock {
        action,
        source: source.into(),
    }
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })
}

/// Collects the guest's serial console lines.
#[derive(Default)]
struct Console {
    output: Mutex<Vec<u8>>,
}

impl Console {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.output.lock().expect("console lock poisoned"))
    }
}

impl EventSink for Console {
    fn on_event(&self, event: Event<'_>) {
        if let Event::SerialLine { line, .. } = event {
            let mut output = self.output.lock().expect("console lock poisoned");
            output.extend_from_slice(line);
            output.push(b'\n');
        }
    }
}

pub struct GuestConfig {
    /// Guest kernel ELF, built with bedrock's guest patches.
    pub vmlinux: PathBuf,
    /// Workload image packed by `scripts/setup-bedrock.sh`.
    pub initramfs: PathBuf,
    pub memory_mb: usize,
    /// Virtual-time budget for boot and scenario setup.
    pub setup_timeout: Duration,
    /// Keep the scenario's logs on the console after the snapshot
    /// (`SMITE_BEDROCK_LOG`).
    pub guest_log: bool,
}

/// The on-disk form of [`GuestConfig`], in [`SHAREDIR_CONFIG`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedirConfig {
    vmlinux: PathBuf,
    initramfs: PathBuf,
    memory_mb: usize,
    setup_timeout_secs: u64,
}

impl GuestConfig {
    /// Loads [`SHAREDIR_CONFIG`] from `sharedir`, resolving relative paths
    /// against it. `guest_log` starts off.
    ///
    /// # Errors
    /// Fails if the file can't be read or parsed.
    pub fn load(sharedir: &Path) -> Result<Self, Error> {
        let path = sharedir.join(SHAREDIR_CONFIG);
        let config: SharedirConfig = serde_json::from_slice(&read(&path)?)
            .map_err(|source| Error::Config { path, source })?;
        Ok(Self {
            vmlinux: sharedir.join(config.vmlinux),
            initramfs: sharedir.join(config.initramfs),
            memory_mb: config.memory_mb,
            setup_timeout: Duration::from_secs(config.setup_timeout_secs),
            guest_log: false,
        })
    }
}

/// How a test case ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The scenario ran the input and found nothing.
    Ok,
    /// The scenario could not use the input (e.g. it failed to decode).
    Skip,
    /// The scenario reported a bug.
    Fail(String),
    /// The input ran past its virtual-time budget.
    Timeout,
    /// The guest shut down: `/init.sh` exited or the agent aborted.
    Shutdown,
}

pub struct Exec {
    pub outcome: Outcome,
    /// Virtual time from the snapshot to the end of the test case.
    pub elapsed: Duration,
}

/// A booted guest, checkpointed where the scenario asked for its first input.
pub struct Guest {
    checkpoint: Checkpoint,
    /// Test case budgets count from here.
    start: VirtTime,
    input_capacity: usize,
    /// The last test case's coverage map.
    coverage: Vec<u8>,
    console: Arc<Console>,
    boot_console: Vec<u8>,
}

impl Guest {
    /// Boots the guest and runs the scenario's setup up to its first input.
    ///
    /// # Errors
    /// Fails if the files can't be read, bedrock refuses the VM, or the
    /// scenario doesn't ask for an input within the setup timeout.
    pub fn boot(config: &GuestConfig) -> Result<Self, Error> {
        let kernel = read(&config.vmlinux)?;
        let initramfs = read(&config.initramfs)?;

        let mut vm = VmBuilder::new()
            .memory_mb(config.memory_mb)
            .build()
            .map_err(bedrock("create the VM"))?;
        let memory = vm.memory_mut().map_err(bedrock("map guest memory"))?;
        let (entry, end) = load_kernel(memory, &kernel).map_err(bedrock("load the kernel"))?;
        let cmdline = if config.guest_log {
            format!("{CMDLINE} SMITE_BEDROCK_LOG=1")
        } else {
            CMDLINE.to_string()
        };
        vm.setup_linux_boot(
            &LinuxBootConfig::new(entry, end)
                .cmdline(&cmdline)
                .initramfs(&initramfs),
        )
        .map_err(bedrock("set up the Linux boot"))?;

        let console = Arc::new(Console::default());
        let setup_failed = |reason: String| Error::Setup {
            reason,
            console: String::from_utf8_lossy(&console.take()).into_owned(),
        };
        let frequency = bedrock_vm::DEFAULT_TSC_FREQUENCY;
        let budget = VirtDuration::from_secs(config.setup_timeout.as_secs().max(1), frequency);

        let ready = Checkpoint::initial_when_ready_with(
            vm,
            VirtTime::from_secs(0, frequency) + budget,
            LabOpts {
                sink: console.clone(),
                rng: RngMode::Seeded(RNG_SEED),
                ..Default::default()
            },
        )
        .map_err(|e| setup_failed(format!("guest never signalled ready: {e}")))?;

        let mut setup = ready.branch().map_err(bedrock("fork the setup branch"))?;
        let (_, outcome) = setup
            .run_until(ready.time() + budget)
            .map_err(bedrock("run the setup branch"))?;
        if !matches!(
            outcome,
            RunOutcome::Yielded {
                kind: ExitKind::FuzzNextInput
            }
        ) {
            return Err(setup_failed(format!(
                "scenario never asked for an input: {outcome:?}"
            )));
        }

        let input_capacity = setup
            .fuzz_input_capacity()
            .map_err(bedrock("size the input buffer"))?;
        let maps = setup
            .feedback_buffers_to_vec(COVERAGE_ID)
            .map_err(bedrock("read the coverage map"))?;
        let [map] = maps.as_slice() else {
            return Err(setup_failed(format!(
                "expected one {} coverage map, found {}",
                String::from_utf8_lossy(COVERAGE_ID),
                maps.len()
            )));
        };
        let coverage = vec![0; map.len()];

        let start = setup.current_time();
        let checkpoint = setup
            .checkpoint()
            .map_err(bedrock("checkpoint the first input request"))?;

        Ok(Self {
            checkpoint,
            start,
            input_capacity,
            coverage,
            boot_console: console.take(),
            console,
        })
    }

    /// Runs `input` in a fork of the checkpoint for at most `timeout` of
    /// virtual time.
    ///
    /// # Errors
    /// Fails if bedrock can't fork or run the VM, or the VM stops for a reason
    /// other than a reported outcome, a timeout or a shutdown.
    pub fn exec(&mut self, input: &[u8], timeout: Duration) -> Result<Exec, Error> {
        let mut branch = self
            .checkpoint
            .branch()
            .map_err(bedrock("fork the checkpoint"))?;
        branch
            .serve_fuzz_input(input)
            .map_err(bedrock("serve the input"))?;

        let budget_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let budget = VirtDuration::from_millis(budget_ms, self.checkpoint.tsc_frequency());
        let (end, outcome) = branch
            .run_until(self.start + budget)
            .map_err(bedrock("run the test case"))?;

        let outcome = match outcome {
            RunOutcome::Yielded {
                kind: ExitKind::FuzzNextInput,
            } => match branch
                .fuzz_outcome()
                .map_err(bedrock("read the test case outcome"))?
            {
                FuzzOutcome::Ok => Outcome::Ok,
                FuzzOutcome::Skip => Outcome::Skip,
                FuzzOutcome::Fail(message) => Outcome::Fail(message),
                FuzzOutcome::Unknown(status) => return Err(Error::UnknownStatus(status)),
            },
            RunOutcome::ReachedTime => Outcome::Timeout,
            RunOutcome::Yielded {
                kind: ExitKind::VmcallShutdown,
            } => Outcome::Shutdown,
            other => return Err(Error::UnexpectedExit(other)),
        };

        let maps = branch
            .feedback_buffers(COVERAGE_ID)
            .map_err(bedrock("read the coverage map"))?;
        self.coverage.copy_from_slice(maps[0]);

        let elapsed = end
            .checked_sub(self.start)
            .map_or(Duration::ZERO, |d| d.as_duration());
        Ok(Exec { outcome, elapsed })
    }

    /// The last test case's coverage map.
    #[must_use]
    pub fn coverage(&self) -> &[u8] {
        &self.coverage
    }

    /// Largest input the guest accepts.
    #[must_use]
    pub fn input_capacity(&self) -> usize {
        self.input_capacity
    }

    /// Virtual time from power-on to the checkpoint.
    #[must_use]
    pub fn setup_time(&self) -> Duration {
        self.start.as_duration()
    }

    /// Console output from boot and scenario setup.
    #[must_use]
    pub fn boot_console(&self) -> &[u8] {
        &self.boot_console
    }

    /// Console output since the last call (or since the checkpoint).
    #[must_use]
    pub fn take_console(&self) -> Vec<u8> {
        self.console.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_resolves_relative_paths_against_the_sharedir() {
        let sharedir = tempfile::tempdir().unwrap();
        std::fs::write(
            sharedir.path().join(SHAREDIR_CONFIG),
            r#"{"vmlinux": "/boot/vmlinux", "initramfs": "initramfs.cpio.gz",
                "memory_mb": 8192, "setup_timeout_secs": 30}"#,
        )
        .unwrap();

        let config = GuestConfig::load(sharedir.path()).unwrap();
        assert_eq!(config.vmlinux, Path::new("/boot/vmlinux"));
        assert_eq!(config.initramfs, sharedir.path().join("initramfs.cpio.gz"));
        assert_eq!(config.memory_mb, 8192);
        assert_eq!(config.setup_timeout, Duration::from_secs(30));
    }

    #[test]
    fn load_rejects_unknown_keys() {
        let sharedir = tempfile::tempdir().unwrap();
        std::fs::write(
            sharedir.path().join(SHAREDIR_CONFIG),
            r#"{"vmlinux": "v", "initramfs": "i", "memory_mb": 1,
                "setup_timeout_secs": 1, "memory": 2}"#,
        )
        .unwrap();

        assert!(matches!(
            GuestConfig::load(sharedir.path()),
            Err(Error::Config { .. })
        ));
    }
}
