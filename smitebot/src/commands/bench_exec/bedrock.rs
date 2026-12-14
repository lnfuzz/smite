//! `bench-exec` under bedrock.
//!
//! Boots the guest through `smite-bedrock`; each execution runs in a fresh
//! copy-on-write fork of the checkpoint. Beyond wall time it reports guest
//! virtual time: bedrock's clock counts retired instructions at its emulated TSC
//! rate, so it measures the target's own work independent of host noise.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use smite_bedrock::{Guest, GuestConfig, Outcome, SHAREDIR_CONFIG};

use super::{
    BenchExecArgs, BenchReport, CoverageTracker, RunDetail, RunResult, format_duration, measure,
};
use crate::commands::build::{BuildInputs, run_build};
use crate::config::{BedrockConfig, CampaignConfig};
use crate::latency_stats::{LatencyStats, avg_duration};
use crate::utils::setup_bedrock;

/// Runs the bedrock benchmark and returns whether it completed successfully.
pub(super) fn execute(
    config: &CampaignConfig,
    bedrock: &BedrockConfig,
    args: &BenchExecArgs,
    input: &[u8],
    iterations: usize,
    repeat: usize,
) -> bool {
    if !ensure_sharedir(config, bedrock, args.no_build) {
        return false;
    }
    let guest_config = match GuestConfig::load(&config.sharedir) {
        Ok(c) => c,
        Err(e) => {
            log::error!("{e}");
            return false;
        }
    };

    let timeout = Duration::from_secs(args.timeout_secs.into());
    let Some(runs) = measure(args, repeat, |_| {
        run_once(&guest_config, input, timeout, iterations)
    }) else {
        return false;
    };

    let input_buffer = runs[0].detail.input_capacity;
    BenchReport::new(config, input.len(), input_buffer, iterations, runs).print();
    true
}

/// What bedrock measures beyond wall time: guest virtual time.
struct BedrockDetail {
    /// Guest virtual time from power-on to the checkpoint.
    boot_virtual: Duration,
    /// Per-exec guest virtual time from the checkpoint to the test case's end.
    guest_time: LatencyStats,
    /// Largest input the guest accepts.
    input_capacity: usize,
}

impl RunDetail for BedrockDetail {
    const HYPERVISOR: &'static str = "bedrock";
    const BOOT: &'static str = "boot + checkpoint";
    const EXEC: &'static str = "fork + target run";

    fn boot_note(&self) -> String {
        format!(" ({} virtual)", format_duration(self.boot_virtual))
    }

    fn print(&self) {
        println!(
            "    guest time: min {}  mean {}  median {}  p99 {}  max {}   (virtual: retired instructions at the emulated TSC rate)",
            format_duration(self.guest_time.min),
            format_duration(self.guest_time.mean),
            format_duration(self.guest_time.median),
            format_duration(self.guest_time.p99),
            format_duration(self.guest_time.max),
        );
    }

    fn print_aggregate(details: &[&Self]) {
        let mean_of = |pick: fn(&Self) -> Duration| {
            format_duration(avg_duration(details.iter().map(|d| pick(d))))
        };
        println!(
            "    guest time (mean across runs): mean {}  median {}  p99 {}",
            mean_of(|d| d.guest_time.mean),
            mean_of(|d| d.guest_time.median),
            mean_of(|d| d.guest_time.p99),
        );
        println!(
            "    boot virtual time (mean across runs): {}",
            mean_of(|d| d.boot_virtual)
        );
    }
}

/// Builds the image and sets up the sharedir, or (when `no_build`) verifies
/// that `scripts/setup-bedrock.sh` already prepared it.
fn ensure_sharedir(config: &CampaignConfig, bedrock: &BedrockConfig, no_build: bool) -> bool {
    if no_build {
        let guest_config = config.sharedir.join(SHAREDIR_CONFIG);
        if !guest_config.exists() {
            log::error!(
                "bedrock sharedir is not set up ({} missing); drop --no-build, or run \
                 `smitebot start` / scripts/setup-bedrock.sh first",
                guest_config.display()
            );
            return false;
        }
        return true;
    }

    let image = config.image_tag();
    log::info!("building Docker image {image}");
    if !run_build(&BuildInputs::from_config(config, &image)) {
        return false;
    }

    log::info!(
        "setting up bedrock sharedir at {}",
        config.sharedir.display()
    );
    setup_bedrock(config, bedrock, &image)
}

/// Boots a fresh guest, times one benchmark run, and drops the guest.
fn run_once(
    guest_config: &GuestConfig,
    input: &[u8],
    timeout: Duration,
    iterations: usize,
) -> Result<RunResult<BedrockDetail>, String> {
    log::info!(
        "booting bedrock guest from {}",
        guest_config.initramfs.display()
    );
    let boot_start = Instant::now();
    let mut guest = Guest::boot(guest_config).map_err(|e| e.to_string())?;
    let boot_time = boot_start.elapsed();
    if input.len() > guest.input_capacity() {
        return Err(format!(
            "input is {} bytes but the guest's input buffer holds {}",
            input.len(),
            guest.input_capacity()
        ));
    }

    let mut coverage = CoverageTracker::new(guest.coverage().len());
    log::info!("running {iterations} timed executions");
    let mut latencies = Vec::with_capacity(iterations);
    let mut guest_times = Vec::with_capacity(iterations);
    let mut failed_iterations = 0u64;
    let mut crash_reports: HashMap<String, u64> = HashMap::new();
    let mut total = Duration::ZERO;
    for _ in 0..iterations {
        let exec_start = Instant::now();
        let exec = guest.exec(input, timeout).map_err(|e| e.to_string())?;
        let latency = exec_start.elapsed();
        total += latency;
        latencies.push(latency);
        guest_times.push(exec.elapsed);

        let failure = match exec.outcome {
            Outcome::Ok | Outcome::Skip => None,
            Outcome::Fail(message) => Some(message),
            Outcome::Timeout => Some("timeout".to_string()),
            Outcome::Shutdown => Some(format!(
                "guest shut down\n{}",
                String::from_utf8_lossy(&guest.take_console())
            )),
        };
        if let Some(report) = failure {
            failed_iterations += 1;
            *crash_reports.entry(report).or_insert(0) += 1;
        }
        coverage.record(guest.coverage());
    }

    Ok(RunResult {
        boot_time,
        total,
        failed_iterations,
        latency: LatencyStats::summarize(&mut latencies),
        coverage: Some(coverage.summary()),
        crash_reports,
        detail: BedrockDetail {
            boot_virtual: guest.setup_time(),
            guest_time: LatencyStats::summarize(&mut guest_times),
            input_capacity: guest.input_capacity(),
        },
    })
}
