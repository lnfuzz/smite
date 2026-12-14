//! `bench-exec` under Nyx.
//!
//! Each execution is a snapshot restore plus one target run. libnyx's aux
//! buffer splits its wall time into the target's guest runtime and the Nyx
//! machinery around it (restore, reset, hypercall round-trips).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
    BenchExecArgs, BenchReport, CoverageTracker, RunDetail, RunResult, format_duration, measure,
};
use crate::commands::build::{BuildInputs, run_build};
use crate::config::CampaignConfig;
use crate::latency_stats::{LatencyStats, avg_duration};
use crate::libnyx::{Libnyx, NyxReturn, PAYLOAD_HEADER_SIZE};
use crate::utils::{afl_bin_dir, setup_nyx};

/// Guest page size (x86-64 base page, `x86_64_PAGE_SIZE` in QEMU-Nyx) that the
/// input buffer must be a whole multiple of.
///
/// QEMU-Nyx maps the payload buffer into the guest one page at a time and
/// asserts `shared_payload_buffer_size % x86_64_PAGE_SIZE == 0`
/// (`nyx_mode/QEMU-Nyx/nyx/memory_access.c`), so any buffer size we pass must be
/// page-rounded or the VM aborts. AFL++ never trips this because its buffer is a
/// page-multiple 1 MiB.
const NYX_PAGE_SIZE: u32 = 4096;

/// Input buffer size the VM is booted with unless `--max-input-size` says
/// otherwise: AFL++'s `MAX_FILE`, which is what afl-fuzz hands to
/// `nyx_config_set_input_buffer_size`.
///
/// Matching AFL++ by default means the benchmark measures the buffer a real
/// campaign runs with. Page-aligned, so it satisfies the QEMU-Nyx assertion
/// above.
pub(super) const DEFAULT_MAX_INPUT_SIZE: u32 = 1 << 20;

/// Runs the Nyx benchmark and returns whether it completed successfully.
pub(super) fn execute(
    config: &CampaignConfig,
    args: &BenchExecArgs,
    input: &[u8],
    iterations: usize,
    repeat: usize,
) -> bool {
    let max_input_size = match validate_max_input_size(args.max_input_size, input.len()) {
        Ok(size) => size,
        Err(e) => {
            log::error!("{e}");
            return false;
        }
    };

    let Some(libnyx_path) = locate_libnyx(config) else {
        return false;
    };

    if !ensure_sharedir(config, args.no_build) {
        return false;
    }

    let libnyx = match Libnyx::load(&libnyx_path) {
        Ok(lib) => lib,
        Err(e) => {
            log::error!("failed to load {}: {e}", libnyx_path.display());
            return false;
        }
    };

    let Some(runs) = measure(args, repeat, |run_index| {
        run_once(
            &libnyx,
            config,
            input,
            args,
            max_input_size,
            iterations,
            run_index,
        )
    }) else {
        return false;
    };

    BenchReport::new(
        config,
        input.len(),
        max_input_size as usize,
        iterations,
        runs,
    )
    .print();
    true
}

/// What Nyx measures beyond wall time: libnyx's aux-buffer split of each exec.
struct NyxDetail {
    /// Per-exec guest runtime of the target alone (the "true" input execution).
    target: LatencyStats,
    /// Per-exec Nyx overhead (wall time minus target runtime).
    overhead: LatencyStats,
    /// Mean pages restored per execution (the Nyx overhead's main driver).
    mean_dirty_pages: f64,
}

impl RunDetail for NyxDetail {
    const HYPERVISOR: &'static str = "Nyx";
    const BOOT: &'static str = "boot + snapshot creation";
    const EXEC: &'static str = "snapshot restore + target run";

    fn print(&self) {
        // Split the per-exec latency into the target's own guest runtime and the
        // Nyx machinery around it, so a change's effect on real target work is
        // visible separately from snapshot restore cost.
        println!(
            "    input execution: mean {}  median {}   (guest runtime)",
            format_duration(self.target.mean),
            format_duration(self.target.median),
        );
        println!(
            "    nyx overhead:    mean {}  median {}   (restore + reset + ipc; {:.0} dirty pages/exec)",
            format_duration(self.overhead.mean),
            format_duration(self.overhead.median),
            self.mean_dirty_pages,
        );
    }

    fn print_aggregate(details: &[&Self]) {
        let mean_of = |pick: fn(&Self) -> Duration| {
            format_duration(avg_duration(details.iter().map(|d| pick(d))))
        };
        println!(
            "    input execution (mean across runs): mean {}  median {}",
            mean_of(|d| d.target.mean),
            mean_of(|d| d.target.median),
        );
        println!(
            "    nyx overhead (mean across runs):     mean {}  median {}",
            mean_of(|d| d.overhead.mean),
            mean_of(|d| d.overhead.median),
        );
    }
}

/// Boots a fresh VM, times one benchmark run, and tears the VM down.
fn run_once(
    libnyx: &Libnyx,
    config: &CampaignConfig,
    input: &[u8],
    args: &BenchExecArgs,
    max_input_size: u32,
    iterations: usize,
    run_index: usize,
) -> Result<RunResult<NyxDetail>, String> {
    let workdir = BenchWorkdir::create(&config.output_dir, run_index)
        .map_err(|e| format!("failed to create benchmark workdir: {e}"))?;

    // libnyx does not return until the guest reaches the ready-to-fuzz state, so
    // this call is where VM boot, target init, and root snapshot creation are
    // paid for (`QemuProcess::new` in libnyx spins until `result.state == 3`).
    log::info!("booting Nyx VM from {}", config.sharedir.display());
    let boot_start = Instant::now();
    let mut vm = libnyx.boot(
        &config.sharedir,
        workdir.path(),
        max_input_size,
        args.worker_id,
        args.timeout_secs,
    )?;
    let boot_time = boot_start.elapsed();

    // The coverage bitmap lets us measure how deterministic the target's edge
    // coverage is across identical executions. Skip it if libnyx reports no map.
    let bitmap_size = vm.bitmap_size();
    let mut coverage = (bitmap_size > 0).then(|| CoverageTracker::new(bitmap_size));
    let mut bitmap_buf = vec![0u8; bitmap_size];

    log::info!("running {iterations} timed executions");
    let mut latencies = Vec::with_capacity(iterations);
    let mut target_runtimes = Vec::with_capacity(iterations);
    let mut overheads = Vec::with_capacity(iterations);
    let mut failed_iterations = 0u64;
    let mut crash_reports: HashMap<String, u64> = HashMap::new();
    let mut dirty_pages_total = 0u64;
    // Throughput is the sum of the timed exec latencies, not the loop's wall
    // clock.
    let mut total = Duration::ZERO;
    for _ in 0..iterations {
        let exec_start = Instant::now();
        let stats = vm.exec_with_stats(input);
        let latency = exec_start.elapsed();
        total += latency;

        latencies.push(latency);
        target_runtimes.push(stats.target_runtime);
        // Overhead is the wall time not spent running the target: snapshot
        // restore/reset plus hypercall round-trips. Saturating guards the rare
        // case where the guest-measured runtime rounds above the host latency.
        overheads.push(latency.saturating_sub(stats.target_runtime));
        dirty_pages_total += u64::from(stats.dirty_pages);
        if !stats.result.is_normal() {
            failed_iterations += 1;
            // The crash buffer is written for these outcomes and never cleared,
            // so we only check the buffer when it changes.
            let report = match stats.result {
                NyxReturn::Crash | NyxReturn::Abort | NyxReturn::InvalidWriteToPayload => {
                    vm.crash_report()
                }
                _ => None,
            };
            let report = report.unwrap_or_else(|| format!("{:?} (no crash report)", stats.result));
            *crash_reports.entry(report).or_insert(0) += 1;
        }

        if let Some(tracker) = coverage.as_mut() {
            vm.copy_bitmap_into(&mut bitmap_buf);
            tracker.record(&bitmap_buf);
        }
    }

    // `vm` (QEMU shutdown) then `workdir` (rm -rf) drop in reverse order here.
    Ok(RunResult {
        boot_time,
        total,
        failed_iterations,
        latency: LatencyStats::summarize(&mut latencies),
        coverage: coverage.map(|c| c.summary()),
        crash_reports,
        detail: NyxDetail {
            target: LatencyStats::summarize(&mut target_runtimes),
            overhead: LatencyStats::summarize(&mut overheads),
            mean_dirty_pages: mean_u64(dirty_pages_total, iterations),
        },
    })
}

/// Mean of a summed total over `count` samples, as a float (0.0 if no samples).
#[allow(clippy::cast_precision_loss)] // display figure; exact precision unneeded
fn mean_u64(total: u64, count: usize) -> f64 {
    if count == 0 {
        0.0
    } else {
        total as f64 / count as f64
    }
}

/// Validates `--max-input-size` against the input it has to carry.
///
/// The size reaches QEMU-Nyx verbatim, so it is rejected rather than adjusted:
/// silently resizing the buffer would change the very thing the benchmark
/// measures.
fn validate_max_input_size(size: u32, input_len: usize) -> Result<u32, String> {
    if size == 0 || !size.is_multiple_of(NYX_PAGE_SIZE) {
        return Err(format!(
            "--max-input-size must be a nonzero multiple of {NYX_PAGE_SIZE} (QEMU-Nyx asserts \
             the payload buffer is page-aligned), got {size}"
        ));
    }
    // Saturating: the sum only has to be compared against a `u32`, so clamping an
    // absurd length at `u64::MAX` still rejects it, where adding would overflow.
    if (input_len as u64).saturating_add(u64::from(PAYLOAD_HEADER_SIZE)) > u64::from(size) {
        return Err(format!(
            "input is {input_len} bytes and its {PAYLOAD_HEADER_SIZE}-byte length prefix shares \
             the buffer, but --max-input-size is {size}; raise it (the guest allocates the whole \
             buffer every execution, so it must fit the VM's RAM)"
        ));
    }
    Ok(size)
}

/// Validates `aflpp_path` and locates `libnyx.so`, returning its path.
///
/// AFL++'s Nyx build is required both to prepare the sharedir (setup-nyx.sh)
/// and to drive the VM at runtime, so it is checked before either.
fn locate_libnyx(config: &CampaignConfig) -> Option<PathBuf> {
    if !config.aflpp_path.exists() {
        log::error!("aflpp_path does not exist: {}", config.aflpp_path.display());
        return None;
    }

    let libnyx_path = afl_bin_dir(&config.aflpp_path).join("libnyx.so");
    if !libnyx_path.exists() {
        log::error!(
            "{} not found; build AFL++ with Nyx support (see nyx_mode/README.md)",
            libnyx_path.display()
        );
        return None;
    }

    Some(libnyx_path)
}

/// Builds the image and sets up the sharedir, or (when `no_build`) verifies an
/// existing sharedir is present.
///
/// libnyx writes `config.ron` into the sharedir during setup-nyx.sh; its
/// absence means the sharedir was never prepared.
fn ensure_sharedir(config: &CampaignConfig, no_build: bool) -> bool {
    if no_build {
        let config_ron = config.sharedir.join("config.ron");
        if !config_ron.exists() {
            log::error!(
                "Nyx sharedir is not set up ({} missing); drop --no-build, or run \
                 `smitebot start` / scripts/setup-nyx.sh first",
                config_ron.display()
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

    log::info!("setting up Nyx sharedir at {}", config.sharedir.display());
    setup_nyx(config, &image)
}

/// A dedicated scratch directory for libnyx, removed on drop.
///
/// libnyx wipes its workdir on startup, so it must not be shared with campaign
/// output. A unique per-process directory keeps concurrent benchmarks isolated.
struct BenchWorkdir {
    path: PathBuf,
}

impl BenchWorkdir {
    fn create(output_dir: &Path, run_index: usize) -> std::io::Result<Self> {
        let path = output_dir.join(format!(".bench-{}-{run_index}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BenchWorkdir {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.path) {
            log::debug!(
                "failed to remove benchmark workdir {}: {e}",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_max_input_size_matches_afl_and_is_page_aligned() {
        // AFL++'s MAX_FILE, and a page multiple so it never trips the QEMU-Nyx
        // payload-buffer assertion.
        assert_eq!(DEFAULT_MAX_INPUT_SIZE, 1_048_576);
        assert_eq!(DEFAULT_MAX_INPUT_SIZE % NYX_PAGE_SIZE, 0);
    }

    #[test]
    fn validate_max_input_size_passes_a_size_the_input_fits() {
        // The size is used as given, never shrunk to the input: a smaller buffer
        // than the default is the point of the flag.
        assert_eq!(validate_max_input_size(4096, 1), Ok(4096));
        assert_eq!(validate_max_input_size(4096, 4092), Ok(4096));
        assert_eq!(
            validate_max_input_size(DEFAULT_MAX_INPUT_SIZE, 10),
            Ok(DEFAULT_MAX_INPUT_SIZE)
        );
        // Above AFL++'s default is allowed; the guest just has to have the RAM.
        assert_eq!(validate_max_input_size(4 << 20, 2 << 20), Ok(4 << 20));
    }

    #[test]
    fn validate_max_input_size_rejects_input_larger_than_the_buffer() {
        // An input filling the buffer exactly leaves no room for the length
        // prefix, so it is rejected just like one past the buffer.
        for len in [4093usize, 4096, 4097, usize::MAX] {
            let err = validate_max_input_size(4096, len).unwrap_err();
            assert!(err.contains("--max-input-size"), "{err}");
        }
        // The default buffer carries anything four bytes short of 1 MiB.
        let max_len = DEFAULT_MAX_INPUT_SIZE - PAYLOAD_HEADER_SIZE;
        assert!(validate_max_input_size(DEFAULT_MAX_INPUT_SIZE, max_len as usize).is_ok());
        assert!(validate_max_input_size(DEFAULT_MAX_INPUT_SIZE, max_len as usize + 1).is_err());
    }

    #[test]
    fn validate_max_input_size_rejects_a_non_page_aligned_size() {
        // These reach QEMU-Nyx verbatim and would abort the VM on its
        // page-multiple assertion, so they are caught here instead.
        for size in [1u32, 4095, 4097, 1_000_000] {
            let err = validate_max_input_size(size, 0).unwrap_err();
            assert!(err.contains("multiple"), "{err}");
        }
        // Zero is page-aligned by arithmetic but is not a usable buffer.
        assert!(validate_max_input_size(0, 0).is_err());
    }

    #[test]
    fn bench_workdir_is_removed_on_drop() {
        let base = tempfile::tempdir().unwrap();
        let path = {
            let workdir = BenchWorkdir::create(base.path(), 0).unwrap();
            let p = workdir.path().to_path_buf();
            assert!(p.exists());
            p
        };
        assert!(!path.exists());
    }

    #[test]
    fn bench_workdir_is_unique_per_run_index() {
        let base = tempfile::tempdir().unwrap();
        let a = BenchWorkdir::create(base.path(), 0).unwrap();
        let b = BenchWorkdir::create(base.path(), 1).unwrap();
        assert_ne!(a.path(), b.path());
    }
}
