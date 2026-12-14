//! Replays inputs in a bedrock VM booted from a smite workload image, checks
//! that repeated runs agree, and reports throughput.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;
use smite_bedrock::{Guest, GuestConfig, Outcome};

#[derive(Debug, Parser)]
#[command(about = "Replay inputs in a bedrock VM booted from a smite workload image")]
struct Args {
    /// Guest kernel ELF, built with bedrock's guest patches.
    #[arg(long)]
    vmlinux: PathBuf,

    /// Workload image packed by `scripts/setup-bedrock.sh`.
    #[arg(long)]
    initramfs: PathBuf,

    /// Guest memory in MiB.
    #[arg(long, default_value_t = 4096)]
    memory_mb: usize,

    /// Virtual-time budget for boot and scenario setup, in seconds.
    #[arg(long, default_value_t = 600)]
    setup_timeout: u64,

    /// Virtual-time budget per input, in milliseconds.
    #[arg(short = 't', long, default_value_t = 2000)]
    timeout_ms: u64,

    /// Run every input this many times and fail if the runs disagree.
    #[arg(long, default_value_t = 1)]
    repeat: usize,

    /// Keep the scenario's logs on the console after the snapshot.
    #[arg(long)]
    guest_log: bool,

    /// Print the guest console for every input, not only for failures.
    #[arg(short, long)]
    verbose: bool,

    /// Input files, or directories whose files are all run.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
}

/// Expands directories into their files, sorted, skipping hidden entries
/// (e.g. AFL++'s `.state`).
fn collect_inputs(paths: &[PathBuf]) -> std::io::Result<Vec<PathBuf>> {
    let mut inputs = Vec::new();
    for path in paths {
        if !path.is_dir() {
            inputs.push(path.clone());
            continue;
        }
        let mut files = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let hidden = entry.file_name().to_string_lossy().starts_with('.');
            if !hidden && entry.file_type()?.is_file() {
                files.push(entry.path());
            }
        }
        files.sort();
        inputs.extend(files);
    }
    Ok(inputs)
}

fn outcome_name(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Ok => "ok",
        Outcome::Skip => "skip",
        Outcome::Fail(_) => "fail",
        Outcome::Timeout => "timeout",
        Outcome::Shutdown => "shutdown",
    }
}

fn coverage_hash(coverage: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    coverage.hash(&mut hasher);
    hasher.finish()
}

fn print_console(console: &[u8]) {
    if !console.is_empty() {
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(console);
        let _ = stdout.flush();
    }
}

fn display_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// What the replay saw so far.
#[derive(Default)]
struct Tally {
    execs: usize,
    outcomes: BTreeMap<&'static str, usize>,
    /// Inputs whose runs disagreed on outcome or coverage.
    nondeterministic: Vec<String>,
}

/// Runs one input `args.repeat` times and records the results in `tally`.
fn replay(guest: &mut Guest, args: &Args, path: &Path, tally: &mut Tally) -> Result<(), String> {
    let name = display_name(path);
    let input = std::fs::read(path).map_err(|e| format!("{name}: failed to read: {e}"))?;
    if input.len() > guest.input_capacity() {
        eprintln!(
            "{name}: skipped, {} bytes exceeds the {} byte input buffer",
            input.len(),
            guest.input_capacity()
        );
        return Ok(());
    }

    let timeout = Duration::from_millis(args.timeout_ms);
    let mut first: Option<(Outcome, u64)> = None;
    for run in 0..args.repeat {
        let started = Instant::now();
        let exec = guest.exec(&input, timeout).map_err(|e| {
            print_console(&guest.take_console());
            format!("{name}: {e}")
        })?;
        let wall = started.elapsed();
        tally.execs += 1;

        let coverage = guest.coverage();
        let edges = coverage.iter().filter(|&&b| b != 0).count();
        let hash = coverage_hash(coverage);
        let differs = first
            .as_ref()
            .is_some_and(|(outcome, first_hash)| *outcome != exec.outcome || *first_hash != hash);
        println!(
            "{name} #{run}: {:<8} {wall:>9.2?} wall {:>9.2?} virtual {edges:>7} edges {hash:016x}{}",
            outcome_name(&exec.outcome),
            exec.elapsed,
            if differs { "  DIFFERS FROM RUN #0" } else { "" }
        );
        if let Outcome::Fail(message) = &exec.outcome {
            println!("  {message}");
        }
        let console = guest.take_console();
        if args.verbose || matches!(exec.outcome, Outcome::Fail(_) | Outcome::Shutdown) {
            print_console(&console);
        }

        *tally
            .outcomes
            .entry(outcome_name(&exec.outcome))
            .or_default() += 1;
        if differs && tally.nondeterministic.last() != Some(&name) {
            tally.nondeterministic.push(name.clone());
        }
        if first.is_none() {
            first = Some((exec.outcome, hash));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();

    let inputs = match collect_inputs(&args.inputs) {
        Ok(inputs) => inputs,
        Err(e) => {
            eprintln!("failed to list inputs: {e}");
            return ExitCode::FAILURE;
        }
    };

    let boot_started = Instant::now();
    let mut guest = match Guest::boot(&GuestConfig {
        vmlinux: args.vmlinux.clone(),
        initramfs: args.initramfs.clone(),
        memory_mb: args.memory_mb,
        setup_timeout: Duration::from_secs(args.setup_timeout),
        guest_log: args.guest_log,
    }) {
        Ok(guest) => guest,
        Err(e) => {
            eprintln!("boot failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.verbose {
        print_console(guest.boot_console());
    }
    println!(
        "booted in {:.1?} wall, {:.1?} virtual; input capacity {} bytes, coverage map {} bytes",
        boot_started.elapsed(),
        guest.setup_time(),
        guest.input_capacity(),
        guest.coverage().len()
    );

    let mut tally = Tally::default();
    let started = Instant::now();
    for path in &inputs {
        if let Err(e) = replay(&mut guest, &args, path, &mut tally) {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }

    let elapsed = started.elapsed();
    #[allow(clippy::cast_precision_loss)]
    let rate = tally.execs as f64 / elapsed.as_secs_f64().max(f64::EPSILON);
    println!(
        "{} execs in {elapsed:.1?} ({rate:.1} execs/s): {:?}",
        tally.execs, tally.outcomes
    );
    if tally.nondeterministic.is_empty() {
        ExitCode::SUCCESS
    } else {
        println!(
            "{} inputs differed across runs: {}",
            tally.nondeterministic.len(),
            tally.nondeterministic.join(", ")
        );
        ExitCode::FAILURE
    }
}
