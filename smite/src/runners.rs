//! Fuzz input delivery for Nyx, bedrock and local modes.
//!
//! The [`Runner`] trait abstracts how fuzz inputs reach a scenario.
//! [`NyxRunner`] (requires the `nyx` cargo feature) and [`BedrockRunner`]
//! (requires the `bedrock` cargo feature) communicate with their hypervisor
//! for snapshot-based fuzzing.  [`LocalRunner`] reads input from a file or
//! stdin for crash reproduction.  [`StdRunner`] selects one from the
//! `SMITE_NYX` and `SMITE_BEDROCK` environment variables.

#[cfg(feature = "bedrock")]
use smite_bedrock_sys::{
    bedrock_fail, bedrock_get_fuzz_input, bedrock_init, bedrock_release, bedrock_skip,
};
#[cfg(feature = "nyx")]
use smite_nyx_sys::{nyx_fail, nyx_get_fuzz_input, nyx_init, nyx_release, nyx_skip};

/// Marker file created right before the first fuzz input is delivered, so
/// crash handlers can filter out expected subprocess exits that occur during
/// node startup.
const STARTUP_COMPLETE_MARKER: &str = "/tmp/smite-startup-complete";

fn create_startup_complete_marker() {
    std::fs::File::create(STARTUP_COMPLETE_MARKER).expect("startup complete file created");
}

/// `Runner` provides an abstraction for a smite test case runner (e.g. run under nyx,
/// local system for reproduction, etc.)
pub trait Runner {
    /// Initialize the runner
    fn new() -> Self;
    /// Install the global `log` logger.
    fn init_logging(&self) {
        simple_logger::init_with_env().expect("logger not already set");
    }
    /// Make scenario panics (e.g. failed `expect()` calls) fail the test case
    /// instead of passing for a hang.
    fn report_panics(&self) {}
    /// Get the next fuzz input
    fn get_fuzz_input(&self) -> Vec<u8>;
    /// Fail the last test case
    fn fail(&self, message: &str);
    /// Skip the last test case
    fn skip(&self);
}

/// `LocalRunner` reads fuzz input from the `SMITE_INPUT` environment variable path
/// or from stdin if the environment variable is not set.
///
/// Used for reproducing test cases locally without the Nyx hypervisor.
pub struct LocalRunner;

impl Runner for LocalRunner {
    fn new() -> Self {
        Self
    }

    fn get_fuzz_input(&self) -> Vec<u8> {
        use std::io::Read;

        create_startup_complete_marker();

        if let Ok(path) = std::env::var("SMITE_INPUT") {
            log::info!("Reading input from {path:?}");
            std::fs::read(&path).unwrap_or_default()
        } else {
            log::info!("Reading input from /dev/stdin");
            let mut buffer = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buffer) {
                log::error!("Failed to read from stdin: {e}");
            }
            buffer
        }
    }

    fn fail(&self, message: &str) {
        log::error!("{message}");
    }

    fn skip(&self) {
        log::warn!("Skipping test case");
    }
}

/// Fails the test case with `message` through `fail`, the backend's C entry point.
#[cfg(any(feature = "nyx", feature = "bedrock"))]
fn fail_with(fail: unsafe extern "C" fn(*const std::ffi::c_char), message: &str) {
    let c_message = std::ffi::CString::new(message).unwrap_or_default();
    // SAFETY: `fail` expects a null-terminated C string, which CString
    // guarantees. The pointer is valid for the duration of the call.
    unsafe { fail(c_message.as_ptr()) }
}

/// Turns logging off for the fuzz inputs unless `forward_logs` is set: without
/// it nobody reads the guest's logs, so writing them only costs time.
#[cfg(any(feature = "nyx", feature = "bedrock"))]
fn silence_unread_logs(forward_logs: bool) {
    if !forward_logs {
        log::set_max_level(log::LevelFilter::Off);
    }
}

#[cfg(feature = "nyx")]
pub struct NyxRunner {
    max_input_size: usize,
    /// `SMITE_NYX_LOG` is set: logs go to the host through `nyx_log`.
    forward_logs: bool,
}

#[cfg(feature = "nyx")]
impl Runner for NyxRunner {
    fn new() -> Self {
        // SAFETY: nyx_init must be called exactly once before other nyx functions.
        // Calling it multiple times is undefined behavior. We rely on NyxRunner
        // being created only once via StdRunner.
        let max_input_size = unsafe { nyx_init() };
        Self {
            max_input_size,
            forward_logs: std::env::var("SMITE_NYX_LOG").is_ok(),
        }
    }

    fn init_logging(&self) {
        if self.forward_logs {
            crate::nyx_log::init();
        } else {
            simple_logger::init_with_env().expect("logger not already set");
        }
    }

    fn report_panics(&self) {
        std::panic::set_hook(Box::new(|info| fail_with(nyx_fail, &info.to_string())));
    }

    fn get_fuzz_input(&self) -> Vec<u8> {
        create_startup_complete_marker();
        silence_unread_logs(self.forward_logs);

        let mut data = vec![0u8; self.max_input_size];
        // SAFETY: We pass a valid pointer to an allocated buffer of exactly
        // max_input_size bytes. The C code will write at most max_input_size
        // bytes and return the actual length written.
        let len = unsafe { nyx_get_fuzz_input(data.as_mut_ptr(), data.len()) };
        data.truncate(len);
        data
    }

    fn fail(&self, message: &str) {
        fail_with(nyx_fail, message);
    }

    fn skip(&self) {
        // SAFETY: nyx_skip resets the VM to snapshot state. Safe to call after
        // nyx_init and nyx_get_fuzz_input have been called.
        unsafe {
            nyx_skip();
        }
    }
}

#[cfg(feature = "nyx")]
impl Drop for NyxRunner {
    fn drop(&mut self) {
        // SAFETY: nyx_release resets the VM to snapshot state and signals
        // completion to the fuzzer. Safe to call once at the end of a test case.
        unsafe {
            nyx_release();
        }
    }
}

/// `BedrockRunner` takes inputs from the bedrock hypervisor, which forks a
/// fresh copy-on-write VM from the snapshot for every test case.
#[cfg(feature = "bedrock")]
pub struct BedrockRunner {
    max_input_size: usize,
    /// `SMITE_BEDROCK_LOG` is set: logs keep going to the serial console
    /// after the snapshot.
    forward_logs: bool,
}

#[cfg(feature = "bedrock")]
impl Runner for BedrockRunner {
    fn new() -> Self {
        // SAFETY: bedrock_init must be called once before the other agent
        // functions; it aborts the VM on a second call. StdRunner creates
        // BedrockRunner only once.
        let max_input_size = unsafe { bedrock_init() };
        Self {
            max_input_size,
            forward_logs: std::env::var("SMITE_BEDROCK_LOG").is_ok(),
        }
    }

    fn report_panics(&self) {
        std::panic::set_hook(Box::new(|info| fail_with(bedrock_fail, &info.to_string())));
    }

    fn get_fuzz_input(&self) -> Vec<u8> {
        create_startup_complete_marker();
        silence_unread_logs(self.forward_logs);

        let mut data = vec![0u8; self.max_input_size];
        // SAFETY: data is a valid buffer of max_input_size bytes, and the agent
        // writes at most that many and returns the length written.
        let len = unsafe { bedrock_get_fuzz_input(data.as_mut_ptr(), data.len()) };
        data.truncate(len);
        data
    }

    fn fail(&self, message: &str) {
        fail_with(bedrock_fail, message);
    }

    fn skip(&self) {
        // SAFETY: called after bedrock_get_fuzz_input registered the input
        // buffer; the agent reports the skip and the host ends the VM.
        unsafe {
            bedrock_skip();
        }
    }
}

#[cfg(feature = "bedrock")]
impl Drop for BedrockRunner {
    fn drop(&mut self) {
        // SAFETY: reports the test case as passed, after which the host ends
        // the VM. Before the first input it shuts the VM down instead.
        unsafe {
            bedrock_release();
        }
    }
}

/// `StdRunner` selects `NyxRunner` when `SMITE_NYX` is set, `BedrockRunner`
/// when `SMITE_BEDROCK` is set (each only if its cargo feature is enabled), and
/// `LocalRunner` otherwise.
///
/// This allows the same binary to work under either hypervisor and in local
/// reproduction mode.
pub enum StdRunner {
    Local(LocalRunner),
    #[cfg(feature = "nyx")]
    Nyx(NyxRunner),
    #[cfg(feature = "bedrock")]
    Bedrock(BedrockRunner),
}

impl Runner for StdRunner {
    fn new() -> Self {
        #[cfg(feature = "nyx")]
        if std::env::var("SMITE_NYX").is_ok() {
            return Self::Nyx(NyxRunner::new());
        }
        #[cfg(feature = "bedrock")]
        if std::env::var("SMITE_BEDROCK").is_ok() {
            return Self::Bedrock(BedrockRunner::new());
        }
        Self::Local(LocalRunner::new())
    }

    fn init_logging(&self) {
        match self {
            Self::Local(r) => r.init_logging(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.init_logging(),
            #[cfg(feature = "bedrock")]
            Self::Bedrock(r) => r.init_logging(),
        }
    }

    fn report_panics(&self) {
        match self {
            Self::Local(r) => r.report_panics(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.report_panics(),
            #[cfg(feature = "bedrock")]
            Self::Bedrock(r) => r.report_panics(),
        }
    }

    fn get_fuzz_input(&self) -> Vec<u8> {
        match self {
            Self::Local(r) => r.get_fuzz_input(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.get_fuzz_input(),
            #[cfg(feature = "bedrock")]
            Self::Bedrock(r) => r.get_fuzz_input(),
        }
    }

    fn fail(&self, message: &str) {
        match self {
            Self::Local(r) => r.fail(message),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.fail(message),
            #[cfg(feature = "bedrock")]
            Self::Bedrock(r) => r.fail(message),
        }
    }

    fn skip(&self) {
        match self {
            Self::Local(r) => r.skip(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.skip(),
            #[cfg(feature = "bedrock")]
            Self::Bedrock(r) => r.skip(),
        }
    }
}
