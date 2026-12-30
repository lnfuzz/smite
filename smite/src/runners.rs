//! Fuzz input delivery for Nyx and local modes.
//!
//! The [`Runner`] trait abstracts how fuzz inputs reach a scenario.
//! [`NyxRunner`] (requires the `nyx` cargo feature) communicates with
//! the Nyx hypervisor for fast snapshot-based fuzzing.  [`LocalRunner`]
//! reads input from a file or stdin for crash reproduction.
//! [`StdRunner`] auto-selects between them based on the `SMITE_NYX`
//! environment variable.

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
#[cfg(feature = "nyx")]
fn fail_with(fail: unsafe extern "C" fn(*const std::ffi::c_char), message: &str) {
    let c_message = std::ffi::CString::new(message).unwrap_or_default();
    // SAFETY: `fail` expects a null-terminated C string, which CString
    // guarantees. The pointer is valid for the duration of the call.
    unsafe { fail(c_message.as_ptr()) }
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
        // Turn logging off for the fuzz inputs, unless nyx_log sends it to the
        // host: Nyx ignores the guest's output anyway.
        if !self.forward_logs {
            log::set_max_level(log::LevelFilter::Off);
        }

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

/// `StdRunner` automatically selects `NyxRunner` when the `SMITE_NYX` environment
/// variable is set (and the `nyx` feature is enabled), otherwise falls back to
/// `LocalRunner`.
///
/// This allows the same binary to work in both Nyx mode and local reproduction mode.
pub enum StdRunner {
    Local(LocalRunner),
    #[cfg(feature = "nyx")]
    Nyx(NyxRunner),
}

impl Runner for StdRunner {
    fn new() -> Self {
        #[cfg(feature = "nyx")]
        if std::env::var("SMITE_NYX").is_ok() {
            return Self::Nyx(NyxRunner::new());
        }
        Self::Local(LocalRunner::new())
    }

    fn init_logging(&self) {
        match self {
            Self::Local(r) => r.init_logging(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.init_logging(),
        }
    }

    fn report_panics(&self) {
        match self {
            Self::Local(r) => r.report_panics(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.report_panics(),
        }
    }

    fn get_fuzz_input(&self) -> Vec<u8> {
        match self {
            Self::Local(r) => r.get_fuzz_input(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.get_fuzz_input(),
        }
    }

    fn fail(&self, message: &str) {
        match self {
            Self::Local(r) => r.fail(message),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.fail(message),
        }
    }

    fn skip(&self) {
        match self {
            Self::Local(r) => r.skip(),
            #[cfg(feature = "nyx")]
            Self::Nyx(r) => r.skip(),
        }
    }
}
