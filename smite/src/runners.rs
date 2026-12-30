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
    /// Get the next fuzz input
    ///
    /// # Errors
    /// Returns an error if the input cannot be read.
    fn get_fuzz_input(&self) -> std::io::Result<Vec<u8>>;
    /// Fail the last test case
    fn fail(&self, message: &str);
    /// Skip the last test case
    fn skip(&self);
}

fn read_input_file(path: &str) -> std::io::Result<Vec<u8>> {
    log::info!("Reading input from {path:?}");
    std::fs::read(path)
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

    fn get_fuzz_input(&self) -> std::io::Result<Vec<u8>> {
        use std::io::Read;

        create_startup_complete_marker();

        if let Ok(path) = std::env::var("SMITE_INPUT") {
            read_input_file(&path)
        } else {
            log::info!("Reading input from /dev/stdin");
            let mut buffer = Vec::new();
            std::io::stdin().read_to_end(&mut buffer)?;
            Ok(buffer)
        }
    }

    fn fail(&self, message: &str) {
        log::error!("{message}");
    }

    fn skip(&self) {
        log::warn!("Skipping test case");
    }
}

#[cfg(feature = "nyx")]
pub struct NyxRunner {
    max_input_size: usize,
}

#[cfg(feature = "nyx")]
impl Runner for NyxRunner {
    fn new() -> Self {
        // SAFETY: nyx_init must be called exactly once before other nyx functions.
        // Calling it multiple times is undefined behavior. We rely on NyxRunner
        // being created only once via StdRunner.
        let max_input_size = unsafe { nyx_init() };
        Self { max_input_size }
    }

    fn get_fuzz_input(&self) -> std::io::Result<Vec<u8>> {
        create_startup_complete_marker();

        let mut data = vec![0u8; self.max_input_size];
        // SAFETY: We pass a valid pointer to an allocated buffer of exactly
        // max_input_size bytes. The C code will write at most max_input_size
        // bytes and return the actual length written.
        let len = unsafe { nyx_get_fuzz_input(data.as_mut_ptr(), data.len()) };
        data.truncate(len);
        Ok(data)
    }

    fn fail(&self, message: &str) {
        // SAFETY: nyx_fail expects a null-terminated C string. We use CString
        // to ensure null-termination. The pointer is valid for the call duration.
        let c_message = std::ffi::CString::new(message).unwrap_or_default();
        unsafe {
            nyx_fail(c_message.as_ptr());
        }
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

    fn get_fuzz_input(&self) -> std::io::Result<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::read_input_file;

    #[test]
    fn unreadable_input_file_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir created");

        // An empty file is a valid, empty input.
        let empty = dir.path().join("empty");
        std::fs::write(&empty, []).expect("empty input written");
        let input = read_input_file(empty.to_str().expect("utf-8 path"));
        assert_eq!(input.expect("empty input read"), Vec::<u8>::new());

        // A missing file and a directory cannot be read, so they must not be
        // mistaken for an empty input.
        for path in [dir.path().join("missing"), dir.path().to_path_buf()] {
            assert!(read_input_file(path.to_str().expect("utf-8 path")).is_err());
        }
    }
}
