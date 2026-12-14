//! A `libnyx.so` backed by bedrock, so AFL++'s Nyx mode (`-X`/`-Y`) fuzzes a
//! bedrock guest unchanged: put this library first in `AFL_PATH`.
//!
//! Implements the libnyx C API that AFL++ loads (`afl_load_libnyx_plugin` in
//! `afl-forkserver.c`) on top of [`smite_bedrock::Guest`]. The sharedir AFL++
//! is given is one from `scripts/setup-bedrock.sh`.
//!
//! Nyx resets one VM per input; here every input runs in a fork of the
//! checkpoint instead, which AFL++ can't tell apart. Each AFL++ instance boots
//! its own guest whatever its Nyx process role, since a bedrock checkpoint
//! can't be shared across processes.

// Every entry point dereferences pointers AFL++ hands back to it, and a panic
// in an `extern "C"` function aborts, so "# Panics" sections would only repeat
// "if AFL++ passes a null pointer".
#![allow(clippy::missing_panics_doc)]

use std::ffi::{CStr, OsStr, c_char, c_void};
use std::fs::File;
use std::io::Write;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use smite_bedrock::{Guest, GuestConfig, Outcome, SHAREDIR_CONFIG};

/// libnyx's `NyxReturnValue`, as AFL++'s `forkserver.h` declares it.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub enum NyxReturnValue {
    Normal,
    Crash,
    Asan,
    Timeout,
    InvalidWriteToPayload,
    Error,
    IoError,
    Abort,
}

/// What `nyx_config_load` returns; AFL++ fills in the rest through setters.
pub struct NyxConfig {
    sharedir: PathBuf,
    guest: GuestConfig,
    workdir: Option<PathBuf>,
    /// `AFL_NYX_LOG`'s fd, owned by AFL++.
    hprintf_fd: Option<i32>,
}

/// A booted guest plus the state libnyx keeps between calls.
pub struct NyxProcess {
    guest: Guest,
    input: Vec<u8>,
    timeout: Duration,
    /// Set by `nyx_option_set_timeout`, used once `nyx_option_apply` runs.
    pending_timeout: Duration,
    /// AFL++'s trace bits for the whole run. AFL++ never clears them in Nyx
    /// mode, so every exec overwrites them, and it rounds the size up to 64.
    bitmap: Box<[u8]>,
    /// The crash report of the last exec, which AFL++ saves as `<crash>.log`.
    aux: Vec<u8>,
    hprintf: Option<ManuallyDrop<File>>,
}

/// libnyx's timeout until AFL++ sets its own.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// Reports a fatal setup error and exits, as libnyx does by panicking: AFL++
/// does not check `nyx_config_load` for null.
fn fatal(message: &str) -> ! {
    eprintln!("[!] smite-bedrock libnyx: {message}");
    std::process::exit(1);
}

unsafe fn path_from_c(path: *const c_char) -> PathBuf {
    assert!(!path.is_null(), "libnyx called with a null path");
    // SAFETY: the caller passes a NUL-terminated string.
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    PathBuf::from(OsStr::from_bytes(bytes))
}

unsafe fn config<'a>(config: *mut c_void) -> &'a mut NyxConfig {
    assert!(!config.is_null(), "libnyx called with a null config");
    // SAFETY: the caller passes a pointer from nyx_config_load.
    unsafe { &mut *config.cast::<NyxConfig>() }
}

unsafe fn process<'a>(process: *mut NyxProcess) -> &'a mut NyxProcess {
    assert!(!process.is_null(), "libnyx called with a null process");
    // SAFETY: the caller passes a pointer from nyx_new.
    unsafe { &mut *process }
}

impl NyxProcess {
    fn log(&mut self, bytes: &[u8]) {
        if let Some(hprintf) = &mut self.hprintf {
            let _ = hprintf.write_all(bytes);
        }
    }
}

/// FNV-1a: stable across builds, unlike `DefaultHasher`, since AFL++ stores the
/// hash to decide whether a resumed campaign may skip its dry run.
fn fnv1a(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Hashes the sharedir config and the size and mtime of the kernel and image,
/// which change whenever either is rebuilt.
fn target_hash(config: &NyxConfig) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325;
    let config_bytes = std::fs::read(config.sharedir.join(SHAREDIR_CONFIG)).unwrap_or_default();
    hash = fnv1a(hash, &config_bytes);
    for path in [&config.guest.vmlinux, &config.guest.initramfs] {
        if let Ok(metadata) = std::fs::metadata(path) {
            let mtime = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .unwrap_or_default();
            hash = fnv1a(hash, &metadata.len().to_le_bytes());
            hash = fnv1a(hash, &mtime.as_nanos().to_le_bytes());
        }
    }
    hash
}

/// Loads `<sharedir>/bedrock.json`.
///
/// # Safety
/// `sharedir` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_load(sharedir: *const c_char) -> *mut c_void {
    // SAFETY: forwarded from the caller.
    let sharedir = unsafe { path_from_c(sharedir) };
    let guest = GuestConfig::load(&sharedir).unwrap_or_else(|e| fatal(&e.to_string()));
    Box::into_raw(Box::new(NyxConfig {
        sharedir,
        guest,
        workdir: None,
        hprintf_fd: None,
    }))
    .cast()
}

/// # Safety
/// `config` must come from `nyx_config_load` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_free(config: *mut c_void) {
    if !config.is_null() {
        // SAFETY: the caller passes a pointer from nyx_config_load.
        drop(unsafe { Box::from_raw(config.cast::<NyxConfig>()) });
    }
}

/// # Safety
/// `config` must come from `nyx_config_load`; `workdir` must be a
/// NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_workdir_path(config: *mut c_void, workdir: *const c_char) {
    // SAFETY: forwarded from the caller.
    unsafe { self::config(config).workdir = Some(path_from_c(workdir)) };
}

/// Ignored: the guest sizes its own input buffer, and longer inputs are
/// truncated to it.
///
/// # Safety
/// No requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_input_buffer_size(_config: *mut c_void, _size: u32) {}

/// Ignored: the guest only reads its input buffer.
///
/// # Safety
/// No requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_input_buffer_write_protection(
    _config: *mut c_void,
    _enable: bool,
) {
}

/// Sends the guest console to `fd` (`AFL_NYX_LOG`) and keeps the scenario
/// logging after the snapshot, since that is the only way to read it.
///
/// # Safety
/// `config` must come from `nyx_config_load`; `fd` must stay open while the
/// process runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_hprintf_fd(config: *mut c_void, fd: i32) {
    // SAFETY: forwarded from the caller.
    let config = unsafe { self::config(config) };
    config.hprintf_fd = Some(fd);
    config.guest.guest_log = true;
}

/// Ignored: every role boots its own guest.
///
/// # Safety
/// No requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_process_role(_config: *mut c_void, _role: u32) {}

/// Ignored: bedrock checkpoints live in the process, not on disk.
///
/// # Safety
/// No requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_reuse_snapshot_path(
    _config: *mut c_void,
    _path: *const c_char,
) {
    eprintln!("[!] smite-bedrock libnyx: AFL_NYX_REUSE_SNAPSHOT is ignored");
}

/// Accepts the sizes libnyx accepts. The crash report is not size-limited
/// here; AFL++ passes its buffer size to `nyx_get_aux_string` anyway.
///
/// # Safety
/// No requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_config_set_aux_buffer_size(_config: *mut c_void, size: u32) -> bool {
    size > 0 && size.is_multiple_of(4096)
}

/// # Safety
/// `config` must come from `nyx_config_load`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_get_target_hash64(config: *mut c_void) -> u64 {
    // SAFETY: forwarded from the caller.
    target_hash(unsafe { self::config(config) })
}

/// Boots the guest and checkpoints it at the scenario's first input request.
/// Returns null if it fails, after printing why.
///
/// # Safety
/// `config` must come from `nyx_config_load`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_new(config: *mut c_void, worker_id: u32) -> *mut NyxProcess {
    // SAFETY: forwarded from the caller.
    let config = unsafe { self::config(config) };
    // AFL++ removes the workdir when it is done, and fails if it's missing.
    if let Some(workdir) = &config.workdir
        && let Err(e) = std::fs::create_dir_all(workdir)
    {
        eprintln!(
            "[!] smite-bedrock libnyx: failed to create {}: {e}",
            workdir.display()
        );
        return std::ptr::null_mut();
    }

    let guest = match Guest::boot(&config.guest) {
        Ok(guest) => guest,
        Err(e) => {
            eprintln!("[!] smite-bedrock libnyx: worker {worker_id} failed to boot: {e}");
            return std::ptr::null_mut();
        }
    };
    let bitmap = vec![0; guest.coverage().len().next_multiple_of(64)].into_boxed_slice();
    // SAFETY: AFL++ keeps the fd open for the life of the process.
    let hprintf = config
        .hprintf_fd
        .map(|fd| ManuallyDrop::new(unsafe { File::from_raw_fd(fd) }));
    let mut process = NyxProcess {
        guest,
        input: Vec::new(),
        timeout: DEFAULT_TIMEOUT,
        pending_timeout: DEFAULT_TIMEOUT,
        bitmap,
        aux: Vec::new(),
        hprintf,
    };
    let boot_console = process.guest.boot_console().to_vec();
    process.log(&boot_console);
    Box::into_raw(Box::new(process))
}

/// # Safety
/// `process` must come from `nyx_new` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_shutdown(process: *mut NyxProcess) {
    if !process.is_null() {
        // SAFETY: the caller passes a pointer from nyx_new.
        drop(unsafe { Box::from_raw(process) });
    }
}

/// Ignored: every input runs in a fresh fork of the checkpoint.
///
/// # Safety
/// No requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_option_set_reload_mode(_process: *mut NyxProcess, _enable: bool) {}

/// Sets the per-input budget, in guest virtual time, for after
/// `nyx_option_apply`.
///
/// # Safety
/// `process` must come from `nyx_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_option_set_timeout(process: *mut NyxProcess, secs: u8, micros: u32) {
    // SAFETY: forwarded from the caller.
    unsafe { self::process(process) }.pending_timeout =
        Duration::from_secs(secs.into()) + Duration::from_micros(micros.into());
}

/// # Safety
/// `process` must come from `nyx_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_option_apply(process: *mut NyxProcess) {
    // SAFETY: forwarded from the caller.
    let process = unsafe { self::process(process) };
    process.timeout = process.pending_timeout;
}

/// Copies the next input, truncated to the guest's input buffer.
///
/// # Safety
/// `process` must come from `nyx_new`; `buffer` must hold `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_set_afl_input(process: *mut NyxProcess, buffer: *mut u8, size: u32) {
    // SAFETY: forwarded from the caller.
    let process = unsafe { self::process(process) };
    let len = usize::try_from(size)
        .unwrap_or(usize::MAX)
        .min(process.guest.input_capacity());
    process.input.clear();
    if len > 0 {
        // SAFETY: the caller guarantees `size` readable bytes at `buffer`.
        process
            .input
            .extend_from_slice(unsafe { std::slice::from_raw_parts(buffer, len) });
    }
}

/// Runs the last input in a fork of the checkpoint and fills the bitmap.
///
/// # Safety
/// `process` must come from `nyx_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_exec(process: *mut NyxProcess) -> NyxReturnValue {
    // SAFETY: forwarded from the caller.
    let process = unsafe { self::process(process) };
    let exec = match process.guest.exec(&process.input, process.timeout) {
        Ok(exec) => exec,
        Err(e) => {
            eprintln!("[!] smite-bedrock libnyx: {e}");
            return NyxReturnValue::Error;
        }
    };
    let coverage = process.guest.coverage();
    process.bitmap[..coverage.len()].copy_from_slice(coverage);

    let console = process.guest.take_console();
    process.log(&console);
    process.aux.clear();
    match exec.outcome {
        Outcome::Ok | Outcome::Skip => NyxReturnValue::Normal,
        Outcome::Timeout => NyxReturnValue::Timeout,
        Outcome::Fail(message) => {
            process.aux.extend_from_slice(message.as_bytes());
            process.aux.push(b'\n');
            process.aux.extend_from_slice(&console);
            NyxReturnValue::Crash
        }
        Outcome::Shutdown => {
            process
                .aux
                .extend_from_slice(b"guest shut down during the test case\n");
            process.aux.extend_from_slice(&console);
            NyxReturnValue::Crash
        }
    }
}

/// # Safety
/// `process` must come from `nyx_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_get_bitmap_buffer(process: *mut NyxProcess) -> *mut u8 {
    // SAFETY: forwarded from the caller.
    unsafe { self::process(process) }.bitmap.as_mut_ptr()
}

/// The coverage map's size; the buffer behind `nyx_get_bitmap_buffer` is padded
/// to a multiple of 64.
///
/// # Safety
/// `process` must come from `nyx_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_get_bitmap_buffer_size(process: *mut NyxProcess) -> usize {
    // SAFETY: forwarded from the caller.
    unsafe { self::process(process) }.guest.coverage().len()
}

/// Copies up to `size` bytes of the last crash report and returns how many.
///
/// # Safety
/// `process` must come from `nyx_new`; `buffer` must hold `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_get_aux_string(
    process: *mut NyxProcess,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    // SAFETY: forwarded from the caller.
    let aux = &unsafe { self::process(process) }.aux;
    let len = aux.len().min(usize::try_from(size).unwrap_or(usize::MAX));
    // SAFETY: the caller guarantees `size` writable bytes at `buffer`.
    unsafe { std::ptr::copy_nonoverlapping(aux.as_ptr(), buffer, len) };
    u32::try_from(len).expect("len is at most size, a u32")
}

/// # Safety
/// `workdir` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nyx_remove_work_dir(workdir: *const c_char) -> bool {
    // SAFETY: forwarded from the caller.
    let workdir = unsafe { path_from_c(workdir) };
    match std::fs::remove_dir_all(&workdir) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "[!] smite-bedrock libnyx: failed to remove {}: {e}",
                workdir.display()
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn write_sharedir(dir: &Path, memory_mb: u32) {
        std::fs::write(dir.join("vmlinux"), b"kernel").unwrap();
        std::fs::write(dir.join("initramfs.cpio.gz"), b"image").unwrap();
        std::fs::write(
            dir.join(SHAREDIR_CONFIG),
            format!(
                r#"{{"vmlinux": "vmlinux", "initramfs": "initramfs.cpio.gz",
                    "memory_mb": {memory_mb}, "setup_timeout_secs": 600}}"#
            ),
        )
        .unwrap();
    }

    fn hash(dir: &Path) -> u64 {
        let config = NyxConfig {
            sharedir: dir.to_path_buf(),
            guest: GuestConfig::load(dir).unwrap(),
            workdir: None,
            hprintf_fd: None,
        };
        target_hash(&config)
    }

    #[test]
    fn target_hash_follows_the_sharedir() {
        let dir = tempfile::tempdir().unwrap();
        write_sharedir(dir.path(), 4096);
        let first = hash(dir.path());
        assert_eq!(hash(dir.path()), first, "same sharedir, same hash");

        write_sharedir(dir.path(), 8192);
        let resized = hash(dir.path());
        assert_ne!(resized, first, "a config change must change the hash");

        std::fs::write(dir.path().join("initramfs.cpio.gz"), b"rebuilt image").unwrap();
        assert_ne!(
            hash(dir.path()),
            resized,
            "a new image must change the hash"
        );
    }
}
