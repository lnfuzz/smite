//! FFI bindings to the bedrock guest agent (`src/bedrock-agent.c`).
//!
//! `src/libvmcall.h` is bedrock's GPL-2.0 hypercall header, vendored from
//! bedrock 5c35a2c0a724847d9753a17279c7d1e099c96725.

use std::os::raw::{c_char, c_uchar};

unsafe extern "C" {
    pub fn bedrock_init() -> usize;
    pub fn bedrock_get_fuzz_input(data: *mut c_uchar, max_size: usize) -> usize;
    pub fn bedrock_skip();
    pub fn bedrock_release();
    pub fn bedrock_fail(message: *const c_char);
    pub fn bedrock_println(message: *const c_char, size: usize);
}
