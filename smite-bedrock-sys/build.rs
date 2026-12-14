use std::{path::Path, process::Command};

/// Bedrock's cap on one feedback buffer (`VMCALL_FEEDBACK_BUFFER_MAX_SIZE`).
const FEEDBACK_BUFFER_MAX_SIZE: u32 = 256 * 4096;

/// Query the AFL coverage map size of the given binary via `AFL_DUMP_MAP_SIZE`.
fn get_map_size(binary: &Path) -> String {
    let output = Command::new(binary)
        .env("AFL_DUMP_MAP_SIZE", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {}: {e}", binary.display()));

    let size = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(
        !size.is_empty(),
        "no AFL map size from {}",
        binary.display()
    );
    size
}

fn main() {
    // Same inputs as smite-nyx-sys: TARGET_MAP_SIZE directly (e.g. CLN's LTO
    // total over several binaries), or TARGET_PATH to query one binary.
    let map_size = std::env::var("TARGET_MAP_SIZE").ok().or_else(|| {
        std::env::var("TARGET_PATH")
            .ok()
            .map(|path| get_map_size(Path::new(&path)))
    });

    let mut build = cc::Build::new();
    build.file("src/bedrock-agent.c").include("src");

    // Without a size the agent aborts at runtime, so plain workspace builds
    // still compile.
    if let Some(ref size) = map_size {
        let bytes: u32 = size
            .parse()
            .unwrap_or_else(|e| panic!("map size {size:?} is not a byte count: {e}"));
        assert!(
            bytes <= FEEDBACK_BUFFER_MAX_SIZE,
            "coverage map of {bytes} bytes exceeds bedrock's {FEEDBACK_BUFFER_MAX_SIZE} byte \
             feedback buffer"
        );
        build.define("TARGET_MAP_SIZE", size.as_str());
    }

    build.compile("bedrock_agent");

    println!("cargo:rerun-if-changed=src/bedrock-agent.c");
    println!("cargo:rerun-if-changed=src/libvmcall.h");
    println!("cargo:rerun-if-env-changed=TARGET_MAP_SIZE");
    println!("cargo:rerun-if-env-changed=TARGET_PATH");
}
