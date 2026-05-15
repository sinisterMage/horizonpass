//! Build script: locate the Zig static library produced by `zig build`
//! in `../engine/zig-out/lib` and emit the linker flags Cargo needs.
//!
//! The Zig engine is the single FFI dependency. We intentionally do NOT
//! invoke `zig build` from here — Rust's build cache and Zig's build cache
//! have different invalidation rules, and conflating them creates subtle
//! "stale lib but cached build.rs" bugs. The README documents the manual
//! ordering: build the engine first, then the TUI.

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let engine_out = manifest
        .parent()
        .expect("CARGO_MANIFEST_DIR has parent")
        .join("engine")
        .join("zig-out");
    let lib_dir = engine_out.join("lib");
    let header_dir = engine_out.join("include");

    println!("cargo:rerun-if-changed={}", lib_dir.display());
    println!("cargo:rerun-if-changed={}", header_dir.display());

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=horizonpass_engine");

    // Zig static libs against std.heap.c_allocator and std.crypto link
    // against libc. On macOS / *BSD this is automatic; on Linux we need
    // to be explicit so the final binary resolves malloc/free/etc.
    #[cfg(target_os = "linux")]
    {
        println!("cargo:rustc-link-lib=dylib=c");
    }
}
