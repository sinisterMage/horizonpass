//! Build script for the HorizonPass crypto engine.
//!
//! Targets Zig 0.15.2 specifically. Produces a static library
//! `libhorizonpass_engine.a` that the Rust TUI links against, plus the
//! public C header. `zig build test` runs the in-source unit tests.

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const root_mod = b.createModule(.{
        .root_source_file = b.path("src/horizonpass.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    const lib = b.addLibrary(.{
        .name = "horizonpass_engine",
        .root_module = root_mod,
        .linkage = .static,
    });
    b.installArtifact(lib);

    // Install the public header alongside the lib so the Rust build.rs
    // can pick a single `--prefix` (default `zig-out/`) and find both.
    b.installFile("include/horizonpass_engine.h", "include/horizonpass_engine.h");

    // `zig build test` — runs the inline tests in horizonpass.zig.
    const test_step = b.step("test", "Run engine unit tests");
    const tests = b.addTest(.{ .root_module = root_mod });
    const run_tests = b.addRunArtifact(tests);
    test_step.dependOn(&run_tests.step);
}
