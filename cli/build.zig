const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const exe = b.addExecutable(.{
        .name = "bhwi-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    // Built by `make ffi` (cargo build --release in ../ffi).
    exe.root_module.addObjectFile(.{ .cwd_relative = b.pathFromRoot("../ffi/target/release/libbhwi_ffi.a") });
    // Rust's prebuilt libstd references _Unwind_* (backtrace/personality) even
    // with panic=abort; resolve libgcc statically via the C compiler.
    for ([_][]const u8{ "-print-libgcc-file-name", "-print-file-name=libgcc_eh.a" }) |flag| {
        const path = std.mem.trim(u8, b.run(&.{ "cc", flag }), " \n\r\t");
        exe.root_module.addObjectFile(.{ .cwd_relative = b.dupe(path) });
    }
    b.installArtifact(exe);

    const run_step = b.step("run", "Run the CLI");
    const run_cmd = b.addRunArtifact(exe);
    if (b.args) |args| run_cmd.addArgs(args);
    run_step.dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run the framing unit tests");
    for ([_][]const u8{ "src/u2f.zig", "src/ledger_hid.zig", "src/cbor.zig" }) |root| {
        const tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(root),
                .target = target,
                .optimize = optimize,
            }),
        });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
