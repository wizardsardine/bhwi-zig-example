//! bhwi-zig: a small BitBox02 CLI where Zig owns all IO (HID/TCP transport,
//! U2F framing, HWW retry protocol, driving loop, persistence) and the pure
//! protocol logic runs in Rust behind `ffi/include/bhwi.h`.

const std = @import("std");
const Io = std.Io;
const ffi = @import("ffi.zig");
const transport = @import("transport.zig");
const hidraw = @import("hidraw.zig");
const hww_mod = @import("hww.zig");
const driver = @import("driver.zig");
const noise_config = @import("noise_config.zig");

const simulator_address = "127.0.0.1:15423";
// Fixed seeding parameters used by bhwi's e2e tests against the simulator.
const simulator_seed_timestamp: u32 = 1_601_450_521;

const usage =
    \\usage: bhwi-zig [options] <command>
    \\
    \\commands:
    \\  fingerprint              print the master key fingerprint
    \\  xpub <path> [--display]  print the xpub at a derivation path, e.g. "m/84'/0'/0'"
    \\  version                  print device version info
    \\  seed                     seed the firmware simulator with its fixed test mnemonic
    \\
    \\options:
    \\  --simulator              connect to the firmware simulator (tcp 127.0.0.1:15423)
    \\  --tcp <addr:port>        connect over tcp (IP literal, e.g. 127.0.0.1:15423)
    \\  --hidraw <path>          use a specific /dev/hidrawN device
    \\  --network <name>         bitcoin (default) | testnet | signet | regtest
    \\  --config <path>          noise pairing config file
    \\
;

const Mode = union(enum) {
    auto,
    tcp: []const u8,
    hidraw: []const u8,
};

const CliCommand = union(enum) {
    fingerprint,
    version,
    seed,
    xpub: struct { path: []const u8, display: bool },
};

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        if (err == error.InvalidUsage) {
            std.debug.print("{s}", .{usage});
        } else if (ffi.bhwi_last_error()) |msg| {
            std.debug.print("error: {s} ({s})\n", .{ @errorName(err), msg });
        } else {
            std.debug.print("error: {s}\n", .{@errorName(err)});
        }
        return 1;
    };
    return 0;
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.arena.allocator();

    var arg_list: std.ArrayList([]const u8) = .empty;
    var arg_it = std.process.Args.Iterator.init(init.minimal.args);
    _ = arg_it.next(); // program name
    while (arg_it.next()) |arg| try arg_list.append(alloc, arg);
    const args = arg_list.items;

    var mode: Mode = .auto;
    var network: i32 = 0;
    var config_path: ?[]const u8 = null;
    var command: ?CliCommand = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--simulator")) {
            mode = .{ .tcp = simulator_address };
        } else if (std.mem.eql(u8, arg, "--tcp")) {
            mode = .{ .tcp = try nextArg(args, &i) };
        } else if (std.mem.eql(u8, arg, "--hidraw")) {
            mode = .{ .hidraw = try nextArg(args, &i) };
        } else if (std.mem.eql(u8, arg, "--network")) {
            network = try parseNetwork(try nextArg(args, &i));
        } else if (std.mem.eql(u8, arg, "--config")) {
            config_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "fingerprint")) {
            command = .fingerprint;
        } else if (std.mem.eql(u8, arg, "version")) {
            command = .version;
        } else if (std.mem.eql(u8, arg, "seed")) {
            command = .seed;
        } else if (std.mem.eql(u8, arg, "xpub")) {
            const path = try nextArg(args, &i);
            var display = false;
            if (i + 1 < args.len and std.mem.eql(u8, args[i + 1], "--display")) {
                display = true;
                i += 1;
            }
            command = .{ .xpub = .{ .path = path, .display = display } };
        } else {
            return error.InvalidUsage;
        }
    }
    const cli_command = command orelse return error.InvalidUsage;

    // Zig owns the transport: TCP to the simulator or raw HID to real hardware.
    var tcp_storage: transport.Tcp = undefined;
    var hid_storage: hidraw.HidRaw = undefined;
    const t: transport.Transport = switch (mode) {
        .auto => blk: {
            hid_storage = try hidraw.HidRaw.openAuto(io);
            break :blk hid_storage.transportIface();
        },
        .hidraw => |path| blk: {
            hid_storage = try hidraw.HidRaw.open(io, path);
            break :blk hid_storage.transportIface();
        },
        .tcp => |address| blk: {
            tcp_storage = try transport.Tcp.connect(io, address);
            break :blk tcp_storage.transport();
        },
    };
    var hww = hww_mod.Hww{ .t = t };

    const cfg_path = config_path orelse try noise_config.defaultPath(alloc);
    var config = try noise_config.load(io, cfg_path);

    const noise = ffi.bhwi_noise_new(
        if (config.has_privkey) &config.privkey else null,
        if (config.n_devices > 0) @as([*]const u8, @ptrCast(&config.devices)) else null,
        config.n_devices,
    ) orelse return error.NoiseInit;
    defer ffi.bhwi_noise_free(noise);

    // Pairing state lives in memory only: unlock/pair once per connection.
    {
        const interp = ffi.bhwi_interp_new(noise, network) orelse return error.InterpInit;
        const cmd = ffi.bhwi_command_unlock_and_pair() orelse return error.CommandInit;
        const response = try driver.runCommand(alloc, &hww, noise, interp, cmd);
        ffi.bhwi_response_free(response);
    }
    persistNoiseConfig(io, cfg_path, noise) catch |err| {
        std.debug.print("warning: could not save pairing config: {s}\n", .{@errorName(err)});
    };

    const interp = ffi.bhwi_interp_new(noise, network) orelse return error.InterpInit;
    const cmd = switch (cli_command) {
        .fingerprint => ffi.bhwi_command_get_master_fingerprint(),
        .version => ffi.bhwi_command_get_version(),
        .seed => ffi.bhwi_command_restore_from_mnemonic(simulator_seed_timestamp, 0),
        .xpub => |x| ffi.bhwi_command_get_xpub(try alloc.dupeZ(u8, x.path), if (x.display) 1 else 0),
    } orelse return error.CommandInit;

    const response = driver.runCommand(alloc, &hww, noise, interp, cmd) catch |err| {
        // The simulator persists across runs; re-seeding reports InvalidState.
        if (cli_command == .seed and err == error.DeviceInvalidState) return;
        return err;
    };
    defer ffi.bhwi_response_free(response);

    try printResponse(io, response);
}

fn printResponse(io: Io, response: *ffi.Response) !void {
    switch (ffi.bhwi_response_kind(response)) {
        ffi.RESP_TASK_DONE => {},
        ffi.RESP_FINGERPRINT => {
            var s: ?[*:0]u8 = null;
            try driver.check(ffi.bhwi_response_fingerprint_hex(response, &s));
            defer ffi.bhwi_string_free(s);
            printOut(io, "{s}\n", .{s.?});
        },
        ffi.RESP_XPUB => {
            var s: ?[*:0]u8 = null;
            try driver.check(ffi.bhwi_response_xpub(response, &s));
            defer ffi.bhwi_string_free(s);
            printOut(io, "{s}\n", .{s.?});
        },
        ffi.RESP_INFO => {
            var version: ?[*:0]u8 = null;
            var name: ?[*:0]u8 = null;
            var initialized: i32 = 0;
            try driver.check(ffi.bhwi_response_info(response, &version, &name, &initialized));
            defer ffi.bhwi_string_free(version);
            defer ffi.bhwi_string_free(name);
            printOut(io, "{s} {s} initialized={d}\n", .{ version.?, name.?, initialized });
        },
        else => return error.UnexpectedResponse,
    }
}

fn persistNoiseConfig(io: Io, path: []const u8, noise: *ffi.Noise) !void {
    var config: noise_config.Config = .{};
    var has: i32 = 0;
    try driver.check(ffi.bhwi_noise_get_privkey(noise, &config.privkey, &has));
    config.has_privkey = has == 1;
    config.n_devices = @min(ffi.bhwi_noise_pubkey_count(noise), noise_config.max_devices);
    for (0..config.n_devices) |i| {
        try driver.check(ffi.bhwi_noise_get_pubkey(noise, i, &config.devices[i]));
    }
    try noise_config.save(io, path, config);
}

fn nextArg(args: []const []const u8, i: *usize) ![]const u8 {
    i.* += 1;
    if (i.* >= args.len) return error.InvalidUsage;
    return args[i.*];
}

fn parseNetwork(s: []const u8) !i32 {
    if (std.mem.eql(u8, s, "bitcoin")) return 0;
    if (std.mem.eql(u8, s, "testnet")) return 1;
    if (std.mem.eql(u8, s, "signet")) return 2;
    if (std.mem.eql(u8, s, "regtest")) return 3;
    return error.InvalidUsage;
}

fn printOut(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [4096]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    Io.File.stdout().writeStreamingAll(io, s) catch {};
}
