//! bhwi-zig: a small hardware-wallet CLI where Zig owns all IO (HID/TCP/serial
//! transports, per-device wire framing, the PIN-server HTTP leg, driving loop,
//! persistence) and the pure protocol logic runs in Rust behind
//! `ffi/include/bhwi.h` — one device-generic API (bhwi's common interpreter)
//! for BitBox02, Ledger and Jade.

const std = @import("std");
const Io = std.Io;
const ffi = @import("ffi.zig");
const link_mod = @import("link.zig");
const transport = @import("transport.zig");
const hidraw = @import("hidraw.zig");
const hww_mod = @import("hww.zig");
const ledger_hid = @import("ledger_hid.zig");
const jade_mod = @import("jade.zig");
const driver = @import("driver.zig");
const noise_config = @import("noise_config.zig");

const simulator_address = "127.0.0.1:15423"; // BitBox02 firmware simulator
const speculos_address = "127.0.0.1:9999"; // speculos Ledger emulator (APDU port)
const jade_address = "127.0.0.1:30121"; // Jade QEMU emulator (CBOR-RPC port)
// Fixed seeding parameters used by bhwi's e2e tests against the BitBox simulator.
const simulator_seed_timestamp: u32 = 1_601_450_521;

const usage =
    \\usage: bhwi-zig [options] <command>
    \\
    \\commands:
    \\  fingerprint              print the master key fingerprint
    \\  xpub <path> [--display]  print the xpub at a derivation path, e.g. "m/84'/0'/0'"
    \\  version                  print device version info
    \\  seed                     seed the BitBox firmware simulator with its fixed test mnemonic
    \\
    \\options:
    \\  --simulator              connect to the BitBox firmware simulator (tcp 127.0.0.1:15423)
    \\  --speculos               connect to the speculos Ledger emulator (tcp 127.0.0.1:9999)
    \\  --jade                   connect to the Jade QEMU emulator (tcp 127.0.0.1:30121)
    \\  --tcp <addr:port>        connect over tcp (IP literal); framing follows --device
    \\  --device <name>          bitbox (default) | ledger | jade — for --tcp
    \\  --hidraw <path>          use a specific /dev/hidrawN device (kind auto-detected)
    \\  --serial <path>          real Jade over its serial port, e.g. /dev/ttyACM0
    \\  --network <name>         bitcoin (default) | testnet | signet | regtest
    \\  --config <path>          BitBox noise pairing config file
    \\
;

const Mode = union(enum) {
    auto,
    simulator,
    speculos,
    jade,
    tcp: []const u8,
    hidraw: []const u8,
    serial: []const u8,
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
    var device_flag: ?link_mod.DeviceKind = null;
    var network: i32 = 0;
    var config_path: ?[]const u8 = null;
    var command: ?CliCommand = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--simulator")) {
            mode = .simulator;
        } else if (std.mem.eql(u8, arg, "--speculos")) {
            mode = .speculos;
        } else if (std.mem.eql(u8, arg, "--jade")) {
            mode = .jade;
        } else if (std.mem.eql(u8, arg, "--tcp")) {
            mode = .{ .tcp = try nextArg(args, &i) };
        } else if (std.mem.eql(u8, arg, "--hidraw")) {
            mode = .{ .hidraw = try nextArg(args, &i) };
        } else if (std.mem.eql(u8, arg, "--serial")) {
            mode = .{ .serial = try nextArg(args, &i) };
        } else if (std.mem.eql(u8, arg, "--device")) {
            device_flag = try parseDevice(try nextArg(args, &i));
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

    // Zig owns the transport: TCP to an emulator, raw HID or a serial port to
    // real hardware. Framing is per device: U2F-HID + HWW retry (BitBox),
    // Ledger-HID or speculos length-prefixed APDUs (Ledger), raw CBOR-RPC
    // (Jade).
    var tcp_storage: transport.Tcp = undefined;
    var speculos_storage: transport.Speculos = undefined;
    var jade_tcp_storage: jade_mod.JadeTcp = undefined;
    var jade_serial_storage: jade_mod.JadeSerial = undefined;
    var hid_storage: hidraw.HidRaw = undefined;
    var hww_storage: hww_mod.Hww = undefined;
    var ledger_storage: ledger_hid.LedgerHid = undefined;

    var kind: link_mod.DeviceKind = undefined;
    const dev: link_mod.Link = switch (mode) {
        .simulator => blk: {
            kind = .bitbox;
            tcp_storage = try transport.Tcp.connect(io, simulator_address);
            hww_storage = .{ .t = tcp_storage.transport() };
            break :blk hww_storage.link();
        },
        .speculos => blk: {
            kind = .ledger;
            speculos_storage = try transport.Speculos.connect(io, speculos_address);
            break :blk speculos_storage.link();
        },
        .jade => blk: {
            kind = .jade;
            jade_tcp_storage = try jade_mod.JadeTcp.connect(io, jade_address);
            break :blk jade_tcp_storage.link();
        },
        .tcp => |address| blk: {
            kind = device_flag orelse .bitbox;
            switch (kind) {
                .bitbox => {
                    tcp_storage = try transport.Tcp.connect(io, address);
                    hww_storage = .{ .t = tcp_storage.transport() };
                    break :blk hww_storage.link();
                },
                .ledger => {
                    speculos_storage = try transport.Speculos.connect(io, address);
                    break :blk speculos_storage.link();
                },
                .jade => {
                    jade_tcp_storage = try jade_mod.JadeTcp.connect(io, address);
                    break :blk jade_tcp_storage.link();
                },
            }
        },
        .hidraw => |path| blk: {
            hid_storage = try hidraw.HidRaw.open(io, path);
            kind = device_flag orelse try hid_storage.sniffKind();
            break :blk try hidLink(&hid_storage, kind, &hww_storage, &ledger_storage);
        },
        .serial => |path| blk: {
            kind = .jade;
            jade_serial_storage = try jade_mod.JadeSerial.open(io, path);
            break :blk jade_serial_storage.link();
        },
        .auto => blk: {
            const found = try hidraw.HidRaw.openAuto(io);
            hid_storage = found.dev;
            kind = found.kind;
            break :blk try hidLink(&hid_storage, kind, &hww_storage, &ledger_storage);
        },
    };

    // BitBox needs the noise pairing session (and its persistence); Jade needs
    // the auth flow (a locked device walks the PIN-server handshake); Ledger
    // is stateless — the Bitcoin app just has to be open on the device.
    var noise: ?*ffi.Noise = null;
    defer if (noise) |n| ffi.bhwi_noise_free(n);

    if (kind == .bitbox) {
        const cfg_path = config_path orelse try noise_config.defaultPath(alloc);
        var config = try noise_config.load(io, cfg_path);
        noise = ffi.bhwi_noise_new(
            if (config.has_privkey) &config.privkey else null,
            if (config.n_devices > 0) @as([*]const u8, @ptrCast(&config.devices)) else null,
            config.n_devices,
        ) orelse return error.NoiseInit;

        const interp = ffi.bhwi_interp_new_bitbox(noise.?, network) orelse return error.InterpInit;
        const cmd = ffi.bhwi_command_unlock(network) orelse return error.CommandInit;
        const response = try driver.runCommand(io, alloc, dev, noise, interp, cmd);
        ffi.bhwi_response_free(response);

        persistNoiseConfig(io, cfg_path, noise.?) catch |err| {
            std.debug.print("warning: could not save pairing config: {s}\n", .{@errorName(err)});
        };
    }

    if (kind == .jade) {
        const interp = ffi.bhwi_interp_new_jade(network) orelse return error.InterpInit;
        const cmd = ffi.bhwi_command_unlock(network) orelse return error.CommandInit;
        const response = try driver.runCommand(io, alloc, dev, null, interp, cmd);
        ffi.bhwi_response_free(response);
    }

    if (cli_command == .seed) {
        if (kind != .bitbox) {
            std.debug.print("seed is a BitBox simulator command\n", .{});
            return error.InvalidUsage;
        }
        // The Setup flow refuses on an initialized device; the simulator
        // persists across runs, so probe first and make seeding idempotent.
        if (try deviceInitialized(io, alloc, dev, noise.?, network)) return;
    }

    const interp = switch (kind) {
        .bitbox => ffi.bhwi_interp_new_bitbox(noise.?, network),
        .ledger => ffi.bhwi_interp_new_ledger(),
        .jade => ffi.bhwi_interp_new_jade(network),
    } orelse return error.InterpInit;

    const cmd = switch (cli_command) {
        .fingerprint => ffi.bhwi_command_get_master_fingerprint(),
        .version => ffi.bhwi_command_get_version(),
        .seed => ffi.bhwi_command_bitbox_seed(simulator_seed_timestamp, 0),
        .xpub => |x| ffi.bhwi_command_get_xpub(try alloc.dupeZ(u8, x.path), if (x.display) 1 else 0),
    } orelse return error.CommandInit;

    const response = try driver.runCommand(io, alloc, dev, noise, interp, cmd);
    defer ffi.bhwi_response_free(response);

    try printResponse(io, response);
}

fn hidLink(
    hid: *hidraw.HidRaw,
    kind: link_mod.DeviceKind,
    hww_storage: *hww_mod.Hww,
    ledger_storage: *ledger_hid.LedgerHid,
) !link_mod.Link {
    switch (kind) {
        .bitbox => {
            hww_storage.* = .{ .t = hid.transportIface() };
            return hww_storage.link();
        },
        .ledger => {
            ledger_storage.* = .{ .t = hid.transportIface() };
            return ledger_storage.link();
        },
        // Jade is USB CDC serial, not HID — use --serial.
        .jade => return error.InvalidUsage,
    }
}

fn deviceInitialized(
    io: Io,
    alloc: std.mem.Allocator,
    dev: link_mod.Link,
    noise: *ffi.Noise,
    network: i32,
) !bool {
    const interp = ffi.bhwi_interp_new_bitbox(noise, network) orelse return error.InterpInit;
    const cmd = ffi.bhwi_command_get_version() orelse return error.CommandInit;
    const response = try driver.runCommand(io, alloc, dev, noise, interp, cmd);
    defer ffi.bhwi_response_free(response);

    var version: ?[*:0]u8 = null;
    var firmware: ?[*:0]u8 = null;
    var initialized: i32 = -1;
    try driver.check(ffi.bhwi_response_info(response, &version, &firmware, &initialized));
    ffi.bhwi_string_free(version);
    ffi.bhwi_string_free(firmware);
    return initialized == 1;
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
            var firmware: ?[*:0]u8 = null;
            var initialized: i32 = -1;
            try driver.check(ffi.bhwi_response_info(response, &version, &firmware, &initialized));
            defer ffi.bhwi_string_free(version);
            defer ffi.bhwi_string_free(firmware);
            printOut(io, "{s}", .{version.?});
            if (firmware) |f| printOut(io, " {s}", .{f});
            if (initialized >= 0) printOut(io, " initialized={d}", .{initialized});
            printOut(io, "\n", .{});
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

fn parseDevice(s: []const u8) !link_mod.DeviceKind {
    if (std.mem.eql(u8, s, "bitbox")) return .bitbox;
    if (std.mem.eql(u8, s, "ledger")) return .ledger;
    if (std.mem.eql(u8, s, "jade")) return .jade;
    return error.InvalidUsage;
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
