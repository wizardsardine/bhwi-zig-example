//! Persistence of the noise pairing data. The file format is owned by the Zig
//! side (the Rust core only exposes the raw key material):
//!
//!   privkey=<64 hex chars>
//!   device=<64 hex chars>     (one line per paired device)

const std = @import("std");
const Io = std.Io;

pub const max_devices = 16;

pub const Config = struct {
    has_privkey: bool = false,
    privkey: [32]u8 = undefined,
    devices: [max_devices][32]u8 = undefined,
    n_devices: usize = 0,
};

pub fn defaultPath(alloc: std.mem.Allocator) ![]u8 {
    if (std.c.getenv("XDG_CONFIG_HOME")) |xdg| {
        return std.fmt.allocPrint(alloc, "{s}/bhwi-zig-example/noise.conf", .{xdg});
    }
    const home = std.c.getenv("HOME") orelse return error.NoHomeDirectory;
    return std.fmt.allocPrint(alloc, "{s}/.config/bhwi-zig-example/noise.conf", .{home});
}

/// A missing file is not an error: it just yields an empty config.
pub fn load(io: Io, path: []const u8) !Config {
    var config: Config = .{};
    var buf: [8192]u8 = undefined;
    const data = Io.Dir.cwd().readFile(io, path, &buf) catch |err| switch (err) {
        error.FileNotFound => return config,
        else => return err,
    };

    var lines = std.mem.tokenizeScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (std.mem.startsWith(u8, line, "privkey=")) {
            try parseHex32(line["privkey=".len..], &config.privkey);
            config.has_privkey = true;
        } else if (std.mem.startsWith(u8, line, "device=")) {
            if (config.n_devices == max_devices) continue;
            try parseHex32(line["device=".len..], &config.devices[config.n_devices]);
            config.n_devices += 1;
        }
    }
    return config;
}

pub fn save(io: Io, path: []const u8, config: Config) !void {
    if (std.mem.findScalarLast(u8, path, '/')) |sep| {
        if (sep > 0) Io.Dir.cwd().createDirPath(io, path[0..sep]) catch {};
    }

    var content: [8192]u8 = undefined;
    var len: usize = 0;
    if (config.has_privkey) {
        const line = try std.fmt.bufPrint(
            content[len..],
            "privkey={s}\n",
            .{&std.fmt.bytesToHex(config.privkey, .lower)},
        );
        len += line.len;
    }
    for (config.devices[0..config.n_devices]) |device| {
        const line = try std.fmt.bufPrint(
            content[len..],
            "device={s}\n",
            .{&std.fmt.bytesToHex(device, .lower)},
        );
        len += line.len;
    }

    const file = try Io.Dir.createFileAbsolute(io, path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writeStreamingAll(io, content[0..len]);
}

fn parseHex32(hex: []const u8, out: *[32]u8) !void {
    if (hex.len != 64) return error.BadConfigLine;
    const decoded = std.fmt.hexToBytes(out, hex) catch return error.BadConfigLine;
    if (decoded.len != 32) return error.BadConfigLine;
}
