//! Jade wire link: raw CBOR-RPC, no framing at all. One request goes out as
//! bare CBOR bytes; the reply is read until one complete CBOR item has
//! arrived (see cbor.zig). Works over TCP (the QEMU emulator, port 30121)
//! and over the USB CDC serial port of real hardware.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const cbor = @import("cbor.zig");
const transport = @import("transport.zig");
const link_mod = @import("link.zig");

const max_message = 1 << 20;

fn exchangeFd(fd: std.posix.fd_t, alloc: std.mem.Allocator, payload: []const u8) ![]u8 {
    try transport.writeAllFd(fd, payload);

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);
    var chunk: [1024]u8 = undefined;
    while (true) {
        const n = try std.posix.read(fd, &chunk);
        if (n == 0) return error.Disconnected;
        try buf.appendSlice(alloc, chunk[0..n]);
        if (try cbor.frameLen(buf.items)) |_| return buf.toOwnedSlice(alloc);
        if (buf.items.len > max_message) return error.MessageTooLarge;
    }
}

/// TCP link for the Jade QEMU emulator.
pub const JadeTcp = struct {
    io: Io,
    stream: Io.net.Stream,

    pub fn connect(io: Io, address: []const u8) !JadeTcp {
        const addr = Io.net.IpAddress.parseLiteral(address) catch return error.InvalidAddress;
        return .{ .io = io, .stream = try addr.connect(io, .{ .mode = .stream }) };
    }

    pub fn close(self: *JadeTcp) void {
        self.stream.close(self.io);
    }

    pub fn link(self: *JadeTcp) link_mod.Link {
        return .{ .ctx = self, .exchangeFn = exchange };
    }

    fn exchange(ctx: *anyopaque, alloc: std.mem.Allocator, payload: []const u8) anyerror![]u8 {
        const self: *JadeTcp = @ptrCast(@alignCast(ctx));
        return exchangeFd(self.stream.socket.handle, alloc, payload);
    }
};

// Modem-control ioctl: clear DTR/RTS so opening the port does not reset the
// device (see Blockstream's jadepy/jade_serial.py).
const TIOCMBIC: u32 = 0x5417;
const TIOCM_DTR: c_int = 0x002;
const TIOCM_RTS: c_int = 0x004;

/// Serial link for real hardware (/dev/ttyACM0, /dev/ttyUSB0, ...),
/// 115200 8N1 raw.
pub const JadeSerial = struct {
    io: Io,
    file: Io.File,

    pub fn open(io: Io, path: []const u8) !JadeSerial {
        const file = try Io.Dir.openFileAbsolute(io, path, .{ .mode = .read_write });
        errdefer file.close(io);
        try configure(file.handle);
        return .{ .io = io, .file = file };
    }

    pub fn close(self: *JadeSerial) void {
        self.file.close(self.io);
    }

    pub fn link(self: *JadeSerial) link_mod.Link {
        return .{ .ctx = self, .exchangeFn = exchange };
    }

    fn exchange(ctx: *anyopaque, alloc: std.mem.Allocator, payload: []const u8) anyerror![]u8 {
        const self: *JadeSerial = @ptrCast(@alignCast(ctx));
        return exchangeFd(self.file.handle, alloc, payload);
    }

    fn configure(fd: std.posix.fd_t) !void {
        var t = try std.posix.tcgetattr(fd);
        t.iflag = .{};
        t.oflag = .{};
        t.lflag = .{};
        t.cflag = .{ .CSIZE = .CS8, .CREAD = true, .CLOCAL = true };
        // Baud lives in the CBAUD bits of cflag, which the typed struct keeps
        // as padding; splice B115200 in through the raw representation.
        const B115200: u32 = @intFromEnum(linux.speed_t.B115200);
        t.cflag = @bitCast(@as(u32, @bitCast(t.cflag)) | B115200);
        t.ispeed = .B115200;
        t.ospeed = .B115200;
        t.cc[@intFromEnum(linux.V.MIN)] = 1;
        t.cc[@intFromEnum(linux.V.TIME)] = 0;
        try std.posix.tcsetattr(fd, .NOW, t);

        const bits: c_int = TIOCM_DTR | TIOCM_RTS;
        if (linux.errno(linux.ioctl(fd, TIOCMBIC, @intFromPtr(&bits))) != .SUCCESS)
            return error.IoctlFailed;
    }
};
