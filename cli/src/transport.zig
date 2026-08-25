//! Byte-frame transports. The device protocol only ever needs "write one
//! 64-byte frame" / "read one 64-byte frame"; everything above (U2F framing,
//! HWW retry protocol, the interpreter loop) is transport-agnostic.

const std = @import("std");
const Io = std.Io;
const u2f = @import("u2f.zig");
const link_mod = @import("link.zig");

pub const Transport = struct {
    ctx: *anyopaque,
    writeFrameFn: *const fn (ctx: *anyopaque, frame: *const [u2f.frame_len]u8) anyerror!void,
    readFrameFn: *const fn (ctx: *anyopaque, frame: *[u2f.frame_len]u8) anyerror!void,

    pub fn writeFrame(self: Transport, frame: *const [u2f.frame_len]u8) !void {
        return self.writeFrameFn(self.ctx, frame);
    }

    pub fn readFrame(self: Transport, frame: *[u2f.frame_len]u8) !void {
        return self.readFrameFn(self.ctx, frame);
    }
};

/// Unbuffered write on a raw fd: frames must reach the device (or the HID
/// report boundary) exactly as sized, so no buffered writer is involved.
pub fn writeAllFd(fd: std.posix.fd_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = std.os.linux.write(fd, bytes.ptr + off, bytes.len - off);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.WriteFailed;
        off += rc;
    }
}

pub fn readExactFd(fd: std.posix.fd_t, buf: []u8) !void {
    var off: usize = 0;
    while (off < buf.len) {
        const n = try std.posix.read(fd, buf[off..]);
        if (n == 0) return error.Disconnected;
        off += n;
    }
}

/// TCP transport for the BitBox02 firmware simulator, which speaks the exact
/// same 64-byte U2F-HID frames as real hardware over a TCP socket.
pub const Tcp = struct {
    io: Io,
    stream: Io.net.Stream,

    /// `address` is an IP literal with port, e.g. "127.0.0.1:15423".
    pub fn connect(io: Io, address: []const u8) !Tcp {
        const addr = Io.net.IpAddress.parseLiteral(address) catch return error.InvalidAddress;
        return .{ .io = io, .stream = try addr.connect(io, .{ .mode = .stream }) };
    }

    pub fn close(self: *Tcp) void {
        self.stream.close(self.io);
    }

    pub fn transport(self: *Tcp) Transport {
        return .{ .ctx = self, .writeFrameFn = writeFrame, .readFrameFn = readFrame };
    }

    fn writeFrame(ctx: *anyopaque, frame: *const [u2f.frame_len]u8) anyerror!void {
        const self: *Tcp = @ptrCast(@alignCast(ctx));
        try writeAllFd(self.stream.socket.handle, frame);
    }

    fn readFrame(ctx: *anyopaque, frame: *[u2f.frame_len]u8) anyerror!void {
        const self: *Tcp = @ptrCast(@alignCast(ctx));
        try readExactFd(self.stream.socket.handle, frame);
    }
};

/// TCP link for the speculos Ledger emulator: 4-byte big-endian length-prefixed
/// APDUs; the response is the reported data length plus the 2 status-word
/// bytes, returned intact (the interpreter parses SW1SW2 itself).
pub const Speculos = struct {
    io: Io,
    stream: Io.net.Stream,

    pub fn connect(io: Io, address: []const u8) !Speculos {
        const addr = Io.net.IpAddress.parseLiteral(address) catch return error.InvalidAddress;
        return .{ .io = io, .stream = try addr.connect(io, .{ .mode = .stream }) };
    }

    pub fn close(self: *Speculos) void {
        self.stream.close(self.io);
    }

    pub fn link(self: *Speculos) link_mod.Link {
        return .{ .ctx = self, .exchangeFn = exchange };
    }

    fn exchange(ctx: *anyopaque, alloc: std.mem.Allocator, apdu: []const u8) anyerror![]u8 {
        const self: *Speculos = @ptrCast(@alignCast(ctx));
        const fd = self.stream.socket.handle;
        var head: [4]u8 = undefined;
        std.mem.writeInt(u32, &head, @intCast(apdu.len), .big);
        try writeAllFd(fd, &head);
        try writeAllFd(fd, apdu);

        try readExactFd(fd, &head);
        const data_len = std.mem.readInt(u32, &head, .big);
        if (data_len > 1 << 20) return error.BadSpeculosResponse;
        const out = try alloc.alloc(u8, data_len + 2);
        errdefer alloc.free(out);
        try readExactFd(fd, out);
        return out;
    }
};
