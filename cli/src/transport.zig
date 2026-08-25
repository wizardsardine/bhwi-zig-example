//! Byte-frame transports. The device protocol only ever needs "write one
//! 64-byte frame" / "read one 64-byte frame"; everything above (U2F framing,
//! HWW retry protocol, the interpreter loop) is transport-agnostic.

const std = @import("std");
const Io = std.Io;
const u2f = @import("u2f.zig");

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
        var off: usize = 0;
        while (off < frame.len) {
            const n = try std.posix.read(self.stream.socket.handle, frame[off..]);
            if (n == 0) return error.Disconnected;
            off += n;
        }
    }
};
