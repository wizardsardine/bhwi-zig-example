//! U2F-HID framing, implemented natively in Zig (port of bhwi's `bitbox/u2f.rs`).
//!
//! 64-byte frames. Init frame: 4-byte big-endian CID, 1-byte command, 2-byte
//! big-endian message length, then 57 data bytes. Continuation frames: 4-byte
//! CID, 1-byte sequence number, then 59 data bytes. At most 127 continuations.

const std = @import("std");

pub const frame_len = 64;
pub const cid: u32 = 0xff00ff00;
pub const firmware_cmd: u8 = 0xc1;

const init_data = frame_len - 7; // 57
const cont_data = frame_len - 5; // 59

pub const max_msg_len = init_data + 127 * cont_data; // 7550
pub const max_frames = 128;

pub const EncodeError = error{MessageTooLong};
pub const DecodeError = error{ WrongCid, WrongCmd, WrongSeq, MessageTooLong };

/// Number of 64-byte frames needed to carry a message of `len` bytes.
pub fn frameCount(len: usize) usize {
    if (len <= init_data) return 1;
    return 1 + (std.math.divCeil(usize, len - init_data, cont_data) catch unreachable);
}

/// Encode `msg` into `out`, which must hold at least `frameCount(msg.len) * 64`
/// bytes. Returns the encoded length.
pub fn encode(msg: []const u8, out: []u8) EncodeError!usize {
    if (msg.len > max_msg_len) return error.MessageTooLong;
    const total = frameCount(msg.len) * frame_len;
    std.debug.assert(out.len >= total);
    @memset(out[0..total], 0);

    std.mem.writeInt(u32, out[0..4], cid, .big);
    out[4] = firmware_cmd;
    std.mem.writeInt(u16, out[5..7], @intCast(msg.len), .big);
    const first = @min(init_data, msg.len);
    @memcpy(out[7..][0..first], msg[0..first]);

    var off: usize = first;
    var frame: usize = 1;
    var seq: u8 = 0;
    while (off < msg.len) : (frame += 1) {
        const base = frame * frame_len;
        std.mem.writeInt(u32, out[base..][0..4], cid, .big);
        out[base + 4] = seq;
        const n = @min(cont_data, msg.len - off);
        @memcpy(out[base + 5 ..][0..n], msg[off..][0..n]);
        off += n;
        seq +%= 1;
    }
    return total;
}

/// Reassembles one message from a stream of 64-byte frames.
pub const Decoder = struct {
    buf: [max_msg_len]u8 = undefined,
    total: usize = 0,
    got: usize = 0,
    next_seq: u8 = 0,
    started: bool = false,

    pub fn reset(self: *Decoder) void {
        self.total = 0;
        self.got = 0;
        self.next_seq = 0;
        self.started = false;
    }

    /// Feed one frame; returns the complete message once all bytes arrived.
    /// The returned slice points into the decoder and is valid until `reset`.
    pub fn feed(self: *Decoder, frame: *const [frame_len]u8) DecodeError!?[]const u8 {
        if (std.mem.readInt(u32, frame[0..4], .big) != cid) return error.WrongCid;
        if (!self.started) {
            if (frame[4] != firmware_cmd) return error.WrongCmd;
            const len = std.mem.readInt(u16, frame[5..7], .big);
            if (len > max_msg_len) return error.MessageTooLong;
            self.total = len;
            const n = @min(init_data, self.total);
            @memcpy(self.buf[0..n], frame[7..][0..n]);
            self.got = n;
            self.started = true;
        } else {
            if (frame[4] != self.next_seq) return error.WrongSeq;
            self.next_seq +%= 1;
            const n = @min(cont_data, self.total - self.got);
            @memcpy(self.buf[self.got..][0..n], frame[5..][0..n]);
            self.got += n;
        }
        if (self.got >= self.total) return self.buf[0..self.total];
        return null;
    }
};

test "encode single frame" {
    var out: [frame_len]u8 = undefined;
    const len = try encode(&.{ 1, 2, 3, 4 }, &out);
    try std.testing.expectEqual(@as(usize, 64), len);
    var expect: [frame_len]u8 = @splat(0);
    expect[0..7].* = .{ 0xff, 0x00, 0xff, 0x00, firmware_cmd, 0x00, 0x04 };
    expect[7..11].* = .{ 1, 2, 3, 4 };
    try std.testing.expectEqualSlices(u8, &expect, &out);
}

test "encode multi frame" {
    var msg: [65]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @intCast(i);
    var out: [2 * frame_len]u8 = undefined;
    const len = try encode(&msg, &out);
    try std.testing.expectEqual(@as(usize, 128), len);
    var expect: [2 * frame_len]u8 = @splat(0);
    expect[0..7].* = .{ 0xff, 0x00, 0xff, 0x00, firmware_cmd, 0x00, 0x41 };
    @memcpy(expect[7..64], msg[0..57]);
    expect[64..69].* = .{ 0xff, 0x00, 0xff, 0x00, 0x00 };
    @memcpy(expect[69..77], msg[57..]);
    try std.testing.expectEqualSlices(u8, &expect, &out);
}

test "round trip across frame boundaries" {
    const sizes = [_]usize{ 0, 1, 56, 57, 58, 116, 117, 300, max_msg_len };
    for (sizes) |size| {
        var msg: [max_msg_len]u8 = undefined;
        for (msg[0..size], 0..) |*b, i| b.* = @intCast(i % 251);

        var encoded: [max_frames * frame_len]u8 = undefined;
        const len = try encode(msg[0..size], &encoded);

        var decoder: Decoder = .{};
        var result: ?[]const u8 = null;
        var off: usize = 0;
        while (off < len) : (off += frame_len) {
            try std.testing.expect(result == null);
            result = try decoder.feed(encoded[off..][0..frame_len]);
        }
        try std.testing.expect(result != null);
        try std.testing.expectEqualSlices(u8, msg[0..size], result.?);
    }
}

test "message too long" {
    const msg: [max_msg_len + 1]u8 = @splat(0);
    var out: [max_frames * frame_len]u8 = undefined;
    try std.testing.expectError(error.MessageTooLong, encode(&msg, &out));
}
