//! Ledger APDU-over-HID framing, implemented natively in Zig (port of
//! bhwi-async's `transport/ledger/hid.rs`).
//!
//! 64-byte frames, header = channel 0x0101 (BE u16) + tag 0x05 + sequence
//! (BE u16). The logical stream is a 2-byte big-endian total length followed
//! by the APDU; responses are reassembled the same way and include the
//! trailing SW1SW2 status word, which the interpreter parses itself.

const std = @import("std");
const transport = @import("transport.zig");
const link_mod = @import("link.zig");

pub const frame_len = 64;
pub const channel: u16 = 0x0101;
pub const tag: u8 = 0x05;

const head_len = 5;
const data_per_frame = frame_len - head_len; // 59

pub const LedgerHid = struct {
    t: transport.Transport,

    pub fn link(self: *LedgerHid) link_mod.Link {
        return .{ .ctx = self, .exchangeFn = exchangeErased };
    }

    fn exchangeErased(ctx: *anyopaque, alloc: std.mem.Allocator, apdu: []const u8) anyerror![]u8 {
        const self: *LedgerHid = @ptrCast(@alignCast(ctx));
        return self.exchange(alloc, apdu);
    }

    /// One APDU exchange; returns the raw response including SW1SW2.
    pub fn exchange(self: *LedgerHid, alloc: std.mem.Allocator, apdu: []const u8) ![]u8 {
        // Logical request stream: 2-byte BE total length ++ apdu.
        const msg = try alloc.alloc(u8, 2 + apdu.len);
        defer alloc.free(msg);
        std.mem.writeInt(u16, msg[0..2], @intCast(apdu.len), .big);
        @memcpy(msg[2..], apdu);

        var frame: [frame_len]u8 = undefined;
        var seq: u16 = 0;
        var off: usize = 0;
        while (off < msg.len) : (seq += 1) {
            @memset(&frame, 0);
            writeHeader(&frame, seq);
            const n = @min(data_per_frame, msg.len - off);
            @memcpy(frame[head_len..][0..n], msg[off..][0..n]);
            off += n;
            try self.t.writeFrame(&frame);
        }

        // Response: first frame carries the 2-byte BE total length at [5..7].
        try self.t.readFrame(&frame);
        try checkHeader(&frame, 0);
        const total: usize = std.mem.readInt(u16, frame[5..7], .big);
        const out = try alloc.alloc(u8, total);
        errdefer alloc.free(out);
        var got: usize = @min(total, frame_len - 7);
        @memcpy(out[0..got], frame[7..][0..got]);
        var rseq: u16 = 1;
        while (got < total) : (rseq += 1) {
            try self.t.readFrame(&frame);
            try checkHeader(&frame, rseq);
            const n = @min(data_per_frame, total - got);
            @memcpy(out[got..][0..n], frame[head_len..][0..n]);
            got += n;
        }
        return out;
    }
};

fn writeHeader(frame: *[frame_len]u8, seq: u16) void {
    std.mem.writeInt(u16, frame[0..2], channel, .big);
    frame[2] = tag;
    std.mem.writeInt(u16, frame[3..5], seq, .big);
}

fn checkHeader(frame: *const [frame_len]u8, expected_seq: u16) !void {
    if (std.mem.readInt(u16, frame[0..2], .big) != channel) return error.WrongLedgerChannel;
    if (frame[2] != tag) return error.WrongLedgerTag;
    if (std.mem.readInt(u16, frame[3..5], .big) != expected_seq) return error.WrongLedgerSequence;
}

// ---- tests ----

/// In-memory transport: records written frames, replays queued read frames.
const TestPipe = struct {
    written: [16][frame_len]u8 = undefined,
    n_written: usize = 0,
    to_read: []const u8 = &.{},
    read_off: usize = 0,

    fn iface(self: *TestPipe) transport.Transport {
        return .{ .ctx = self, .writeFrameFn = writeFrame, .readFrameFn = readFrame };
    }

    fn writeFrame(ctx: *anyopaque, frame: *const [frame_len]u8) anyerror!void {
        const self: *TestPipe = @ptrCast(@alignCast(ctx));
        self.written[self.n_written] = frame.*;
        self.n_written += 1;
    }

    fn readFrame(ctx: *anyopaque, frame: *[frame_len]u8) anyerror!void {
        const self: *TestPipe = @ptrCast(@alignCast(ctx));
        if (self.read_off + frame_len > self.to_read.len) return error.NoMoreFrames;
        @memcpy(frame, self.to_read[self.read_off..][0..frame_len]);
        self.read_off += frame_len;
    }
};

test "single frame request and response layout" {
    var pipe = TestPipe{};
    var dev = LedgerHid{ .t = pipe.iface() };

    // Response: fingerprint f5acc2fd + SW 0x9000 (6 bytes).
    var reply: [frame_len]u8 = @splat(0);
    reply[0..7].* = .{ 0x01, 0x01, tag, 0x00, 0x00, 0x00, 0x06 };
    reply[7..13].* = .{ 0xf5, 0xac, 0xc2, 0xfd, 0x90, 0x00 };
    pipe.to_read = &reply;

    const apdu = [_]u8{ 0xE1, 0x05, 0x00, 0x01, 0x00 };
    const result = try dev.exchange(std.testing.allocator, &apdu);
    defer std.testing.allocator.free(result);

    try std.testing.expectEqual(@as(usize, 1), pipe.n_written);
    var expect_req: [frame_len]u8 = @splat(0);
    expect_req[0..7].* = .{ 0x01, 0x01, tag, 0x00, 0x00, 0x00, 0x05 };
    expect_req[7..12].* = apdu;
    try std.testing.expectEqualSlices(u8, &expect_req, &pipe.written[0]);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xf5, 0xac, 0xc2, 0xfd, 0x90, 0x00 }, result);
}

test "multi frame round trip" {
    // 100-byte APDU -> 102-byte stream -> 2 request frames;
    // 150-byte response -> 57 + 59 + 34 -> 3 frames.
    var apdu: [100]u8 = undefined;
    for (&apdu, 0..) |*b, i| b.* = @intCast(i % 251);
    var response: [150]u8 = undefined;
    for (&response, 0..) |*b, i| b.* = @intCast((i * 7) % 251);

    var reply: [3 * frame_len]u8 = @splat(0);
    reply[0..5].* = .{ 0x01, 0x01, tag, 0x00, 0x00 };
    std.mem.writeInt(u16, reply[5..7], response.len, .big);
    @memcpy(reply[7..64], response[0..57]);
    reply[64..69].* = .{ 0x01, 0x01, tag, 0x00, 0x01 };
    @memcpy(reply[69..128], response[57..116]);
    reply[128..133].* = .{ 0x01, 0x01, tag, 0x00, 0x02 };
    @memcpy(reply[133..][0..34], response[116..]);

    var pipe = TestPipe{ .to_read = &reply };
    var dev = LedgerHid{ .t = pipe.iface() };
    const result = try dev.exchange(std.testing.allocator, &apdu);
    defer std.testing.allocator.free(result);

    try std.testing.expectEqual(@as(usize, 2), pipe.n_written);
    // First frame: seq 0, length prefix 0x0064, then 57 APDU bytes.
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x01, tag, 0x00, 0x00, 0x00, 0x64 }, pipe.written[0][0..7]);
    try std.testing.expectEqualSlices(u8, apdu[0..57], pipe.written[0][7..64]);
    // Second frame: seq 1, remaining 43 APDU bytes, zero padded.
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x01, tag, 0x00, 0x01 }, pipe.written[1][0..5]);
    try std.testing.expectEqualSlices(u8, apdu[57..], pipe.written[1][5..][0..43]);
    try std.testing.expectEqualSlices(u8, &response, result);
}
