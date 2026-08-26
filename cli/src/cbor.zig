//! CBOR framing for the Jade link. Jade's CBOR-RPC has no length prefix or
//! delimiter: a message is exactly one CBOR item, so the reader accumulates
//! bytes until the first item is complete. This scanner walks the CBOR head
//! structure (RFC 8949) without decoding values.

const std = @import("std");

pub const Error = error{ Malformed, TooDeep };

const max_depth = 32;

/// Length in bytes of the first CBOR item in `buf`, or null when more bytes
/// are needed. Indefinite-length items are rejected (Jade never sends them).
pub fn frameLen(buf: []const u8) Error!?usize {
    return skipItem(buf, 0, 0);
}

fn skipItem(buf: []const u8, start: usize, depth: usize) Error!?usize {
    if (depth > max_depth) return error.TooDeep;
    if (start >= buf.len) return null;

    const major: u3 = @intCast(buf[start] >> 5);
    const info: u5 = @intCast(buf[start] & 0x1f);

    const arg_len: usize = switch (info) {
        0...23 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        else => return error.Malformed, // 28-30 reserved, 31 indefinite
    };
    if (start + 1 + arg_len > buf.len) return null;

    var arg: u64 = info;
    if (arg_len > 0) {
        arg = 0;
        for (buf[start + 1 ..][0..arg_len]) |byte| arg = arg << 8 | byte;
    }

    var pos = start + 1 + arg_len;
    switch (major) {
        0, 1, 7 => {}, // int / negative int / simple or float: head only
        2, 3 => { // byte / text string: arg is the content length
            if (arg > buf.len - pos) return null;
            pos += @intCast(arg);
        },
        4, 5, 6 => { // array / map / tag: arg (or 1 for tag) nested items
            const items = switch (major) {
                4 => arg,
                5 => arg *| 2,
                else => 1,
            };
            var remaining = items;
            while (remaining > 0) : (remaining -= 1) {
                pos = (try skipItem(buf, pos, depth + 1)) orelse return null;
            }
        },
    }
    return pos;
}

test "primitive and string items" {
    try std.testing.expectEqual(@as(?usize, 1), try frameLen(&.{0x17})); // 23
    try std.testing.expectEqual(@as(?usize, 2), try frameLen(&.{ 0x18, 0xff })); // 255
    try std.testing.expectEqual(@as(?usize, 9), try frameLen(&.{ 0x1b, 0, 0, 0, 0, 0, 0, 0, 1 })); // u64
    try std.testing.expectEqual(@as(?usize, 4), try frameLen(&.{ 0x63, 'a', 'b', 'c' })); // "abc"
    try std.testing.expectEqual(@as(?usize, 1), try frameLen(&.{0xf5})); // true
    try std.testing.expectEqual(@as(?usize, 5), try frameLen(&.{ 0xfa, 0, 0, 0, 0 })); // f32
}

test "incomplete input needs more bytes" {
    try std.testing.expectEqual(@as(?usize, null), try frameLen(&.{}));
    try std.testing.expectEqual(@as(?usize, null), try frameLen(&.{0x18})); // missing arg byte
    try std.testing.expectEqual(@as(?usize, null), try frameLen(&.{ 0x63, 'a' })); // short string
    try std.testing.expectEqual(@as(?usize, null), try frameLen(&.{ 0xa1, 0x61, 'k' })); // map missing value
}

test "jade-style response map, fed incrementally" {
    // {"id": "1", "result": h'0102'}
    const message = [_]u8{
        0xa2, // map(2)
        0x62, 'i', 'd', // "id"
        0x61, '1', // "1"
        0x66, 'r', 'e', 's', 'u', 'l', 't', // "result"
        0x42, 0x01, 0x02, // bytes
    };
    for (0..message.len) |cut| {
        try std.testing.expectEqual(@as(?usize, null), try frameLen(message[0..cut]));
    }
    try std.testing.expectEqual(@as(?usize, message.len), try frameLen(&message));
}

test "nested arrays, tags and trailing bytes" {
    // [1, [2, 3], tag(2, h'')] followed by the start of the next message
    const item = [_]u8{ 0x83, 0x01, 0x82, 0x02, 0x03, 0xc2, 0x40 };
    const stream = item ++ [_]u8{0xa2};
    try std.testing.expectEqual(@as(?usize, item.len), try frameLen(&stream));
}

test "indefinite and reserved heads are malformed" {
    try std.testing.expectError(error.Malformed, frameLen(&.{0x5f})); // indefinite bytes
    try std.testing.expectError(error.Malformed, frameLen(&.{0x9f})); // indefinite array
    try std.testing.expectError(error.Malformed, frameLen(&.{0x1c})); // reserved info 28
}
