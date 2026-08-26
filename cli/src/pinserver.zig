//! HTTP leg of the Jade unlock flow. On a locked Jade the interpreter emits
//! one payload addressed to Blockstream's PIN server instead of the device;
//! in sans-io style that HTTP POST is IO owned by the caller — this side of
//! the FFI — and the response body is fed straight back into the interpreter.

const std = @import("std");
const Io = std.Io;

pub fn post(io: Io, alloc: std.mem.Allocator, url: []const u8, body: []const u8) ![]u8 {
    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();

    var out: Io.Writer.Allocating = .init(alloc);
    defer out.deinit();

    const result = try client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = body,
        .headers = .{ .content_type = .{ .override = "application/json" } },
        .response_writer = &out.writer,
    });
    if (result.status != .ok) return error.PinServerHttpStatus;
    return out.toOwnedSlice();
}
