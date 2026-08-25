//! BitBox02 HWW request/response layer over U2F frames, implemented natively
//! in Zig (port of bhwi-async's `transport/bitbox/hid.rs`).
//!
//! A request is `0x00 ++ payload`; the response's first byte is a status:
//! ACK (strip and return the rest, which may be empty), NOTREADY (poll again
//! with a single-byte retry request), BUSY or NACK (errors).

const std = @import("std");
const u2f = @import("u2f.zig");
const transport = @import("transport.zig");
const link_mod = @import("link.zig");

const req_new: u8 = 0x00;
const req_retry: u8 = 0x01;
const rsp_ack: u8 = 0x00;
const rsp_notready: u8 = 0x01;
const rsp_busy: u8 = 0x02;
const rsp_nack: u8 = 0x03;

pub const Error = error{ DeviceBusy, DeviceNack, EmptyHwwResponse, UnexpectedHwwStatus };

pub const Hww = struct {
    t: transport.Transport,
    decoder: u2f.Decoder = .{},

    pub fn link(self: *Hww) link_mod.Link {
        return .{ .ctx = self, .exchangeFn = exchangeErased };
    }

    fn exchangeErased(ctx: *anyopaque, alloc: std.mem.Allocator, payload: []const u8) anyerror![]u8 {
        const self: *Hww = @ptrCast(@alignCast(ctx));
        return self.exchange(alloc, payload);
    }

    /// One full protocol exchange: returns the ACK-stripped response body,
    /// allocated with `alloc` (may be empty).
    pub fn exchange(self: *Hww, alloc: std.mem.Allocator, payload: []const u8) ![]u8 {
        const request = try alloc.alloc(u8, 1 + payload.len);
        defer alloc.free(request);
        request[0] = req_new;
        @memcpy(request[1..], payload);

        var response = try self.query(alloc, request);
        while (true) {
            if (response.len == 0) return Error.EmptyHwwResponse;
            switch (response[0]) {
                rsp_ack => {
                    const body = try alloc.dupe(u8, response[1..]);
                    alloc.free(response);
                    return body;
                },
                rsp_notready => {
                    alloc.free(response);
                    response = try self.query(alloc, &.{req_retry});
                },
                rsp_busy => return Error.DeviceBusy,
                rsp_nack => return Error.DeviceNack,
                else => return Error.UnexpectedHwwStatus,
            }
        }
    }

    /// Send one U2F-framed message and reassemble the framed reply.
    fn query(self: *Hww, alloc: std.mem.Allocator, msg: []const u8) ![]u8 {
        const encoded = try alloc.alloc(u8, u2f.frameCount(msg.len) * u2f.frame_len);
        defer alloc.free(encoded);
        const len = try u2f.encode(msg, encoded);

        var off: usize = 0;
        while (off < len) : (off += u2f.frame_len) {
            try self.t.writeFrame(encoded[off..][0..u2f.frame_len]);
        }

        self.decoder.reset();
        var frame: [u2f.frame_len]u8 = undefined;
        while (true) {
            try self.t.readFrame(&frame);
            if (try self.decoder.feed(&frame)) |message| {
                return try alloc.dupe(u8, message);
            }
        }
    }
};
