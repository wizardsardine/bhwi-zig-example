//! Device-agnostic link: one logical request/response exchange with a device,
//! whatever the wire framing underneath (U2F-HID + HWW retry for BitBox,
//! Ledger-HID or speculos TCP for Ledger, raw CBOR-RPC for Jade). The driving
//! loop only sees this.

const std = @import("std");

pub const DeviceKind = enum { bitbox, ledger, jade };

pub const Link = struct {
    ctx: *anyopaque,
    exchangeFn: *const fn (ctx: *anyopaque, alloc: std.mem.Allocator, payload: []const u8) anyerror![]u8,

    pub fn exchange(self: Link, alloc: std.mem.Allocator, payload: []const u8) ![]u8 {
        return self.exchangeFn(self.ctx, alloc, payload);
    }
};
