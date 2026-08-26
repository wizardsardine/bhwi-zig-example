//! The sans-io driving loop — the point of this example. The interpreter is a
//! pure state machine behind the FFI; this loop moves its payloads over
//! whatever link the CLI opened, for whichever device. A payload may also be
//! addressed to the Jade PIN server, in which case it travels as an HTTP POST
//! instead of over the device link.

const std = @import("std");
const Io = std.Io;
const ffi = @import("ffi.zig");
const link_mod = @import("link.zig");
const pinserver = @import("pinserver.zig");

pub const FfiError = error{ Ffi, AuthenticationRefused };

pub fn check(status: i32) FfiError!void {
    if (status == ffi.OK) return;
    return switch (status) {
        ffi.ERR_AUTH_REFUSED => error.AuthenticationRefused,
        else => error.Ffi,
    };
}

/// Drive one command to completion: start -> (send/receive/exchange)* -> end.
/// Consumes both `cmd` and `interp` (the FFI contract for start/end).
/// `noise` is the BitBox pairing state; pass null for stateless devices.
pub fn runCommand(
    io: Io,
    alloc: std.mem.Allocator,
    dev: link_mod.Link,
    noise: ?*ffi.Noise,
    interp: *ffi.Interp,
    cmd: *ffi.Command,
) !*ffi.Response {
    var payload: ?[*]u8 = null;
    var len: usize = 0;
    var encrypted: i32 = 0;
    var pin_url: ?[*:0]u8 = null;
    var done: i32 = 0;

    check(ffi.bhwi_interp_start(interp, cmd, &payload, &len, &encrypted, &pin_url)) catch |err| {
        ffi.bhwi_interp_free(interp);
        return err;
    };

    while (true) {
        const reply = deliver(io, alloc, dev, payload.?[0..len], pin_url) catch |err| {
            ffi.bhwi_bytes_free(payload, len);
            ffi.bhwi_string_free(pin_url);
            ffi.bhwi_interp_free(interp);
            return err;
        };
        defer alloc.free(reply);
        ffi.bhwi_bytes_free(payload, len);
        ffi.bhwi_string_free(pin_url);
        payload = null;
        pin_url = null;

        check(ffi.bhwi_interp_exchange(
            interp,
            reply.ptr,
            reply.len,
            &payload,
            &len,
            &encrypted,
            &pin_url,
            &done,
        )) catch |err| {
            ffi.bhwi_interp_free(interp);
            return err;
        };

        // During a first-time BitBox pair the code becomes available right
        // before the verification payload goes out; show it while the device
        // waits for the user's on-screen confirmation.
        if (noise) |n| maybePrintPairingCode(n);
        if (done == 1) break;
    }

    var response: ?*ffi.Response = null;
    try check(ffi.bhwi_interp_end(interp, &response));
    return response.?;
}

fn deliver(
    io: Io,
    alloc: std.mem.Allocator,
    dev: link_mod.Link,
    payload: []const u8,
    pin_url: ?[*:0]u8,
) ![]u8 {
    if (pin_url) |url| return pinserver.post(io, alloc, std.mem.span(url), payload);
    return dev.exchange(alloc, payload);
}

fn maybePrintPairingCode(noise: *ffi.Noise) void {
    var code: ?[*:0]u8 = null;
    if (ffi.bhwi_noise_take_pairing_code(noise, &code) == 1) {
        if (code) |c| {
            std.debug.print("Confirm the pairing code on the device screen:\n\n{s}\n\n", .{c});
            ffi.bhwi_string_free(c);
        }
    }
}
