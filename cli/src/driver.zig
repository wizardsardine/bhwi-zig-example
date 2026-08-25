//! The sans-io driving loop — the point of this example. The interpreter is a
//! pure state machine behind the FFI; this loop moves its payloads over
//! whatever transport the CLI opened.

const std = @import("std");
const ffi = @import("ffi.zig");
const hww_mod = @import("hww.zig");

pub const FfiError = error{
    Ffi,
    NotPaired,
    PairingRejected,
    UserAborted,
    DeviceInvalidState,
};

pub fn check(status: i32) FfiError!void {
    if (status == ffi.OK) return;
    return switch (status) {
        ffi.ERR_NOT_PAIRED => error.NotPaired,
        ffi.ERR_PAIRING_REJECTED => error.PairingRejected,
        ffi.ERR_DEVICE_USER_ABORT => error.UserAborted,
        ffi.ERR_DEVICE_INVALID_STATE => error.DeviceInvalidState,
        else => error.Ffi,
    };
}

/// Drive one command to completion: start -> (send/receive/exchange)* -> end.
/// Consumes both `cmd` and `interp` (the FFI contract for start/end).
pub fn runCommand(
    alloc: std.mem.Allocator,
    hww: *hww_mod.Hww,
    noise: *ffi.Noise,
    interp: *ffi.Interp,
    cmd: *ffi.Command,
) !*ffi.Response {
    var payload: ?[*]u8 = null;
    var len: usize = 0;
    var encrypted: i32 = 0;
    var done: i32 = 0;

    check(ffi.bhwi_interp_start(interp, cmd, &payload, &len, &encrypted)) catch |err| {
        ffi.bhwi_interp_free(interp);
        return err;
    };

    while (true) {
        const reply = hww.exchange(alloc, payload.?[0..len]) catch |err| {
            ffi.bhwi_bytes_free(payload, len);
            ffi.bhwi_interp_free(interp);
            return err;
        };
        defer alloc.free(reply);
        ffi.bhwi_bytes_free(payload, len);
        payload = null;

        check(ffi.bhwi_interp_exchange(
            interp,
            reply.ptr,
            reply.len,
            &payload,
            &len,
            &encrypted,
            &done,
        )) catch |err| {
            ffi.bhwi_interp_free(interp);
            return err;
        };

        // During a first-time pair the code becomes available right before the
        // verification payload goes out; show it while the device waits for
        // the user's on-screen confirmation.
        maybePrintPairingCode(noise);
        if (done == 1) break;
    }

    var response: ?*ffi.Response = null;
    try check(ffi.bhwi_interp_end(interp, &response));
    return response.?;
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
