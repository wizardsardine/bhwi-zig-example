//! Extern declarations mirroring `ffi/include/bhwi.h` (the normative contract).

pub const Noise = opaque {};
pub const Interp = opaque {};
pub const Command = opaque {};
pub const Response = opaque {};

pub const OK: i32 = 0;
pub const ERR: i32 = -1;
pub const ERR_INVALID_ARG: i32 = -2;
pub const ERR_BAD_STATE: i32 = -3;
pub const ERR_PANIC: i32 = -4;
pub const ERR_AUTH_REFUSED: i32 = -5;

pub const RESP_TASK_DONE: i32 = 0;
pub const RESP_INFO: i32 = 1;
pub const RESP_FINGERPRINT: i32 = 2;
pub const RESP_XPUB: i32 = 3;
pub const RESP_OTHER: i32 = 100;

pub extern fn bhwi_last_error() ?[*:0]const u8;
pub extern fn bhwi_bytes_free(ptr: ?[*]u8, len: usize) void;
pub extern fn bhwi_string_free(s: ?[*:0]u8) void;

pub extern fn bhwi_noise_new(
    privkey32: ?[*]const u8,
    pubkeys: ?[*]const u8,
    n_pubkeys: usize,
) ?*Noise;
pub extern fn bhwi_noise_free(noise: ?*Noise) void;
pub extern fn bhwi_noise_get_privkey(
    noise: *const Noise,
    out_privkey32: [*]u8,
    out_has_privkey: *i32,
) i32;
pub extern fn bhwi_noise_pubkey_count(noise: *const Noise) usize;
pub extern fn bhwi_noise_get_pubkey(noise: *const Noise, index: usize, out32: [*]u8) i32;
pub extern fn bhwi_noise_take_pairing_code(noise: *Noise, out: *?[*:0]u8) i32;

pub extern fn bhwi_command_unlock(network: i32) ?*Command;
pub extern fn bhwi_command_get_version() ?*Command;
pub extern fn bhwi_command_get_master_fingerprint() ?*Command;
pub extern fn bhwi_command_get_xpub(keypath: [*:0]const u8, display: i32) ?*Command;
pub extern fn bhwi_command_bitbox_seed(timestamp: u32, timezone_offset: i32) ?*Command;
pub extern fn bhwi_command_free(cmd: ?*Command) void;

pub extern fn bhwi_interp_new_bitbox(noise: *Noise, network: i32) ?*Interp;
pub extern fn bhwi_interp_new_ledger() ?*Interp;
pub extern fn bhwi_interp_new_jade(network: i32) ?*Interp;
pub extern fn bhwi_interp_free(interp: ?*Interp) void;
pub extern fn bhwi_interp_start(
    interp: *Interp,
    cmd: *Command,
    out_payload: *?[*]u8,
    out_len: *usize,
    out_encrypted: *i32,
    out_pinserver_url: *?[*:0]u8,
) i32;
pub extern fn bhwi_interp_exchange(
    interp: *Interp,
    data: ?[*]const u8,
    len: usize,
    out_payload: *?[*]u8,
    out_len: *usize,
    out_encrypted: *i32,
    out_pinserver_url: *?[*:0]u8,
    out_done: *i32,
) i32;
pub extern fn bhwi_interp_end(interp: *Interp, out: *?*Response) i32;

pub extern fn bhwi_response_kind(response: *const Response) i32;
pub extern fn bhwi_response_fingerprint_hex(response: *const Response, out: *?[*:0]u8) i32;
pub extern fn bhwi_response_xpub(response: *const Response, out: *?[*:0]u8) i32;
pub extern fn bhwi_response_info(
    response: *const Response,
    out_version: *?[*:0]u8,
    out_firmware: *?[*:0]u8,
    out_initialized: *i32,
) i32;
pub extern fn bhwi_response_free(response: ?*Response) void;
