//! C FFI over bhwi's sans-io BitBox02 interpreter.
//!
//! `include/bhwi.h` is the normative interface: it documents the driving model,
//! ownership rules, the single-thread contract and the requirement that the
//! noise handle outlives any interpreter created from it.

#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::str::FromStr;

use bhwi::bitbox::error::{BitBoxDeviceError, BitBoxError};
use bhwi::bitbox::noise::{NoiseConfigData, NoiseState};
use bhwi::bitbox::{BitBoxCommand, BitBoxInterpreter, BitBoxResponse, BitBoxTransmit};
use bhwi::bitcoin::bip32::DerivationPath;
use bhwi::bitcoin::Network;
use bhwi::Interpreter;

pub const BHWI_OK: i32 = 0;
pub const BHWI_ERR: i32 = -1;
pub const BHWI_ERR_INVALID_ARG: i32 = -2;
pub const BHWI_ERR_BAD_STATE: i32 = -3;
pub const BHWI_ERR_PANIC: i32 = -4;
pub const BHWI_ERR_NOT_PAIRED: i32 = -5;
pub const BHWI_ERR_PAIRING_REJECTED: i32 = -6;

pub const BHWI_RESP_TASK_DONE: i32 = 0;
pub const BHWI_RESP_INFO: i32 = 1;
pub const BHWI_RESP_FINGERPRINT: i32 = 2;
pub const BHWI_RESP_XPUB: i32 = 3;
pub const BHWI_RESP_OTHER: i32 = 100;

/// The reflexive `TryFrom<BitBoxCommand>` has `Error = Infallible`, which does not
/// satisfy the interpreter's `C: TryInto<BitBoxCommand, Error = BitBoxError>` bound.
struct RawCommand(BitBoxCommand);

impl TryFrom<RawCommand> for BitBoxCommand {
    type Error = BitBoxError;
    fn try_from(cmd: RawCommand) -> Result<Self, Self::Error> {
        Ok(cmd.0)
    }
}

type Interp = BitBoxInterpreter<'static, RawCommand, BitBoxTransmit, BitBoxResponse, BitBoxError>;

pub struct BhwiNoise {
    state: NoiseState,
    pairing_code: Rc<RefCell<Option<String>>>,
}

pub struct BhwiInterp {
    inner: Option<Interp>,
    finished: bool,
}

pub struct BhwiCommand(BitBoxCommand);
pub struct BhwiResponse(BitBoxResponse);

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_last_error(msg: impl Into<Vec<u8>>) {
    LAST_ERROR.with(|cell| *cell.borrow_mut() = CString::new(msg).ok());
}

fn device_status(e: &BitBoxDeviceError) -> i32 {
    100 + match e {
        BitBoxDeviceError::Unknown => 0,
        BitBoxDeviceError::InvalidInput => 1,
        BitBoxDeviceError::Memory => 2,
        BitBoxDeviceError::Generic => 3,
        BitBoxDeviceError::UserAbort => 4,
        BitBoxDeviceError::InvalidState => 5,
        BitBoxDeviceError::Disabled => 6,
        BitBoxDeviceError::Duplicate => 7,
        BitBoxDeviceError::NoiseEncrypt => 8,
        BitBoxDeviceError::NoiseDecrypt => 9,
    }
}

fn error_status(e: BitBoxError) -> i32 {
    let status = match &e {
        BitBoxError::Device(device) => device_status(device),
        BitBoxError::Noise(msg) if *msg == "not paired" => BHWI_ERR_NOT_PAIRED,
        BitBoxError::NoisePairingRejected => BHWI_ERR_PAIRING_REJECTED,
        _ => BHWI_ERR,
    };
    set_last_error(e.to_string());
    status
}

fn guard_status(f: impl FnOnce() -> i32) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status,
        Err(_) => {
            set_last_error("panic in bhwi-ffi");
            BHWI_ERR_PANIC
        }
    }
}

fn guard_ptr<T>(f: impl FnOnce() -> *mut T) -> *mut T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(ptr) => ptr,
        Err(_) => {
            set_last_error("panic in bhwi-ffi");
            std::ptr::null_mut()
        }
    }
}

unsafe fn write_bytes(bytes: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) {
    let mut bytes = bytes.into_boxed_slice();
    *out_len = bytes.len();
    *out_ptr = bytes.as_mut_ptr();
    std::mem::forget(bytes);
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}

#[no_mangle]
pub extern "C" fn bhwi_last_error() -> *const c_char {
    LAST_ERROR.with(|cell| {
        cell.borrow()
            .as_ref()
            .map_or(std::ptr::null(), |msg| msg.as_ptr())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_bytes_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
    }
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_noise_new(
    privkey32: *const u8,
    pubkeys: *const u8,
    n_pubkeys: usize,
) -> *mut BhwiNoise {
    guard_ptr(|| {
        if n_pubkeys > 0 && pubkeys.is_null() {
            set_last_error("pubkeys is null but n_pubkeys > 0");
            return std::ptr::null_mut();
        }
        let mut data = NoiseConfigData::default();
        if !privkey32.is_null() {
            let mut key = [0u8; 32];
            key.copy_from_slice(std::slice::from_raw_parts(privkey32, 32));
            data.app_static_privkey = Some(key);
        }
        for i in 0..n_pubkeys {
            data.add_device_static_pubkey(std::slice::from_raw_parts(pubkeys.add(i * 32), 32));
        }
        let mut state = NoiseState::new(Some(data));
        let pairing_code = Rc::new(RefCell::new(None));
        let sink = pairing_code.clone();
        state.set_pairing_code_hook(Box::new(move |code| {
            *sink.borrow_mut() = Some(code.to_string());
        }));
        Box::into_raw(Box::new(BhwiNoise {
            state,
            pairing_code,
        }))
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_noise_free(noise: *mut BhwiNoise) {
    if !noise.is_null() {
        drop(Box::from_raw(noise));
    }
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_noise_get_privkey(
    noise: *const BhwiNoise,
    out_privkey32: *mut u8,
    out_has_privkey: *mut i32,
) -> i32 {
    guard_status(|| {
        if noise.is_null() || out_privkey32.is_null() || out_has_privkey.is_null() {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        match (*noise).state.data().app_static_privkey {
            Some(key) => {
                std::slice::from_raw_parts_mut(out_privkey32, 32).copy_from_slice(&key);
                *out_has_privkey = 1;
            }
            None => *out_has_privkey = 0,
        }
        BHWI_OK
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_noise_pubkey_count(noise: *const BhwiNoise) -> usize {
    if noise.is_null() {
        return 0;
    }
    (*noise).state.data().device_static_pubkeys.len()
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_noise_get_pubkey(
    noise: *const BhwiNoise,
    index: usize,
    out32: *mut u8,
) -> i32 {
    guard_status(|| {
        if noise.is_null() || out32.is_null() {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        let Some(key) = (*noise).state.data().device_static_pubkeys.get(index) else {
            set_last_error("pubkey index out of range");
            return BHWI_ERR_INVALID_ARG;
        };
        if key.len() != 32 {
            set_last_error("device pubkey is not 32 bytes");
            return BHWI_ERR;
        }
        std::slice::from_raw_parts_mut(out32, 32).copy_from_slice(key);
        BHWI_OK
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_noise_take_pairing_code(
    noise: *mut BhwiNoise,
    out: *mut *mut c_char,
) -> i32 {
    guard_status(|| {
        if noise.is_null() || out.is_null() {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        // Field access via addr_of: an interpreter may hold a &mut on the sibling
        // `state` field, so a reference to the whole struct must never be created here.
        let cell = &*std::ptr::addr_of!((*noise).pairing_code);
        match cell.borrow_mut().take() {
            Some(code) => {
                *out = into_c_string(code);
                1
            }
            None => {
                *out = std::ptr::null_mut();
                0
            }
        }
    })
}

fn command_ptr(cmd: BitBoxCommand) -> *mut BhwiCommand {
    Box::into_raw(Box::new(BhwiCommand(cmd)))
}

#[no_mangle]
pub extern "C" fn bhwi_command_unlock_and_pair() -> *mut BhwiCommand {
    guard_ptr(|| command_ptr(BitBoxCommand::UnlockAndPair))
}

#[no_mangle]
pub extern "C" fn bhwi_command_get_version() -> *mut BhwiCommand {
    guard_ptr(|| command_ptr(BitBoxCommand::GetVersion))
}

#[no_mangle]
pub extern "C" fn bhwi_command_get_master_fingerprint() -> *mut BhwiCommand {
    guard_ptr(|| command_ptr(BitBoxCommand::GetMasterFingerprint))
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_command_get_xpub(
    keypath: *const c_char,
    display: i32,
) -> *mut BhwiCommand {
    guard_ptr(|| {
        if keypath.is_null() {
            set_last_error("keypath is null");
            return std::ptr::null_mut();
        }
        let Ok(path) = CStr::from_ptr(keypath).to_str() else {
            set_last_error("keypath is not valid utf-8");
            return std::ptr::null_mut();
        };
        match DerivationPath::from_str(path) {
            Ok(keypath) => command_ptr(BitBoxCommand::GetXpub {
                keypath,
                display: display != 0,
            }),
            Err(e) => {
                set_last_error(format!("invalid keypath: {e}"));
                std::ptr::null_mut()
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn bhwi_command_restore_from_mnemonic(
    timestamp: u32,
    timezone_offset: i32,
) -> *mut BhwiCommand {
    guard_ptr(|| {
        command_ptr(BitBoxCommand::RestoreFromMnemonic {
            timestamp,
            timezone_offset,
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_command_free(cmd: *mut BhwiCommand) {
    if !cmd.is_null() {
        drop(Box::from_raw(cmd));
    }
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_interp_new(noise: *mut BhwiNoise, network: i32) -> *mut BhwiInterp {
    guard_ptr(|| {
        if noise.is_null() {
            set_last_error("noise is null");
            return std::ptr::null_mut();
        }
        let network = match network {
            0 => Network::Bitcoin,
            1 => Network::Testnet,
            2 => Network::Signet,
            3 => Network::Regtest,
            _ => {
                set_last_error("invalid network");
                return std::ptr::null_mut();
            }
        };
        // SAFETY: the header contract requires the noise handle to outlive the
        // interpreter and forbids touching `state` while one is alive, so the
        // borrow can be extended to 'static without aliasing.
        let state: &'static mut NoiseState = &mut *std::ptr::addr_of_mut!((*noise).state);
        let inner = BitBoxInterpreter::new(state).with_network(network);
        Box::into_raw(Box::new(BhwiInterp {
            inner: Some(inner),
            finished: false,
        }))
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_interp_free(interp: *mut BhwiInterp) {
    if !interp.is_null() {
        drop(Box::from_raw(interp));
    }
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_interp_start(
    interp: *mut BhwiInterp,
    cmd: *mut BhwiCommand,
    out_payload: *mut *mut u8,
    out_len: *mut usize,
    out_encrypted: *mut i32,
) -> i32 {
    guard_status(|| {
        if interp.is_null()
            || cmd.is_null()
            || out_payload.is_null()
            || out_len.is_null()
            || out_encrypted.is_null()
        {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        let command = Box::from_raw(cmd).0;
        let handle = &mut *interp;
        let Some(inner) = handle.inner.as_mut() else {
            set_last_error("interpreter already consumed");
            return BHWI_ERR_BAD_STATE;
        };
        match inner.start(RawCommand(command)) {
            Ok(transmit) => {
                *out_encrypted = transmit.encrypted as i32;
                write_bytes(transmit.payload, out_payload, out_len);
                BHWI_OK
            }
            Err(e) => error_status(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_interp_exchange(
    interp: *mut BhwiInterp,
    data: *const u8,
    len: usize,
    out_payload: *mut *mut u8,
    out_len: *mut usize,
    out_encrypted: *mut i32,
    out_done: *mut i32,
) -> i32 {
    guard_status(|| {
        if interp.is_null()
            || out_payload.is_null()
            || out_len.is_null()
            || out_encrypted.is_null()
            || out_done.is_null()
        {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        if data.is_null() && len > 0 {
            set_last_error("data is null but len > 0");
            return BHWI_ERR_INVALID_ARG;
        }
        let handle = &mut *interp;
        if handle.finished {
            set_last_error("exchange called after the machine finished");
            return BHWI_ERR_BAD_STATE;
        }
        let Some(inner) = handle.inner.as_mut() else {
            set_last_error("interpreter already consumed");
            return BHWI_ERR_BAD_STATE;
        };
        let input = if len == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(data, len).to_vec()
        };
        match inner.exchange(input) {
            Ok(Some(transmit)) => {
                *out_done = 0;
                *out_encrypted = transmit.encrypted as i32;
                write_bytes(transmit.payload, out_payload, out_len);
                BHWI_OK
            }
            Ok(None) => {
                handle.finished = true;
                *out_done = 1;
                BHWI_OK
            }
            Err(e) => error_status(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_interp_end(
    interp: *mut BhwiInterp,
    out: *mut *mut BhwiResponse,
) -> i32 {
    guard_status(|| {
        if interp.is_null() || out.is_null() {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        let mut handle = Box::from_raw(interp);
        let Some(inner) = handle.inner.take() else {
            set_last_error("interpreter already consumed");
            return BHWI_ERR_BAD_STATE;
        };
        match inner.end() {
            Ok(response) => {
                *out = Box::into_raw(Box::new(BhwiResponse(response)));
                BHWI_OK
            }
            Err(e) => error_status(e),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_response_kind(response: *const BhwiResponse) -> i32 {
    if response.is_null() {
        return BHWI_ERR_INVALID_ARG;
    }
    match (*response).0 {
        BitBoxResponse::TaskDone => BHWI_RESP_TASK_DONE,
        BitBoxResponse::Info(_) => BHWI_RESP_INFO,
        BitBoxResponse::MasterFingerprint(_) => BHWI_RESP_FINGERPRINT,
        BitBoxResponse::Xpub(_) => BHWI_RESP_XPUB,
        _ => BHWI_RESP_OTHER,
    }
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_response_fingerprint_hex(
    response: *const BhwiResponse,
    out: *mut *mut c_char,
) -> i32 {
    guard_status(|| {
        if response.is_null() || out.is_null() {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        match &(*response).0 {
            BitBoxResponse::MasterFingerprint(fingerprint) => {
                *out = into_c_string(fingerprint.to_string());
                BHWI_OK
            }
            _ => {
                set_last_error("response is not a fingerprint");
                BHWI_ERR_BAD_STATE
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_response_xpub(
    response: *const BhwiResponse,
    out: *mut *mut c_char,
) -> i32 {
    guard_status(|| {
        if response.is_null() || out.is_null() {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        match &(*response).0 {
            BitBoxResponse::Xpub(xpub) => {
                *out = into_c_string(xpub.to_string());
                BHWI_OK
            }
            _ => {
                set_last_error("response is not an xpub");
                BHWI_ERR_BAD_STATE
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_response_info(
    response: *const BhwiResponse,
    out_version: *mut *mut c_char,
    out_name: *mut *mut c_char,
    out_initialized: *mut i32,
) -> i32 {
    guard_status(|| {
        if response.is_null()
            || out_version.is_null()
            || out_name.is_null()
            || out_initialized.is_null()
        {
            set_last_error("null argument");
            return BHWI_ERR_INVALID_ARG;
        }
        match &(*response).0 {
            BitBoxResponse::Info(info) => {
                *out_version = into_c_string(info.version.clone());
                *out_name = into_c_string(info.name.clone());
                *out_initialized = info.initialized as i32;
                BHWI_OK
            }
            _ => {
                set_last_error("response is not device info");
                BHWI_ERR_BAD_STATE
            }
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn bhwi_response_free(response: *mut BhwiResponse) {
    if !response.is_null() {
        drop(Box::from_raw(response));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn unlock_flow_emits_unlock_then_handshake_init() {
        unsafe {
            let noise = bhwi_noise_new(ptr::null(), ptr::null(), 0);
            assert!(!noise.is_null());
            let interp = bhwi_interp_new(noise, 0);
            assert!(!interp.is_null());
            let cmd = bhwi_command_unlock_and_pair();
            assert!(!cmd.is_null());

            let mut payload: *mut u8 = ptr::null_mut();
            let mut len = 0usize;
            let mut encrypted = -1i32;
            let status = bhwi_interp_start(interp, cmd, &mut payload, &mut len, &mut encrypted);
            assert_eq!(status, BHWI_OK);
            assert_eq!(std::slice::from_raw_parts(payload, len), b"u");
            assert_eq!(encrypted, 0);
            bhwi_bytes_free(payload, len);

            let mut done = -1i32;
            payload = ptr::null_mut();
            let status = bhwi_interp_exchange(
                interp,
                ptr::null(),
                0,
                &mut payload,
                &mut len,
                &mut encrypted,
                &mut done,
            );
            assert_eq!(status, BHWI_OK);
            assert_eq!(done, 0);
            assert_eq!(std::slice::from_raw_parts(payload, len), b"h");
            bhwi_bytes_free(payload, len);

            bhwi_interp_free(interp);
            bhwi_noise_free(noise);
        }
    }

    #[test]
    fn query_before_pairing_reports_not_paired() {
        unsafe {
            let noise = bhwi_noise_new(ptr::null(), ptr::null(), 0);
            let interp = bhwi_interp_new(noise, 0);
            let cmd = bhwi_command_get_master_fingerprint();

            let mut payload: *mut u8 = ptr::null_mut();
            let mut len = 0usize;
            let mut encrypted = 0i32;
            let status = bhwi_interp_start(interp, cmd, &mut payload, &mut len, &mut encrypted);
            assert_eq!(status, BHWI_ERR_NOT_PAIRED);
            assert!(!bhwi_last_error().is_null());

            bhwi_interp_free(interp);
            bhwi_noise_free(noise);
        }
    }

    #[test]
    fn bad_keypath_is_rejected() {
        unsafe {
            let cmd = bhwi_command_get_xpub(c"not a path".as_ptr(), 0);
            assert!(cmd.is_null());
            assert!(!bhwi_last_error().is_null());
        }
    }

    #[test]
    fn noise_config_round_trips() {
        unsafe {
            let privkey = [7u8; 32];
            let pubkeys = [[1u8; 32], [2u8; 32]].concat();
            let noise = bhwi_noise_new(privkey.as_ptr(), pubkeys.as_ptr(), 2);
            assert!(!noise.is_null());

            let mut out_key = [0u8; 32];
            let mut has = 0i32;
            assert_eq!(
                bhwi_noise_get_privkey(noise, out_key.as_mut_ptr(), &mut has),
                BHWI_OK
            );
            assert_eq!(has, 1);
            assert_eq!(out_key, privkey);

            assert_eq!(bhwi_noise_pubkey_count(noise), 2);
            let mut out_pub = [0u8; 32];
            assert_eq!(
                bhwi_noise_get_pubkey(noise, 1, out_pub.as_mut_ptr()),
                BHWI_OK
            );
            assert_eq!(out_pub, [2u8; 32]);
            assert_ne!(
                bhwi_noise_get_pubkey(noise, 2, out_pub.as_mut_ptr()),
                BHWI_OK
            );

            let mut code: *mut c_char = ptr::null_mut();
            assert_eq!(bhwi_noise_take_pairing_code(noise, &mut code), 0);
            assert!(code.is_null());

            bhwi_noise_free(noise);
        }
    }
}
