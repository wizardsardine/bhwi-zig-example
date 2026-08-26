/* C interface over bhwi's sans-io common interpreter surface.
 *
 * One device-generic API drives every supported device (BitBox02, Ledger,
 * Jade); only the interpreter constructor is per-device. The library contains
 * NO IO: the caller owns the transport (USB HID, TCP, serial, ...), the
 * per-device wire framing (U2F-HID + HWW retry for BitBox, Ledger-HID or
 * speculos TCP for Ledger, raw CBOR-RPC for Jade), and the driving loop. What
 * crosses this interface is only `(payload bytes, recipient, encrypted flag)`
 * out and reply bytes in.
 *
 * Driving model, per logical command:
 *   1. interp = bhwi_interp_new_bitbox(noise, network)  |  bhwi_interp_new_ledger()
 *              | bhwi_interp_new_jade(network)
 *   2. bhwi_interp_start(interp, cmd, ...)   -> first payload to send
 *   3. send payload, read the device reply, feed it to
 *      bhwi_interp_exchange(...)             -> next payload, or done = 1
 *   4. repeat 3 until done, then bhwi_interp_end(interp, &response)
 *
 * Recipient: when *out_pinserver_url is set (Jade unlock flow), the payload is
 * NOT for the device — POST it as application/json to that URL and feed the
 * HTTP response body to the next bhwi_interp_exchange. NULL means the payload
 * goes to the device as usual. Free the URL with bhwi_string_free.
 *
 * Contract:
 * - Single-threaded use only. `bhwi_last_error()` is thread-local.
 * - The noise handle (BitBox-only) MUST outlive any BitBox interpreter created
 *   from it, and MUST NOT be freed or accessed while such an interpreter is
 *   alive — except `bhwi_noise_take_pairing_code`, allowed at any time.
 * - Byte buffers returned through `uint8_t **` are owned by the caller and
 *   freed with `bhwi_bytes_free`; strings with `bhwi_string_free`.
 * - `bhwi_interp_start` consumes the command handle, and `bhwi_interp_end`
 *   consumes the interpreter handle, in both cases even on error.
 * - BitBox: pairing state lives in memory only — run the unlock command once
 *   per connection before queries; persisting the noise config only skips the
 *   on-screen confirmation. Ledger: stateless; the app must be open on the
 *   device (no unlock needed). Jade: stateless here, but the device itself
 *   must be authenticated — run the unlock command first; on a locked device
 *   it walks the PIN-server handshake (see the recipient rule above).
 * - Ledger replies must include the trailing SW1SW2 status word; the
 *   interpreter parses it. BitBox replies are the HWW-ACK-stripped body.
 *   Jade replies are one complete CBOR message.
 */
#ifndef BHWI_H
#define BHWI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BHWI_OK 0
#define BHWI_ERR (-1)
#define BHWI_ERR_INVALID_ARG (-2)
#define BHWI_ERR_BAD_STATE (-3)
#define BHWI_ERR_PANIC (-4)
#define BHWI_ERR_AUTH_REFUSED (-5) /* user rejected pairing / aborted on device */

/* Message for the last non-zero status on this thread; NULL if none.
 * Valid until the next call into the library on the same thread. */
const char *bhwi_last_error(void);

void bhwi_bytes_free(uint8_t *ptr, size_t len);
void bhwi_string_free(char *s);

typedef struct bhwi_noise bhwi_noise_t;
typedef struct bhwi_interp bhwi_interp_t;
typedef struct bhwi_command bhwi_command_t;
typedef struct bhwi_response bhwi_response_t;

/* ---- BitBox noise pairing state ----
 * privkey32: NULL (a key is generated during the first handshake) or exactly
 * 32 bytes. pubkeys: n_pubkeys concatenated 32-byte device static pubkeys of
 * already-paired devices; may be NULL when n_pubkeys is 0. */
bhwi_noise_t *bhwi_noise_new(const uint8_t *privkey32, const uint8_t *pubkeys,
                             size_t n_pubkeys);
void bhwi_noise_free(bhwi_noise_t *noise);
int32_t bhwi_noise_get_privkey(const bhwi_noise_t *noise,
                               uint8_t out_privkey32[32],
                               int32_t *out_has_privkey);
size_t bhwi_noise_pubkey_count(const bhwi_noise_t *noise);
int32_t bhwi_noise_get_pubkey(const bhwi_noise_t *noise, size_t index,
                              uint8_t out32[32]);
/* Returns 1 and sets *out (caller frees) if a pairing code was produced since
 * the last call, 0 otherwise. Poll after every exchange during the unlock
 * flow and display the code BEFORE sending the returned payload. */
int32_t bhwi_noise_take_pairing_code(bhwi_noise_t *noise, char **out);

/* ---- commands (device-generic bhwi::common::Command) ----
 * network: 0 = bitcoin, 1 = testnet, 2 = signet, 3 = regtest. */
bhwi_command_t *bhwi_command_unlock(int32_t network);
bhwi_command_t *bhwi_command_get_version(void);
bhwi_command_t *bhwi_command_get_master_fingerprint(void);
/* keypath: derivation path such as "m/84'/0'/0'". Returns NULL and sets the
 * last error on a malformed path. */
bhwi_command_t *bhwi_command_get_xpub(const char *keypath, int32_t display);
/* BitBox-only: restore the simulator's fixed test mnemonic (Setup flow with
 * SetupMode::RestoreFromMnemonic). On an already-seeded device the run fails
 * with a message containing "wrong state". */
bhwi_command_t *bhwi_command_bitbox_seed(uint32_t timestamp,
                                         int32_t timezone_offset);
void bhwi_command_free(bhwi_command_t *cmd);

/* ---- interpreters ---- */
bhwi_interp_t *bhwi_interp_new_bitbox(bhwi_noise_t *noise, int32_t network);
bhwi_interp_t *bhwi_interp_new_ledger(void);
bhwi_interp_t *bhwi_interp_new_jade(int32_t network);
void bhwi_interp_free(bhwi_interp_t *interp);

/* *out_pinserver_url is NULL (send to the device) or the PIN-server URL for
 * this payload (see the recipient rule at the top; caller frees). */
int32_t bhwi_interp_start(bhwi_interp_t *interp, bhwi_command_t *cmd,
                          uint8_t **out_payload, size_t *out_len,
                          int32_t *out_encrypted, char **out_pinserver_url);
/* data may be NULL when len is 0 (an ACK with an empty body). On success:
 * *out_done == 0 -> send *out_payload and call exchange again;
 * *out_done == 1 -> the machine finished, call bhwi_interp_end. */
int32_t bhwi_interp_exchange(bhwi_interp_t *interp, const uint8_t *data,
                             size_t len, uint8_t **out_payload, size_t *out_len,
                             int32_t *out_encrypted, char **out_pinserver_url,
                             int32_t *out_done);
int32_t bhwi_interp_end(bhwi_interp_t *interp, bhwi_response_t **out);

/* ---- responses (bhwi::common::Response) ---- */
#define BHWI_RESP_TASK_DONE 0
#define BHWI_RESP_INFO 1
#define BHWI_RESP_FINGERPRINT 2
#define BHWI_RESP_XPUB 3
#define BHWI_RESP_OTHER 100

int32_t bhwi_response_kind(const bhwi_response_t *response);
int32_t bhwi_response_fingerprint_hex(const bhwi_response_t *response,
                                      char **out);
int32_t bhwi_response_xpub(const bhwi_response_t *response, char **out);
/* *out_firmware may be set to NULL when the device reports none;
 * *out_initialized is -1 (unknown), 0 or 1. */
int32_t bhwi_response_info(const bhwi_response_t *response, char **out_version,
                           char **out_firmware, int32_t *out_initialized);
void bhwi_response_free(bhwi_response_t *response);

#ifdef __cplusplus
}
#endif

#endif /* BHWI_H */
