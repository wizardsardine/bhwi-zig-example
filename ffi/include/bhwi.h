/* C interface over bhwi's sans-io BitBox02 protocol interpreter.
 *
 * The library contains NO IO: the caller owns the transport (USB HID, TCP, ...),
 * the U2F-HID framing, the HWW retry protocol and the driving loop. What crosses
 * this interface is only `(payload bytes, encrypted flag)` out and reply bytes in.
 *
 * Driving model, per logical command:
 *   1. interp = bhwi_interp_new(noise, network)
 *   2. bhwi_interp_start(interp, cmd, ...)   -> first payload to send
 *   3. send payload, read the device reply (ACK-stripped), feed it to
 *      bhwi_interp_exchange(...)             -> next payload, or done = 1
 *   4. repeat 3 until done, then bhwi_interp_end(interp, &response)
 *
 * Contract:
 * - Single-threaded use only. `bhwi_last_error()` is thread-local.
 * - The noise handle MUST outlive any interpreter created from it, and MUST NOT
 *   be freed or accessed while an interpreter is alive — except
 *   `bhwi_noise_take_pairing_code`, which is explicitly allowed at any time.
 * - Byte buffers returned through `uint8_t **` are owned by the caller and freed
 *   with `bhwi_bytes_free`; strings with `bhwi_string_free`.
 * - `bhwi_interp_start` consumes the command handle, and `bhwi_interp_end`
 *   consumes the interpreter handle, in both cases even on error.
 * - Unlock/pairing state lives in memory only: run the UnlockAndPair command
 *   once per connection before any query. Persisting the noise config (privkey +
 *   device pubkeys) only skips the on-screen pairing confirmation on re-pair.
 */
#ifndef BHWI_H
#define BHWI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes. 0 is success; negative values are host-side errors; 100..199
 * are BitBox02 device errors (100 + protobuf error code). */
#define BHWI_OK 0
#define BHWI_ERR (-1)
#define BHWI_ERR_INVALID_ARG (-2)
#define BHWI_ERR_BAD_STATE (-3)
#define BHWI_ERR_PANIC (-4)
#define BHWI_ERR_NOT_PAIRED (-5)
#define BHWI_ERR_PAIRING_REJECTED (-6)
#define BHWI_ERR_DEVICE_USER_ABORT 104
#define BHWI_ERR_DEVICE_INVALID_STATE 105

/* Message for the last non-zero status on this thread; NULL if none.
 * Valid until the next call into the library on the same thread. */
const char *bhwi_last_error(void);

void bhwi_bytes_free(uint8_t *ptr, size_t len);
void bhwi_string_free(char *s);

typedef struct bhwi_noise bhwi_noise_t;
typedef struct bhwi_interp bhwi_interp_t;
typedef struct bhwi_command bhwi_command_t;
typedef struct bhwi_response bhwi_response_t;

/* privkey32: NULL (a key is generated during the first handshake) or exactly
 * 32 bytes. pubkeys: n_pubkeys concatenated 32-byte device static pubkeys of
 * already-paired devices; may be NULL when n_pubkeys is 0. */
bhwi_noise_t *bhwi_noise_new(const uint8_t *privkey32, const uint8_t *pubkeys,
                             size_t n_pubkeys);
void bhwi_noise_free(bhwi_noise_t *noise);

/* Snapshot the pairing data for persistence; call after a successful unlock. */
int32_t bhwi_noise_get_privkey(const bhwi_noise_t *noise,
                               uint8_t out_privkey32[32],
                               int32_t *out_has_privkey);
size_t bhwi_noise_pubkey_count(const bhwi_noise_t *noise);
int32_t bhwi_noise_get_pubkey(const bhwi_noise_t *noise, size_t index,
                              uint8_t out32[32]);

/* Returns 1 and sets *out (caller frees) if a pairing code was produced since
 * the last call, 0 otherwise. Poll after every bhwi_interp_exchange during the
 * unlock flow and display the code BEFORE sending the returned payload: the
 * device then waits for on-screen confirmation. */
int32_t bhwi_noise_take_pairing_code(bhwi_noise_t *noise, char **out);

bhwi_command_t *bhwi_command_unlock_and_pair(void);
bhwi_command_t *bhwi_command_get_version(void);
bhwi_command_t *bhwi_command_get_master_fingerprint(void);
/* keypath: derivation path such as "m/84'/0'/0'". Returns NULL and sets the
 * last error on a malformed path. */
bhwi_command_t *bhwi_command_get_xpub(const char *keypath, int32_t display);
bhwi_command_t *bhwi_command_restore_from_mnemonic(uint32_t timestamp,
                                                   int32_t timezone_offset);
void bhwi_command_free(bhwi_command_t *cmd);

/* network: 0 = bitcoin, 1 = testnet, 2 = signet, 3 = regtest. */
bhwi_interp_t *bhwi_interp_new(bhwi_noise_t *noise, int32_t network);
void bhwi_interp_free(bhwi_interp_t *interp);

int32_t bhwi_interp_start(bhwi_interp_t *interp, bhwi_command_t *cmd,
                          uint8_t **out_payload, size_t *out_len,
                          int32_t *out_encrypted);
/* data may be NULL when len is 0 (an ACK with an empty body). On success:
 * *out_done == 0 -> send *out_payload and call exchange again;
 * *out_done == 1 -> the machine finished, call bhwi_interp_end. */
int32_t bhwi_interp_exchange(bhwi_interp_t *interp, const uint8_t *data,
                             size_t len, uint8_t **out_payload, size_t *out_len,
                             int32_t *out_encrypted, int32_t *out_done);
int32_t bhwi_interp_end(bhwi_interp_t *interp, bhwi_response_t **out);

#define BHWI_RESP_TASK_DONE 0
#define BHWI_RESP_INFO 1
#define BHWI_RESP_FINGERPRINT 2
#define BHWI_RESP_XPUB 3
#define BHWI_RESP_OTHER 100

int32_t bhwi_response_kind(const bhwi_response_t *response);
int32_t bhwi_response_fingerprint_hex(const bhwi_response_t *response,
                                      char **out);
int32_t bhwi_response_xpub(const bhwi_response_t *response, char **out);
int32_t bhwi_response_info(const bhwi_response_t *response, char **out_version,
                           char **out_name, int32_t *out_initialized);
void bhwi_response_free(bhwi_response_t *response);

#ifdef __cplusplus
}
#endif

#endif /* BHWI_H */
