/*
 * HorizonPass crypto engine — C ABI.
 *
 * All functions return 0 on success, negative on error. Error codes are
 * defined as HP_ERR_*. Sensitive output buffers (keys, plaintext) are filled
 * only on success; the caller owns the memory and is responsible for zeroing
 * it after use. The engine itself zeros every transient buffer it allocates
 * on the stack before returning.
 *
 * Threading: every function is reentrant. There is no global state.
 *
 * Stability: this header is the single FFI boundary. Adding new exports is
 * non-breaking; changing or removing any existing export is breaking.
 */
#ifndef HORIZONPASS_ENGINE_H
#define HORIZONPASS_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HP_OK                    0
#define HP_ERR_INVALID_ARG      -1
#define HP_ERR_AUTH_FAIL        -2  /* AEAD tag mismatch — wrong key or tampered ciphertext */
#define HP_ERR_INTERNAL         -3  /* allocation failure or unexpected crypto error */
#define HP_ERR_BUFFER_TOO_SMALL -4

#define HP_AES_KEY_LEN     32
#define HP_AES_NONCE_LEN   12
#define HP_AES_TAG_LEN     16
#define HP_DEFAULT_SALT_LEN 16

/*
 * Derive a key from a master password with Argon2id.
 *
 * password / salt are caller-owned input buffers; their lengths must be
 * non-zero. out_key receives out_key_len bytes (typically 32 for AES-256).
 * t_cost (iterations), m_cost_kib (memory in KiB), parallelism configure the
 * cost. Defaults from the spec are t=3, m=65536, p=4.
 */
int hp_argon2id(
    const uint8_t *password, size_t password_len,
    const uint8_t *salt,     size_t salt_len,
    uint32_t t_cost,
    uint32_t m_cost_kib,
    uint32_t parallelism,
    uint8_t *out_key,
    size_t   out_key_len);

/*
 * AES-256-GCM encrypt. key_len must be 32. Generates a random 96-bit nonce
 * into out_nonce. Writes plaintext_len bytes of ciphertext into out_ct and
 * a 16-byte tag into out_tag. aad may be NULL when aad_len is 0.
 */
int hp_aes256gcm_encrypt(
    const uint8_t *key,        size_t key_len,
    const uint8_t *plaintext,  size_t plaintext_len,
    const uint8_t *aad,        size_t aad_len,
    uint8_t *out_nonce,   /* HP_AES_NONCE_LEN bytes */
    uint8_t *out_ct,      /* plaintext_len bytes    */
    uint8_t *out_tag);    /* HP_AES_TAG_LEN bytes   */

/*
 * AES-256-GCM decrypt. Returns HP_ERR_AUTH_FAIL if the tag does not match
 * — out_pt is zeroed in that case. key_len must be 32.
 */
int hp_aes256gcm_decrypt(
    const uint8_t *key,        size_t key_len,
    const uint8_t *nonce,      size_t nonce_len,
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *aad,        size_t aad_len,
    const uint8_t *tag,        size_t tag_len,
    uint8_t *out_pt);          /* ciphertext_len bytes */

/* Fill buf with cryptographically secure random bytes. */
int hp_random_bytes(uint8_t *buf, size_t buf_len);

/*
 * Constant-time secure zero. Use to wipe sensitive buffers from the caller
 * side; the compiler will not elide this call.
 */
void hp_secure_zero(void *buf, size_t buf_len);

/* Returns the engine version string. Caller must NOT free. */
const char *hp_engine_version(void);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HORIZONPASS_ENGINE_H */
