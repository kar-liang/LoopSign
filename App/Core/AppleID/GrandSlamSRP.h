#ifndef LOOPSign_GrandSlamSRP_h
#define LOOPSign_GrandSlamSRP_h

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Opaque, short-lived state for one GrandSlam SRP exchange.
void *ls_srp_create(void);
void ls_srp_destroy(void *context);

/// Generates the private ephemeral and returns A as minimal big-endian bytes.
int ls_srp_begin(void *context, uint8_t *a2k, size_t capacity, size_t *length);

/// Calculates the GSA-SRP client proof and retains the session key for M2/spd.
/// `protocol` is the server-selected `sp` value (`s2k` or `s2k_fo`).
int ls_srp_process_challenge(void *context,
                             const uint8_t *username, size_t username_length,
                             const uint8_t *password, size_t password_length,
                             const uint8_t *protocol, size_t protocol_length,
                             const uint8_t *salt, size_t salt_length,
                             int iterations,
                             const uint8_t *server_b, size_t server_b_length,
                             uint8_t *m1, size_t m1_capacity);

/// Constant-time verification of the server proof M2.
int ls_srp_verify_m2(void *context, const uint8_t *m2, size_t m2_length);

/// Test hook: like ls_srp_begin but with a caller-supplied ephemeral (offline SRP vectors).
int ls_srp_begin_with_ephemeral(void *context, const uint8_t *ephemeral, size_t ephemeral_length,
                                uint8_t *a2k, size_t capacity, size_t *length);

/// Test hook: copies the derived session key (32 bytes) after a successful challenge.
int ls_srp_session_key(void *context, uint8_t *output, size_t capacity);

/// Test hook: copies the expected server proof M2 (32 bytes) after a successful challenge.
int ls_srp_expected_m2(void *context, uint8_t *output, size_t capacity);

/// Decrypts the SRP-protected `spd` plist data into the supplied output buffer.
int ls_srp_decrypt_spd(void *context,
                       const uint8_t *ciphertext, size_t ciphertext_length,
                       uint8_t *plaintext, size_t plaintext_capacity,
                       size_t *plaintext_length);

/// Decrypts the GrandSlam app-token blob (`et`): 3-byte "XYZ" prefix (also AAD) | 16-byte IV | ciphertext | 16-byte GCM tag.
/// `key` is the `sk` field from the decrypted spd plist (32 bytes).
int ls_aes_gcm_decrypt(const uint8_t *key, size_t key_length,
                       const uint8_t *input, size_t input_length,
                       uint8_t *output, size_t output_capacity,
                       size_t *output_length);

#ifdef __cplusplus
}
#endif

#endif /* LOOPSign_GrandSlamSRP_h */
