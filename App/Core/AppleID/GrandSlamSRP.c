#include "GrandSlamSRP.h"

#if __has_include(<OpenSSL/bn.h>) && __has_include(<OpenSSL/evp.h>)
#include <OpenSSL/bn.h>
#include <OpenSSL/crypto.h>
#include <OpenSSL/evp.h>
#include <OpenSSL/hmac.h>
#include <OpenSSL/rand.h>
#define LOOPSign_HAS_OPENSSL 1
#elif __has_include(<openssl/bn.h>) && __has_include(<openssl/evp.h>)
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#define LOOPSign_HAS_OPENSSL 1
#else
#define LOOPSign_HAS_OPENSSL 0
#endif

#if LOOPSign_HAS_OPENSSL

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define SRP_WIDTH 256
#define SHA256_LENGTH 32

static const char kRFC5054N[] =
    "AC6BDB41324A9A9BF166DE5E1389582F"
    "AF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13D"
    "D52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3"
    "661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF74"
    "7359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F"
    "1D2B9078717461A5B9D32E688F8774854"
    "4523B524B0D57D5EA77A2775D2ECFA03"
    "2CFBDBF52FB3786160279004E57AE6AF"
    "874E7303CE53299CCC041C7BC308D82A"
    "5698F3A8D0C38271AE35F8E9DBFBB694"
    "B5C803D89F7AE435DE236D525F54759B"
    "65E372FCD68EF20FA7111F9E4AFF73";

struct ls_srp_context {
    BIGNUM *N;
    BIGNUM *g;
    BIGNUM *a;
    BIGNUM *A;
    uint8_t session_key[SHA256_LENGTH];
    uint8_t expected_m2[SHA256_LENGTH];
    int has_a;
    int has_key;
};

static int digest_sha256(const uint8_t *input, size_t input_length, uint8_t output[SHA256_LENGTH]) {
    unsigned int output_length = 0;
    return EVP_Digest(input, input_length, output, &output_length, EVP_sha256(), NULL) == 1 &&
           output_length == SHA256_LENGTH;
}

static int digest_parts(const uint8_t **parts, const size_t *lengths, size_t count,
                        uint8_t output[SHA256_LENGTH]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return 0;
    int ok = EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1;
    for (size_t i = 0; ok && i < count; ++i) {
        if (lengths[i] && EVP_DigestUpdate(md, parts[i], lengths[i]) != 1) ok = 0;
    }
    unsigned int output_length = 0;
    if (ok && EVP_DigestFinal_ex(md, output, &output_length) != 1) ok = 0;
    EVP_MD_CTX_free(md);
    return ok && output_length == SHA256_LENGTH;
}

static int bn_to_fixed(const BIGNUM *value, uint8_t output[SRP_WIDTH]) {
    return BN_bn2binpad(value, output, SRP_WIDTH) == SRP_WIDTH;
}

static int bn_to_minimal(const BIGNUM *value, uint8_t *output, size_t capacity, size_t *length) {
    int count = BN_num_bytes(value);
    if (count <= 0 || (size_t)count > capacity) return 0;
    if (BN_bn2bin(value, output) != count) return 0;
    *length = (size_t)count;
    return 1;
}

void *ls_srp_create(void) {
    struct ls_srp_context *context = OPENSSL_zalloc(sizeof(*context));
    if (!context) return NULL;
    if (BN_hex2bn(&context->N, kRFC5054N) == 0 ||
        !(context->g = BN_new()) || BN_set_word(context->g, 2) != 1) {
        ls_srp_destroy(context);
        return NULL;
    }
    return context;
}

void ls_srp_destroy(void *opaque) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context) return;
    BN_clear_free(context->a);
    BN_clear_free(context->A);
    BN_clear_free(context->g);
    BN_clear_free(context->N);
    OPENSSL_cleanse(context->session_key, sizeof(context->session_key));
    OPENSSL_cleanse(context->expected_m2, sizeof(context->expected_m2));
    OPENSSL_clear_free(context, sizeof(*context));
}

static int srp_begin_with_private_bytes(struct ls_srp_context *context,
                                        const uint8_t *private_bytes, size_t private_length,
                                        uint8_t *a2k, size_t capacity, size_t *length) {
    BN_clear_free(context->a);
    BN_clear_free(context->A);
    context->a = BN_bin2bn(private_bytes, (int)private_length, NULL);
    context->A = BN_new();
    BN_CTX *bn_context = BN_CTX_new();
    int ok = context->a && context->A && bn_context &&
             !BN_is_zero(context->a) &&
             BN_mod_exp_mont_consttime(context->A, context->g, context->a, context->N, bn_context, NULL) == 1 &&
             bn_to_minimal(context->A, a2k, capacity, length);
    BN_CTX_free(bn_context);
    context->has_a = ok;
    context->has_key = 0;
    OPENSSL_cleanse(context->session_key, sizeof(context->session_key));
    OPENSSL_cleanse(context->expected_m2, sizeof(context->expected_m2));
    return ok;
}

int ls_srp_begin(void *opaque, uint8_t *a2k, size_t capacity, size_t *length) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context || !a2k || !length || capacity < SRP_WIDTH) return 0;
    uint8_t private_bytes[SRP_WIDTH];
    if (RAND_bytes(private_bytes, (int)sizeof(private_bytes)) != 1) return 0;
    private_bytes[0] |= 0x80;
    int ok = srp_begin_with_private_bytes(context, private_bytes, sizeof(private_bytes), a2k, capacity, length);
    OPENSSL_cleanse(private_bytes, sizeof(private_bytes));
    return ok;
}

/* Test hook: deterministic ephemeral for offline SRP vectors. Never call in production paths. */
int ls_srp_begin_with_ephemeral(void *opaque, const uint8_t *ephemeral, size_t ephemeral_length,
                                uint8_t *a2k, size_t capacity, size_t *length) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context || !ephemeral || ephemeral_length == 0 || !a2k || !length || capacity < SRP_WIDTH) return 0;
    return srp_begin_with_private_bytes(context, ephemeral, ephemeral_length, a2k, capacity, length);
}

int ls_srp_session_key(void *opaque, uint8_t *output, size_t capacity) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context || !output || capacity < SHA256_LENGTH || !context->has_key) return 0;
    memcpy(output, context->session_key, SHA256_LENGTH);
    return 1;
}

int ls_srp_expected_m2(void *opaque, uint8_t *output, size_t capacity) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context || !output || capacity < SHA256_LENGTH || !context->has_key) return 0;
    memcpy(output, context->expected_m2, SHA256_LENGTH);
    return 1;
}

int ls_srp_process_challenge(void *opaque,
                             const uint8_t *username, size_t username_length,
                             const uint8_t *password, size_t password_length,
                             const uint8_t *protocol, size_t protocol_length,
                             const uint8_t *salt, size_t salt_length,
                             int iterations,
                             const uint8_t *server_b, size_t server_b_length,
                             uint8_t *m1, size_t m1_capacity) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    int ok = 0;
    BN_CTX *bn_context = NULL;
    BIGNUM *B = NULL, *k = NULL, *x = NULL, *u = NULL, *v = NULL;
    BIGNUM *kv = NULL, *base = NULL, *exponent = NULL, *S = NULL;
    uint8_t password_hash[SHA256_LENGTH] = {0};
    uint8_t pbkdf_password[SHA256_LENGTH * 2] = {0};
    uint8_t derived_password[SHA256_LENGTH] = {0};
    uint8_t x_inner[SHA256_LENGTH] = {0}, x_hash[SHA256_LENGTH] = {0};
    uint8_t n_fixed[SRP_WIDTH] = {0}, g_fixed[SRP_WIDTH] = {0};
    uint8_t A_fixed[SRP_WIDTH] = {0}, B_fixed[SRP_WIDTH] = {0};
    uint8_t n_hash[SHA256_LENGTH] = {0}, g_hash[SHA256_LENGTH] = {0};
    uint8_t n_xor_g[SHA256_LENGTH] = {0}, username_hash[SHA256_LENGTH] = {0};
    uint8_t S_minimal[SRP_WIDTH] = {0}, A_minimal[SRP_WIDTH] = {0}, B_minimal[SRP_WIDTH] = {0};
    size_t S_length = 0, A_length = 0, B_length = 0;

    if (!context || !context->has_a || !username || !username_length ||
        !password || !password_length || !protocol || !salt || !salt_length ||
        !server_b || !server_b_length || !m1 || m1_capacity < SHA256_LENGTH ||
        iterations <= 0 || iterations > 1000000 || server_b_length > SRP_WIDTH) goto cleanup;
    if (!((protocol_length == 3 && memcmp(protocol, "s2k", 3) == 0) ||
          (protocol_length == 6 && memcmp(protocol, "s2k_fo", 6) == 0))) goto cleanup;

    if (!digest_sha256(password, password_length, password_hash)) goto cleanup;
    const uint8_t *pbkdf_input = password_hash;
    size_t pbkdf_input_length = sizeof(password_hash);
    if (protocol_length == 6) {
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof(password_hash); ++i) {
            pbkdf_password[i * 2] = (uint8_t)hex[password_hash[i] >> 4];
            pbkdf_password[i * 2 + 1] = (uint8_t)hex[password_hash[i] & 0x0f];
        }
        pbkdf_input = pbkdf_password;
        pbkdf_input_length = sizeof(pbkdf_password);
    }
    if (pbkdf_input_length > INT_MAX || salt_length > INT_MAX ||
        PKCS5_PBKDF2_HMAC((const char *)pbkdf_input, (int)pbkdf_input_length,
                          salt, (int)salt_length, iterations, EVP_sha256(),
                          SHA256_LENGTH, derived_password) != 1) goto cleanup;

    /* Apple uses no_username_in_x(): x = H(s || H(":" || PBKDF2(password))). */
    uint8_t colon_password[1 + SHA256_LENGTH];
    colon_password[0] = ':';
    memcpy(colon_password + 1, derived_password, SHA256_LENGTH);
    if (!digest_sha256(colon_password, sizeof(colon_password), x_inner)) {
        OPENSSL_cleanse(colon_password, sizeof(colon_password));
        goto cleanup;
    }
    OPENSSL_cleanse(colon_password, sizeof(colon_password));
    const uint8_t *x_parts[] = { salt, x_inner };
    const size_t x_lengths[] = { salt_length, sizeof(x_inner) };
    if (!digest_parts(x_parts, x_lengths, 2, x_hash)) goto cleanup;

    B = BN_bin2bn(server_b, (int)server_b_length, NULL);
    k = BN_new(); x = BN_bin2bn(x_hash, SHA256_LENGTH, NULL); u = BN_new();
    v = BN_new(); kv = BN_new(); base = BN_new(); exponent = BN_new(); S = BN_new();
    bn_context = BN_CTX_new();
    if (!B || !k || !x || !u || !v || !kv || !base || !exponent || !S || !bn_context ||
        BN_is_zero(B) || BN_mod(B, B, context->N, bn_context) != 1 || BN_is_zero(B) ||
        !bn_to_fixed(context->N, n_fixed) || !bn_to_fixed(context->g, g_fixed) ||
        !bn_to_fixed(context->A, A_fixed) || !bn_to_fixed(B, B_fixed)) goto cleanup;

    /* RFC 5054 compatibility: k = H(PAD(N) || PAD(g)); u = H(PAD(A) || PAD(B)). */
    const uint8_t *k_parts[] = { n_fixed, g_fixed };
    const size_t k_lengths[] = { sizeof(n_fixed), sizeof(g_fixed) };
    uint8_t k_hash[SHA256_LENGTH] = {0};
    const uint8_t *u_parts[] = { A_fixed, B_fixed };
    const size_t u_lengths[] = { sizeof(A_fixed), sizeof(B_fixed) };
    uint8_t u_hash[SHA256_LENGTH] = {0};
    if (!digest_parts(k_parts, k_lengths, 2, k_hash) ||
        !digest_parts(u_parts, u_lengths, 2, u_hash) ||
        BN_bin2bn(k_hash, SHA256_LENGTH, k) == NULL ||
        BN_bin2bn(u_hash, SHA256_LENGTH, u) == NULL || BN_is_zero(u) ||
        BN_mod_exp_mont_consttime(v, context->g, x, context->N, bn_context, NULL) != 1 ||
        BN_mod_mul(kv, k, v, context->N, bn_context) != 1 ||
        BN_mod_sub(base, B, kv, context->N, bn_context) != 1 || BN_is_zero(base) ||
        BN_mul(exponent, u, x, bn_context) != 1 || BN_add(exponent, exponent, context->a) != 1 ||
        BN_mod_exp_mont_consttime(S, base, exponent, context->N, bn_context, NULL) != 1 || BN_is_zero(S)) {
        OPENSSL_cleanse(k_hash, sizeof(k_hash));
        OPENSSL_cleanse(u_hash, sizeof(u_hash));
        goto cleanup;
    }
    OPENSSL_cleanse(k_hash, sizeof(k_hash));
    OPENSSL_cleanse(u_hash, sizeof(u_hash));

    if (!bn_to_minimal(S, S_minimal, sizeof(S_minimal), &S_length) ||
        !bn_to_minimal(context->A, A_minimal, sizeof(A_minimal), &A_length) ||
        !bn_to_minimal(B, B_minimal, sizeof(B_minimal), &B_length) ||
        !digest_sha256(n_fixed, sizeof(n_fixed), n_hash) ||
        !digest_sha256(g_fixed, sizeof(g_fixed), g_hash) ||
        !digest_sha256(username, username_length, username_hash)) goto cleanup;
    for (size_t i = 0; i < SHA256_LENGTH; ++i) n_xor_g[i] = n_hash[i] ^ g_hash[i];
    if (!digest_sha256(S_minimal, S_length, context->session_key)) goto cleanup;

    const uint8_t *m1_parts[] = { n_xor_g, username_hash, salt, A_minimal, B_minimal, context->session_key };
    const size_t m1_lengths[] = { sizeof(n_xor_g), sizeof(username_hash), salt_length,
                                  A_length, B_length, sizeof(context->session_key) };
    if (!digest_parts(m1_parts, m1_lengths, 6, m1)) goto cleanup;

    const uint8_t *m2_parts[] = { A_minimal, m1, context->session_key };
    const size_t m2_lengths[] = { A_length, SHA256_LENGTH, sizeof(context->session_key) };
    if (!digest_parts(m2_parts, m2_lengths, 3, context->expected_m2)) goto cleanup;
    context->has_key = 1;
    ok = 1;

cleanup:
    BN_clear_free(B); BN_clear_free(k); BN_clear_free(x); BN_clear_free(u);
    BN_clear_free(v); BN_clear_free(kv); BN_clear_free(base); BN_clear_free(exponent); BN_clear_free(S);
    BN_CTX_free(bn_context);
    OPENSSL_cleanse(password_hash, sizeof(password_hash));
    OPENSSL_cleanse(pbkdf_password, sizeof(pbkdf_password));
    OPENSSL_cleanse(derived_password, sizeof(derived_password));
    OPENSSL_cleanse(x_inner, sizeof(x_inner)); OPENSSL_cleanse(x_hash, sizeof(x_hash));
    OPENSSL_cleanse(n_hash, sizeof(n_hash)); OPENSSL_cleanse(g_hash, sizeof(g_hash));
    OPENSSL_cleanse(n_xor_g, sizeof(n_xor_g)); OPENSSL_cleanse(username_hash, sizeof(username_hash));
    OPENSSL_cleanse(S_minimal, sizeof(S_minimal)); OPENSSL_cleanse(A_minimal, sizeof(A_minimal));
    OPENSSL_cleanse(B_minimal, sizeof(B_minimal));
    if (!ok) {
        context->has_key = 0;
        OPENSSL_cleanse(context->session_key, sizeof(context->session_key));
        OPENSSL_cleanse(context->expected_m2, sizeof(context->expected_m2));
    }
    return ok;
}

int ls_srp_verify_m2(void *opaque, const uint8_t *m2, size_t m2_length) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context || !context->has_key || !m2 || m2_length != SHA256_LENGTH) return 0;
    return CRYPTO_memcmp(context->expected_m2, m2, SHA256_LENGTH) == 0;
}

int ls_srp_decrypt_spd(void *opaque,
                       const uint8_t *ciphertext, size_t ciphertext_length,
                       uint8_t *plaintext, size_t plaintext_capacity,
                       size_t *plaintext_length) {
    struct ls_srp_context *context = (struct ls_srp_context *)opaque;
    if (!context || !context->has_key || !ciphertext || !ciphertext_length ||
        !plaintext || !plaintext_length || ciphertext_length > INT_MAX ||
        plaintext_capacity < ciphertext_length + EVP_MAX_BLOCK_LENGTH) return 0;

    static const uint8_t key_label[] = "extra data key:";
    static const uint8_t iv_label[] = "extra data iv:";
    uint8_t key[SHA256_LENGTH] = {0}, iv_digest[SHA256_LENGTH] = {0};
    unsigned int key_length = 0, iv_length = 0;
    int ok = HMAC(EVP_sha256(), context->session_key, SHA256_LENGTH,
                  key_label, sizeof(key_label) - 1, key, &key_length) != NULL &&
             HMAC(EVP_sha256(), context->session_key, SHA256_LENGTH,
                  iv_label, sizeof(iv_label) - 1, iv_digest, &iv_length) != NULL &&
             key_length == SHA256_LENGTH && iv_length == SHA256_LENGTH;
    EVP_CIPHER_CTX *cipher_context = NULL;
    int first_length = 0, final_length = 0;
    if (ok) {
        cipher_context = EVP_CIPHER_CTX_new();
        ok = cipher_context &&
             EVP_DecryptInit_ex(cipher_context, EVP_aes_256_cbc(), NULL, key, iv_digest) == 1 &&
             EVP_DecryptUpdate(cipher_context, plaintext, &first_length,
                               ciphertext, (int)ciphertext_length) == 1 &&
             EVP_DecryptFinal_ex(cipher_context, plaintext + first_length, &final_length) == 1;
    }
    EVP_CIPHER_CTX_free(cipher_context);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(iv_digest, sizeof(iv_digest));
    if (!ok) {
        OPENSSL_cleanse(plaintext, plaintext_capacity);
        return 0;
    }
    *plaintext_length = (size_t)(first_length + final_length);
    return 1;
}

int ls_aes_gcm_decrypt(const uint8_t *key, size_t key_length,
                       const uint8_t *input, size_t input_length,
                       uint8_t *output, size_t output_capacity,
                       size_t *output_length) {
    /* 布局：3 字节 "XYZ"（同时作为 GCM AAD）| 16 字节 IV | 密文 | 16 字节 tag */
    if (!key || key_length != 32 || !input || !output || !output_length) return 0;
    if (input_length < 3 + 16 + 16) return 0;
    if (memcmp(input, "XYZ", 3) != 0) return 0;

    const uint8_t *iv = input + 3;
    const uint8_t *ciphertext = input + 19;
    size_t ciphertext_length = input_length - 35;
    const uint8_t *tag = input + input_length - 16;
    if (ciphertext_length > INT_MAX || output_capacity < ciphertext_length) return 0;

    EVP_CIPHER_CTX *cipher_context = EVP_CIPHER_CTX_new();
    int ok = cipher_context &&
             EVP_DecryptInit_ex(cipher_context, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(cipher_context, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
             EVP_DecryptInit_ex(cipher_context, NULL, NULL, key, iv) == 1;
    int first_length = 0, aad_length = 0, final_length = 0;
    if (ok) {
        ok = EVP_DecryptUpdate(cipher_context, NULL, &aad_length, input, 3) == 1 &&
             EVP_DecryptUpdate(cipher_context, output, &first_length,
                               ciphertext, (int)ciphertext_length) == 1 &&
             EVP_CIPHER_CTX_ctrl(cipher_context, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag) == 1 &&
             EVP_DecryptFinal_ex(cipher_context, output + first_length, &final_length) == 1;
    }
    EVP_CIPHER_CTX_free(cipher_context);
    if (!ok) {
        OPENSSL_cleanse(output, output_capacity);
        return 0;
    }
    *output_length = (size_t)(first_length + final_length);
    return 1;
}

#else /* OpenSSL headers are absent in the deliberately minimal CI stub. */

#include <stdlib.h>

void *ls_srp_create(void) { return NULL; }
void ls_srp_destroy(void *context) { (void)context; }
int ls_srp_begin(void *context, uint8_t *a2k, size_t capacity, size_t *length) {
    (void)context; (void)a2k; (void)capacity; (void)length; return 0;
}
int ls_srp_process_challenge(void *context,
                             const uint8_t *username, size_t username_length,
                             const uint8_t *password, size_t password_length,
                             const uint8_t *protocol, size_t protocol_length,
                             const uint8_t *salt, size_t salt_length,
                             int iterations,
                             const uint8_t *server_b, size_t server_b_length,
                             uint8_t *m1, size_t m1_capacity) {
    (void)context; (void)username; (void)username_length; (void)password; (void)password_length;
    (void)protocol; (void)protocol_length; (void)salt; (void)salt_length; (void)iterations;
    (void)server_b; (void)server_b_length; (void)m1; (void)m1_capacity; return 0;
}
int ls_srp_verify_m2(void *context, const uint8_t *m2, size_t m2_length) {
    (void)context; (void)m2; (void)m2_length; return 0;
}
int ls_srp_begin_with_ephemeral(void *context, const uint8_t *ephemeral, size_t ephemeral_length,
                                uint8_t *a2k, size_t capacity, size_t *length) {
    (void)context; (void)ephemeral; (void)ephemeral_length; (void)a2k; (void)capacity; (void)length; return 0;
}
int ls_srp_session_key(void *context, uint8_t *output, size_t capacity) {
    (void)context; (void)output; (void)capacity; return 0;
}
int ls_srp_expected_m2(void *context, uint8_t *output, size_t capacity) {
    (void)context; (void)output; (void)capacity; return 0;
}
int ls_srp_decrypt_spd(void *context,
                       const uint8_t *ciphertext, size_t ciphertext_length,
                       uint8_t *plaintext, size_t plaintext_capacity,
                       size_t *plaintext_length) {
    (void)context; (void)ciphertext; (void)ciphertext_length;
    (void)plaintext; (void)plaintext_capacity; (void)plaintext_length; return 0;
}
int ls_aes_gcm_decrypt(const uint8_t *key, size_t key_length,
                       const uint8_t *input, size_t input_length,
                       uint8_t *output, size_t output_capacity,
                       size_t *output_length) {
    (void)key; (void)key_length; (void)input; (void)input_length;
    (void)output; (void)output_capacity; (void)output_length; return 0;
}

#endif
