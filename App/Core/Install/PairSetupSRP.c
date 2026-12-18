#include "PairSetupSRP.h"

#if __has_include(<OpenSSL/bn.h>) && __has_include(<OpenSSL/evp.h>)
#include <OpenSSL/bn.h>
#include <OpenSSL/crypto.h>
#include <OpenSSL/evp.h>
#include <OpenSSL/rand.h>
#define LOOPSign_HAS_OPENSSL 1
#elif __has_include(<openssl/bn.h>) && __has_include(<openssl/evp.h>)
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#define LOOPSign_HAS_OPENSSL 1
#else
#define LOOPSign_HAS_OPENSSL 0
#endif

#if LOOPSign_HAS_OPENSSL

#include <stdlib.h>
#include <string.h>

#define PS_WIDTH 384
#define SHA512_LENGTH 64

static const char kRFC5054N3072[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

struct ls_ps_context {
    BIGNUM *N;
    BIGNUM *g;
    BIGNUM *a;
    BIGNUM *A;
    uint8_t expected_m2[SHA512_LENGTH];
    int has_a;
    int has_key;
};

static int sha512_parts(const uint8_t *parts[], const size_t lengths[], int count, uint8_t output[SHA512_LENGTH]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) return 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha512(), NULL) == 1;
    for (int i = 0; ok && i < count; i++) {
        ok = EVP_DigestUpdate(ctx, parts[i], lengths[i]) == 1;
    }
    unsigned int output_length = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, output, &output_length) == 1 && output_length == SHA512_LENGTH;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int bn_to_min_bytes(const BIGNUM *value, uint8_t *output, size_t capacity, size_t *length) {
    int num_bytes = BN_num_bytes(value);
    if (num_bytes <= 0) {
        if (capacity < 1) return 0;
        output[0] = 0;
        *length = 1;
        return 1;
    }
    if ((size_t)num_bytes > capacity) return 0;
    BN_bn2bin(value, output);
    *length = (size_t)num_bytes;
    return 1;
}

static void bn_to_padded(const BIGNUM *value, uint8_t output[PS_WIDTH]) {
    memset(output, 0, PS_WIDTH);
    int num_bytes = BN_num_bytes(value);
    if (num_bytes > PS_WIDTH) num_bytes = PS_WIDTH;
    BN_bn2bin(value, output + (PS_WIDTH - num_bytes));
}

void *ls_ps_create(void) {
    struct ls_ps_context *context = calloc(1, sizeof(*context));
    if (context == NULL) return NULL;
    if (BN_hex2bn(&context->N, kRFC5054N3072) == 0) {
        free(context);
        return NULL;
    }
    context->g = BN_new();
    if (context->g == NULL || BN_set_word(context->g, 5) != 1) {
        ls_ps_destroy(context);
        return NULL;
    }
    return context;
}

void ls_ps_destroy(void *opaque) {
    struct ls_ps_context *context = opaque;
    if (context == NULL) return;
    BN_clear_free(context->N);
    BN_clear_free(context->g);
    BN_clear_free(context->a);
    BN_clear_free(context->A);
    OPENSSL_cleanse(context->expected_m2, sizeof(context->expected_m2));
    free(context);
}

static int ps_begin_with_a(struct ls_ps_context *context, const uint8_t *a_bytes, size_t a_length,
                           uint8_t *a_pub, size_t capacity, size_t *length) {
    BN_clear_free(context->a);
    BN_clear_free(context->A);
    context->a = BN_bin2bn(a_bytes, (int)a_length, NULL);
    context->A = BN_new();
    BN_CTX *bn_ctx = BN_CTX_new();
    int ok = context->a != NULL && context->A != NULL && bn_ctx != NULL &&
             BN_mod_exp(context->A, context->g, context->a, context->N, bn_ctx) == 1;
    BN_CTX_free(bn_ctx);
    if (!ok) return 0;
    context->has_a = 1;
    context->has_key = 0;
    return bn_to_min_bytes(context->A, a_pub, capacity, length);
}

int ls_ps_begin(void *opaque, uint8_t *a_pub, size_t capacity, size_t *length) {
    struct ls_ps_context *context = opaque;
    if (context == NULL || a_pub == NULL || length == NULL) return 0;
    uint8_t a_bytes[32];
    if (RAND_bytes(a_bytes, sizeof(a_bytes)) != 1) return 0;
    int ok = ps_begin_with_a(context, a_bytes, sizeof(a_bytes), a_pub, capacity, length);
    OPENSSL_cleanse(a_bytes, sizeof(a_bytes));
    return ok;
}

int ls_ps_begin_with_ephemeral(void *opaque, const uint8_t *ephemeral, size_t ephemeral_length,
                               uint8_t *a_pub, size_t capacity, size_t *length) {
    struct ls_ps_context *context = opaque;
    if (context == NULL || ephemeral == NULL || a_pub == NULL || length == NULL) return 0;
    return ps_begin_with_a(context, ephemeral, ephemeral_length, a_pub, capacity, length);
}

int ls_ps_process(void *opaque,
                  const uint8_t *salt, size_t salt_length,
                  const uint8_t *b_pub, size_t b_pub_length,
                  const uint8_t *pin, size_t pin_length,
                  uint8_t *m1, uint8_t *key) {
    struct ls_ps_context *context = opaque;
    if (context == NULL || !context->has_a || salt == NULL || b_pub == NULL || pin == NULL || m1 == NULL || key == NULL) return 0;

    BN_CTX *bn_ctx = BN_CTX_new();
    BIGNUM *B = BN_bin2bn(b_pub, (int)b_pub_length, NULL);
    BIGNUM *k = BN_new(), *u = BN_new(), *x = BN_new(), *S = BN_new(), *tmp = BN_new(), *exp = BN_new();
    int ok = bn_ctx != NULL && B != NULL && k != NULL && u != NULL && x != NULL && S != NULL && tmp != NULL && exp != NULL;

    // B % N != 0
    if (ok) {
        ok = BN_mod(tmp, B, context->N, bn_ctx) == 1 && !BN_is_zero(tmp);
    }

    uint8_t a_min[PS_WIDTH], b_min[PS_WIDTH], n_padded[PS_WIDTH], g_padded[PS_WIDTH];
    size_t a_min_len = 0, b_min_len = 0;
    if (ok) ok = bn_to_min_bytes(context->A, a_min, sizeof(a_min), &a_min_len) &&
                 bn_to_min_bytes(B, b_min, sizeof(b_min), &b_min_len);
    bn_to_padded(context->N, n_padded);
    bn_to_padded(context->g, g_padded);

    // k = H(N | PAD(g))
    uint8_t digest[SHA512_LENGTH];
    if (ok) {
        const uint8_t *parts[] = { n_padded, g_padded };
        const size_t lengths[] = { PS_WIDTH, PS_WIDTH };
        ok = sha512_parts(parts, lengths, 2, digest) &&
             BN_bin2bn(digest, SHA512_LENGTH, k) != NULL;
    }
    // u = H(A_min | B_min)
    if (ok) {
        const uint8_t *parts[] = { a_min, b_min };
        const size_t lengths[] = { a_min_len, b_min_len };
        ok = sha512_parts(parts, lengths, 2, digest) &&
             BN_bin2bn(digest, SHA512_LENGTH, u) != NULL;
    }
    // x = H(salt | H("Pair-Setup" | ":" | pin))
    uint8_t identity_hash[SHA512_LENGTH];
    if (ok) {
        static const char kIdentity[] = "Pair-Setup";
        static const char kColon[] = ":";
        const uint8_t *parts[] = { (const uint8_t *)kIdentity, (const uint8_t *)kColon, pin };
        const size_t lengths[] = { sizeof(kIdentity) - 1, 1, pin_length };
        ok = sha512_parts(parts, lengths, 3, identity_hash);
    }
    if (ok) {
        const uint8_t *parts[] = { salt, identity_hash };
        const size_t lengths[] = { salt_length, SHA512_LENGTH };
        ok = sha512_parts(parts, lengths, 2, digest) &&
             BN_bin2bn(digest, SHA512_LENGTH, x) != NULL;
    }
    // S = (B - k * g^x) ^ (a + u*x) mod N
    if (ok) ok = BN_mod_exp(tmp, context->g, x, context->N, bn_ctx) == 1 &&
                 BN_mod_mul(tmp, k, tmp, context->N, bn_ctx) == 1 &&
                 BN_mod_sub(tmp, B, tmp, context->N, bn_ctx) == 1 &&
                 BN_mul(exp, u, x, bn_ctx) == 1 &&
                 BN_add(exp, exp, context->a) == 1 &&
                 BN_mod_exp(S, tmp, exp, context->N, bn_ctx) == 1;
    // K = H(S_min)
    uint8_t s_min[PS_WIDTH];
    size_t s_min_len = 0;
    if (ok) ok = bn_to_min_bytes(S, s_min, sizeof(s_min), &s_min_len);
    if (ok) {
        const uint8_t *parts[] = { s_min };
        const size_t lengths[] = { s_min_len };
        ok = sha512_parts(parts, lengths, 1, key);
    }
    // M1 = H(H(N) ^ H(g_min) | H(I) | salt | PAD(A) | PAD(B) | K)
    uint8_t n_hash[SHA512_LENGTH], g_hash[SHA512_LENGTH], i_hash[SHA512_LENGTH];
    if (ok) {
        const uint8_t *np[] = { n_padded };
        const size_t nl[] = { PS_WIDTH };
        ok = sha512_parts(np, nl, 1, n_hash);
    }
    if (ok) {
        uint8_t g_min[8];
        size_t g_min_len = 0;
        ok = bn_to_min_bytes(context->g, g_min, sizeof(g_min), &g_min_len);
        if (ok) {
            const uint8_t *gp[] = { g_min };
            const size_t gl[] = { g_min_len };
            ok = sha512_parts(gp, gl, 1, g_hash);
        }
    }
    if (ok) {
        static const char kIdentity[] = "Pair-Setup";
        const uint8_t *ip[] = { (const uint8_t *)kIdentity };
        const size_t il[] = { sizeof(kIdentity) - 1 };
        ok = sha512_parts(ip, il, 1, i_hash);
    }
    if (ok) {
        uint8_t hng[SHA512_LENGTH];
        for (int i = 0; i < SHA512_LENGTH; i++) hng[i] = n_hash[i] ^ g_hash[i];
        uint8_t a_pad[PS_WIDTH], b_pad[PS_WIDTH];
        bn_to_padded(context->A, a_pad);
        bn_to_padded(B, b_pad);
        const uint8_t *parts[] = { hng, i_hash, salt, a_pad, b_pad, key };
        const size_t lengths[] = { SHA512_LENGTH, SHA512_LENGTH, salt_length, PS_WIDTH, PS_WIDTH, SHA512_LENGTH };
        ok = sha512_parts(parts, lengths, 6, m1);
    }
    // M2 = H(A_min | M1 | K)
    if (ok) {
        const uint8_t *parts[] = { a_min, m1, key };
        const size_t lengths[] = { a_min_len, SHA512_LENGTH, SHA512_LENGTH };
        ok = sha512_parts(parts, lengths, 3, context->expected_m2);
    }
    if (ok) context->has_key = 1;

    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(identity_hash, sizeof(identity_hash));
    BN_CTX_free(bn_ctx);
    BN_clear_free(B);
    BN_clear_free(k);
    BN_clear_free(u);
    BN_clear_free(x);
    BN_clear_free(S);
    BN_clear_free(tmp);
    BN_clear_free(exp);
    return ok;
}

int ls_ps_verify_m2(void *opaque, const uint8_t *m2, size_t m2_length) {
    struct ls_ps_context *context = opaque;
    if (context == NULL || !context->has_key || m2 == NULL || m2_length != SHA512_LENGTH) return 0;
    return CRYPTO_memcmp(context->expected_m2, m2, SHA512_LENGTH) == 0;
}


// MARK: - 服务器侧（测试钩子）

struct ls_ps_server_context {
    BIGNUM *N;
    BIGNUM *g;
    BIGNUM *b;
    BIGNUM *v;
    BIGNUM *B;
    uint8_t salt[64];
    size_t salt_length;
};

void *ls_ps_server_create(void) {
    struct ls_ps_server_context *context = calloc(1, sizeof(*context));
    if (context == NULL) return NULL;
    if (BN_hex2bn(&context->N, kRFC5054N3072) == 0) {
        free(context);
        return NULL;
    }
    context->g = BN_new();
    if (context->g == NULL || BN_set_word(context->g, 5) != 1) {
        ls_ps_server_destroy(context);
        return NULL;
    }
    return context;
}

void ls_ps_server_destroy(void *opaque) {
    struct ls_ps_server_context *context = opaque;
    if (context == NULL) return;
    BN_clear_free(context->N);
    BN_clear_free(context->g);
    BN_clear_free(context->b);
    BN_clear_free(context->v);
    BN_clear_free(context->B);
    free(context);
}

int ls_ps_server_begin(void *opaque,
                       const uint8_t *salt, size_t salt_length,
                       const uint8_t *pin, size_t pin_length,
                       const uint8_t *b, size_t b_length,
                       uint8_t *b_pub, size_t capacity, size_t *length) {
    struct ls_ps_server_context *context = opaque;
    if (context == NULL || salt == NULL || pin == NULL || b == NULL || b_pub == NULL || length == NULL) return 0;
    if (salt_length > sizeof(context->salt)) return 0;
    memcpy(context->salt, salt, salt_length);
    context->salt_length = salt_length;

    BN_CTX *bn_ctx = BN_CTX_new();
    BIGNUM *k = BN_new(), *x = BN_new(), *tmp = BN_new();
    context->b = BN_bin2bn(b, (int)b_length, NULL);
    context->v = BN_new();
    context->B = BN_new();
    int ok = bn_ctx != NULL && k != NULL && x != NULL && tmp != NULL &&
             context->b != NULL && context->v != NULL && context->B != NULL;

    uint8_t digest[SHA512_LENGTH];
    uint8_t n_padded[PS_WIDTH], g_padded[PS_WIDTH];
    bn_to_padded(context->N, n_padded);
    bn_to_padded(context->g, g_padded);
    if (ok) {
        const uint8_t *parts[] = { n_padded, g_padded };
        const size_t lengths[] = { PS_WIDTH, PS_WIDTH };
        ok = sha512_parts(parts, lengths, 2, digest) && BN_bin2bn(digest, SHA512_LENGTH, k) != NULL;
    }
    uint8_t identity_hash[SHA512_LENGTH];
    if (ok) {
        static const char kIdentity[] = "Pair-Setup";
        static const char kColon[] = ":";
        const uint8_t *parts[] = { (const uint8_t *)kIdentity, (const uint8_t *)kColon, pin };
        const size_t lengths[] = { sizeof(kIdentity) - 1, 1, pin_length };
        ok = sha512_parts(parts, lengths, 3, identity_hash);
    }
    if (ok) {
        const uint8_t *parts[] = { salt, identity_hash };
        const size_t lengths[] = { salt_length, SHA512_LENGTH };
        ok = sha512_parts(parts, lengths, 2, digest) && BN_bin2bn(digest, SHA512_LENGTH, x) != NULL;
    }
    // v = g^x; B = k*v + g^b (mod N)
    if (ok) ok = BN_mod_exp(context->v, context->g, x, context->N, bn_ctx) == 1 &&
                 BN_mod_mul(tmp, k, context->v, context->N, bn_ctx) == 1 &&
                 BN_mod_exp(context->B, context->g, context->b, context->N, bn_ctx) == 1 &&
                 BN_mod_add(context->B, context->B, tmp, context->N, bn_ctx) == 1;
    if (ok) ok = bn_to_min_bytes(context->B, b_pub, capacity, length);

    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(identity_hash, sizeof(identity_hash));
    BN_CTX_free(bn_ctx);
    BN_clear_free(k);
    BN_clear_free(x);
    BN_clear_free(tmp);
    return ok;
}

int ls_ps_server_verify(void *opaque,
                        const uint8_t *a_pub, size_t a_pub_length,
                        const uint8_t *m1, size_t m1_length,
                        uint8_t *m2, uint8_t *key) {
    struct ls_ps_server_context *context = opaque;
    if (context == NULL || context->B == NULL || a_pub == NULL || m1 == NULL || m1_length != SHA512_LENGTH || m2 == NULL || key == NULL) return 0;

    BN_CTX *bn_ctx = BN_CTX_new();
    BIGNUM *A = BN_bin2bn(a_pub, (int)a_pub_length, NULL);
    BIGNUM *u = BN_new(), *S = BN_new(), *tmp = BN_new();
    int ok = bn_ctx != NULL && A != NULL && u != NULL && S != NULL && tmp != NULL;
    if (ok) ok = BN_mod(tmp, A, context->N, bn_ctx) == 1 && !BN_is_zero(tmp);

    uint8_t a_min[PS_WIDTH], b_min[PS_WIDTH];
    size_t a_min_len = 0, b_min_len = 0;
    if (ok) ok = bn_to_min_bytes(A, a_min, sizeof(a_min), &a_min_len) &&
                 bn_to_min_bytes(context->B, b_min, sizeof(b_min), &b_min_len);
    uint8_t digest[SHA512_LENGTH];
    if (ok) {
        const uint8_t *parts[] = { a_min, b_min };
        const size_t lengths[] = { a_min_len, b_min_len };
        ok = sha512_parts(parts, lengths, 2, digest) && BN_bin2bn(digest, SHA512_LENGTH, u) != NULL;
    }
    // S = (A * v^u) ^ b mod N
    if (ok) ok = BN_mod_exp(tmp, context->v, u, context->N, bn_ctx) == 1 &&
                 BN_mod_mul(tmp, A, tmp, context->N, bn_ctx) == 1 &&
                 BN_mod_exp(S, tmp, context->b, context->N, bn_ctx) == 1;
    uint8_t s_min[PS_WIDTH];
    size_t s_min_len = 0;
    if (ok) ok = bn_to_min_bytes(S, s_min, sizeof(s_min), &s_min_len);
    if (ok) {
        const uint8_t *parts[] = { s_min };
        const size_t lengths[] = { s_min_len };
        ok = sha512_parts(parts, lengths, 1, key);
    }
    // 校验 M1
    uint8_t n_hash[SHA512_LENGTH], g_hash[SHA512_LENGTH], i_hash[SHA512_LENGTH], expected_m1[SHA512_LENGTH];
    uint8_t n_padded[PS_WIDTH];
    bn_to_padded(context->N, n_padded);
    if (ok) {
        const uint8_t *np[] = { n_padded };
        const size_t nl[] = { PS_WIDTH };
        ok = sha512_parts(np, nl, 1, n_hash);
    }
    if (ok) {
        uint8_t g_min[8];
        size_t g_min_len = 0;
        ok = bn_to_min_bytes(context->g, g_min, sizeof(g_min), &g_min_len);
        if (ok) {
            const uint8_t *gp[] = { g_min };
            const size_t gl[] = { g_min_len };
            ok = sha512_parts(gp, gl, 1, g_hash);
        }
    }
    if (ok) {
        static const char kIdentity[] = "Pair-Setup";
        const uint8_t *ip[] = { (const uint8_t *)kIdentity };
        const size_t il[] = { sizeof(kIdentity) - 1 };
        ok = sha512_parts(ip, il, 1, i_hash);
    }
    if (ok) {
        uint8_t hng[SHA512_LENGTH];
        for (int i = 0; i < SHA512_LENGTH; i++) hng[i] = n_hash[i] ^ g_hash[i];
        uint8_t a_pad[PS_WIDTH], b_pad[PS_WIDTH];
        bn_to_padded(A, a_pad);
        bn_to_padded(context->B, b_pad);
        const uint8_t *parts[] = { hng, i_hash, context->salt, a_pad, b_pad, key };
        const size_t lengths[] = { SHA512_LENGTH, SHA512_LENGTH, context->salt_length, PS_WIDTH, PS_WIDTH, SHA512_LENGTH };
        ok = sha512_parts(parts, lengths, 6, expected_m1);
    }
    if (ok) ok = CRYPTO_memcmp(expected_m1, m1, SHA512_LENGTH) == 0;
    if (ok) {
        const uint8_t *parts[] = { a_min, m1, key };
        const size_t lengths[] = { a_min_len, SHA512_LENGTH, SHA512_LENGTH };
        ok = sha512_parts(parts, lengths, 3, m2);
    }

    OPENSSL_cleanse(digest, sizeof(digest));
    BN_CTX_free(bn_ctx);
    BN_clear_free(A);
    BN_clear_free(u);
    BN_clear_free(S);
    BN_clear_free(tmp);
    return ok;
}

#else

void *ls_ps_create(void) { return NULL; }
void ls_ps_destroy(void *context) { (void)context; }
int ls_ps_begin(void *context, uint8_t *a_pub, size_t capacity, size_t *length) {
    (void)context; (void)a_pub; (void)capacity; (void)length; return 0;
}
int ls_ps_begin_with_ephemeral(void *context, const uint8_t *ephemeral, size_t ephemeral_length,
                               uint8_t *a_pub, size_t capacity, size_t *length) {
    (void)context; (void)ephemeral; (void)ephemeral_length; (void)a_pub; (void)capacity; (void)length; return 0;
}
int ls_ps_process(void *context, const uint8_t *salt, size_t salt_length,
                  const uint8_t *b_pub, size_t b_pub_length,
                  const uint8_t *pin, size_t pin_length, uint8_t *m1, uint8_t *key) {
    (void)context; (void)salt; (void)salt_length; (void)b_pub; (void)b_pub_length;
    (void)pin; (void)pin_length; (void)m1; (void)key; return 0;
}
int ls_ps_verify_m2(void *context, const uint8_t *m2, size_t m2_length) {
    (void)context; (void)m2; (void)m2_length; return 0;
}

void *ls_ps_server_create(void) { return NULL; }
void ls_ps_server_destroy(void *context) { (void)context; }
int ls_ps_server_begin(void *context, const uint8_t *salt, size_t salt_length,
                       const uint8_t *pin, size_t pin_length,
                       const uint8_t *b, size_t b_length,
                       uint8_t *b_pub, size_t capacity, size_t *length) {
    (void)context; (void)salt; (void)salt_length; (void)pin; (void)pin_length;
    (void)b; (void)b_length; (void)b_pub; (void)capacity; (void)length; return 0;
}
int ls_ps_server_verify(void *context, const uint8_t *a_pub, size_t a_pub_length,
                        const uint8_t *m1, size_t m1_length, uint8_t *m2, uint8_t *key) {
    (void)context; (void)a_pub; (void)a_pub_length; (void)m1; (void)m1_length; (void)m2; (void)key; return 0;
}

#endif
