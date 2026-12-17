#ifndef LoopSign_PairSetupSRP_h
#define LoopSign_PairSetupSRP_h

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Pair-Setup SRP-3072 客户端（对齐 idevice-srp 语义）：
/// G_3072（RFC 5054，g=5）、H=SHA-512、u=H(A|B)（最小字节）、k=H(N|PAD(g))、
/// x=H(salt|H("Pair-Setup"|":"|pin))、K=H(S)、M1=H(H(N)^H(g)|H(I)|salt|PAD(A)|PAD(B)|K)、M2=H(A|M1|K)。
void *ls_ps_create(void);
void ls_ps_destroy(void *context);

/// 生成随机临时私钥 a（32 字节），输出 A（最小大端字节）。
int ls_ps_begin(void *context, uint8_t *a_pub, size_t capacity, size_t *length);

/// 测试钩子：用调用方给定的 a 生成 A（离线向量）。
int ls_ps_begin_with_ephemeral(void *context, const uint8_t *ephemeral, size_t ephemeral_length,
                               uint8_t *a_pub, size_t capacity, size_t *length);

/// 处理服务器挑战（salt、B、pin），输出 M1（64 字节）与会话密钥 K（64 字节）。
int ls_ps_process(void *context,
                  const uint8_t *salt, size_t salt_length,
                  const uint8_t *b_pub, size_t b_pub_length,
                  const uint8_t *pin, size_t pin_length,
                  uint8_t *m1, uint8_t *key);

/// 常量时间校验服务器证明 M2（64 字节）。
int ls_ps_verify_m2(void *context, const uint8_t *m2, size_t m2_length);


/// 测试钩子：SRP 服务器侧（离线向量与设备模拟器用，生产路径不调用）。
void *ls_ps_server_create(void);
void ls_ps_server_destroy(void *context);
int ls_ps_server_begin(void *context,
                       const uint8_t *salt, size_t salt_length,
                       const uint8_t *pin, size_t pin_length,
                       const uint8_t *b, size_t b_length,
                       uint8_t *b_pub, size_t capacity, size_t *length);
int ls_ps_server_verify(void *context,
                        const uint8_t *a_pub, size_t a_pub_length,
                        const uint8_t *m1, size_t m1_length,
                        uint8_t *m2, uint8_t *key);

#ifdef __cplusplus
}
#endif

#endif /* LoopSign_PairSetupSRP_h */
