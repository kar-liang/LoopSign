#ifndef ZSIGN_GLUE_H
#define ZSIGN_GLUE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/// 位掩码：LSZSignRun 的 flags 参数。
#define LS_ZFLAG_FORCE 1                // 忽略 zsign 缓存，强制重签
#define LS_ZFLAG_REMOVE_EXTENSIONS 2    // 移除 PlugIns / Watch 扩展
#define LS_ZFLAG_SHA256_ONLY 4          // 仅生成 SHA-256 代码目录
#define LS_ZFLAG_INJECT_EXTENSIONS 8    // 注入的 dylib 同时写入扩展
#define LS_ZFLAG_REMOVE_PROVISION 16    // 签名后删除包内 embedded.mobileprovision

/// 使用 zsign 对 IPA（或已解包的 .app 目录）重签。
///
/// - inputPath: 输入 .ipa 或 .app 目录
/// - outputPath: 输出 .ipa 路径（输入为 .app 目录时忽略）
/// - certPath: 证书文件（PEM / DER）
/// - keyPath: 私钥文件（PEM / PKCS#1）
/// - provPath: .mobileprovision 路径
/// - entitlementsPath: 可选，entitlements plist 路径；传 NULL 使用描述文件内 entitlements
/// - bundleID / displayName: 可选覆盖；传 NULL 或空串表示不改
/// - dylibPathsCSV: 可选，待注入 dylib 路径，逗号分隔；传 NULL 或空串表示不注入
/// - errorBuffer: 失败时写入可读错误信息
///
/// 返回 0 成功；非 0 失败。
int LSZSignRun(const char *inputPath,
               const char *outputPath,
               const char *certPath,
               const char *keyPath,
               const char *provPath,
               const char *entitlementsPath,
               const char *bundleID,
               const char *displayName,
               const char *dylibPathsCSV,
               int flags,
               char *errorBuffer,
               size_t errorBufferLength);

#ifdef __cplusplus
}
#endif

#endif /* ZSIGN_GLUE_H */
