// 桩实现：当 CI 未能构建 zsign 时用来保证 App 仍可编译链接。
// 运行时调用会返回 -1，界面会提示「签名引擎未编入」。
#include "ZSignGlue.h"
#include <stdio.h>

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
               size_t errorBufferLength) {
    (void)inputPath; (void)outputPath; (void)certPath; (void)keyPath; (void)provPath;
    (void)entitlementsPath; (void)bundleID; (void)displayName; (void)dylibPathsCSV; (void)flags;
    if (errorBuffer != NULL && errorBufferLength > 0) {
        snprintf(errorBuffer, errorBufferLength, "%s", "zsign 桩库：签名引擎未编入本次构建");
    }
    return -1;
}
