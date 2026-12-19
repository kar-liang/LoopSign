// 与 zsign 源码一起编译的胶水层（由 scripts/build-zsign.sh 编进 libzsign.a）。
// 职责：把 C 接口的参数翻译成 zsign 的 C++ 对象调用。
#include "ZSignGlue.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <list>
#include <set>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

#include "archive.h"
#include "bundle.h"
#include "common.h"
#include "openssl.h"

namespace {

void LSSetError(char *buffer, size_t length, const std::string &message) {
    if (buffer == nullptr || length == 0) { return; }
    std::strncpy(buffer, message.c_str(), length - 1);
    buffer[length - 1] = '\0';
}

std::vector<std::string> LSSplitCSV(const char *csv) {
    std::vector<std::string> result;
    if (csv == nullptr || *csv == '\0') { return result; }
    std::string current;
    for (const char *p = csv; *p != '\0'; ++p) {
        if (*p == ',') {
            if (!current.empty()) { result.push_back(current); current.clear(); }
        } else {
            current.push_back(*p);
        }
    }
    if (!current.empty()) { result.push_back(current); }
    return result;
}

std::string LSFindAppFolder(const std::string &root) {
    std::string payload = root + "/Payload";
    DIR *dir = opendir(payload.c_str());
    if (dir == nullptr) { return ""; }
    std::string found;
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name(entry->d_name);
        if (name == "." || name == "..") { continue; }
        if (name.size() > 4 && name.substr(name.size() - 4) == ".app") {
            found = payload + "/" + name;
            break;
        }
    }
    closedir(dir);
    return found;
}

void LSRemoveTree(const std::string &path) {
    struct stat st;
    if (lstat(path.c_str(), &st) != 0) { return; }
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path.c_str());
        if (dir != nullptr) {
            struct dirent *entry = nullptr;
            while ((entry = readdir(dir)) != nullptr) {
                std::string name(entry->d_name);
                if (name == "." || name == "..") { continue; }
                LSRemoveTree(path + "/" + name);
            }
            closedir(dir);
        }
        rmdir(path.c_str());
    } else {
        unlink(path.c_str());
    }
}

} // namespace

extern "C" int LSZSignRun(const char *inputPath,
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
    if (inputPath == nullptr || *inputPath == '\0') {
        LSSetError(errorBuffer, errorBufferLength, "inputPath 为空");
        return -1;
    }
    if (certPath == nullptr || keyPath == nullptr || provPath == nullptr) {
        LSSetError(errorBuffer, errorBufferLength, "证书 / 私钥 / 描述文件路径不能为空");
        return -1;
    }

    try {
        std::string input(inputPath);
        const bool isIPA = input.size() > 4 && input.substr(input.size() - 4) == ".ipa";

        std::string workDir = input;
        std::string tempRoot;

        if (isIPA) {
            // iOS 沙盒里 /tmp 不可写，必须用 TMPDIR（应用容器 tmp）。
            std::string tmpBase = "/tmp";
            if (const char *tmpdir = std::getenv("TMPDIR"); tmpdir != nullptr && *tmpdir != '\0') {
                tmpBase = tmpdir;
                while (tmpBase.size() > 1 && tmpBase.back() == '/') { tmpBase.pop_back(); }
            }
            std::string templateStr = tmpBase + "/loopsign_zsign_XXXXXX";
            std::vector<char> templatePath(templateStr.begin(), templateStr.end());
            templatePath.push_back('\0');
            char *created = mkdtemp(templatePath.data());
            if (created == nullptr) {
                LSSetError(errorBuffer, errorBufferLength,
                           std::string("无法创建临时解包目录（") + std::strerror(errno) + "）");
                return -2;
            }
            tempRoot = created;
            if (!Zip::Extract(input.c_str(), tempRoot.c_str())) {
                LSSetError(errorBuffer, errorBufferLength, "解压 IPA 失败");
                LSRemoveTree(tempRoot);
                return -3;
            }
            workDir = LSFindAppFolder(tempRoot);
            if (workDir.empty()) {
                LSSetError(errorBuffer, errorBufferLength, "IPA 内未找到 Payload/*.app");
                LSRemoveTree(tempRoot);
                return -4;
            }
        }

        ZSignAsset asset;
        const std::string entitlements = entitlementsPath != nullptr ? entitlementsPath : "";
        if (!asset.Init(certPath, keyPath, provPath, entitlements, "", false, (flags & LS_ZFLAG_SHA256_ONLY) != 0, true)) {
            LSSetError(errorBuffer, errorBufferLength, "初始化签名资产失败（证书 / 私钥 / 描述文件不匹配？）");
            if (!tempRoot.empty()) { LSRemoveTree(tempRoot); }
            return -5;
        }

        ZBundle bundle;
        bundle.m_bRemoveExtensions = (flags & LS_ZFLAG_REMOVE_EXTENSIONS) != 0;
        bundle.m_bInjectExtensions = (flags & LS_ZFLAG_INJECT_EXTENSIONS) != 0;

        std::vector<std::string> dylibs = LSSplitCSV(dylibPathsCSV);
        std::vector<std::string> removeDylibs;

        const std::string bundleIdOverride = bundleID != nullptr ? bundleID : "";
        const std::string displayNameOverride = displayName != nullptr ? displayName : "";
        const bool force = (flags & LS_ZFLAG_FORCE) != 0;
        const bool removeProvision = (flags & LS_ZFLAG_REMOVE_PROVISION) != 0;

        const bool signedOK = bundle.SignFolder(&asset,
                                                workDir,
                                                bundleIdOverride,
                                                "",
                                                displayNameOverride,
                                                dylibs,
                                                removeDylibs,
                                                force,
                                                false,
                                                false,
                                                removeProvision);
        if (!signedOK) {
            LSSetError(errorBuffer, errorBufferLength, "zsign 签名失败");
            if (!tempRoot.empty()) { LSRemoveTree(tempRoot); }
            return -6;
        }

        if (isIPA) {
            if (outputPath == nullptr || *outputPath == '\0') {
                LSSetError(errorBuffer, errorBufferLength, "outputPath 为空");
                LSRemoveTree(tempRoot);
                return -7;
            }
            const bool archived = Zip::Archive(tempRoot.c_str(), outputPath, 6);
            LSRemoveTree(tempRoot);
            if (!archived) {
                LSSetError(errorBuffer, errorBufferLength, "重新打包 IPA 失败");
                return -8;
            }
        }
        return 0;
    } catch (const std::exception &exception) {
        LSSetError(errorBuffer, errorBufferLength, std::string("zsign 异常：") + exception.what());
        return -100;
    } catch (...) {
        LSSetError(errorBuffer, errorBufferLength, "zsign 未知异常");
        return -101;
    }
}
