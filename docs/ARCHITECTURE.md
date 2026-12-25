# LoopSign 架构说明

本文记录回环签（LoopSign）M1 的架构、关键协议与真机校准清单。参考对象是从 SideKite 2.2.6 IPA 中提取的结构信息（`LocalLoopbackVPN`、`SelfPairing`、`AppleIDAutomation` 字符串表与二进制符号）。

## 1. 总体分层

```
┌──────────────────────────── App 进程 ────────────────────────────┐
│ SwiftUI（Liquid Glass）                                           │
│   Home / Loop / Sign / Settings                                   │
│        │                                                          │
│ AppModel ── AppStore（记录/设置/日志，App Group JSON）              │
│   │        AppleIDSession（GrandSlam 登录 + 2FA + 团队）            │
│   │        AnisetteVault（AuthKit 本机 anisette）                  │
│   │        PairingStore（配对文件）                                 │
│   │        RenewalEngine ── SigningIdentityService / ZSignSigner   │
│   │                       └─ IdeviceInstaller ── RSDClient         │
│   │        RenewalScheduler（BGTask + 本地通知）                    │
│   └─ LoopbackVPNManager（NETunnelProviderManager）                 │
└───────────────────────────────┬──────────────────────────────────┘
                                │ 10.7.0.1/32（utun）
┌──────────────────── LoopbackTunnel.appex ───────────────────────┐
│ PacketTunnelProvider                                              │
│   └─ PacketReflection：交换源/目的地址反射回本机服务           │
└───────────────────────────────────────────────────────────────────┘
```

App Group：`group.com.loopsign.app`
- `pairing.plist`：配对文件
- `signed-apps.json` / `settings.json` / `renewal-events.json`
- `anisette-vault.json`：最近一次 anisette 快照
- `Imports/`：导入的原始 IPA
- `Signed/`：重签名产物

## 2. 本地回环（核心）

### 2.1 为什么需要回环

iOS 17+ 的设备服务（`remoted` 的 RSD 端口 49152 等）对「来自回环地址的连接」不友好；而沙盒 App 直接连接 `127.0.0.1:49152` 也拿不到与「远端主机」同等的待遇。SideKite / StosVPN / LocalDevVPN 的做法是：

1. 建一个只路由 `10.7.0.1/32` 的 PacketTunnel（接口 `10.7.1.1/32`，不接管默认路由、不改 DNS）；
2. App 连接 `10.7.0.1:<port>`，数据包进入 utun；
3. 扩展交换包的源/目的地址后原样写回（包反射，端口不变、校验和天然不变），内核把包投递给监听该端口的本机系统服务；
4. 回包再次反射，连接在本机内部闭合；设备服务看到的对端是 `10.7.0.1`，按正常远端连接处理。

反射思路参考 soci-art/3uFPSync-iOS 的内置回环（MIT License，Copyright (c) 2026 Grace (soci-art)），与 LocalDevVPN / StosVPN 的地址约定一致，外部回环可互为备选。0.4.0 曾尝试纯 Swift WireGuard 应答器（PR #10），因复杂度过高放弃，改回此方案。

### 2.2 包反射

`Shared/PacketReflection.swift` 是全部变换逻辑（纯函数，有单测）：仅处理 AF_INET 且 ≥20 字节的包，交换 IPv4 头字节 12-15 与 16-19；不改端口/协议/载荷，不建连接表。IPv4 头校验和与 TCP/UDP 伪头校验和都是 16 位字反码和，交换地址只是换求和项位置，无需重算。

### 2.3 隧道配置

- IPv4：接口 `10.7.1.1/32`，includedRoutes 仅 `10.7.0.1/32`，excludedRoutes 排除默认路由，MTU 1500；
- 不设置 `dnsSettings` 与 IPv6；
- `LoopbackVPNManager` 用 `NETunnelProviderManager` 一键启停：providerBundleIdentifier 从嵌入的 appex 动态读取（抗重签名改 ID），save 后 load 再 start；用户开启过内置回环时，续签前自动拉起；
- 扩展通过 `handleAppMessage("stats")` 返回 `LoopbackStats`（反射包数/字节数）；
- 签名需 packet-tunnel-provider entitlement（付费/企业证书）；免费 Apple ID 无法启用，App 内引导改用外部 LocalDevVPN；
- CI 的 `scripts/build-unsigned-ipa.sh` 在打包前断言 `PlugIns/LoopbackTunnel.appex` 已嵌入且其 `NSExtensionPointIdentifier` 为 packet-tunnel，扩展缺失时构建直接失败。

### 2.4 诊断

`LoopbackDiagnostics.probe()` 用 `NWConnection` 连接 `10.7.0.1:49152`，区分 `connected / refused / timeout / failed`，并抓取对端主动发送的前若干字节（十六进制）。`IdeviceInstaller.probeConnection()` 进一步做 RSD 握手自检。

## 3. ID 签（Apple ID 签名）

### 3.1 Anisette

- `AnisetteBridge.m` 通过 `dlopen` 加载 `AuthKit.framework`，用 `AKAnisetteProvisioningController` 在本机取 anisette 数据（同步 `anisetteDataWithError:` 优先，回退 `anisetteDataWithCompletion:`），KVC 读取 `machineID / oneTimePassword / routingInfo / localUserID / deviceUniqueIdentifier / deviceSerialNumber`；
- `AnisetteHeaders.apply(to:)` 写入标准请求头：`X-Apple-I-MD`（= oneTimePassword）、`X-Apple-I-MD-M`（= machineID）、`X-Apple-I-MD-RINFO`、`X-Apple-I-MD-LU`、`X-Mme-Device-Id`、`X-Apple-I-SRL-NO`、`X-Apple-I-Client-Time`、`X-Apple-I-TimeZone`、`X-Apple-Locale`、`X-MMe-Client-Info`（远程服务提供时）。**方向别写反**：MD 放 OTP、MD-M 放机器标识；
- 真机实测：未带 AuthKit 私有 entitlement 的侧载包调用 `AKAnisetteProvisioningController` 会报「无法与帮助程序通信」（akd XPC 被拒）。因此 `AnisetteVault.current()` 的顺序是：**本机 AuthKit → 远程 anisette 服务 → 5 分钟内缓存**；
- 远程服务协议（anisette-v3-server 的 v1 接口）：`GET {base}/` 返回 JSON，键为 `X-Apple-I-MD`（OTP，base64）、`X-Apple-I-MD-M`（machineID，base64）、`X-Apple-I-MD-RINFO`、`X-Apple-I-MD-LU`、`X-Mme-Device-Id`、`X-Apple-I-SRL-NO`、`X-MMe-Client-Info` 等；默认 `https://ani.sidestore.io`，可在「设置 → Anisette」修改或换成自建服务；
- 缓存文件在 App Group，可被扩展/调试注入。

### 3.2 GrandSlam 登录（SRP + apptokens）

`GrandSlamClient`（actor）与 `GrandSlamSRP.c`（OpenSSL）：
- `POST https://gsa.apple.com/grandslam/GsService2`，XML plist 外层 `{Header:{Version:1.0.1}, Request:{...}}`；
- **SRP**：`o=init` 发送 `A2k`（256 字节临时公钥）、`u`、`ps:[s2k, s2k_fo]`、`cpd`；用返回的 `s/B/c/sp/i` 计算 proof `M1`（`s2k_fo` 为 `PBKDF2-HMAC-SHA256`），`o=complete` 提交 `M1/c`；校验服务端 `M2`；
- **解密 spd**：`spd` 为 AES-256-CBC/PKCS7，key/iv 由 SRP 会话密钥做 `HMAC-SHA256(sk, "extra data key:")` / `"extra data iv:"` 派生；解密后 plist 含 `adsid`、`GsIdmsToken`、`sk`、`c`；
- **2FA**：`Status.au == "trustedDeviceSecondaryAuth"` 表示需要双重认证；
- **apptokens（关键）**：用 `spd.sk` 计算 `checksum = HMAC-SHA256(sk, "apptokens" + adsid + "com.apple.gs.xcode.auth")`，发 `o=apptokens`（`u=adsid`、`app=[com.apple.gs.xcode.auth]`、`c=spd.c`、`t=GsIdmsToken`、`checksum`、`cpd`）；响应 `et` 的布局为 `"XYZ"`（3 字节，同时是 GCM AAD）+ 16 字节 IV + AES-256-GCM 密文 + 16 字节 tag，密钥为 `sk`（`ls_aes_gcm_decrypt`）；解密后 `t["com.apple.gs.xcode.auth"].token` 即开发者服务所需的 **`X-Apple-GS-Token`**；
- 会话 token：`dsid = adsid`、`authToken = xcode app token`、`gsIdmsToken = GsIdmsToken`。会话与密码存入本机钥匙串（`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`）；令牌格式带版本号（`appleid.tokenVersion = 2`），旧版令牌启动时自动丢弃并静默重登。

### 3.3 Developer Services（对齐 AltSign 协议）

`DeveloperServicesClient`（actor）：
- 旧版 action 接口：`POST https://developerservices2.apple.com/services/QH65B2/{action}?clientId=XABBG36SBA`，请求体 XML plist：`{clientId, protocolVersion:"QH65B2", requestId, teamId?, ...参数}`，响应 XML plist（`resultCode != 0` 抛错）；
- 认证头：`X-Apple-I-Identity-Id: dsid`、`X-Apple-GS-Token: xcode app token`、`X-Apple-App-Info: com.apple.gs.xcode.auth`、`X-Xcode-Version: 11.2 (11B41)`、`User-Agent: Xcode`、`Content-Type/Accept: text/x-xml-plist`，外加 anisette 头族与 `X-MMe-Client-Info`。

| 方法 | 路径 / action | 参数 | 解析 |
| --- | --- | --- | --- |
| 团队列表 | `listTeams.action` | — | `teams[]`: `teamId`, `name`, `type`, `memberships[].name` |
| 设备列表 | `ios/listDevices.action` | — | `devices[]`: `deviceNumber`, `name`, `deviceClass` |
| 注册设备 | `ios/addDevice.action` | `deviceNumber`, `name` | `devices[]` |
| 证书列表 | v1 `certificates`（JSON:API，`X-HTTP-Method-Override: GET`） | `filter[certificateType]=IOS_DEVELOPMENT` | `data[].attributes`: `certificateContent`(base64), `serialNumber`, `name`, `machineName` |
| 提交 CSR | `ios/submitDevelopmentCSR.action` | `csrContent`(PEM), `machineId`(UUID), `machineName` | `certRequest`: `certContent`/`certificateContent`, `serialNumber`, `name` |
| App ID 列表 | `ios/listAppIds.action` | — | `appIds[]`: `appIdId`, `identifier`, `name` |
| 下载描述文件 | `ios/downloadTeamProvisioningProfile.action` | `appIdId` | `provisioningProfile.encodedProfile`(Data) |

### 3.4 证书与 CSR

- `CSRBuilder.loadOrCreateKey`：钥匙串内 RSA-2048 私钥（tag `com.loopsign.signing.<appleID>`），导出 PKCS#1 PEM；
- `CSRBuilder.makeCSR`：纯 Swift DER 组 PKCS#10（rsaEncryption + sha256WithRSAEncryption + CN），`SecKeyCreateSignature` 签名；
- `SigningIdentityService` 复用未过期证书（剩余 > 7 天），否则重新提交 CSR；证书 PEM + 私钥 PEM 存钥匙串。

### 3.5 描述文件

`ProvisioningProfile.parse` 从 CMS 包裹的 `.mobileprovision` 中截取 `<?xml ... </plist>` 段解析，提取 `UUID / TeamIdentifier / ExpirationDate / Entitlements / ProvisionedDevices`，并提供 `covers(bundleID:)` 通配匹配。

### 3.6 重签名

`ZSignSigner` 把证书/私钥/描述文件写入临时目录，调用 `LSZSignRun`（`Vendor/zsign_glue/ZSignGlue.cpp` → zsign 的 `ZSignAsset::Init` + `ZBundle::SignFolder` + `Zip::Extract/Archive`）。CI 用 `scripts/build-zsign.sh` 把 zsign 源码（排除 CLI `zsign.cpp`）与 OpenSSL 头文件编译为 `ZSign.xcframework`；构建失败时退回桩库。

## 4. 安装（回环 + 远程配对）

- `PairingStore` 导入 `.plist` 配对文件，区分 `remote`（`udid` + `device_public_key`/`host_public_key`）与 `legacy`（证书字段）；
- `RSDClient`：`10.7.0.1:49152` → `NWProtocolTLS` + `sec_protocol_options_add_pre_shared_key` → 4 字节小端长度 + 二进制 plist 帧 → `RSDCheckin` → 服务表；
- `IdeviceInstaller.install`：校验回环在线 + 配对类型 → `RSDCheckin` → 确认 `com.apple.mobile.installation_proxy` 存在；
- **M2**：AFC 上传 IPA 到 `/PublicStaging` → `installation_proxy` 发 `Install` → 轮询 `Status` 直到 `Complete`。

## 5. 自动续签

- `SignedAppRecord`：记录 `signedAt / profileExpiresAt / autoRenew / renewalCount / lastRenewalError`；`nextRenewalAt = profileExpiresAt - 36h`；状态 `active / expiringSoon / expired / failed`；
- 触发点：`RenewalScheduler` 的 `BGProcessingTask`（`com.loopsign.app.renewal`）与 `BGAppRefreshTask`（`com.loopsign.app.refresh`）、回环连接成功事件、`LoopView` / 卡片上的手动触发；
- `RenewalEngine.runIfNeeded` → `ensureTransportReady`（确保隧道在线 → 必要时静默重登 → 加载团队 → 配对就绪）→ 对每个到期记录 `renew`；
- `renew`：刷新描述文件 → 确保身份 → zsign 重签 → `IdeviceInstaller.install` → 更新记录与日志；失败写入 `lastRenewalError` 并在剩余 < 24h 时发本地通知；
- 每次任务开始都重新 `scheduleNext()`（下一次 = 最近 `nextRenewalAt`，无记录则 6 小时后例行检查）。

## 6. 真机校准清单（M2 首要工作）

Apple 私有协议会随 iOS 版本变化，以下点位已集中在少量文件里，需在真机上用抓包/日志校准：

1. **Anisette**：本机 AuthKit 在侧载包上不可用（已实测「无法与帮助程序通信」），已改为自动回退远程 anisette 服务（默认 `https://ani.sidestore.io`，协议已按 anisette-v3-server 源码对齐）；`AKAnisetteProvisioningController` 字段映射仅作保留路径。
2. **GrandSlam**（`GrandSlamClient.swift` / `GrandSlamSRP.c`）：离线 SRP `A2k/M1/M2`、派生与 SPD 解密已有互操作向量；真机继续校准 `cpd`、Apple 响应字段、2FA 触发判定码和最终 token。密码不得作为明文放入 `complete` 请求。
3. ~~**Developer Services**~~：已按 AltSign 协议重写（`QH65B2` action + `X-Apple-I-Identity-Id` / `X-Apple-GS-Token` + Xcode 头）；剩余为真机验证各 action 返回字段。
4. ~~**zsign 编译**（`scripts/build-zsign.sh`）~~：已在 CI 跑通 —— 需编译 `src/*.cpp`（排除 `zsign.cpp`）+ `src/common/*.cpp` + `src/third-party`（跳过 `iowin32.c`），OpenSSL 4.x 的平铺头文件通过 `openssl -> Headers` 软链暴露为 `<openssl/*.h>`，`SignFolder` 的 dylib 列表参数为 `std::vector<std::string>`。
5. **RSD**（`RSDClient.swift`）：配对文件里 PSK / identity 的字段映射（当前 `host_public_key` 作 PSK、`device_public_key` 作 identity）、TLS-PSK 调用、RSDCheckin 帧格式（当前 4 字节小端长度 + 二进制 plist）。
6. **installation_proxy**：AFC 上传路径与 `Install` 命令参数、进度状态机。

## 7. 权限与限制

- App 与扩展都需要 `packet-tunnel-provider` + App Group entitlement，必须用带这些权限的证书签名；免费 Apple ID 签的 App 本体无法启用内置 VPN（与 SideKite 的限制一致），此时可接外部回环 VPN；
- 免费 Apple ID 描述文件 7 天有效、最多 3 个 App、证书 1 年有效；
- 后台执行时间由系统调度，`BGProcessingTask` 不保证准点，所以采用「提前 36 小时 + 多触发点」策略。

## 8. 已知坑：OpenSSL 是动态框架，必须嵌入

krzyzanowskim/OpenSSL 的 `OpenSSL.xcframework` 是**动态** framework。链接后主程序会带 `@rpath/OpenSSL.framework/OpenSSL` 依赖，
若 `project.yml` 里 `embed: false`，App 包内没有 `Frameworks/OpenSSL.framework`，启动时 dyld 找不到库会**秒退**。
因此 `Vendor/OpenSSL.xcframework` 必须 `embed: true`（产物里应有 `Payload/LoopSign.app/Frameworks/OpenSSL.framework/OpenSSL`）。
桩版 OpenSSL 是静态库，不存在此问题 —— 这也是为什么早期用桩库构建时没有暴露。
