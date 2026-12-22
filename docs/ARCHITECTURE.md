# LoopSign 架构说明

本文记录回环签（LoopSign）的架构、关键协议与真机验证清单。当前版本 0.4.0 (53)：0.4.0 起本地回环隧道由官方 WireGuard App 建立，LoopSign 内置纯 Swift 的 WireGuard 应答端，不再有 PacketTunnel 扩展与用户态 TCP 中继。早期版本参考过 SideKite 2.2.6 IPA 的结构信息（字符串表与二进制符号），回环方案已按本文第 2 节重做。

## 1. 总体分层

```
┌──────────────────────────── App 进程 ────────────────────────────┐
│ SwiftUI（Liquid Glass）                                           │
│   Projects / Apps / Settings                                      │
│        │                                                          │
│ AppModel ── AppStore（记录/设置/日志，App Group JSON）              │
│   │        AppleIDSession（GrandSlam 登录 + 2FA + 团队）            │
│   │        AnisetteVault（本机 anisette / 远程服务）                 │
│   │        PairingStore（配对文件）                                 │
│   │        RenewalEngine ── SigningIdentityService / ZSignSigner   │
│   │                       └─ IdeviceInstaller ── RSDClient         │
│   │        RenewalScheduler（BGTask + 本地通知）                    │
│   └─ LoopbackVPNManager ── WireGuardResponderService               │
│                              └─ WireGuardResponder（纯协议核心）     │
└───────────────────────────────┬──────────────────────────────────┘
                                │ UDP 127.0.0.1:51820（握手 + 加密包）
┌──────────────── 官方 WireGuard App（外部进程）────────────────────┐
│ PacketTunnel 扩展：utun 接口 10.7.0.10/24，只路由 10.7.0.1/32       │
│ App 连 10.7.0.1:<port> → 包进隧道 → 应答器反射 → 内核投递本机服务    │
└───────────────────────────────────────────────────────────────────┘
   备选：LocalDevVPN / StosVPN 建同一条 10.7.0.1 回环隧道，应答器不参与
```

要点：

- 单 App target，无 appex、无 NetworkExtension entitlement；entitlements 只剩 App Group `group.com.loopsign.app`，无权限时 `SharedContainer` 退回 Documents，免费 Apple ID 自签可用。
- App Group 容器内容：`pairing.plist`（配对文件）、`signed-apps.json` / `settings.json` / `renewal-events.json`、`anisette-vault.json`（最近一次 anisette 快照）、`Imports/`（导入的原始 IPA）、`Signed/`（重签名产物）。
- 隧道开关在 WireGuard App（或 LocalDevVPN）里，LoopSign 无法代开；隧道是否就绪最终以 TCP 探测 `10.7.0.1:49152` 为准，应答器状态只用于引导文案。

## 2. 本地回环（核心）

### 2.1 为什么需要回环

iOS 17+ 的设备服务（`remoted` 的 RSD 端口 49152 等）对「来自回环地址的连接」不友好；而沙盒 App 直接连接 `127.0.0.1:49152` 也拿不到与「远端主机」同等的待遇。通行做法是：

1. 建一个只路由 `10.7.0.0/24` 的 PacketTunnel（不接管默认路由、不改 DNS）；
2. App 连接 `10.7.0.1:<port>`，数据包进入 utun；
3. 包在本机被「反射」回来：源/目的地址互换后，内核把目的为 `10.7.0.10` 的包投递给本机监听的设备服务；
4. 设备服务看到的对端地址是 utun 地址 `10.7.0.1`，于是按正常远端连接处理。

区别只在第 1、3 步由谁做：LocalDevVPN / StosVPN 是自带扩展一手包办；0.4.0 起 LoopSign 把第 1 步交给官方 WireGuard App，自己只做第 3 步的应答端——因为免费 Apple ID 的描述文件不含 Network Extension 权限，自带扩展的方案在免费自签下根本起不来，而普通 App 在回环地址上监听 UDP 不需要任何特殊 entitlement。

### 2.2 WireGuard 应答器

`App/Core/WireGuard/` 三个文件，纯 Swift、无第三方依赖：

| 文件 | 职责 |
| --- | --- |
| `BLAKE2s.swift` | BLAKE2s（RFC 7693）纯 Swift 实现。CryptoKit 不提供 BLAKE2s，而 Noise_IKpsk2 三处要用：无键哈希（32 字节）、键控 MAC（mac1，16 字节）、HMAC-BLAKE2s（KDF 内部）。一个参数化实现覆盖三者 |
| `WireGuardResponder.swift` | 纯协议核心（无 socket）：输入一个 UDP 数据报，输出要回发的数据报或 nil。含固定公开密钥约定与 `Loopback.conf` 文本生成。调用方必须串行调用，内部不做同步 |
| `WireGuardResponderService.swift` | UDP 服务层：监听 `127.0.0.1:51820`、端口接管重试、状态与统计快照（`@Observable`，供设置页观察）；socket 引擎状态只在一条串行队列上访问 |

`LoopbackVPNManager` 在其上做状态汇总与探测：`ensureResponderRunning(forceRebind:)` / `stopResponder()` / `refresh()`，并把应答器统计映射为诊断用的 `LoopbackStats`（握手数、反射包数、监听起始时间）。

#### 协议要点

实现的是标准 WireGuard 协议 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`（无预共享密钥，psk 为全零），X25519 与 ChaChaPoly 用 CryptoKit，BLAKE2s 自研：

- **mac1 先行**：initiation（148 字节）/ response（92 字节）先验 mac1（键为 `BLAKE2s("mac1----" || 对端静态公钥)` 的键控哈希，取 16 字节），验不过静默丢弃，不做任何 DH，避免无效包放大计算。无 cookie 机制，mac2 恒零——只绑回环时无需 DoS 防护。
- **静态公钥比对**：initiation 解密出的发起端静态公钥必须等于固定公开密钥约定中的发起端公钥，否则丢弃；全零共享秘密（低阶点）一律拒绝。
- **时间戳防重放**：initiation 内的 TAI64N 时间戳必须严格大于上次接受值才处理，防握手重放。
- **传输重放窗口**：传输包计数器用 64 位滑动窗口（`recvMax` + 位图）防重放；空明文为 keepalive，不回复；回包明文填充到 16 的倍数（WireGuard 发送方惯例，接收方按 IP 头总长取包）。
- **包反射**：解密出的 IPv4 包按 IP 头总长截断填充、交换源/目的地址后加密发回。交换两个 32 位字段不改变 IP 头校验和，也不改变 TCP/UDP 伪首部和，所以校验和不变、无需重算；非 IPv4 或畸形包直接丢弃。没有用户态 TCP 中继——TCP 端点就是 App 与设备服务本身，应答器只动加密层与地址。
- **未知 session 主动握手**：收到不认识的 session 的传输包（进程重启/被挂起后旧 session 失效，或隧道此前由其他 App 应答）时，本端主动发起 initiation（限频 2 秒一次），而不是等 WireGuard 自己约 15 秒的重试；收到 response 后回一个空传输包确认，WireGuard 收到东西才开始用新 session。
- **session 保留**：旧 session 短暂保留接在飞包，超过 200 秒或总数超过 3 个时淘汰最旧的；sender index 随机取且不与现有 session / pending 冲突。

#### 隧道配置（Loopback.conf）

由 `WireGuardLoopbackConfig.configText` 生成，设置页分享给官方 WireGuard App 导入：

- `[Interface]`：地址 `10.7.0.10/24`，私钥为固定公开密钥（与 SideStore.conf 同一套）；
- `[Peer]`：公钥为固定公开密钥（与 SideStore.conf 同一套）的应答端公钥，`AllowedIPs = 10.7.0.1/32`（只路由回环网关，其余流量与 DNS 不进隧道），`Endpoint = 127.0.0.1:51820`；
- 不写 `PersistentKeepalive`（否则无 App 应答时 WireGuard 会周期性呼叫），不写 DNS、不写预共享密钥。

固定公开密钥是刻意设计：应答器只绑 `127.0.0.1`、只接受回环来源（127.0.0.0/8），隧道只能到达本机且只路由 `10.7.0.1/32`，没有需要保护的秘密；固定密钥让一份 `Loopback.conf` 在所有同类 App 间通用。它不是任何用户的私钥，不要与用户密钥材料混淆，更不要拿去保护其他流量。本文不贴密钥值，需要时看代码常量。

#### 端口接管与生命周期

- **优先占 51820**：应答器启动即 bind `127.0.0.1:51820`，不为 SideStore 让端口（目标用户不用 SideStore）；不设 `SO_REUSEADDR`——UDP 下它可能让两个进程同时绑住同一端口，既抢不到包也检测不出被占，接管重试就失去意义。
- **被占重试接管**：bind 遇 `EADDRINUSE` 进入 `portHeldByOther` 状态，每 700ms 重试 bind，对方一退出即接管；其他 bind 失败同样按此节奏重试（挂起恢复、端口释放等瞬时问题可自愈）。`portHeldByOther` 时隧道可能正由对方应答、同样可用，不能直接判定隧道未就绪——就绪与否以 TCP 探测为准。
- **进后台不自动停**：手动停止只通过设置页开关（`stop()` 让出端口）；普通 `refresh()` 在手动停止后不擅自重启，启动/回前台/续签入口显式 `ensureResponderRunning`。
- **BGTask 唤醒重绑**：回前台与 BGTask 续签唤醒传 `forceRebind: true`，关掉旧 socket 重新 bind——进程挂起期间 socket 可能已被系统回收或端口已被别人占走，重绑才能确认 51820 真在手里。续签/探测前 `waitUntilSettled()` 等状态落定（listening / portHeldByOther / failed），避免 socket 没绑好就去探测。
- **静音保活只在续签窗口**：静音音频保活（`PairingKeepAlive` 同款机制，混音、不抢占用户音乐）只在续签窗口内开启以撑住应答与安装流程，平时不常驻，避免无谓耗电与后台占用。
- **不应答 51842**：AltLoad 旧隧道端口 51842 不监听、不应答，避免与旧方案互相干扰；同一时间只应开启一条回环隧道（WireGuard Loopback 或 LocalDevVPN 二选一）。
- 单次可读事件最多处理 64 个数据报，避免洪泛时饿死队列上的启停操作；剩余数据会再次触发可读事件。

#### 诊断

`LoopbackDiagnostics.probe()` 用 `NWConnection` 连接 `10.7.0.1:49152`，区分 `connected / refused / timeout / failed`，并抓取对端主动发送的前若干字节（十六进制）。`IdeviceInstaller.probeConnection()` 进一步做 RSD 握手自检。应答器侧统计（成功握手数、反射包数、最近反射时间、监听起始时间）在设置页可见，未就绪文案按应答器状态（本 App 应答 / 其他 App 应答 / 已停止 / 启动失败）分别引导。

#### 真机验证清单

协议核心已有单元测试（`Tests/WireGuardResponderTests.swift`：BLAKE2s 向量、固定密钥与配置文本一致性、双 Responder 互演握手 + 反射往返、未知 session 主动握手）。以下必须真机验证，模拟器测不了：

1. **首次导入**：设置页分享 `Loopback.conf` → WireGuard App 导入 → 打开隧道 → 回 LoopSign 探测 `10.7.0.1:49152` 连通，应答器握手数 +1。
2. **端到端安装**：隧道开启状态下完成一次签名 + 回环安装（RSD → AFC → Install），反射包计数持续增长。
3. **锁屏后台续签**：锁屏放置到续签窗口，BGTask 唤醒后重绑 51820、未知 session 主动握手接上、静音保活只在窗口内，续签完成且记录更新（0.4.0 首测重点）。
4. **进程被杀后恢复**：杀掉 LoopSign 后重开（或等 BGTask 唤醒），旧 session 失效时靠主动握手在约 2 秒内恢复，不等 WireGuard 的 15 秒重试。
5. **端口被占接管**：先让其他 App 占住 51820 再启动 LoopSign，状态显示重试接管、隧道探测不误报；对方退出后 700ms 内接管成功。
6. **手动停止/重启**：设置页关应答器后端口让出、普通刷新不擅自重启；重新开启后恢复应答。
7. **备选隧道**：关 WireGuard 隧道、开 LocalDevVPN，探测与安装照常；两者同时开时行为可预期（不双开同一隧道）。
8. **无 Wi-Fi 场景**：关 Wi-Fi 只用蜂窝，确认失败文案可理解、续签不误标失败、回 Wi-Fi 后能补续。
9. **长时间待机**：隧道常开过夜，WireGuard 侧无异常耗电，LoopSign 无常驻静音保活。

## 3. ID 签（Apple ID 签名）

### 3.1 Anisette

- `AnisetteBridge.m` 通过 `dlopen` 加载 `AuthKit.framework`，用 `AKAnisetteProvisioningController` 在本机取 anisette 数据（同步 `anisetteDataWithError:` 优先，回退 `anisetteDataWithCompletion:`），KVC 读取 `machineID / oneTimePassword / routingInfo / localUserID / deviceUniqueIdentifier / deviceSerialNumber`；
- `AnisetteHeaders.apply(to:)` 写入标准请求头：`X-Apple-I-MD`（= oneTimePassword）、`X-Apple-I-MD-M`（= machineID）、`X-Apple-I-MD-RINFO`、`X-Apple-I-MD-LU`、`X-Mme-Device-Id`、`X-Apple-I-SRL-NO`、`X-Apple-I-Client-Time`、`X-Apple-I-TimeZone`、`X-Apple-Locale`、`X-MMe-Client-Info`（远程服务提供时）。**方向别写反**：MD 放 OTP、MD-M 放机器标识；
- 真机实测：未带 AuthKit 私有 entitlement 的侧载包调用 `AKAnisetteProvisioningController` 会报「无法与帮助程序通信」（akd XPC 被拒）。因此 `AnisetteVault.current()` 的顺序是：**本机 AuthKit → 远程 anisette 服务 → 5 分钟内缓存**；
- 远程服务走 anisette v3（Windows ADI，本机生成独立 identifier 配给，`AnisetteV3.swift`）：默认 `https://mac-ani.jkcoxson.com`，回退 `https://new.ani.sidestore.io` / `https://ani3.stikstore.app`，可在「设置 → Anisette」修改或换成自建服务。旧 v1 共享身份服务（`ani.sidestore.io` 的 `GET /`）已被 Apple 拒绝，不再使用；
- 缓存文件在 App Group 容器，可供调试注入。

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

- `PairingStore` 导入 `.plist` 配对文件，区分 `remote`（`udid` + `device_public_key`/`host_public_key`）与 `legacy`（证书字段）；也可走设备发起的本机配对（`PairableHost` 广播 `_remotepairing-pairable-host._tcp`，用户在系统设置输验证码，配对期间 `PairingKeepAlive` 静音保活）；
- `RSDClient`：`10.7.0.1:49152`（经 WireGuard Loopback 隧道或 LocalDevVPN 备选隧道到达）→ TLS-PSK（`TLSPSK.swift`）→ RemoteXPC / RSDCheckin → 服务表；
- 服务流走 CDTunnel：TLS 流内先交换一帧「CDTunnel」+ u16 BE 长度 + JSON 握手，之后流内是原始 IPv6 包，由 `UserspaceTCP` 在隧道内跑用户态 TCP（对齐 jktcp 语义：窗口缩放、停等重传、保活探针）。注意这与回环层无关——回环层没有 TCP 中继，用户态 TCP 只用于 CDTunnel 内的服务连接复用；
- `RSDInstallSession` / `AFCInstall`：AFC 上传 IPA 到 `/PublicStaging` → `installation_proxy` 发 `Install`/`Upgrade` → 轮询 `Status` 直到 `Complete`；
- `IdeviceInstaller.install`：校验回环在线 + 配对类型 → RSD 握手 → 确认 `com.apple.mobile.installation_proxy` 存在 → 上传安装。

## 5. 自动续签

- `SignedAppRecord`：记录 `signedAt / profileExpiresAt / autoRenew / renewalCount / lastRenewalError`；`nextRenewalAt = profileExpiresAt - 36h`；状态 `active / expiringSoon / expired / failed`；
- 触发点：`RenewalScheduler` 的 `BGProcessingTask`（`com.loopsign.app.renewal`）与 `BGAppRefreshTask`（`com.loopsign.app.refresh`）、回环就绪事件、应用卡片上的手动触发；
- BGTask 唤醒先强制重绑应答器 51820（见 2.2 端口接管与生命周期），未知 session 靠主动握手接上；静音音频保活只在续签窗口内开启，续签结束即停；
- `RenewalEngine.runIfNeeded` → `ensureTransportReady`（确保应答器在跑 + 隧道探测在线 → 必要时静默重登 → 加载团队 → 配对就绪）→ 对每个到期记录 `renew`；隧道未就绪时只提醒，不标记续签失败；
- `renew`：刷新描述文件 → 确保身份 → zsign 重签 → `IdeviceInstaller.install` → 更新记录与日志；失败写入 `lastRenewalError` 并在剩余 < 24h 时发本地通知；
- 每次任务开始都重新 `scheduleNext()`（下一次 = 最近 `nextRenewalAt`，无记录则 6 小时后例行检查）。

## 6. 真机校准清单

Apple 私有协议会随 iOS 版本变化，以下点位已集中在少量文件里，需在真机上用抓包/日志校准：

1. **Anisette**：本机 AuthKit 在侧载包上不可用（已实测「无法与帮助程序通信」），已改为自动回退远程 anisette v3 服务（默认 `https://mac-ani.jkcoxson.com`，旧 v1 共享身份已被 Apple 拒绝）；`AKAnisetteProvisioningController` 字段映射仅作保留路径。
2. **GrandSlam**（`GrandSlamClient.swift` / `GrandSlamSRP.c`）：离线 SRP `A2k/M1/M2`、派生与 SPD 解密已有互操作向量；真机继续校准 `cpd`、Apple 响应字段、2FA 触发判定码和最终 token。密码不得作为明文放入 `complete` 请求。
3. ~~**Developer Services**~~：已按 AltSign 协议重写（`QH65B2` action + `X-Apple-I-Identity-Id` / `X-Apple-GS-Token` + Xcode 头）；剩余为真机验证各 action 返回字段。
4. ~~**zsign 编译**（`scripts/build-zsign.sh`）~~：已在 CI 跑通 —— 需编译 `src/*.cpp`（排除 `zsign.cpp`）+ `src/common/*.cpp` + `src/third-party`（跳过 `iowin32.c`），OpenSSL 4.x 的平铺头文件通过 `openssl -> Headers` 软链暴露为 `<openssl/*.h>`，`SignFolder` 的 dylib 列表参数为 `std::vector<std::string>`。
5. **RSD / CDTunnel**（`RSDClient.swift` / `CDTunnel.swift` / `UserspaceTCP.swift`）：配对文件里 PSK / identity 的字段映射、TLS-PSK 调用、RSDCheckin 与 RemoteXPC 帧格式随 iOS 版本的漂移。
6. **installation_proxy**（`AFCInstall.swift`）：AFC 上传路径与 `Install`/`Upgrade` 命令参数、进度状态机。
7. **WireGuard 应答器**：见 2.2 真机验证清单，重点是锁屏后台续签首测（BGTask 唤醒重绑 + 主动握手 + 窗口内静音保活）。

## 7. 权限与限制

- LoopSign 不需要 NetworkExtension entitlement（无 `packet-tunnel-provider`、无 appex），entitlements 只剩 App Group 且可退回 Documents；免费 Apple ID 自签即可用内置应答器。隧道由官方 WireGuard App 持有——其地区可用性受 App Store 上架范围限制，下载不到时用 LocalDevVPN / StosVPN 备选；
- 固定公开密钥（与 SideStore.conf 同一套）只绑回环、只路由 `10.7.0.1/32`，安全边界见 2.2；不应答 AltLoad 旧隧道 51842，不为 SideStore 让 51820；
- 本机配对与 RSD 服务发现依赖 Wi-Fi，纯蜂窝下回环安装/续签可能不通；
- 免费 Apple ID 描述文件 7 天有效、最多 3 个 App、证书 1 年有效；
- 后台执行时间由系统调度，`BGProcessingTask` 不保证准点，所以采用「提前 36 小时 + 多触发点 + 本地提醒」策略；静音保活只在续签窗口内开启。

## 8. 已知坑：OpenSSL 是动态框架，必须嵌入

krzyzanowskim/OpenSSL 的 `OpenSSL.xcframework` 是**动态** framework。链接后主程序会带 `@rpath/OpenSSL.framework/OpenSSL` 依赖，
若 `project.yml` 里 `embed: false`，App 包内没有 `Frameworks/OpenSSL.framework`，启动时 dyld 找不到库会**秒退**。
因此 `Vendor/OpenSSL.xcframework` 必须 `embed: true`（产物里应有 `Payload/LoopSign.app/Frameworks/OpenSSL.framework/OpenSSL`）。
桩版 OpenSSL 是静态库，不存在此问题 —— 这也是为什么早期用桩库构建时没有暴露。
