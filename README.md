# 回环签 · LoopSign

iOS 原生 SwiftUI 侧载签名工具：**Apple ID 免费签名（ID 签） + 本地回环隧道 + 免电脑自动续签**。
界面使用 iOS 26 Liquid Glass（`glassEffect` / `GlassEffectContainer` / `.buttonStyle(.glass*)`），低版本自动回退到超薄材质。

> 目标：导入 IPA → Apple ID 登录 → 申请证书/描述文件 → zsign 重签 → 本机回环安装 → 到期前自动续签，全程不需要电脑。

当前版本：**0.4.0 (53)**。0.4.0 起回环隧道改由官方 WireGuard App 建立，LoopSign 内置纯 Swift 的 WireGuard 应答端（见下文），不再内置 PacketTunnel 扩展，也不需要 NetworkExtension entitlement，免费 Apple ID 自签即可使用内置回环。

## 当前状态

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| 云构建流水线 | ✅ 已跑通 | GitHub Actions `macos-26` → 未签名 IPA（单 App target，无 appex）；真实 zsign + OpenSSL 已编入并链接成功。Codemagic 为排队兜底 |
| 内置 WireGuard 应答器 | ✅ 实现完成，待真机验证 | 纯 Swift 应答端监听 `127.0.0.1:51820`，Noise_IKpsk2 握手 + IPv4 包反射；协议核心有单元测试覆盖 |
| 回环管理 / 诊断 | ✅ 实现完成 | 应答器状态与统计、TCP 探测 `10.7.0.1:49152`、RSD 握手自检；隧道就绪以探测为准 |
| Liquid Glass UI | ✅ 实现完成 | 项目 / 应用 / 设置 三个 Tab |
| 自动续签引擎 + 后台调度 | ✅ 实现完成 | 到期前 36h 触发，BGProcessing + BGAppRefresh + 本地提醒；唤醒时重绑应答器端口 |
| ID 签核心链路 | 🟡 已实现，持续真机校准 | GrandSlam SRP（A2k、s2k/s2k_fo 派生、M1/M2 双向校验、SPD 解密）+ DeveloperServices + CSR/描述文件；密码只用于本地派生，不会发送明文 |
| 回环安装（RSD → installation_proxy） | 🟡 已实现，持续真机校准 | TLS-PSK + CDTunnel + 用户态 TCP（隧道内服务流）+ AFC 上传 + Install/Upgrade |
| 本机配对 | 🟡 已实现，持续真机校准 | 导入配对文件、设备发起配对（PairableHost 广播 + 验证码）均已接入 |

## 本地回环：内置 WireGuard 应答器

iOS 17+ 的设备服务（`remoted` 的 RSD 端口 49152 等）不按「远端主机」待遇处理来自回环地址的连接，沙盒 App 直连 `127.0.0.1:49152` 走不通。通行做法是建一条只路由 `10.7.0.0/24` 的本地隧道，让 App 连 `10.7.0.1:<port>`，数据包经 utun 回到本机，设备服务看到的对端是 utun 地址，于是按正常远端连接处理。

0.4.0 的分工是：**隧道由官方 WireGuard App 建，应答由 LoopSign 做**。

- WireGuard App 用 `Loopback.conf` 建隧道：接口地址 `10.7.0.10/24`，`AllowedIPs = 10.7.0.1/32`（只路由回环网关，不接管默认路由、不改 DNS），`Endpoint = 127.0.0.1:51820`，密钥为固定公开密钥（与 SideStore.conf 同一套）。
- LoopSign 在 App 进程内监听 UDP `127.0.0.1:51820`，以纯 Swift 实现 WireGuard 应答端（`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`）：完成握手后，解密出的每个 IPv4 包交换源/目的地址再加密发回（包反射）。于是发往 `10.7.0.1:<port>` 的包以源地址 `10.7.0.1`、目的地址 `10.7.0.10` 回到内核，被投递给本机监听的设备服务；回程同理。交换两个 32 位地址字段不改变 IP 头校验和与 TCP/UDP 伪首部和，无需重算。
- 没有 PacketTunnel 扩展、没有用户态 TCP 中继：TCP 连接的两个端点就是 App 与设备服务本身，应答器只做加密层与地址反射。
- 应答器优先占住 51820：端口被其他 App 占时每 700ms 重试接管，不主动让端口（手动停止只走设置页开关）；不应答 AltLoad 的旧隧道端口 51842。
- 后台续签：BGTask 唤醒时强制重绑 51820（挂起期间 socket 可能已被系统回收或端口被占走）；收到未知 session 的传输包时主动发起握手，不等 WireGuard 自己约 15 秒的重试；静音音频保活只在续签窗口内开启，平时不常驻。

### Loopback.conf 导入三步

1. 在 LoopSign「设置」页分享/导出 `Loopback.conf`（或用「从文件导入」选到它）；
2. 用官方 WireGuard App 打开该文件，确认导入为一条隧道（名称可自改）；
3. 在 WireGuard App 打开这条隧道，回到 LoopSign 检测——能探测到 `10.7.0.1:49152` 即就绪。隧道开关在 WireGuard App 里，LoopSign 无法代开；之后保持隧道开启即可，续签时应答器会自动接上。

### 备选：外部回环隧道

不想装 WireGuard App 时，仍可用 LocalDevVPN / StosVPN 等外部软件建同一条 `10.7.0.1` 回环隧道，App 访问设备服务的路径不变。两者不要同时开同一条隧道；若 51820 正由其他 App 应答，隧道可能照样可用，LoopSign 以 TCP 探测结果为准，不会误报未就绪。

### 已知限制

- **需要 Wi-Fi**：本机配对与 RSD 服务发现依赖 Wi-Fi 环境，纯蜂窝下回环安装/续签可能不通，续签窗口内请保持 Wi-Fi 连接。
- **WireGuard App 地区可用性**：官方 WireGuard App 并非所有 App Store 地区都上架；下载不到时改用 LocalDevVPN / StosVPN 备选方案。
- **固定公开密钥**：`Loopback.conf` 与应答器使用固定公开密钥（与 SideStore.conf 同一套），这是刻意设计——应答器只绑 `127.0.0.1` 且只接受回环来源，隧道只能到达本机、只路由 `10.7.0.1/32`，没有需要保护的秘密；固定密钥让一份配置在所有同类 App 间通用。它不是任何用户的私钥，不要拿去保护其他流量。
- **后台不保证准点**：BGTask 由系统调度，采用「到期前 36 小时 + 多触发点 + 本地提醒」兜底；锁屏后台自动续签仍在真机验证中。
- 免费 Apple ID 描述文件 7 天有效、最多 3 个 App、证书 1 年有效。

## 目录结构

```
LoopSign/
├── project.yml                     XcodeGen 工程描述（单 App target + 单元测试）
├── .github/workflows/cloud-build.yml   云构建：macos-26 → 未签名 IPA
├── codemagic.yaml                  Codemagic 备用构建（与云构建同步骤）
├── scripts/
│   ├── build-zsign.sh              编译 zsign + OpenSSL 头 → Vendor/ZSign.xcframework
│   ├── make-zsign-stub.sh          zsign 构建失败时的桩库（保证 App 仍可编译）
│   ├── build-unsigned-ipa.sh       xcodegen + xcodebuild → build/LoopSign-unsigned.ipa
│   └── make_icon.py                生成 1024 应用图标
├── Shared/                         应用常量（回环地址、App Group、任务 ID）
├── App/
│   ├── LoopSignApp.swift / AppModel.swift
│   ├── Theme/                      Liquid Glass 主题、玻璃卡片/按钮/胶囊、氛围背景
│   ├── Features/                   Root / Projects / Apps / Settings
│   └── Core/
│       ├── WireGuard/              内置应答器：BLAKE2s、WireGuardResponder、WireGuardResponderService
│       ├── Loopback/               应答器管理、回环探针与诊断
│       ├── Pairing/                配对文件导入与校验
│       ├── AppleID/                Anisette、GrandSlam、DeveloperServices、CSR、描述文件解析
│       ├── Signing/                zsign 桥接、身份（证书+私钥）管理
│       ├── Install/                InstallService、RSD 客户端、CDTunnel、AFC 安装、本机配对
│       ├── Renewal/                续签引擎、BGTask 调度
│       ├── Store/                  记录/设置/日志存储、钥匙串
│       └── Support/                ZIP 读写、IPA 元信息解析、网络可达性
├── Vendor/zsign_glue/              zsign C 接口胶水（ZSignGlue.h/.cpp）与桩实现
├── Resources/Assets.xcassets       图标与颜色
├── Tests/                          单元测试（含 WireGuardResponderTests）
└── docs/ARCHITECTURE.md            架构与协议细节、真机验证清单
```

## 云构建

1. 把仓库推到 GitHub（`main` 分支）。
2. Actions 会自动运行 **Cloud Build**（也可手动 `workflow_dispatch`）；GitHub 排队拿不到 runner 时 Codemagic 并行兜底。
3. 产物：`LoopSign-unsigned-ipa`（未签名 `LoopSign.ipa`，无 `PlugIns/*.appex`，含嵌入的 `Frameworks/OpenSSL.framework`）。

流水线步骤：`xcodegen generate` → `scripts/build-zsign.sh` 拉取 OpenSSL.xcframework 并把 zsign 源码（`src/` + `src/common/` + third-party，排除 CLI 与 Windows 专用文件）+ `ZSignGlue.cpp` 编译成 `ZSign.xcframework`（失败则自动退回桩库）→ `xcodebuild` 未签名 Release → 打包 IPA。

### 关于签名权限

LoopSign 本体**不需要** NetworkExtension entitlement：隧道由官方 WireGuard App（或 LocalDevVPN / StosVPN）持有，LoopSign 只在回环地址上监听一个 UDP 端口。entitlements 只剩 App Group（`group.com.loopsign.app`，无权限时自动退回 Documents）。因此：

- **App 本体**：免费 Apple ID 自签即可，内置应答器照常工作；
- **被签名的目标 App**：全部走 ID 签（免费 Apple ID，不需要任何证书文件）。

## 自动续签流程

```
回环隧道在线（WireGuard Loopback 或 LocalDevVPN）+ Apple ID 已登录 + 配对就绪
        │
BGProcessing / 回环就绪事件 / 手动触发（到期前 36h；唤醒先重绑 51820）
        │
① 刷新描述文件（developer services，免费账号 7 天有效期）
② zsign 重签（证书 PEM + 私钥 PEM + 新描述文件）
③ 回环安装（10.7.0.1:49152 → remoted → installation_proxy 覆盖安装）
④ 更新记录：新到期时间、续签次数、下一轮后台任务
```

隧道未就绪时只发提醒，不标记续签失败；静音音频保活只在续签窗口内开启。

## 本地构建（需要 macOS + Xcode 26）

```bash
brew install xcodegen
bash scripts/build-zsign.sh      # 或 bash scripts/make-zsign-stub.sh
bash scripts/build-unsigned-ipa.sh
```

## 路线图

- **已完成**：工程骨架 + 云构建 + 液态玻璃 UI + 续签引擎/调度；ID 签链路（GrandSlam SRP + DeveloperServices）；RSD 安装链路（TLS-PSK → CDTunnel → AFC → Install/Upgrade）；本机配对；0.4.0 内置 WireGuard 应答器（替代外部隧道依赖，LocalDevVPN 保留作备选）
- **进行中**：真机校准与验证——锁屏后台自动续签首测、Apple 门户字段与 RSD 帧格式随 iOS 版本的漂移、多应用批量续签
- **后续**：小组件/快捷指令（检测回环、续签全部）、Anisette 远程服务兜底完善

更详细的设计与协议说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
