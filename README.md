# 回环签 · LoopSign

iOS 原生 SwiftUI 侧载签名工具：**Apple ID 免费签名（ID 签） + 本地回环隧道 + 免电脑自动续签**。
界面使用 iOS 26 Liquid Glass（`glassEffect` / `GlassEffectContainer` / `.buttonStyle(.glass*)`），低版本自动回退到超薄材质。

> 目标：复刻 SideKite 的核心闭环 —— 导入 IPA → Apple ID 登录 → 申请证书/描述文件 → zsign 重签 → 本机回环安装 → 到期前自动续签，全程不需要电脑。

## 当前状态（M1：回环 + 续签骨架）

| 模块 | 状态 | 说明 |
| --- | --- | --- |
| 云构建流水线 | ✅ 已跑通 | GitHub Actions `macos-26` → 未签名 IPA（含 NetworkExtension）；真实 zsign + OpenSSL 已编入并链接成功 |
| 免回环直连（0.4.1 实验） | 🔴 49152 被挡，0.4.2 已修回退 | 直连本机设备服务优先、PacketTunnel 回环兜底；机制思路参考 zhosix/ldprobe（AGPL-3.0）与 SideKite 传输，独立实现未复制代码。真机结论：49152 直连 TCP 通但 remotepairingd 本机来源检查重置握手（errno=54）；0.4.2 改为握手失败自动回退回环重试一次（VPN 未开先拉起内置隧道）并记住路线 |
| 内置回环 VPN 扩展 | ✅ 实现完成 | `PacketTunnelProvider` 包反射（交换源/目的地址，参考 soci-art/3uFPSync-iOS，MIT）；外部 LocalDevVPN 可作备选 |
| 回环管理 / 诊断 | ✅ 实现完成 | 内置回环一键启停、续签自动拉起、TCP 探测、RSD 握手自检 |
| Liquid Glass UI | ✅ 实现完成 | 首页 / 回环 / 签名 / 设置 四个页面 |
| 自动续签引擎 + 后台调度 | ✅ 实现完成 | 到期前 36h 触发，BGProcessing + BGAppRefresh + 本地提醒 |
| ID 签核心链路 | 🟡 SRP 已接入，待 Apple 真机联调 | GrandSlam 已实现 A2k、s2k/s2k_fo 派生、M1/M2 双向校验与 SPD 解密；密码只用于本地派生，不会发送明文 |
| 回环安装（RSD → installation_proxy） | 🟡 骨架 | TLS-PSK 握手 + RSDCheckin 已写；AFC 上传与 Install 调用是 M2 真机校准项 |
| 自配对（iOS 27+） | ⏳ M3 | 导入配对文件已实现，App 内自我配对待做 |

## 目录结构

```
LoopSign/
├── project.yml                     XcodeGen 工程描述（App + 回环扩展）
├── .github/workflows/cloud-build.yml   云构建：macos-26 → 未签名 IPA
├── scripts/
│   ├── build-zsign.sh              编译 zsign + OpenSSL 头 → Vendor/ZSign.xcframework
│   ├── make-zsign-stub.sh          zsign 构建失败时的桩库（保证 App 仍可编译）
│   ├── build-unsigned-ipa.sh       xcodegen + xcodebuild → build/LoopSign-unsigned.ipa
│   └── make_icon.py                生成 1024 应用图标
├── Shared/                         App 与扩展共用（回环常量、统计模型）
├── LoopbackExtension/              NetworkExtension：PacketTunnelProvider 包反射
├── App/
│   ├── LoopSignApp.swift / AppModel.swift
│   ├── Theme/                      Liquid Glass 主题、玻璃卡片/按钮/胶囊、氛围背景
│   ├── Features/                   Root / Home / Loop / Sign / Settings
│   └── Core/
│       ├── Loopback/               VPN 管理、回环探针
│       ├── Pairing/                配对文件导入与校验
│       ├── AppleID/                Anisette、GrandSlam、DeveloperServices、CSR、描述文件解析
│       ├── Signing/                zsign 桥接、身份（证书+私钥）管理
│       ├── Install/                InstallService、RSD 客户端、IdeviceInstaller
│       ├── Renewal/                续签引擎、BGTask 调度
│       ├── Store/                  记录/设置/日志存储、钥匙串
│       └── Support/                ZIP 读取、IPA 元信息解析
├── Vendor/zsign_glue/              zsign C 接口胶水（ZSignGlue.h/.cpp）与桩实现
├── Resources/Assets.xcassets       图标与颜色
└── docs/ARCHITECTURE.md            架构与协议细节、真机校准清单
```

## 云构建

1. 把 `LoopSign/` 推到 GitHub 仓库（`main` 分支）。
2. Actions 会自动运行 **Cloud Build**（也可手动 `workflow_dispatch`）。
3. 产物：`LoopSign-unsigned-ipa`（未签名 `LoopSign.ipa`，含 `PlugIns/LoopbackTunnel.appex`；签名安装前请确认 appex 未被签名工具剥离）。

流水线步骤：`xcodegen generate` → `scripts/build-zsign.sh` 拉取 OpenSSL.xcframework 并把 zsign 源码（`src/` + `src/common/` + third-party，排除 CLI 与 Windows 专用文件）+ `ZSignGlue.cpp` 编译成 `ZSign.xcframework`（失败则自动退回桩库）→ `xcodebuild` 未签名 Release → 打包 IPA。

当前主分支构建结果：未签名 IPA 约 1.0 MB（主二进制 2.56 MB，扩展 214 KB），`LSZSignRun` / `ZBundle::SignFolder` 符号已确认在产物中。

### 关于签名权限（重要）

内置回环 VPN 依赖 entitlement：主 App 与扩展的 `com.apple.developer.networking.networkextension`（packet-tunnel-provider）、主 App 的 `com.apple.developer.networking.vpn.api`（allow-vpn）与 `com.apple.security.application-groups`。重签名时须给主 App 与 `PlugIns/LoopbackTunnel.appex` 分别注入对应 entitlements，且同一 Team。
**免费 Apple ID 的描述文件不包含 Network Extension 权限**（SideKite 同样在文案里注明这一点）。因此：

- **App 本体**：用带上述权限的证书签名（付费开发者账号 / 企业证书 / 越狱或 TrollStore 安装）→ 内置回环可用；
- 若 App 本体只能用免费 ID 签：内置 VPN 无法启动，可改用**外部回环 VPN**（LocalDevVPN / StosVPN 等），App 仍按 `10.7.0.1:<port>` 访问设备服务；
- **被签名的目标 App**：全部走 ID 签（免费 Apple ID，不需要任何证书文件）。

## 自动续签流程

```
回环隧道在线 + Apple ID 已登录 + 配对文件就绪
        │
BGProcessing / 回环连接事件 / 手动触发（到期前 36h）
        │
① 刷新描述文件（developer services，免费账号 7 天有效期）
② zsign 重签（证书 PEM + 私钥 PEM + 新描述文件）
③ 回环安装（10.7.0.1:49152 → remoted → installation_proxy 覆盖安装）
④ 更新记录：新到期时间、续签次数、下一轮后台任务
```

## 本地构建（需要 macOS + Xcode 26）

```bash
brew install xcodegen
bash scripts/build-zsign.sh      # 或 bash scripts/make-zsign-stub.sh
bash scripts/build-unsigned-ipa.sh
```

## 路线图

- **M1（本次）**：工程骨架 + 云构建 + 回环隧道/中继 + 液态玻璃 UI + 续签引擎/调度 + ID 签链路（待校准）
- **M2**：真机校准 Apple 门户字段与 RSD 帧格式；接通 `installation_proxy`（AFC 上传 → Install → Complete），让自动续签端到端跑通；OTA 本地安装服务器作为备选通道
- **M3**：iOS 27 自配对（Bonjour 广播 + 实时活动验证码）、多应用批量续签、小组件/快捷指令（连接回环、续签全部）、Anisette 远程服务兜底

更详细的设计与协议说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
