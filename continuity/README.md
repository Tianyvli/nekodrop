# `continuity/` — Apple Universal Clipboard 协议实验模块（PoC）

本目录是 `nekodrop` 的独立 Rust 协议子模块（GPL-2.0-only），用于分阶段验证并研究 **iPhone/iPad → Windows 原生通用剪贴板（纯文本）**，采用零侵扰、逐关实测的协议验证路线。

> 完整的架构分析、实机验证记录与 iOS 26/27 `IDSService` 硬门槛源码级证据，请阅读 **[`RESEARCH.md`](./RESEARCH.md)**。

## 4 道验证关卡与实测进度

1. **Gate 1（已通过 ✅ · 零账号写入无线观测）**：
   - 监听 Windows WinRT BLE 上 Apple `0x004C` Continuity 广播，捕获真实 Type `0x0C`（Handoff / Universal Clipboard）`clip_byte=0x08` 与递增 `iv_le` 变化；
   - 扫描局域网 IPv4（Windows 原生 `DnsServiceBrowse` + 原始套接字）与 `awdl0` IPv6 上的 `_companion-link._tcp.local`（`rapportd`）mDNS 服务与 TXT 记录。
2. **Gate 2（已通过 ✅ · Octagon / CKKS 只读解密与离线验真）**：
   - **隔离会话**：仅对 `appleid-anisette.exe` 发起只读 `otp` 请求，绝不修改 `%LocalAppData%\nekodrop\appleid\`，也不触发 Anisette 重新注册；Continuity 会话与解析出的公钥均通过 DPAPI 独立保存在 `%LocalAppData%\nekodrop\continuity\`。
   - **Windows 原生零外部服务器解锁**：使用三段式 Windows iCloud 15 客户端头（`win62-icloud15`）直连国区云上贵州 `EscrowProxy` / `Cuttlefish` / `CKDatabase`。
   - **离线密码学精确命中**：从 `Home` CKKS 分区只读解密全部同账号设备的 `RPIdentity-SameAccountDevice`（`61B` OPACK：`edPK` 32B + `dIRK` 16B），并离线命中 Gate 1 真实抓包的 **48-bit mDNS `rpAD`（SipHash-2-4）** 与 **24-bit BLE `0x10` `auth_tag`**。
3. **Gate 3a（已通过 ✅ · 零云端写入 Rapport 实机握手 + 协议边界核查）**：
   - 接入 Windows 原生 `DnsServiceBrowse` / `DnsServiceResolve`（`win32-dnssd`），同时在局域网 IPv4 与 `awdl0` IPv6 发现目标设备；
   - 实现纯 Rust Rapport TCP 帧 + HAP/CoreUtils TLV8 + X25519 / HKDF-SHA512 / ChaCha20-Poly1305 / Ed25519 Pair-Verify M1→M2 客户端，**实机同时在 LAN IPv4 与 `awdl0` IPv6 完成对 iPad `rapportd` M2 签名的实时 Ed25519 验签（0 云端写入）**；
   - **关键协议边界发现（iOS 26/27）**：经 iOS 26.1 反编译源码核实，`SDActivityPayloadManager` 处理 `com.apple.handoff.payload-request`（`pbtypes`/`pbpaste2`）与 `com.apple.handoff.encryption-key-request` 时，会强制要求 `senderIDS` 属于 `IDSService("com.apple.private.alloy.continuity.activity")` 的同账号设备列表（否则返回 `OSStatus -6727 "IDS device not found"`），而向 Apple IDS（`id-register`）注册新设备依赖真实 Mac 的 14 项硬件字段与 FairPlay NAC（`validation-data`），纯 Windows（无 Mac）无法原生完成 IDS 注册。
4. **Gate 3b / Gate 4（待路线决策）**：需基于上述 `IDSService` 边界决定后续路线（如一次性导入自有 Mac 硬件凭据走完整原生 IDS+Rapport，或改走面向 `nekodrop` 的无 Mac 替代方案）。

## 常用命令

### Gate 1（无线观测）

```powershell
# 查看活动网络接口（LAN + awdl0）
cargo run --manifest-path continuity/Cargo.toml -- interfaces

# 只读检查本机 nekodrop Apple ID 状态（不读取任何密钥或令牌内容）
cargo run --manifest-path continuity/Cargo.toml -- appleid-status

# 浏览局域网（win32-dnssd + ipv4-lan）与 awdl0 上的 _companion-link._tcp.local
.\continuity\target\release\nekodrop-continuity.exe mdns-scan --seconds 8

# 同时运行 BLE 0x0C 嗅探 + mDNS 扫描
.\continuity\target\release\nekodrop-continuity.exe gate1 --seconds 20 --only-handoff
```

### Gate 2（只读 Octagon / CKKS 密钥验证）

> **安全提示**：`gate2-login` 与 `gate2-decrypt` 会在本机控制台禁用回显输入密码 / 锁屏密码 / 2FA 验证码，绝不打印或持久化任何明文密码与非 Continuity 钥匙串条目。

```powershell
# 运行全部 21 项离线密码学与协议单元测试
cargo test --manifest-path continuity/Cargo.toml

# Step A（0 次托管尝试、0 次写入）：交互式 GSA 登录并只读列出 Escrow、Bottles 与 Octagon Peers
.\continuity\target\release\nekodrop-continuity.exe gate2-login

# 只读统计全部 22 个 CKKS 分区记录数（0 次托管尝试）
.\continuity\target\release\nekodrop-continuity.exe gate2-zones

# Step B（首次需显式 --confirm-irreversible，消耗 1/10 次托管尝试后永久 DPAPI 缓存 sponsor 密钥）
.\continuity\target\release\nekodrop-continuity.exe gate2-decrypt --bottle <BOTTLE_ID> --confirm-irreversible

# 秒级只读拉取 Home 分区 RPIdentity 并离线校验 Gate 1 mDNS rpAD / BLE 0x10 auth_tag（0 次托管尝试）
.\continuity\target\release\nekodrop-continuity.exe gate2-verify-rapport
```

### Gate 3a（只读 Rapport 实机 Pair-Verify M1→M2 探测）

```powershell
# 零云端写入：自动扫描 LAN IPv4 + awdl0 IPv6，直连 _companion-link._tcp 并用 Ed25519 验签对端 M2
.\continuity\target\release\nekodrop-continuity.exe gate3-probe --seconds 6
```
