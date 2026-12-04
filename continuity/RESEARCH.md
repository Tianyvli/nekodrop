# Windows 原生 Apple 通用剪贴板（Universal Clipboard / Continuity）协议研究与 PoC 实测报告

> **结论先行**：我们基于 `nekodrop` 现有的 Windows + AWDL + Apple ID Anisette 底座，构建了一套独立的纯 Rust 实验模块（[`continuity/`](./README.md)，GPL-2.0-only，零修改上游文件），**完整实机打通了 BLE `0x0C` 观测、Windows 原生 `DnsServiceBrowse` LAN/AWDL 发现、Windows 原生零外部服务器 CloudKit/Escrow/Cuttlefish/CKKS 只读解密、`Home` 分区 `RPIdentity-SameAccountDevice` 离线密码学验真、以及对真实 iPad `rapportd` 的 TCP Pair-Verify M1→M2 实时 Ed25519 验签（LAN IPv4 与 `awdl0` IPv6 双链路通过）**。
>
> 但经 iOS 26.1 系统组件反编译交叉核验，确认了一道**纯 Windows（无 Mac 硬件）无法合法跨过的硬门槛**：iPhone/iPad 的 `sharingd` 在处理 `com.apple.handoff.payload-request`（`pbtypes`/`pbpaste2`）与 `com.apple.handoff.encryption-key-request` 时，会强制要求对端 `senderIDS` 属于 `IDSService("com.apple.private.alloy.continuity.activity")` 的已注册同账号设备列表，否则直接返回 `OSStatus -6727 ("IDS device not found")`；而向 Apple IDS（`id-register`）注册新设备依赖真实 Mac 的 14 项硬件字段与 FairPlay NAC（`validation-data`），纯 Windows Anisette 无法完成。
>
> 本文档完整记录实机验证过程、协议细节与源码级证据，供 `nekodrop` 维护者与社区复用底座、避免重复踩坑。

---

## 1. 研究目标与安全约束

- **原始目标**：在不越狱、不装 iOS 第三方 App / 快捷指令、且**无 Mac** 的纯 Windows + iPhone/iPad 环境下，探索原生接收 Apple Universal Clipboard（纯文本 `public.utf8-plain-text`）的可行性，并坚持“局域网 Wi-Fi 优先 + `awdl0` 自动回退”。
- **非破坏性与隐私红线**：
  - 绝不修改 `%LocalAppData%\nekodrop\appleid\`、`%LocalAppData%\WirDrop\device.txt` 或系统 ADI 目录；仅向现有 `appleid-anisette.exe` 发起只读 `otp` 请求，绝不触发 `provision-start`。
  - Continuity 会话与解析出的同账号设备公钥独立通过 Windows DPAPI 加密存储在 `%LocalAppData%\nekodrop\continuity\`。
  - 严格只读扫描与验证：不向 Octagon / CKKS / IDS 写入任何状态，不读取或打印密码、私钥、Token 或非 Continuity 钥匙串条目，**不通过伪造同账号其他设备的 `idsDeviceID` 绕过服务端校验**。

---

## 2. 已实机通关的协议底座（Gate 1 → Gate 2 → Gate 3a）

### 2.1 Gate 1：无线观测（BLE `0x004C` + 双栈 LAN/AWDL mDNS）

- **BLE Continuity 解析**（[`src/ble.rs`](src/ble.rs)、[`src/continuity_tlv.rs`](src/continuity_tlv.rs)）：
  - 基于 WinRT `BluetoothLEAdvertisementWatcher` 解析 Apple Manufacturer ID `0x004C` TLV 载荷。
  - 实机捕获到 iPhone 触发系统“拷贝”时发出的 Type `0x0C`（Handoff / Clipboard）广播：`clip_byte = 0x08` 且 16-bit `iv_le` 每次拷贝严格递增；同时捕获到 Type `0x10`（NearbyInfo）的 24-bit `auth_tag`。
- **局域网 IPv4 + `awdl0` IPv6 双栈 mDNS 发现**（[`src/mdns.rs`](src/mdns.rs)、[`src/netif.rs`](src/netif.rs)）：
  - 早期通过原始 UDP 套接字监听 IPv4 `224.0.0.251:5353` 时，Windows 公用网络防火墙会丢弃入站单播/组播应答。
  - 接入 Win32 原生 **`DnsServiceBrowse` + `DnsServiceResolve`**（`dnsapi.dll`，复用系统 `dnscache` 防火墙规则）后，局域网 IPv4 在约 **200ms** 内即可稳定解析 `_companion-link._tcp.local` 的主机名、端口、IPv4/IPv6 地址与全部 TXT 记录（`rpAD`、`rpBA`、`rpFl`、`rpVr` 等），同时 `ipv6-awdl` 工作线程在 `awdl0` 上保持链路本地 IPv6 自动回退。

### 2.2 Gate 2：Windows 原生零外部服务器解锁 CloudKit / EscrowProxy / Cuttlefish / CKKS

这是本项目最具通用工程价值的发现之一——**无需任何外部 Anisette 服务器或 Linux 容器，纯 Windows 本地即可打通 Apple CloudKit + Octagon / CKKS 只读恢复**（含中国大陆云上贵州 `*.icloud.com.cn` 账号）：

1. **客户端头（`X-MMe-Client-Info`）与 ADI 平台绑定规律**（[`src/apple_auth.rs`](src/apple_auth.rs)、[`src/gsa_login.rs`](src/gsa_login.rs)）：
   - `nekodrop` 附带的 `appleid-anisette.exe`（Windows `AOSKit.dll`）在 Apple ADI 中已绑定 Windows 平台，若伪造 `Mac OS X` 客户端头，GSA 会直接拒绝（`GSA error -22410`）。
   - 而缺省的两段式头 `<PC> <Windows;10.0.26100;>` 缺少第 3 段 Build 字段，会导致 `setup.icloud.com` 裁剪几乎全部 Dataclass（仅返回 `mmeAuthToken`，缺失 `cloudKitToken` 与 `escrowProxyUrl`）。
   - 改用苹果官方三段式 Windows iCloud 15 客户端头后，配合只读 `otp` 一次通过 GSA、`loginDelegates` 与 `get_account_settings`，完整拿到 `cloudKitToken`、`escrowProxyUrl` 及全部 16 个云上贵州 Dataclass 端点：
     - `X-MMe-Client-Info`: `<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/7.3 (com.apple.iCloud/15.10.0.39)>`
     - `User-Agent`: `com.apple.AuthKitWin/7.3`
2. **纯 Rust 零 OpenSSL 依赖的 Octagon / CKKS 解密链**（[`src/srp.rs`](src/srp.rs)、[`src/escrow.rs`](src/escrow.rs)、[`src/cloudkit.rs`](src/cloudkit.rs)、[`src/ckks.rs`](src/ckks.rs)、[`src/proto.rs`](src/proto.rs)）：
   - 实现 RFC 5054 2048-bit GSA SRP-6a、EscrowProxy SRP-6a（含大端去前导零）与 `KeyVaultMessage` 封包、P-384 `OTBottle` 恢复、`Cuttlefish/fetchRecoverableTLKShares`、X9.63-KDF-SHA256、ECIES-SF、AES-SIV + ISO-7816-4 去填充。
   - **CloudKit 容器细节**：`com.apple.security.keychain` 对 `zone/sync` 返回 `CloudKit op error code=3`（容器未开启该可选能力），需依据 Apple `Security` 源码（`Policy.swift`）的已知分区名直接发起 `record/sync` 分页同步；对于国区账号透明支持 `*.icloud.com.cn`。
   - 托管恢复通过 `--confirm-irreversible` 显式门控，首次成功（仅耗 1/10 次 Apple HSM 尝试）后将 sponsor 密钥 DPAPI 缓存，后续运行消耗 **0 次托管尝试、0 次密码输入**。
3. **iOS 26/27 密钥存放真相与离线密码学验真**（[`src/opack.rs`](src/opack.rs)、[`src/handoff_crypto.rs`](src/handoff_crypto.rs)）：
   - **发现 1**：`RPIdentity-SameAccountDevice` 存放在 **`Home` CKKS 分区**（`agrp = com.apple.rapport`、`svce = RPIdentity-SameAccountDevice`、`vwht = Home`），每条记录 `v_Data` 为 **`61B` OPACK 字典** `{"dIRK": bytes(16B), "edPK": bytes(32B)}`，`gena` OPACK 包含 `accountAltDSID`、`accountID`、`ff`、`model`、`revisionID` 等元数据；私钥 `edSK` 仅留存设备本地/SEP，从不同步上云。
   - **发现 2**：`com.apple.continuity.encryption`（Handoff BLE `0x0C` 密钥）在 iOS `SDActivityEncryptionManager.mm` 中显式设置 `kSecAttrSynchronizable = false`，**并不存在于 iCloud Keychain 中**，而是由 `sharingd` 直接通过 Rapport（`com.apple.handoff.encryption-key-request`）按需交换。
   - **离线实测命中**：使用 `Home` 分区解出的 `dIRK` 计算 48-bit `SipHash-2-4`，精确命中 Gate 1 真实捕获的 `awdl0` mDNS `rpAD`（48-bit 精确匹配，碰撞率 $2^{-48}$）与 BLE `0x10` NearbyInfo `auth_tag`（24-bit 精确匹配）。

### 2.3 Gate 3a：实机 Rapport TCP + Pair-Verify M1→M2 实时 Ed25519 验签

在 [`src/rapport.rs`](src/rapport.rs) 中实现了纯 Rust Rapport 客户端探测（命令 `gate3-probe`），并在真实同账号 iPad 上完成了 **LAN IPv4 与 `awdl0` IPv6 双链路实时握手验证（0 云端写入）**：

1. **TCP 帧与 Pair-Verify M1**（对照 `Rapport.framework/RPConnection.mm` 与 `CoreUtils.framework/CoreUtils_09.mm` `_VerifyClientM1`）：
   - 4 字节帧头：`[FrameType: u8, Len: u24_be]`，发送 `FrameType = 5`（`PV_Start`）。
   - OPACK 载荷：`{"_pd": <TLV8 M1>}`（**省略 `_auTy`**，服务端置 `pairVerifyAuthType = 0`，从而挂接 `RPIdentity` 签名回调）。
   - `<TLV8 M1>`：`State (0x06) = 0x01`、`PublicKey (0x03) = client_epk (32B X25519)`、`Flags (0x19) = 0x01`（`selfAppFlags` bit 0，指示服务端使用 Same-Account `RPIdentity` `edSK` 签发 M2）。
2. **Pair-Verify M2 解密与 Ed25519 验签**（对照 `_VerifyServerM2` 与 `RPIdentity.mm` `verifySignaturePtr:`）：
   - 收到 `FrameType = 6`（`PV_Next`），外层 OPACK 含 `_pd`，TLV8 含 `State (0x06) = 0x02`、`PublicKey (0x03) = server_epk (32B)`、`EncryptedData (0x05) = 85B`。
   - 派生会话密钥：`HKDF-SHA512(ikm = X25519(client_esk, server_epk), salt = "Pair-Verify-Encrypt-Salt", info = "Pair-Verify-Encrypt-Info", len = 32)`。
   - 使用 IETF ChaCha20-Poly1305（12 字节 nonce = `0x00000000 || "PV-Msg02"`，空 AAD）解出内层 TLV8：`[(0x0A Signature, 64B), (0x19 Flags, 1B = 1)]`。
   - 使用 Gate 2 从 `Home` CKKS 解出的 `edPK`，对 64 字节消息 `server_epk || client_epk` 执行严格 Ed25519 验签——**LAN IPv4 与 `awdl0` IPv6 双链路均一次性验签通过**。

---

## 3. 核心硬门槛：iOS 26/27 `IDSService` 校验与无 Mac 限制

在决定是否继续实现 Pair-Verify M3/M4 与云端写入前，我们对 iOS 26.1 反编译代码与现有开源 Apple IDS 实现（`OpenBubbles/rustpush`、`thescruggs/imessage-linux`）进行了交叉核查，确认以下两条客观协议约束：

### 3.1 Universal Clipboard 的唯一服务端入口被 `IDSService` 强制守门

- **全量调用点排查**：在 `UserActivity.framework` 中，远端读取剪贴板类型（`getLocalPasteboardInfoData:`，命令 `pbtypes`，`advertisementPayload = "pbtypes!"`）与远端拉取剪贴板内容（`startServiceForPasteVersion:`，命令 `pbpaste2`，`advertisementPayload = "pbpaste!"`；注：低于 `pasteboardEmbeddedPayloadSizeLimitInBytes` 的纯文本会直接内嵌在 `rActPayload` 中，超过阈值才启用 `SFCompanionAdvertiser` 流）**仅有唯一导出路径**：
  `UASharingAdvertiser` ← `SDActivityAdvertiser` ← `SDActivityPayloadManager::handlePayloadRequest:fromIDSDevice:`。
- **`sharingd` 的双重校验**：`SDActivityPayloadManager.mm` 在 Rapport 上注册了两个请求 ID：
  - `com.apple.handoff.payload-request` → `handlePayloadRequestRapport:options:responseHandler:`
  - `com.apple.handoff.encryption-key-request` → `handleEncryptionKeyRequestRapport:options:responseHandler:`
  
  两者在真正处理请求前，都会强制执行相同校验（即使已经通过了 `rapportd` 的 Same-Account Pair-Verify）：
  ```objc
  id senderIDS = options[@"senderIDS"]; // 来自 RPConnection peerDeviceInfo.idsDeviceIdentifier
  NSArray *devices = [self->_activityService devices]; // IDSService("com.apple.private.alloy.continuity.activity")
  IDSDevice *dev = [[devices filteredArrayUsingPredicate:
      [NSPredicate predicateWithFormat:@"uniqueIDOverride == %@", senderIDS]] firstObject];
  if (!request || !dev) {
      // OSStatus -6727 ("IDS device not found")
      responseHandler(nil, nil, NSErrorWithOSStatusF(-6727, "IDS device not found"));
      return;
  }
  ```
- 另一条回退路径 `handlePayloadRequestProtobuf:` 直接走 Apple IDS 通道，同样要求发送方为已注册的同账号 IDS 设备。

### 3.2 纯 Windows（无 Mac）无法原生合法注册 Apple IDS 设备

- 向 Apple IDS（`id-register`）注册一台独立设备并订阅 `com.apple.private.alloy.continuity.activity`，强制需要提交苹果 `IMDAppleServices` 签发的 FairPlay NAC **`validation-data`**。
- 根据 `OpenBubbles/rustpush` 与 `thescruggs/imessage-linux` 的最新实证，生成可通过苹果服务端校验的 NAC `validation-data` **必须依赖一台真实、未被封禁的 Mac 的 14 项硬件标识**（`IOPlatformSerialNumber`、`MLB`、`ROM`、主板 ID 及 `IOPower:/` 下的 FairPlay 加密属性 `Gq3489ugfi` 等）；自 2023 年 12 月起，苹果服务端会拒绝伪造硬件序列号（返回错误 `6001`）。
- Windows 平台上的 `AOSKit` / iCloud for Windows 仅支持登录 GSA、访问 CloudKit 并加入 Octagon（因此账号 Octagon 圈中可见的 `WinPC` 节点仅服务于 iCloud 钥匙串/密码同步），**不具备原生 IDS Continuity 注册能力**。
- **为什么不采用“冒充 `_idsID`”绕过**：尽管 `RPConnection::_receivedSystemInfo:xid:` 对 `RPIdentityType == 2`（SameAccount）会从对端 `_systemInfo[@"_idsID"]` 读入 `idsDeviceIdentifier`，但将 Windows 伪装成同账号下另一台真实设备（如用户自己的 iPad / Watch）的 UUID 既属于身份冒充/绕过访问控制，也会与真实设备的 Rapport 状态冲突，不符合上游开源项目应有的工程与安全规范。

---

## 4. 后续可行路线建议

基于上述实测证据，后续可按目标分两条清晰路线演进：

1. **路线 1（面向拥有自有 Mac 的高阶用户 · 延续原生 Continuity 协议）**：
   - 在自有 Mac 上一次性提取 14 项硬件字段并通过 NAC 完成独立 IDS 设备注册（之后 Mac 无需保持在线），再使用 `continuity/` 已缓存的 sponsor 密钥在 `Home` CKKS 分区写入 Windows 自身的独立 `RPIdentity-SameAccountDevice`，即可基于现有 [`src/rapport.rs`](src/rapport.rs) 与 [`src/opack.rs`](src/opack.rs) 补全 Pair-Verify M3/M4、ChaCha20-Poly1305 会话加密、`_systemInfo` 交换与 `com.apple.handoff.payload-request`（`pbtypes` / `pbpaste2`）。
2. **路线 2（面向纯 Windows + 无 Mac 用户的务实剪贴板同步）**：
   - 若坚持无 Mac、不越狱、不装第三方 App 且纯局域网/AWDL 传输，可直接在 `nekodrop` 现有传输引擎上提供局域网剪贴板端点，配合 iOS 系统自带**快捷指令**（绑定“轻点背面”或“操作按钮”）实现极低摩擦的文本推送与拉取，无需触碰任何 Apple 私有 IDS/Keychain 接口。

---

## 5. `continuity/` 模块清单一览

所有源码均采用 `GPL-2.0-only` 许可证并位于独立目录 `continuity/` 下，零修改 `nekodrop` 上游文件；当前 `cargo test` **21/21 通过**，`cargo build --release` **0 警告**。

| 模块 | 职责说明 |
| --- | --- |
| [`src/ble.rs`](src/ble.rs) / [`src/continuity_tlv.rs`](src/continuity_tlv.rs) | WinRT BLE `0x004C` Continuity 帧监听与 Type `0x0C` / `0x10` TLV 解析 |
| [`src/mdns.rs`](src/mdns.rs) / [`src/netif.rs`](src/netif.rs) | Win32 原生 `DnsServiceBrowse`/`Resolve`（LAN）+ 双栈 UDP（含 `awdl0`）mDNS 发现 |
| [`src/apple_auth.rs`](src/apple_auth.rs) / [`src/gsa_login.rs`](src/gsa_login.rs) | 只读复用 `appleid-anisette.exe`、Windows iCloud 15 三段式 GSA 登录与 DPAPI 隔离存储 |
| [`src/srp.rs`](src/srp.rs) / [`src/escrow.rs`](src/escrow.rs) | RFC 5054 GSA SRP-6a、EscrowProxy SRP-6a、`KeyVaultMessage` 与 `OTBottle` 恢复 |
| [`src/cloudkit.rs`](src/cloudkit.rs) / [`src/ckks.rs`](src/ckks.rs) / [`src/proto.rs`](src/proto.rs) | CloudKit `Cuttlefish` / `CKDatabase` 客户端（支持 `.com.cn`）、X9.63-KDF / ECIES-SF / AES-SIV CKKS 解密 |
| [`src/opack.rs`](src/opack.rs) / [`src/handoff_crypto.rs`](src/handoff_crypto.rs) | 纯 Rust Apple OPACK 编解码、SipHash-2-4 `rpAD` 验算、NIST SP 800-38D 任意长 IV AES-256-GCM |
| [`src/rapport.rs`](src/rapport.rs) | Rapport TCP 帧、HAP/CoreUtils TLV8 编解码与 Same-Account Pair-Verify M1→M2 实机 Ed25519 验签 |
| [`src/main.rs`](src/main.rs) | 诊断 CLI（`interfaces`、`appleid-status`、`ble-sniff`、`mdns-scan`、`gate1`、`gate2-*`、`gate3-probe`） |
