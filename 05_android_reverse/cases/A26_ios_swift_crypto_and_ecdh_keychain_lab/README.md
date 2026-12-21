# A26 · iOS 现代 Swift 进阶第 26 关：`CryptoKit`（`P256 ECDH` + `HKDF` + `AES.GCM.SealedBox.combined`）与 Keychain 动态会话链

> **前沿移动端场景**：近年新建的 iOS App 逐渐从 Objective-C `CommonCrypto` 转向 Apple 官方 **Swift `CryptoKit`**——其最具代表性的特征就是 `P256` 椭圆曲线密钥协商 + `HKDF-SHA256` 派生密钥存进 **Keychain** + 一体化封装的 `AES.GCM.SealedBox.combined`！

---

## 1. 一图看懂 Apple `CryptoKit` `SealedBox.combined` 与 Android/Web 的字节布局差异

```text
  Apple Swift AES.GCM.SealedBox.combined (单一 Base64 密文字段):
  ┌───────────────────┬───────────────────────────────┬────────────────────┐
  │   nonce (12 B)    │      ciphertext (N Bytes)     │   AuthTag (16 B)   │
  └───────────────────┴───────────────────────────────┴────────────────────┘
    raw[:12]                  raw[12:-16]                   raw[-16:]

  对比 Android `Cipher("AES/GCM/NoPadding")` (`A17`/`A20`):
  - Android 通常把 12B IV 单独放在 JSON 的 `"iv"` 字段，密文字段里只有 `ciphertext || tag16`；
  - Swift `SealedBox.combined` 则直接把 `nonce12` 拼在了**最前面**！切错位置必报 `MAC check failed`！（也可到 [`AC19 闯关题`](../../challenges/challenge_19_ios_keychain_base64_and_nonce.py) 实战排雷）。
```

---

## 2. 本案例文件清单

- [`SwiftKeychainCrypto.swift`](./SwiftKeychainCrypto.swift)：Swift `CryptoKit` (`P256.KeyAgreement` + `HKDF` + `AES.GCM.seal().combined` + `SecItemAdd`) 标准参考实现。
- [`ios_swift_keychain_observer.js`](./ios_swift_keychain_observer.js)：严格只读观察型 Frida iOS `Security!SecItemAdd` / `SecItemCopyMatching` 元信息观测脚本（仅记录 `service`/`account` 标签，不泄漏真实值，已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地完整跑通 P-256 ECDH 握手、HKDF-SHA256 派生并写入模拟 Keychain、错位切片/篡改 Tag `403` 拦截及 2 页 `SealedBox.combined` 双向加密采集 (`HTTP 200`)。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida iOS Keychain 观察脚本语法
node --check 05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/ios_swift_keychain_observer.js

# 2. 运行 A26 本地 Swift CryptoKit + ECDH + Keychain 全链路闭环
.\.venv\Scripts\python.exe 05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A26
```

---

## 4. 延伸阅读与上下游衔接

- 专题指南：[07 · 离线安卓逆向仿真工作台与 Flutter / gRPC / MultiDex / Swift 专题](../../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- AI 提示词：[18 · 安卓与 iOS 进阶专题提示词（模板 M6）](../../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
- 对应闯关：[AC19 · Swift `SealedBox.combined` `nonce12||ct||tag16` 切片陷阱](../../challenges/README.md)
- 上一关：[A25 · MultiDex (`classes2.dex`) 与动态插件 `DexClassLoader`](../A25_android_multi_dex_and_plugin_loader_lab/README.md)
- 离线仿真工作台：[playground/README.md（零手机 6 关交互式仿真）](../../playground/README.md)
