# A27 · 跨平台高频 2：React Native (`index.android.bundle` / Hermes `c6 1f bc 03`) 识别与双签实战

> **适合谁**：拖进 JADX 看到 `libreactnativejni.so` / `libhermes.so`，在 `assets/index.android.bundle` 里打开发现不是明文 JS 而是 **`c6 1f bc 03`** 开头的二进制 Hermes 字节码，且签名横跨 **JS 层 + Java `NativeModule` 层** 的同学！
> **核心技能**：30 秒识别 React Native 与 Hermes HBC 魔数、通过 `NativeModules.<Name>` 精准桥接到 JADX Java 类，以及对齐 JS `encodeURIComponent` (`%20`) 与 Python `quote`！

---

## 1. 一张表看懂 React Native 的两种 `index.android.bundle`

| 特征 | 老版纯文本 JS Bundle | 现代 Hermes 引擎 HBC 字节码（默认） |
| :--- | :--- | :--- |
| **文件路径** | `assets/index.android.bundle` | `assets/index.android.bundle` + `lib/arm64-v8a/libhermes.so` |
| **开头魔数** | 明文 JS 代码（`__d(function...`） | **固定 8 字节魔数 `c6 1f bc 03 c1 03 19 1f`** + 4 字节小端版本号（如 `v96`） |
| **签名常见架构** | JS 算第 1 层 Token -> 调 `NativeModules.XxxModule`（Java `@ReactMethod`）算第 2 层 | 同左，可用只读工具/分析思路定位 JS 与 Java 桥接名 |

---

## 2. 本关文件结构

- [rn_bundle_snippet.js](rn_bundle_snippet.js)：React Native JS 层 `encodeURIComponent` + `SHA-256` 签名片段（支持 Node 独立运行与 Python 对拍）
- [RnSignModule.java](RnSignModule.java)：模拟 JADX 反编译出的 React Native `ReactContextBaseJavaModule` (`@ReactMethod`) 第 2 层 HMAC-SHA256 签名模块
- [mock_server_and_client.py](mock_server_and_client.py)：临时构造含 Hermes HBC 头与 `libreactnativejni.so` 的 APK 验证 [apk_inspector.py](../../toolkit/apk_inspector.py) 检出 `ReactNative`，验证 Python == Node `encodeURIComponent` 一致性，验证仅 JS 层签名与 `+`/`%20` 错编码返回 `HTTP 403`，完整双签拉通 2 页返回 `HTTP 200`

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验并运行 RN JS 层签名片段
node --check 05_android_reverse/cases/A27_android_react_native_hermes_and_jsbundle_lab/rn_bundle_snippet.js
node 05_android_reverse/cases/A27_android_react_native_hermes_and_jsbundle_lab/rn_bundle_snippet.js

# 2. 运行本关 React Native 双签攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A27_android_react_native_hermes_and_jsbundle_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A27
```

预期核心输出（摘要）：

```text
[A27 React Native (Hermes HBC) + NativeModule Dual-Sign Lab] PASS
  1. APK & Hermes triage: frameworks=['React Native'] | hbc_magic=c61fbc03c103191f (v96)
  2. Python == Node (rn_bundle_snippet.js) encodeURIComponent parity: 100% MATCH
  3. Traps: JS-only -> HTTP 403 (missing_native_module_sign); '+' vs '%20' -> HTTP 403 (invalid_rn_js_token)
  4. Dual-sign crawl: P1 HTTP 200 (items=3) | P2 HTTP 200 (items=3)
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A26 · iOS Swift CryptoKit (P256 ECDH + HKDF + SealedBox.combined)](../A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md)
- 下一关：[A28 · Unity IL2CPP (`global-metadata.dat` `0xFAB11BAF`) 结构认知与公开榜单协议实战](../A28_android_unity_il2cpp_metadata_study_lab/README.md)
- 配套纠错挑战：[AC21 · RN `encodeURIComponent` 与 Unicode 转义排坑](../../challenges/README.md)
- 专题文档：[08 · 跨平台 RN 与 Unity 结构认知、App 抓包体检及 30 关毕业总览](../../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)
- 配套 AI 提示词：[19 · 安卓与 iOS 全栈 30 关毕业提示词总典（模板 G2）](../../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)
