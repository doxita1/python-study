# A14 · iOS 逆向进阶第 14 关：Objective-C `VCSPUtil` / `CCHmac` 联调 + iOS Frida RPC 服务实战

> **对应课程阶段**：6 讲 iOS 逆向课程第 04–06 讲（Objective-C Runtime 方法定位、`CCHmac` 底层加密观察与 iOS Frida RPC 服务）
> **零 iPhone 可运行**：本案例直接复用 [`toolkit/frida_rpc_bridge.py`](../../toolkit/frida_rpc_bridge.py) 的 `LocalMockRpcBridge`，在 Windows 本地跑通完整 iOS RPC 签发与 3 页采集闭环！

---

## 1. 从 Android 迁移到 iOS 逆向，只需要掌握哪 4 个差异？

如果你已经学过 `A1`–`A8`，看 iOS Objective-C 逆向会发现套路几乎完全一致，只需记住 4 张对照表：

| 维度 | Android (Java / ART) | iOS (Objective-C / Darwin) |
| :--- | :--- | :--- |
| **类与方法写法** | `VCSPUtil.sign(params, ts)` (`static`) | `+[VCSPUtil signWithParams:timestamp:]`（`+` 类方法 / `-` 实例方法） |
| **Frida 动态入口** | `Java.use("com.demo.VCSPUtil")` | `ObjC.classes.VCSPUtil["+ signWithParams:timestamp:"]` |
| **底层 HMAC / AES 库** | `javax.crypto.Mac` / `Cipher` | `libcommonCrypto.dylib` 的 `CCHmac` / `CCCrypt` |
| **无换行 Base64** | `Base64.encodeToString(raw, Base64.NO_WRAP)` | `[nsData base64EncodedStringWithOptions:0]` |

> **Frida RPC 避坑**：无论 Android 还是 iOS，`rpc.exports` 里的导出函数名**必须全部小写**（如 `iossign`），否则在 Python 端通过 `script.exports_sync` 调用时容易出现大小写匹配报错。

---

## 2. 本案例文件清单

- [`VCSPUtil_pseudo.m`](./VCSPUtil_pseudo.m)：Objective-C 类方法 `+[VCSPUtil signWithParams:timestamp:]` 与 `CCHmac(kCCHmacAlgSHA256)` 源码参考。
- [`ios_frida_rpc_export.js`](./ios_frida_rpc_export.js)：严格合规的 Frida iOS `CCHmac` 只读观测 + `rpc.exports` 主动调用脚本（已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：使用 `toolkit.frida_rpc_bridge.LocalMockRpcBridge` 与 `invoke_http_rpc` 跑通 `/health` 探活、无签名/篡改 `403` 拦截及 3 页 9 条 `HTTP 200` 采集。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 iOS Frida RPC 模板语法
node --check 05_android_reverse/cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/ios_frida_rpc_export.js

# 2. 运行 A14 本地闭环验证（LocalMockRpcBridge + iOS API 3 页采集）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A14
```

---

## 4. 延伸阅读与上下游衔接

- 复用组件：[toolkit/frida_rpc_bridge.py](../../toolkit/frida_rpc_bridge.py) | [toolkit/frida_scripts/06_ios_objc_hook_template.js](../../toolkit/frida_scripts/06_ios_objc_hook_template.js)
- 课程全景：[01 · 30 讲安卓与 6 讲 iOS 课程全景与资料索引](../../docs/01_30讲安卓与6讲iOS课程全景与资料索引.md)
- AI 多轮实战：[16 · 安卓逆向分场景 AI 多轮实战案例集（案例 6）](../../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
- 交互式闯关：[challenges/README.md（AC01–AC10 十大高频排雷闯关）](../../challenges/README.md)
- 上一关：[A13 · Hybrid WebView H5 + `@JavascriptInterface` 双层签名](../A13_android_webview_jsbridge_hybrid_lab/README.md)
