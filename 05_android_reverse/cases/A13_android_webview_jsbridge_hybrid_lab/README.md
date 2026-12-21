# A13 · 混合开发 App 第 13 关：WebView H5 + `@JavascriptInterface` 跨端双层签名实战

> **适合人群**：在 App 里点进活动页/详情页，用 F12 或抓包发现请求头签名代码里出现 `window.AndroidBridge.nativeSign(...)` / `window.webkit.messageHandlers`、拿到普通电脑浏览器里一跑就报 `undefined` 的同学！

---

## 1. Hybrid WebView 跨端双层签名是怎么配合的？

许多电商、金融与政务 App 并不是纯原生界面，而是在 Android `WebView` 容器里加载 H5 页面，再通过 `addJavascriptInterface` 把 Java 原生方法注入给网页 JS：

```text
  [WebView H5 网页 (webview_page_sign.js)]
     1) Layer-1: 参数排序 + SHA-256 -> layer1Payload ("cat=hybrid&page=1|ts=...|h5=<16hex>")
     2) 跨端调用 window.AndroidBridge.nativeSign(layer1Payload)
                  │
                  ▼  @JavascriptInterface (Android Java 桥接)
  [Android Java 层 (HybridWebViewBridge.java)]
     3) Layer-2: 用藏在 APK 里的 APP_BRIDGE_KEY 做 HMAC-SHA256 -> "hyb_<h5_16>_<java_32>"
                  │
                  ▼
  [H5 携带 X-H5-Payload + X-Hybrid-Sign 发起接口请求 -> HTTP 200]
```

### 排查跨端桥接的 3 步铁律

1. **先查 H5 侧**：在网页 JS 中搜 `AndroidBridge`、`webkit.messageHandlers` 或 `JSBridge`，确认第 1 层 JS 传入了什么字符串；
2. **再查 APK 侧**：在 JADX 中全局搜索 `addJavascriptInterface` 或 `@JavascriptInterface`，立刻锁定对应的 Java 桥接类（本例为 [`HybridWebViewBridge.java`](./HybridWebViewBridge.java)）；
3. **动态观察验证**：真机调试时可用 [`hook_webview_bridge.js`](./hook_webview_bridge.js) 只读打印 `nativeSign` 的入参与返回值，确认双层拼接边界。

---

## 2. 本案例文件清单

- [`HybridWebViewBridge.java`](./HybridWebViewBridge.java)：Android `WebView.addJavascriptInterface` 与 `@JavascriptInterface nativeSign()` 教学代码。
- [`webview_page_sign.js`](./webview_page_sign.js)：可直接用 `node` 运行的 H5 Layer-1 签名脚本。
- [`hook_webview_bridge.js`](./hook_webview_bridge.js)：严格只读观察型 Frida WebView Bridge 观测脚本（已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：验证 Node H5 Layer-1 与 Python 一致、仅带 H5 单层触发 `HTTP 403 (missing_java_bridge_layer)`、补齐 Java Layer-2 后采回 2 页 6 条 (`HTTP 200`)。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 单独验证 H5 JS 引擎与 Frida 观察脚本语法
node 05_android_reverse/cases/A13_android_webview_jsbridge_hybrid_lab/webview_page_sign.js
node --check 05_android_reverse/cases/A13_android_webview_jsbridge_hybrid_lab/hook_webview_bridge.js

# 2. 运行 A13 跨端双层签名本地闭环
.\.venv\Scripts\python.exe 05_android_reverse/cases/A13_android_webview_jsbridge_hybrid_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A13
```

---

## 4. 延伸阅读与上下游衔接

- AI 多轮实战：[16 · 安卓逆向分场景 AI 多轮实战案例集（案例 5）](../../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
- JS 逆向体系：[02_js_reverse/README.md](../../../02_js_reverse/README.md)（补强 H5 层 JS 混淆与 Webpack 还原）
- 上一关：[A12 · OLLVM 控制流平坦化 + Unidbg Trace](../A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)
- 下一关：[A14 · iOS 逆向进阶：Objective-C `VCSPUtil` / `CCHmac` 与 iOS Frida RPC 服务](../A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md)
