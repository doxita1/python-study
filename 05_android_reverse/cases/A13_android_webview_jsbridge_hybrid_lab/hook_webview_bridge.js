/**
 * A13 — 严格只读观察型 Frida WebView `@JavascriptInterface` 跨端桥接观测脚本
 *
 * 适用场景：
 *   1. 在真机上观察哪些页面调用了 `WebView.addJavascriptInterface(obj, name)`，快速找到注入到 H5 的全局对象名；
 *   2. 观察 `@JavascriptInterface` 方法 `nativeSign(String)` 收到的 H5 Layer-1 明文与 Java 返回的 Layer-2 签名；
 *   3. 仅做只读日志记录，不包含任何篡改或绕过逻辑。
 *
 * 语法校验（无需手机，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A13_android_webview_jsbridge_hybrid_lab/hook_webview_bridge.js
 */

"use strict";

function startWebViewObserver() {
  Java.perform(() => {
    const WebView = Java.use("android.webkit.WebView");
    WebView.addJavascriptInterface
      .overload("java.lang.Object", "java.lang.String")
      .implementation = function (obj, interfaceName) {
        const clsName = obj ? obj.getClass().getName() : "null";
        console.log(`[A13-Bridge] WebView.addJavascriptInterface -> window.${interfaceName} (${clsName})`);
        return this.addJavascriptInterface(obj, interfaceName);
      };

    try {
      const Bridge = Java.use("com.demo.hybrid.bridge.HybridWebViewBridge");
      Bridge.nativeSign.overload("java.lang.String").implementation = function (layer1Payload) {
        const res = this.nativeSign(layer1Payload);
        console.log(`[A13-Bridge] >>> nativeSign IN  = ${layer1Payload}`);
        console.log(`[A13-Bridge] <<< nativeSign OUT = ${res}`);
        return res;
      };
    } catch (err) {
      console.log(`[A13-Bridge] 目标桥接类尚未加载: ${err.message}`);
    }
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startWebViewObserver();
} else if (typeof console !== "undefined") {
  console.log("[A13 hook_webview_bridge.js] WebView JSBridge 只读观察脚本语法检查就绪");
}
