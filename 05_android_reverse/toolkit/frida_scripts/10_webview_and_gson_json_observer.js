/**
 * ============================================================================
 * 10 — WebView JSBridge 与 JSONObject/Gson 只读观测脚本（10_webview_and_gson_json_observer.js）
 * ============================================================================
 *
 * 【用途（对应 A13 混合 App WebView + 响应解密明文入口定位）】
 *   1. 观测 `android.webkit.WebView.addJavascriptInterface` 与 `loadUrl`：
 *      1 秒锁定混合 App 暴露给 H5 的原生桥对象名（如 `window.AndroidBridge`）与对应 Java 类！
 *   2. 观测 `org.json.JSONObject(String)` 与 `com.google.gson.Gson.fromJson(String, Class)`：
 *      类似于浏览器里的 `JSON.parse` Hook，只要响应密文刚解成明文准备解析对象，瞬间命中并打印调用栈！
 *
 * 【运行命令】
 *   frida -U -F -l 05_android_reverse/toolkit/frida_scripts/10_webview_and_gson_json_observer.js
 *
 * 【安全与合规】仅作只读日志观测，自动截断超长载荷，不篡改 WebView 或 JSON 内容。
 */

"use strict";

const JSON_KEYWORD_FILTER = "items"; // 按需改成你关心的响应明文关键词（如 "orders"、"price"）

function previewStr(s, maxLen) {
  const txt = String(s || "");
  return txt.length > maxLen ? `${txt.slice(0, maxLen)}...(len=${txt.length})` : txt;
}

function getStack(limit) {
  try {
    const frames = Java.use("java.lang.Exception").$new().getStackTrace();
    const lines = [];
    for (let i = 1; i < Math.min(frames.length, limit || 5); i += 1) {
      lines.push("    at " + frames[i].toString());
    }
    return lines.join("\n");
  } catch (_) {
    return "    <stack unavailable>";
  }
}

function installWebViewAndJsonObserver() {
  Java.perform(function () {
    console.log("[WebViewJsonObserver] 正在挂载 WebView JSBridge 与 JSON/Gson 只读观测点...");

    // 1. WebView.addJavascriptInterface(Object, String) — 秒定位 Hybrid 桥接类
    try {
      const WebView = Java.use("android.webkit.WebView");
      WebView.addJavascriptInterface.overload("java.lang.Object", "java.lang.String").implementation = function (obj, name) {
        const clsName = obj ? obj.$className : "<null>";
        console.log(`\n[WebView.addJavascriptInterface] window.${name}  ==>  Java 类: ${clsName}`);
        console.log(getStack(5));
        return this.addJavascriptInterface(obj, name);
      };
      WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
        const u = String(url || "");
        if (u.indexOf("javascript:") === 0 || u.indexOf("http") === 0) {
          console.log(`[WebView.loadUrl] ${previewStr(u, 110)}`);
        }
        return this.loadUrl(url);
      };
    } catch (e) {
      console.log("[WebViewJsonObserver] WebView Hook 跳过:", e.message);
    }

    // 2. org.json.JSONObject(String) — 定位响应解密后首次解析明文的调用栈
    try {
      const JSONObject = Java.use("org.json.JSONObject");
      JSONObject.$init.overload("java.lang.String").implementation = function (jsonStr) {
        const s = String(jsonStr || "");
        if (!JSON_KEYWORD_FILTER || s.indexOf(JSON_KEYWORD_FILTER) !== -1) {
          console.log(`\n[JSONObject.$init] ${previewStr(s, 140)}`);
          console.log(getStack(5));
        }
        return this.$init(jsonStr);
      };
    } catch (e) {
      console.log("[WebViewJsonObserver] JSONObject Hook 跳过:", e.message);
    }

    // 3. com.google.gson.Gson.fromJson(String, Class)
    try {
      const Gson = Java.use("com.google.gson.Gson");
      Gson.fromJson.overload("java.lang.String", "java.lang.Class").implementation = function (jsonStr, cls) {
        const s = String(jsonStr || "");
        if (!JSON_KEYWORD_FILTER || s.indexOf(JSON_KEYWORD_FILTER) !== -1) {
          const targetCls = cls ? cls.getName() : "<unknown>";
          console.log(`\n[Gson.fromJson -> ${targetCls}] ${previewStr(s, 140)}`);
          console.log(getStack(5));
        }
        return this.fromJson(jsonStr, cls);
      };
    } catch (_) {
      // 目标 App 未引入 Gson 时正常忽略
    }

    console.log("[WebViewJsonObserver] 全部观测点已就绪！");
  });
}

if (typeof Java !== "undefined" && Java.available) {
  installWebViewAndJsonObserver();
}
