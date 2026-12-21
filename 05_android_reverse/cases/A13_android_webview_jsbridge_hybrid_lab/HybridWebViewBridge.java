/*
 * A13 — Android WebView `@JavascriptInterface` 跨端双层签名桥接类（JADX 反编译风格教学示例）
 *
 * 商业混合开发 App（如电商活动页、金融 H5 容器、政务小程序页）常见架构：
 *   1. H5 页面先用 JS (`webview_page_sign.js`) 把业务参数做第 1 层规范化 + SHA-256 摘要，得到 `layer1Payload`；
 *   2. H5 再调用 `window.AndroidBridge.nativeSign(layer1Payload)` 跨入 Android Java 层；
 *   3. Android Java 端用藏在 APK 里的密钥做第 2 层 HMAC-SHA256，返回最终的 `hyb_<js16>_<java32>`！
 *
 * 新手只看 Chrome DevTools 调试 H5 时，会发现 `window.AndroidBridge` 在普通电脑浏览器里是 `undefined`，
 * 必须回到 APK 里用 JADX 搜索 `addJavascriptInterface` 与 `@JavascriptInterface` 才能补齐第 2 层！
 */

package com.demo.hybrid.bridge;

import android.webkit.JavascriptInterface;
import android.webkit.WebView;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class HybridWebViewBridge {

    private static final String APP_BRIDGE_KEY = "android_jsbridge_layer2_secret_2026";

    public static void bindToWebView(WebView webView) {
        webView.getSettings().setJavaScriptEnabled(true);
        // 关键入口：向 WebView 注入全局 JS 对象 `window.AndroidBridge`
        webView.addJavascriptInterface(new HybridWebViewBridge(), "AndroidBridge");
    }

    @JavascriptInterface
    public String nativeSign(String layer1Payload) {
        try {
            // layer1Payload 形如 "cat=hybrid&page=1|ts=1760000000|h5=<16hex>"
            String[] parts = layer1Payload.split("\\|h5=");
            String h5Tag = parts.length == 2 ? parts[1] : "0000000000000000";

            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(APP_BRIDGE_KEY.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] raw = mac.doFinal(("bridge_v2|" + layer1Payload).getBytes(StandardCharsets.UTF_8));

            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 16; i++) {
                sb.append(String.format("%02x", raw[i] & 0xFF));
            }
            return "hyb_" + h5Tag + "_" + sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("nativeSign failed", e);
        }
    }
}
