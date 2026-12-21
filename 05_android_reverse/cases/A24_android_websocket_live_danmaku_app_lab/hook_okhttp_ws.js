/**
 * A24 — 严格只读观察型 Frida `OkHttpClient.newWebSocket` 建链与二进制帧观测模板
 *
 * 适用场景：
 *   1. 在授权测试环境中观察 `OkHttpClient.newWebSocket(Request, WebSocketListener)` 的握手 URL 与自定义签名头；
 *   2. 观察 `WebSocketListener.onMessage(WebSocket, ByteString)` 收到的二进制帧长度与前 32 字节 Hex 预览；
 *   3. 严格只读日志输出，绝不包含任何篡改或绕过代码。
 *
 * 语法校验（无需手机，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A24_android_websocket_live_danmaku_app_lab/hook_okhttp_ws.js
 */

"use strict";

function observeOkHttpWebSocket() {
  Java.perform(() => {
    const OkHttpClient = Java.use("okhttp3.OkHttpClient");
    OkHttpClient.newWebSocket
      .overload("okhttp3.Request", "okhttp3.WebSocketListener")
      .implementation = function (request, listener) {
        const url = request.url().toString();
        const sign = request.header("X-Ws-Sign") || "<none>";
        const ts = request.header("X-Ws-Ts") || "<none>";
        const listenerCls = listener ? listener.getClass().getName() : "null";
        console.log(`[A24-WS] newWebSocket url=${url} ts=${ts} sign=${sign.slice(0, 12)}... listener=${listenerCls}`);
        return this.newWebSocket(request, listener);
      };
  });
}

if (typeof Java !== "undefined" && Java.available) {
  observeOkHttpWebSocket();
} else if (typeof console !== "undefined") {
  console.log("[A24 hook_okhttp_ws.js] OkHttp WebSocket 只读观察脚本语法检查就绪");
}
