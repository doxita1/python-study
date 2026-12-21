# A24 · 直播 / 金融行情 App 第 24 关：`OkHttpClient.newWebSocket` 建链签名 + 二进制 Protobuf 实时流解析

> **适用场景**：采集直播间弹幕、打赏礼物或金融行情实时推送时，发现 HTTP 接口里根本没有弹幕数据，全藏在一条状态码 `101 Switching Protocols` 的 **WebSocket 长连接二进制帧**里！

---

## 1. 移动端 WebSocket 逆向的 2 个关键检查点

1. **握手建链鉴权（HTTP Upgrade 阶段）**：客户端在调用 `OkHttpClient.newWebSocket(request, listener)` 之前，往往把房间号、设备号与时间戳算出 `X-Ws-Sign` 放进握手 Header；直接裸连会立刻被服务端拒绝 `HTTP 403`；
2. **二进制消息体拆包（`onMessage(WebSocket, ByteString)`）**：为了省流量，直播/行情 App 普遍推送二进制 Protobuf 帧而非 JSON 文本。真机可用 [`hook_okhttp_ws.js`](./hook_okhttp_ws.js) 只读观察握手 Header 与回调类名。

---

## 2. 本案例文件清单

- [`OkHttpWsClient.java`](./OkHttpWsClient.java)：Android `OkHttpClient.newWebSocket` 握手签名与 `WebSocketListener.onMessage(ByteString)` 源码参考。
- [`hook_okhttp_ws.js`](./hook_okhttp_ws.js)：严格只读观察型 Frida WebSocket 建链观测脚本（已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：用 `aiohttp` 启动本地 WS 服务端（无签名 `403`、签名通过后推送 5 帧真实二进制 Protobuf 弹幕/礼物/行情帧）并完整解码验证。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida WebSocket 观察脚本语法
node --check 05_android_reverse/cases/A24_android_websocket_live_danmaku_app_lab/hook_okhttp_ws.js

# 2. 运行 A24 本地异步 WebSocket + 二进制 Protobuf 解析闭环
.\.venv\Scripts\python.exe 05_android_reverse/cases/A24_android_websocket_live_danmaku_app_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A24
```

---

## 4. 延伸阅读与上下游衔接

- 专题指南：[07 · 离线安卓逆向仿真工作台与 Flutter / gRPC / MultiDex / Swift 专题](../../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- AI 提示词：[18 · 安卓与 iOS 进阶专题提示词（模板 M3）](../../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
- 同类协议：[A22 · 移动端 gRPC 5 字节帧头实战](../A22_android_grpc_and_http2_mobile_api_lab/README.md) | [AC17 · gRPC 帧头排雷](../../challenges/README.md)
- 下一关：[A25 · MultiDex (`classes2.dex`) 与动态插件 `DexClassLoader` 加密类定位](../A25_android_multi_dex_and_plugin_loader_lab/README.md)
