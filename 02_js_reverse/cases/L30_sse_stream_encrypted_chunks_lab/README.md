# L30 实战案例：`SSE (text/event-stream)` 签名鉴权 + 分片密文解密 + `Last-Event-ID` 断线续传

> **难度**：★★★★☆（AI 对话流 / 实时研报推送 / 大模型问答接口高频协议！）  
> **运行环境**：100% 本地自闭环（`aiohttp` 原生 `StreamResponse` 服务端/客户端，零额外依赖）  
> **核心技能**：理解 SSE vs WebSocket 差异 -> Chrome DevTools `EventStream` 面板抓包 -> 解析 `id:/event:/data:` 分片帧 -> `Last-Event-ID` 重签续传与整文校验  
> **配套阅读**：[现代 Web 前端进阶：Vite、SSE、MessagePack 与状态存储逆向指南](../../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) ｜ **上一关**：[L29 政企四维国密压轴靶场](../L29_multi_field_guomi_capstone_lab/README.md)

---

## 1. SSE (`text/event-stream`) 和 WebSocket 有什么区别？

| 对比维度 | SSE（本案例） | WebSocket ([L12](../L12_websocket_protobuf_lab/README.md)) |
| :--- | :--- | :--- |
| **底层协议** | 标准 HTTP `GET/POST`，响应头 `Content-Type: text/event-stream` | 需升级为 `ws://` / `wss://` (`HTTP 101`) |
| **通信方向** | 单向（服务器持续向客户端流式推送文本分片） | 双向全双工（支持二进制 Protobuf 帧） |
| **断线续传** | 原生支持请求头 **`Last-Event-ID`** | 需业务层自己实现 |
| **Chrome DevTools 怎么看** | Network 点进请求 -> **`EventStream`** 标签页逐帧查看 | Network -> `WS` -> `Messages` 标签页 |

### 一眼看懂 SSE 原始帧格式

```text
id: 1
event: chunk
data: K7n2xR...==

id: 2
event: chunk
data: mP9qL1...==

id: 6
event: done
data: {"total_chunks":5,"sha256":"..."}
```

每个事件以 **连续两个换行（空行）** 结束；爬虫切忌把整条响应一次性 `await resp.text()`（流未结束时会一直卡死），必须像本案例这样 **按行流式迭代 `async for raw_line in resp.content:`**，并记录最新收到的 `id` 以便断线时带 `Last-Event-ID` 重签续传！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js SSE 签名与分片加解密脚本
node 02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/sse_crypto.js

# 2) 运行本地 SSE 加密流靶场（验证 403 拦截 + 模拟断线续传 + 5片合并SHA256校验！）
.venv\Scripts\python.exe 02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L30 SSE 加密流 + Last-Event-ID 断线续传靶场] 全链路验证 PASS
  跨端校验   : Python == Node(sse_crypto.js) 签名与AES分片逐字节一致 | 未签名拦截 HTTP 403
  断线续传   : 第1轮收 id=['1', '2'] 模拟断线 -> Last-Event-ID=2 补收 id=['3', '4', '5'] + done
  整文校验   : 5 片合并 SHA-256 == done.sha256 (...) -> 100% MATCH
  还原预览   : [1/5] 2026 实时流式数据摘要启动：[3/5] 断线重连后由 Last-Event-ID=2 精准续传，零重复零丢失；
```

---

## 3. 本关文件说明

- [`sse_crypto.js`](./sse_crypto.js)：Node.js 流鉴权签名 (`X-Stream-Sign`) 与 AES-128-CBC 分片加解密模块。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地 `aiohttp` SSE 流式服务端 + 模拟断线/续传客户端与整文 SHA-256 校验脚本。
- 下一关：前往 [L31 文件上传与 `Multipart/Form-Data` 二进制摘要签名实战](../L31_multipart_upload_sign_lab/README.md)！
