# L34 实战案例：轻量二进制协议（`MessagePack` 零依赖编解码 + 原始二进制体签名）

> **难度**：★★★★☆（二进制协议三剑客之 MessagePack 专项关）  
> **运行模式**：100% 本地自闭环（零外部 pip/npm 依赖，纯手写 Python & Node 标准编解码器）  
> **核心技能**：3 秒通过帧首字节识别 `MessagePack` -> 掌握 JSON / MessagePack / Protobuf 核心区别 -> 牢记“二进制接口签名必须对最终发出的 raw bytes 计算”铁律  
> **前置阅读**：[现代 Web 前端进阶指南（Vite / SSE / MessagePack / 时钟与存储）](../../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) · [L12 WebSocket + Protobuf 实战](../L12_websocket_protobuf_lab/README.md) · [互动闯关 `challenge_15_msgpack_and_binary_sign.py`](../../challenges/README.md)

---

## 1. 抓包看到 `Content-Type: application/msgpack`（或 `83 a6 ...`）怎么一眼认出来？

**MessagePack** 被称为“二进制版 JSON”：它不像 Protobuf 需要预先知道 `.proto` Schema，而是直接把键名和类型标签压缩进短短几个字节里：

| 首字节范围（Hex） | MessagePack 含义 | 本关实例（`{"action":"query","page":1,"pageSize":3}`） |
| --- | --- | --- |
| **`0x80` – `0x8f`** | `fixmap`（低 4 位 = 键数量） | **`0x83`** = 包含 3 个键值对的对象 |
| **`0x90` – `0x9f`** | `fixarray`（低 4 位 = 元素数） | `0x92` = 含 2 个元素的数组 |
| **`0xa0` – `0xbf`** | `fixstr`（低 5 位 = UTF-8 字节长） | **`0xa6 61 63 74 69 6f 6e`** = `"action"`（6 字节） |
| **`0x00` – `0x7f`** | `positive fixint`（0~127 直接存 1 字节） | **`0x01`** = 整数 `1` |
| **`0xc0` / `0xc2` / `0xc3`** | `nil` / `false` / `true` | `null` / 布尔值 |

> **三剑客对比速记**：
> - **JSON**：纯文本可读（`{...}`），体积最大；
> - **MessagePack**：保留键名但二进制紧凑编码（`0x80..0xbf`），**无需 `.proto` 即可直接反序列化还原字段名**；
> - **Protobuf**：彻底去掉键名只留数字编号 `field_num`（如 `08 ... 12 ...`），必须靠 `.proto` 或前端代码还原语义（详见 [L12](../L12_websocket_protobuf_lab/README.md)）。

---

## 2. 二进制接口签名 #1 巨坑：千万别对 JSON 字符串算签名！

当接口发送 `application/msgpack` 时，如果你在 Python 里习惯性地对 `json.dumps(payload)` 计算 `HMAC-SHA256`，而请求体发出去的却是 `encode_msgpack(payload)`，服务端收到原始二进制 `raw_body` 验签必然返回 **`HTTP 403`**（本关专门复现了这个负向对照）！

**铁律**：无论请求体是 JSON、MessagePack 还是 Protobuf，**先序列化成最终发送的 `raw_bytes`，再对这份一字不差的 `raw_bytes` 计算摘要或 HMAC！**

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Python 零依赖 MessagePack 编解码自测
.venv\Scripts\python.exe 02_js_reverse/cases/L34_msgpack_binary_api_lab/msgpack_codec.py

# 2) 独立运行 Node 零依赖 MessagePack 编解码自测
node 02_js_reverse/cases/L34_msgpack_binary_api_lab/msgpack_codec.js

# 3) 运行本地二进制 RPC 靶场（Py==Node 逐字节互验 + 误签 JSON 403 + 双端 200 采回）
.venv\Scripts\python.exe 02_js_reverse/cases/L34_msgpack_binary_api_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与下关直达

- [`msgpack_codec.py`](./msgpack_codec.py)：零第三方依赖纯 Python MessagePack 编解码器与二进制签名。
- [`msgpack_codec.js`](./msgpack_codec.js)：零依赖纯 Node.js 对等实现（与 Python 100% 逐字节一致）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环二进制靶场，验证跨语言一致、负向 403 与双端 200 采回。
- **下一关**：前往 [L35 `localStorage / sessionStorage` 动态初始化密钥链与 `Storage.prototype` Hook 实战](../L35_storage_stateful_key_lab/README.md)！
