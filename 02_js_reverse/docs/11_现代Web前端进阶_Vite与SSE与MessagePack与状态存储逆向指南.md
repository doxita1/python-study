# 现代 Web 前端进阶：Vite ESM、SSE 流、MessagePack 与状态存储逆向指南

> 传统逆向课程大多还停留在“Webpack 4 + JSON + 普通 XHR + 硬编码密钥”的时代，但 **2025–2026 年的新建商业站点** 已经涌现出 6 种极高频的新前端架构：
> **Vite 原生 ES Module 打包、SSE 加密事件流、Multipart 文件上传签名、严格时钟窗校准、MessagePack 二进制接口，以及 `localStorage` 动态初始化密钥链**。
>
> 本文用最通俗的大白话 + 结构图 + 最小代码把这 6 大现代架构全部讲透，并一一对应本仓库可运行的 [`L30`](../cases/L30_sse_stream_encrypted_chunks_lab/README.md)–[`L35`](../cases/L35_storage_stateful_key_lab/README.md) 靶场与 [`C11`–`C15`](../challenges/README.md) 排错挑战！

---

## 第一部分：Vite / Rollup（ES Modules）vs Webpack 逆向对比

### 1. 为什么新网站里根本搜不到 `webpackJsonp`？

用 Vue 3 / React / Nuxt / Svelte 新建的现代项目，打包工具大多已从 Webpack 切换为 **Vite（生产环境底层为 Rollup）**。它直接利用现代浏览器原生支持的 **ES Modules（`import` / `export`）**，不再生成庞大的加载器外壳！

| 对比维度 | 传统 Webpack 4/5 | 现代 Vite / Rollup (ESM) |
| :--- | :--- | :--- |
| **HTML 入口特征** | `<script src="/js/app.1234.js">` | **`<script type="module" crossorigin src="/assets/index-a1b2c3.js">`** |
| **源码结构特征** | `!function(e){...}` + `webpackJsonp` / `webpackChunk*.push` + `__webpack_require__(id)` | **无加载器！** 顶部直接写 `import { a as _h, b as _k } from "./vendor-x9y8.js";`，底部写 `export { s as sign };` |
| **代码洁净度** | 常夹杂大量模块分发胶水代码 | 经 Tree-Shaking 后非常精简，加密逻辑往往更好读 |
| **抠进 Node 常见报错** | 缺模块 `e[t] is not a function` | 直接用 CommonJS `require("./chunk.mjs")` 会立刻报 **`ERR_REQUIRE_ESM`**！ |

### 2. 零改写 5 行桥接：让 `NodeRunner` / `PersistentNodeWorker` 直接调 `.mjs`

千万别手动把几十个 `import`/`export` 强行改成 `require`/`module.exports`（极易改漏循环依赖）。直接在旁边写一个 **5 行 CommonJS 适配器 `esm_bridge.js`**，通过动态 **`await import(...)`** 桥接（对照 [`L32_vite_esm_bundle_lab`](../cases/L32_vite_esm_bundle_lab/README.md)）：

```javascript
let _modPromise = null;
async function signViteRequest(path, payload, ts) {
    if (!_modPromise) _modPromise = import("./vite_chunk_entry.mjs");
    const mod = await _modPromise;
    return mod.signViteRequest(path, payload, ts);
}
module.exports = { signViteRequest };
```

> 本仓库的 [`../toolkit/node_runner.py`](../toolkit/node_runner.py) 和 [`../toolkit/node_sign_server.py`](../toolkit/node_sign_server.py)（`PersistentNodeWorker`）均原生支持 `await` 异步导出函数，Python 侧一行 `.call("signViteRequest", ...)` 即可直接拿到结果！

---

## 第二部分：SSE（`text/event-stream`）流式分片加密逆向

现代 AI 问答、实时快讯与增量行情流经常不用复杂的 WebSocket，而是采用基于普通 HTTP 的 **SSE（Server-Sent Events）服务端单向推送流**。

### 1. Chrome F12 怎么看 SSE？帧格式长什么样？

- 在 Network 里看到响应头 **`Content-Type: text/event-stream`**，点击该请求切到 **`EventStream`** 标签即可逐帧预览；
- 原始文本流长这样（**每个事件以空行 `\n\n` 结束**）：
  ```text
  id: 1
  event: chunk
  data: U2FsdGVkX1...（本分片的 AES Base64 密文）

  id: 2
  event: chunk
  data: 8kP9mN2xQ0...

  event: done
  data: {"sha256":"e3b0c442..."}
  ```

### 2. 逆向与断线续传 3 个核心要点（对照 [`L30_sse_stream_encrypted_chunks_lab`](../cases/L30_sse_stream_encrypted_chunks_lab/README.md)）

1. **流式接收，别用 `.text` 死等结束**：Python `requests` 需设 `stream=True` + `iter_lines()`，`aiohttp` 需逐行异步读 `resp.content`；
2. **注意分片独立加密 vs 整段流加密**：常见做法是每个 `event: chunk` 的 `data` 单独解密成一段明文，最后按顺序拼装，并用 `event: done` 下发的 SHA-256 校验完整性；
3. **`Last-Event-ID` 断点续传重签坑**：网络抖动断开后，在请求头带上 `Last-Event-ID: 2` 即可从第 3 条续传——**但如果建链签名把 `last_event_id` 也拼进了 HMAC（如 `L30`），续传前必须用新的 `Last-Event-ID` 重新算一遍签名！**

---

## 第三部分：`Multipart/Form-Data` 文件上传接口签名

在需要上传文档/附件查询或分析的接口里，请求不再是 `application/json`，而是带分隔线的 **`multipart/form-data`**。

### 1. F12 怎么看清上传包？

Request Headers 里会出现 `Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...`，Payload 里包含普通表单字段（如 `biz_type`）与二进制文件段（`filename="report.csv"`）。

### 2. 文件哈希验签 2 大避坑（对照 [`L31_multipart_upload_sign_lab`](../cases/L31_multipart_upload_sign_lab/README.md)）

1. **必须哈希原始文件字节 `raw_bytes`**：`X-File-Sha256` 算的是二进制文件本身的 `hashlib.sha256(raw_bytes).hexdigest()`，**不是** Base64 文本，也**不是**整个含 Boundary 的请求体；哪怕 Windows 文本模式多转了一个 `\r\n` 都会导致服务端报 `HTTP 403 file_hash_mismatch`！
2. **不要手动拼接 Boundary 字符串**：在 Python `requests` 中直接用 `files={"file": (filename, raw_bytes, "application/octet-stream")}` + `data={"biz_type": "..."}`，库会自动生成合法 Boundary 与 `Content-Length`；你只需把 `X-File-Sha256` 和 `X-Upload-Sign` 放进 `headers` 即可。

---

## 第四部分：严格时间窗（`±5s`）与本地时钟漂移自校准

很多新手遇到过一个极其诡异的线上 Bug：**“代码在自己电脑上跑 100% 成功，部署到客户云服务器或 Docker 后，突然全报 `HTTP 401 clock_skew_exceeded` 或签名失效！”**

原因非常简单：**本地机器系统时间与目标服务器相差超过了接口允许的容忍窗口（常见 ±5 秒 ~ ±30 秒），或者把 30 秒时间片 `slot = floor(ts / 30000)` 算偏了一格！**

### RTT 补偿时钟自校准公式（3 行代码永绝后患）

```text
客户端记下请求前本地毫秒 t0 ──▶ 请求 /api/server-time（或任意接口读响应头 Date）
客户端记下收到响应毫秒 t1 ◀── 拿到 server_time_ms

估算收到时刻对应的本地基准：local_mid = (t0 + t1) // 2  （自动抵消一半网络往返延迟 RTT）
计算时钟偏移量：           clock_offset_ms = server_time_ms - local_mid
后续所有签名统一使用：     calibrated_ts = int(time.time() * 1000) + clock_offset_ms
```

- **动手验证**：跑一遍 [`L33_time_window_clock_skew_lab`](../cases/L33_time_window_clock_skew_lab/README.md)（模拟服务端快 45 秒：`401` 失败 → 自校准 → `200` 全通），再去闯关 [`C11`](../challenges/README.md) 巩固记忆！

---

## 第五部分：二进制序列化三剑客对比（JSON vs MessagePack vs Protobuf）

现代高并发后端越来越常用二进制格式替代纯文本 JSON 压缩带宽。遇到 Network 响应/请求体是一团二进制乱码时，用下表 **3 秒分清三剑客**：

| 对比维度 | JSON | **MessagePack**（[`L34`](../cases/L34_msgpack_binary_api_lab/README.md)） | **Protobuf**（[`L12`](../cases/L12_websocket_protobuf_lab/README.md)） |
| :--- | :--- | :--- | :--- |
| **`Content-Type`** | `application/json` | `application/msgpack` / `application/x-msgpack` | `application/x-protobuf` / `application/grpc` / WS 二进制帧 |
| **是否带字段名？** | ✅ 带明文字段名 | ✅ **带字段名**（只是去掉引号、逗号、大括号，结构极像压缩版 JSON） | ❌ 不带字段名，只存数字编号 `field_number` |
| **需要 `.proto` Schema？** | 不需要 | **不需要！** 拿到原始 bytes 直接反序列化还原出完整字典 | 需要从 JS 源码还原字段编号映射 |
| **3 秒首字节魔数特征** | `0x7b` (`{`) 或 `0x5b` (`[`) | **`0x80`–`0x8f`**（fixmap，如 3 个键的字典是 **`0x83`**）、`0x90`–`0x9f`（fixarray）、`0xa0`–`0xbf`（fixstr） | 常见小编号 Tag：`0x08`（字段 1 Varint）、`0x12`（字段 2 长度前缀） |

### ⚠️ 二进制请求体签名的致命陷阱（对应 [`L34`](../cases/L34_msgpack_binary_api_lab/README.md) & `C15`）

当接口发的是 `Content-Type: application/msgpack` 二进制载荷时，请求头里的 `X-Bin-Sign` 几乎总是对 **“最终发上网络线路的那串原始二进制 `raw_msgpack_bytes`”** 计算 HMAC/SHA256！
- 如果你习惯性地拿 `json.dumps(payload).encode()` 去算签名，发上去的却是 MessagePack bytes，服务器必然返回 `HTTP 403`；
- 同理，Python 与 JS 打包 MessagePack 时，**字典键的顺序必须保持一致**，才能保证生成的 `raw_bytes` 逐字节相等！

---

## 第六部分：`localStorage` / `sessionStorage` 跨页动态密钥链路

你是否遇到过这种抓狂瞬间：**抓到响应是 AES 密文，在 `decrypt(cipher, key)` 下了断点也看到了明文 `key`，可把 `key` 拿去 `Ctrl+Shift+F` 全站搜却一个匹配都没有！**

这是因为密钥根本没硬编码在 JS 里，而是走了 **“初始化接口 → 派生会话密钥 → 存入 `localStorage`/`sessionStorage` → 业务接口读取”** 的状态链路！

### 2 步定位法 + `Storage.prototype` 观察型 Hook（对照 [`L35_storage_stateful_key_lab`](../cases/L35_storage_stateful_key_lab/README.md)）

1. **先看现场**：打开 Chrome `F12 -> Application -> Storage -> Local Storage / Session Storage`，先看一眼里面有没有可疑键（如 `_sec_ctx`、`sessionSeed`、`aes_key`）。
2. **抓写入源头**：在 Console 注入下面这段观察型 Hook，清空 Storage 后刷新页面，浏览器会在密钥刚被写入的那一毫秒暂停，顺着 Call Stack 一眼找到 `/api/session/init` 与派生算法！

```javascript
(function () {
    const _setItem = Storage.prototype.setItem;
    const _getItem = Storage.prototype.getItem;
    const targetKey = "_sec_ctx"; // 改成你在 Application 看到的键名，留空监控全部

    Storage.prototype.setItem = function (key, value) {
        if (!targetKey || String(key).indexOf(targetKey) !== -1) {
            console.log("[Hook Storage.setItem]", key, "长度:", String(value).length);
            debugger; // 看右侧 Call Stack 即可追溯初始化接口与派生逻辑
        }
        return _setItem.apply(this, arguments);
    };

    Storage.prototype.getItem = function (key) {
        const val = _getItem.apply(this, arguments);
        if (!targetKey || String(key).indexOf(targetKey) !== -1) {
            console.log("[Hook Storage.getItem]", key, "命中:", val !== null);
        }
        return val;
    };
})();
```

---

## 第七部分：配套实战案例与架构师 AI 提示词直达

- 流式加密 SSE + `Last-Event-ID` 断点续传：[`../cases/L30_sse_stream_encrypted_chunks_lab/README.md`](../cases/L30_sse_stream_encrypted_chunks_lab/README.md)
- Multipart 文件上传 + 二进制 SHA-256 验签：[`../cases/L31_multipart_upload_sign_lab/README.md`](../cases/L31_multipart_upload_sign_lab/README.md)
- Vite / Rollup `.mjs` ESM Chunk 5 行桥接调用：[`../cases/L32_vite_esm_bundle_lab/README.md`](../cases/L32_vite_esm_bundle_lab/README.md)
- 严格时间窗（±5s）+ RTT 补偿时钟自校准：[`../cases/L33_time_window_clock_skew_lab/README.md`](../cases/L33_time_window_clock_skew_lab/README.md)
- MessagePack 零依赖双端编解码 + 原始二进制体签名：[`../cases/L34_msgpack_binary_api_lab/README.md`](../cases/L34_msgpack_binary_api_lab/README.md)
- `localStorage` 动态初始化密钥链 + `Storage.prototype` Hook：[`../cases/L35_storage_stateful_key_lab/README.md`](../cases/L35_storage_stateful_key_lab/README.md)
- 15 关互动排错挑战场（含 `C11`–`C15` 对应上述新坑）：[`../challenges/README.md`](../challenges/README.md)
- 对应 6 套架构师专项 AI 提示词 + 长期维护 SOP：[`../../03_prompts/07_AI逆向架构师指南_复杂前端排障与团队SOP.md`](../../03_prompts/07_AI逆向架构师指南_复杂前端排障与团队SOP.md)
- 回到全仓 35 案例终极总控台：[`10_全套29个实战案例索引与按需求速查矩阵.md`](./10_全套29个实战案例索引与按需求速查矩阵.md)
