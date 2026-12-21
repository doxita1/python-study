# AI 逆向架构师指南：复杂前沿前端排障与自由职业者运维 SOP

> **定位**：写给准备从“会做单”跃迁到 **“能搞定 2026 新一代前沿前端架构 + 一个人稳稳维护 10 个长期客户爬虫”** 的实战架构手册！
> - **第一部分** 攻克传统教程很少讲透的 **6 大现代前沿协议与前端架构**（Vite ESM / SSE 加密流 / Multipart 上传加签 / 严格时间窗时钟漂移 / MessagePack 二进制 RPC / `localStorage` 动态密钥链），与 [`11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md`](../02_js_reverse/docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) 及 `L30`–`L35` 靶场深度绑定；
> - **第二部分** 沉淀 **3 套商业长期维护运维提示词**（网站改版 10 分钟 Diff / 每日健康巡检早报 / 升级验证码或强 WAF 时的合规沟通与切换方案），帮你把一次性散单升级成稳定的长期复购收入！

---

## 一、6 套现代前沿协议与架构专项 AI 提示词模板

> **使用约定**：粘贴给 AI 前请先通过 [`curl_to_spec.py`](../02_js_reverse/toolkit/curl_to_spec.py) 自动脱敏 `Cookie`/`Authorization`/`Token`；如遇人机校验或商业 WAF 盾拦截，请直接跳转至下方 **【模板 M3】** 走合规沟通止损流程。

---

### 模板 A1 · Vite / Rollup ES Module (`.mjs`) 打包抽取与 `await import()` 桥接提示词

#### 【使用时机】
打开目标现代前端站 F12，**完全搜不到 `webpackJsonp` 或 `webpackChunk`**！看到的却是 `<script type="module" src="/assets/index-a1b2c3.js">` 以及满屏原生 ES Module 语法（`import { _h, _k } from "./vendor-x9y8.js"`、`export { s as signRequest }`）。你把代码扣到本地一 `require()` 就爆红 `SyntaxError: Cannot use import statement outside a module` 或 `ERR_REQUIRE_ESM`！

#### 【最小原材料】
1. 入口业务模块与它 `import` 的 1–2 个依赖 chunk 的核心片段（各 30–100 行，保存为 `.mjs` 扩展名）；
2. 1 组浏览器中调用导出签名函数的确定性输入与输出结果。

#### 【直接复制给 AI 的提示词】
````text
目标网站采用 Vite / Rollup ES Modules（ESM）打包，扣出的模块包含 `import` / `export` 语法，在 Node CommonJS 中直接 `require()` 报 `ERR_REQUIRE_ESM` 或语法错。
请参考本仓库 `02_js_reverse/cases/L32_vite_esm_bundle_lab/` 和 `02_js_reverse/docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md`，帮我零改动桥接并验证！

【我抽取的 ESM 入口模块片段（`vite_entry.mjs`）】
```javascript
【粘贴包含 import / export 的核心 30~100 行 ESM 代码】
```

【它依赖的子模块片段（`vite_vendor.mjs`，如有）】
```javascript
【粘贴被 import 的工具函数/密钥片段】
```

【固定测试样本】
- 输入：`【例如 path="/api/v2/feed", payload={"page":1}, ts=1710000000】`
- 浏览器真值：`【粘贴浏览器输出】`

【请输出以下 3 项】
1. **保留原样 ESM 模块**：只剥离无关 UI/DOM 噪音，保持 `.mjs` 的原生 `import`/`export` 语义（不要强行手改成 CommonJS 导致别名或循环依赖出错！）；
2. **5 行 CommonJS 桥接层 `esm_bridge.js`**：使用动态 `await import("./vite_entry.mjs")`（带模块缓存，只导入一次），导出 `async function` 让本仓库 `NodeRunner` 和 `PersistentNodeWorker` 无缝调用；
3. **纯 Python 还原评估与对拍脚本**：如果逻辑清晰（标准 HMAC/AES），顺带给出纯 Python 实现，并验证 `NodeRunner`、`PersistentNodeWorker` 与纯 Python 三端 100% 字节级一致！
````

#### 【避坑提醒】
- **千万别把 `.mjs` 强行改成 `.js` 然后人肉删 `import`/`export`**！Vite/Rollup 经常做 Tree-shaking 和导出别名重命名（如 `export { n as _h, r as _k }`），直接留作 `.mjs` + 5 行 `await import()` 桥接最稳、零改错风险。
- 记得在 `esm_bridge.js` 里把 `import()` 返回的模块对象缓存到变量里（`let modPromise = null;`），搭配 `PersistentNodeWorker` 跑万级请求时毫秒级复用！

---

### 模板 A2 · SSE (`text/event-stream`) 加密流解析与 `Last-Event-ID` 断点续传提示词

#### 【使用时机】
现代 AI 应用、实时日志、逐条流式行情推送站点不再用一次性 JSON 响应，也不开 WebSocket，而是走 HTTP 长连接 **`Content-Type: text/event-stream`**（Chrome DevTools Network 中会多出一个 **`EventStream`** 标签页）。每条推送形如 `id: 1` / `event: chunk` / `data: <加密分片>`，且中途断线需要携带 `Last-Event-ID` 续传！

#### 【最小原材料】
1. `curl_to_spec.py` 生成的 SSE 建链请求 Handoff Card（重点标注鉴权签名头如 `X-Stream-Sign`、`Last-Event-ID`）；
2. F12 `EventStream` 面板的前 3–5 条事件帧样本（含 `id`、`event`、`data`）及前端解密 `event.data` 的 30–60 行 JS 代码。

#### 【直接复制给 AI 的提示词】
````text
目标接口是加密的 SSE（Server-Sent Events，`Content-Type: text/event-stream`）流式接口，请参考本仓库 `02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/`，帮我编写支持【边收边解密 + `Last-Event-ID` 自动断点续传】的 Python 异步流式客户端！

【建链请求（已脱敏）】
```markdown
【粘贴 Handoff Card，包含 URL、鉴权签名头与 Last-Event-ID 规则】
```

【F12 EventStream 帧样例】
```text
id: 1
event: chunk
data: 【粘贴 1~2 条脱敏分片密文】

event: done
data: 【粘贴结束帧结构，如 SHA256 校验摘要】
```

【前端加签与分片解密 JS（30~80 行）】
```javascript
【粘贴 EventSource / fetch reader 解密逻辑与签名代码】
```

【严格工程要求】
1. **严禁使用 `await resp.text()` 等待整流结束！** 必须按行流式读取（`aiohttp` `resp.content` 或 `curl_cffi` `stream=True`），严格按 SSE 规范解析 `id:`、`event:`、多行 `data:` 与空行帧分隔符（`\n\n`）；
2. **单分片实时解密 + 完整性校验**：收到一个 `chunk` 立即解密并落盘/累加，收到 `done` 事件后核对整段明文的 SHA-256 摘要是否一致；
3. **`Last-Event-ID` 断线续传与重签**：记录已成功处理的最后一条 `last_event_id`；若连接意外断开，重连时带上 `Last-Event-ID` 请求头**并重新计算包含新 `last_event_id` 的实时签名**，严禁复用断线前的旧签名！
4. 提供 1 个本地模拟“收到第 2 条后主动断开 → 续传第 3–5 条并校验总摘要”的自测验证方法。
````

#### 【避坑提醒】
- **SSE 续传第一大坑**：很多站点把 `Last-Event-ID` 也算进了建链签名（如 `HMAC(topic + ts + last_event_id)`），断线重连只加了头却忘了重算签名，立刻吃 `HTTP 403`！
- 如果目标站同时设置了代理，记得给流式请求配合理 `sock_read` 超时（不要用极短总超时把正常长流掐断）。

---

### 模板 A3 · `Multipart/Form-Data` 文件上传接口 + `SHA256` 二进制体加签提示词

#### 【使用时机】
遇到文件/凭证/检索图上传、批量导入查询类接口，F12 Network 里看到 `Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...`，请求头还带 `X-File-Sha256`、`X-Upload-Sign`，一用 Python 构造上传就报 `HTTP 403 file_hash_mismatch` 或签名不对！

#### 【最小原材料】
1. `curl_to_spec.py` 脱敏后的接口 URL、自定义签名头名称、以及 Payload 里看到的表单字段名与文件字段名（如 `biz_type`、`file`）；
2. 前端构造 `FormData` 并计算文件哈希与请求头签名的 30–80 行 JS 代码（常见关键词：`new FormData()`、`FileReader`、`crypto.subtle.digest('SHA-256', ...)`）。

#### 【直接复制给 AI 的提示词】
````text
我需要还原一个带文件完整性校验的 `multipart/form-data` 上传接口，请参考本仓库 `02_js_reverse/cases/L31_multipart_upload_sign_lab/`，帮我写出 Python 客户端并验证二进制哈希与签名 100% 一致！

【接口与表单字段（已脱敏）】
- Endpoint：`POST https://【域名】/api/【路径】`
- 普通表单字段：`【例如 biz_type="invoice", filename="demo.csv"】`
- 文件字段名与 MIME 类型：`【例如 file=(filename, raw_bytes, "text/csv")】`
- 签名相关请求头：`【例如 X-File-Sha256, X-Timestamp, X-Upload-Sign】`

【前端计算文件哈希与加签的核心 JS】
```javascript
【粘贴 30~80 行 FormData 组装与 SHA256/HMAC 签名代码】
```

【请严格遵守以下实现规范】
1. **基于原始二进制字节算摘要**：先读取文件精确原始字节 `raw_bytes`（支持内存 `bytes` 或 `Path.read_bytes()`），直接计算 `hashlib.sha256(raw_bytes).hexdigest()`，**严禁先转文本（会被 Windows `\r\n` 换行符改动）或对 Base64 算哈希！**
2. **严禁手工写死 `Content-Type: multipart/form-data` 头！** 把普通字段放 `data={...}`、文件放 `files={"file": (filename, raw_bytes, content_type)}`，让 `requests`/`curl_cffi`/`aiohttp` 自动生成匹配的 `boundary=...` 头，否则服务端解析不了表单！
3. 给出 Python 与原版 JS（`NodeRunner`）对同一份测试字节的签名一致性断言，以及 1 个“篡改文件 1 字节触发哈希不匹配”的负面检验用例。
````

#### 【避坑提醒】
- **手工抄了浏览器的 `Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryXXXX` 到 Python `headers` 里是 1 号翻车原因！** Python 发出的随机 boundary 和你抄的头对不上，服务端直接读出空文件！删掉 `Content-Type` 让 HTTP 库自动填即可。

---

### 模板 A4 · 严格时间窗与本地时钟漂移自校准（`HTTP 401 clock_skew`）提示词

#### 【使用时机】
最让自由职业者抓狂的线上怪事：**“在我自己电脑上跑得好好的，一部署到客户云服务器/VPS 就狂报 `HTTP 401 timestamp_expired / clock_skew_exceeded`！”** 或者目标接口使用 30 秒时间片 `slot = Math.floor(ts / 30000)`，本地机器慢了 20 秒导致签名永远错一位！

#### 【最小原材料】
1. 报错响应体与响应头（特别是服务端返回的 `Date` 响应头或 `X-Server-Time` 头，以及是否有一个公开的 `/api/server-time` 接口）；
2. 前端计算时间戳与时间片的核心 20–50 行 JS（看它有没有读取过某个全局 `window.__timeOffset`）。

#### 【直接复制给 AI 的提示词】
````text
我的加密爬虫在本地能跑通，但换机器或长时间运行后报错 `HTTP 401【timestamp_expired / clock_skew_exceeded】`！
请参考本仓库 `02_js_reverse/cases/L33_time_window_clock_skew_lab/` 和 `challenges/challenge_11_clock_skew_and_window.py`，帮我为爬虫加上【RTT 补偿时钟漂移自校准组件 `ClockCalibrator`】！

【目标时间窗与时间源线索】
- 服务端时间来源：【选择：专用接口 `GET /api/server-time` 返回 JSON `serverTime` / 任意响应头 `X-Server-Time` / 标准 HTTP `Date` 响应头】
- 签名里的时间参数格式：【例如 13 位毫秒 `ts` + `slot = ts // 30000` 30 秒时间片】
- 前端相关代码片段：
```javascript
【粘贴计算 ts / slot / offset 的 JS 代码】
```

【工程实现要求】
1. **RTT 往返延迟中点补偿**：校准时记录发包前 `t0` 与收包后 `t1`（毫秒），按 `local_mid = (t0 + t1) // 2` 计算 `clock_offset_ms = server_time_ms - local_mid`，后续每次签名统一调用 `calibrator.now_ms()` 而不是裸调 `time.time()`！
2. **被动触发二次重校**：如果运行途中因宿主机时钟漂移再次收到 `HTTP 401 clock_skew`，自动触发一次重新校准并重算签名重试当前页（最多重试 1 次防死循环）；
3. **可测性**：用模拟 `+45 秒` 服务端偏移的本地单元测试证明：未校准必 401，校准后 100% 命中正确时间片并 200 通过！
````

#### 【避坑提醒】
- **别忘了 HTTP `Date` 头是 GMT 秒级精度**：如果服务端没有专用 `/api/server-time` 接口，用 `email.utils.parsedate_to_datetime(resp.headers["Date"]).timestamp() * 1000` 也能拿到 ±1 秒精度的标准服务端时间，轻松救活 ±5 秒时间窗接口！

---

### 模板 A5 · `MessagePack` / 轻量二进制 RPC 协议逆向与原始字节签名提示词

#### 【使用时机】
抓包看到请求头或响应头是 `Content-Type: application/msgpack`（或 `application/x-msgpack`），Payload 不是 `{...}` 文本而是以 `83 a4 ...`（`0x80`–`0x8f` fixmap）开头的紧凑二进制流；你自己用 `json.dumps(payload)` 算出来的签名发上去全报 `HTTP 403`！

#### 【最小原材料】
1. 1 条脱敏请求/响应的二进制原始十六进制（Hex）前 64 字节 + 页面对应的明文字段示例；
2. 前端编码、发包和计算二进制体签名（如 `X-Bin-Sign`）的 30–80 行 JS 代码。

#### 【直接复制给 AI 的提示词】
````text
目标接口使用二进制 MessagePack（`application/msgpack`）传输载荷，并对请求体计算了二进制签名，请参考本仓库 `02_js_reverse/cases/L34_msgpack_binary_api_lab/` 和 `challenges/challenge_15_msgpack_and_binary_sign.py`，帮我完成编码对齐与原始字节签名还原！

【抓包二进制线索】
- Endpoint 与头：`POST https://【域名】/api/【路径】` | `Content-Type: application/msgpack` | 签名头：`【例如 X-Bin-Sign】`
- 浏览器抓到的请求体前 64 字节 Hex：`【例如 83 a4 70 61 67 65 01 ...】`
- 对应的业务明文对象：`【例如 {"page": 1, "size": 20, "kw": "示例"}】`
- 浏览器抓到的响应体前 64 字节 Hex：`【粘贴】`

【前端编码与签名 JS】
```javascript
【粘贴 MessagePack encode/decode 与计算 X-Bin-Sign 的 JS 代码】
```

【请严格输出以下 3 项】
1. **Hex 逐字节解剖**：把上面的请求体 Hex 拆解成 MessagePack 类型标记（`fixmap 0x8x` / `fixstr 0xax` / `uint` / `fixarray 0x9x`），核对字段顺序与整数编码宽度是否和 Python 完全一致；
2. **字节级等值签名（严禁签 JSON！）**：
   - 先把业务 dict 编码为最终发送的 `raw_msgpack_bytes`；
   - 再直接对 `raw_msgpack_bytes`（以及时间戳字节）计算签名，并把同一份 `raw_msgpack_bytes` 原样作为 `data=raw_msgpack_bytes` 发送；
3. **Python ↔ Node 二进制逐字节断言**：验证 Python 与 JS 编码出的 `raw_msgpack_bytes` 100% 逐字节相等（`py_hex == js_hex`），且服务端二进制响应可完整解码回 dict！
````

#### 【避坑提醒】
- **字典键顺序也会改变 MessagePack 字节流！** Python 3.7+ 字典保插入序，如果前端打包对象的字段顺序是 `{"page": 1, "kw": "a"}`，Python 也必须保持完全一致的键插入序，否则算出来的二进制签名必然不同！

---

### 模板 A6 · `localStorage / sessionStorage` 动态初始化密钥链追踪提示词

#### 【使用时机】
你已经定位到 `AES.encrypt(data, key)`，顺着 `key` 往回追，却发现代码写的是 **`localStorage.getItem("_sec_ctx")`** 或 `sessionStorage.getItem("enc_seed")`——全局搜遍所有 JS 文件都找不到固定密钥，把浏览器里的 `_sec_ctx` 抄到脚本里过一小时就失效！

#### 【最小原材料】
1. 读取 storage 的那 20 行业务 JS（含存储键名，如 `_sec_ctx`）；
2. 通过下方提示词挂上 `Storage.prototype.setItem` 观察 Hook 后，刷新页面截获到的**写入调用栈**和前置初始化接口（如 `/api/session/init` 或 `/api/config`）的脱敏响应样例。

#### 【直接复制给 AI 的提示词】
````text
目标网站的加密密钥不是硬编码在 JS 里的，而是运行时从 `localStorage` / `sessionStorage` 读取的（键名：`【例如 _sec_ctx】`）。
请参考本仓库 `02_js_reverse/cases/L35_storage_stateful_key_lab/`，帮我追踪动态密钥来源并还原成无人工抄写依赖的纯协议初始化链路！

【当前阶段选择（二选一）】
- [ ] **阶段 A（抓写入点）**：我还不知道是谁把 `【键名】` 写进 storage 的！请给我一段最小侵入的 `Storage.prototype.setItem` / `getItem` 观察 Hook（按键名过滤 + `console.trace()` + `debugger` + `window.__unhookStorage()`，不破坏原值），并告诉我如何在清空 Storage 后刷新页面第一时间断住写入现场。
- [ ] **阶段 B（还原派生链）**：我已通过 Hook 抓到前置接口与派生代码，请帮我还原为完整有状态会话客户端！

【阶段 B 材料（已脱敏）】
- 前置初始化接口与响应样例：`【例如 POST /api/session/init -> {"sessionId": "...", "bootstrapSeed": "..."}】`
- 写入 Storage 前的密钥派生 JS（30~80 行）：
```javascript
【粘贴从 bootstrapSeed 派生 AES Key 并 setItem 的 JS 代码】
```

【交付要求】
1. 还原 `init_session()` -> `derive_session_key(bootstrap_seed)` -> `encrypted_request()` 三步完整状态机，**严禁把单次抓到的 storage 值硬编码到代码中**；
2. 遇到 `HTTP 401/403`（会话密钥过期）时，自动重新调用一次 `init_session()` 刷新派生密钥并无感续跑；
3. 附带 Python 与原版 JS 派生密钥 100% 字节一致的自测断言。
````

#### 【避坑提醒】
- **挂 `Storage.prototype.setItem` Hook 前，一定要先在 DevTools `Application -> Storage` 里把旧的键清掉再刷新页面！** 如果旧键还在，页面初始化判断 `if (localStorage.getItem(k)) return;` 直接跳过写入逻辑，你的 Hook 永远不会命中！

---

## 二、自由职业者长期维护 SOP：1 人稳管 10 个客户爬虫的 3 套运维提示词

真正能赚钱的自由职业者靠的不是“天天重新找新客”，而是**老客户按月续费/定时更新数据**。下面 3 套运维提示词，把原本最耗精力的“网站改版排查 + 每日人工盯盘 + 升级风控沟通”压缩到每天 **10 分钟**！

---

### 运维模板 M1 · 目标网站改版 / 前端发版后 10 分钟快速 Diff 定位变更点

#### 【使用时机】
稳跑了 2 个月的老客户爬虫今早突然全线报 `403` 或解析出 0 条！**千万不要从零重新逆向！** 拿出你当年留档的“旧版核心 JS + 旧 Handoff Card”和今天抓到的“新版 cURL + 新核心 JS”，让 AI 10 分钟做精准变更 Diff！

#### 【最小原材料】
1. 之前留档的旧版 `curl_to_spec.py` Handoff Card + 旧版核心签名函数（30–100 行）；
2. 今天重新抓取并通过 `curl_to_spec.py` 生成的新版 Handoff Card + F12 定位到的新版核心片段（30–100 行）；
3. 爬虫今天实际收到的报错状态码与脱敏响应前 300 字。

#### 【直接复制给 AI 的提示词】
````text
我维护的老客户合规爬虫 `order_【客户项目名】` 之前一直稳定运行，今天突然失败（状态码：`【如 403 / 200 空数据】`）。
请以资深逆向运维架构师视角，帮我做【旧版 vs 新版精准增量 Diff】，**严禁推倒重写整套爬虫**，只给我最小热修复补丁！

【今日失败日志与响应前 300 字（已脱敏）】
```text
【粘贴真实报错与响应片段】
```

【旧版正常方案（留档 Handoff Card + 核心签名代码）】
```text
【粘贴旧版摘要与核心函数】
```

【新版抓包现场（今天 `curl_to_spec.py` 产出的 Handoff Card + 新 JS 片段）】
```text
【粘贴新版 Handoff Card 与新版核心 JS 片段】
```

【请按以下 4 项输出热修报告】
1. **变更点一句话定性**：到底改了哪一处？（常见 6 类：盐值/密钥轮换、新增 Header 字段、时间戳/签名版本升级、Webpack/Vite Chunk 重命名、接口路径或 GraphQL `sha256Hash` 更新、响应字段名漂移）；
2. **最小修复 Diff**：只改受影响的加密函数或解析字段，严禁顺带改动无关的存储/重试底座；
3. **同步更新 Golden Fixture**：用今天的新样本更新 `test_crypto_regression.py` 回归断言；
4. **验证命令**：给出 1 页快速验证命令，确认修复后立刻恢复正常数据输出。
````

#### 【运维提醒】
- **接单好习惯**：每交付一个逆向单，顺手把当时的 **Handoff Card + 扣出的 80 行核心 JS + 1 条样例响应** 存进你的私人归档笔记（已脱敏），3 个月后站点改版时，这份留档能直接帮你省下 4 小时！

---

### 运维模板 M2 · 自动健康巡检与“签名失效 / 字段漂移”早报脚本生成

#### 【使用时机】
手里同时维护 5–10 个定期更新数据的客户单时，最怕**客户比你先发现爬虫挂了**！用这个模板，参照本仓库 [`reverse_doctor.py`](../02_js_reverse/tools/reverse_doctor.py) 的架构，让 AI 帮你写一个每天早上自动跑 **1 页极轻量金丝雀探针（Canary Check）** 的巡检脚本！

#### 【最小原材料】
1. 你要纳入巡检的 3–10 个爬虫名称与最小校验标准（如“拉第 1 页至少返回 ≥ 5 条、必填字段 `title`/`price` 非空率 ≥ 95%”）；
2. 你希望的早报输出方式（本地汇总日志 / 企业微信 / 飞书 / 邮件 Webhook，Webhook URL 一律放 `.env`！）。

#### 【直接复制给 AI 的提示词】
````text
请参考本仓库 `02_js_reverse/tools/reverse_doctor.py` 的极简仪表盘设计思路，帮我编写一个轻量级【多订单爬虫每日健康巡检脚本 `daily_canary_check.py`】，在客户找我之前提前 12 小时发现签名失效或字段漂移！

【待巡检任务清单与验收口径】
1. `order_【项目A】`：仅试采 1 页，要求 HTTP 200、返回条数 >= `【如 5】`、必填非空列 `【如 title, publish_date】`
2. `order_【项目B】`：仅试采 1 页，要求 HTTP 200、返回条数 >= `【如 5】`、必填非空列 `【如 name, price】`
（可按此格式继续列出...）

【严格工程与安全要求】
1. **极低负载金丝雀模式**：每个站点只发 **1 次最小分页请求**（严禁高频轮询），超时严格限制 15 秒，执行完立即释放所有子进程（0 残留 `node` 进程）；
2. **四级故障精准分诊**：巡检失败时自动归类并输出：
   - `[ENV]` 本地 Python/Node/依赖环境异常
   - `[SIGN/401/403]` 疑似签名失效、动态公钥/JWT 过期或时钟漂移
   - `[SCHEMA]` HTTP 200 但返回 0 条或必填字段空值率突增（疑似字段改名或前端改版）
   - `[BLOCK/COMPLIANCE]` 命中新增人机验证/强 WAF 拦截（**立刻标红停跑，严禁自动重试硬撞！**）
3. **脱敏通知**：输出整齐的终端表格与精简 Markdown 汇总早报；Webhook 地址、Cookie 等全部走 `.env` 读取，日志中严禁打印敏感凭证原文；
4. 全部正常退出码 `0`，任一异常退出码 `1`，方便配合 Windows 计划任务或 Cron 定时跑。
````

#### 【运维提醒】
- **一旦巡检命中 `[BLOCK/COMPLIANCE]`（站点新增验证码/强 WAF），必须自动熔断停止定时重试**，第一时间转用下方 **模板 M3** 通知客户协商合规替代方案！

---

### 运维模板 M3 · 遇到网站新增验证码 / 升级强 WAF 时的客户合规沟通与方案切换话术模板

#### 【使用时机】
某天老客户的目标站突然上线了**滑块人机验证、Cloudflare Turnstile 或瑞数/Akamai 强盾**。作为专业、守法的自由职业者，**绝对不接也不做任何破解验证码或绕过商业 WAF 的灰色对抗**——用这个模板，5 分钟输出一份既专业又体面的沟通方案，守住法律底线同时保住客户信任！

#### 【最小原材料】
1. 当前触发拦截的客观事实（仅状态码、页面人机验证提示词，已脱敏）；
2. 客户的原始业务目标（例如“客户只是想每周跟踪这 20 家供应商的中标公示”或“跟踪某行业公开价格趋势”）。

#### 【直接复制给 AI 的提示词】
````text
我维护的一个合法合规数据采集项目，目标站点近期新增了【滑块/图形人机校验 / 强 WAF 防护（如 HTTP 412/Turnstile）】。
**严格合规约束：严禁提供任何验证码识别破解、轨迹模拟或商业 WAF 绕过代码/思路！**

请帮我以专业、透明、负责任的技术顾问口吻，输出以下 3 项内容：
【背景信息（已脱敏）】
- 客户原始业务诉求：【例如每周追踪行业公开招标公告/公开商品价格变化】
- 当前观测到的拦截事实：【例如请求返回 HTTP 412 挑战页，浏览器访问弹出人工滑块人机验证】
- 当前合同/交付阶段：【例如已完成首期交付，进入月度维护期 / 正在试单评估期】

【请输出】
1. **客观技术说明（发给客户的通俗版）**：用非技术人员听得懂的 3 句话，解释目标站升级了人机安全校验机制、出于合规与稳定性要求不能进行违规绕过对抗；
2. **3 个 100% 合法合规的替代路径评估**（按可行性排序）：
   - 路径 A：排查同一行业是否存在无拦截的官方开放数据平台 / 公开 API / 权威汇总公示源替代；
   - 路径 B：若数据量小且客户具备合法访问权限，改为“由客户本人在浏览器完成正常人工操作/官方导出，我方提供自动化清洗、合并与多 Sheet 商业报表脚本”；
   - 路径 C：若无替代数据源，如何透明协商暂停维护期或按未履约比例和平结算；
3. **可直接微信/钉钉复制发给客户的《专业沟通话术》**（语气沉稳有担当，不甩锅、不承诺做不到的事、守住合规底线）。
````

#### 【运维提醒】
- **透明专业反而最容易赢得长期高质客户**：敢在红线前果断叫停、并主动给出“换官方数据源 / 改做清洗分析报表”替代方案的开发者，往往会被甲方视为靠谱的技术顾问而非廉价脚本小子。

---

## 三、`03_prompts/` 全套 8 份提示词文档总览地图（`00`–`07`）

至此，本仓库 `03_prompts/` 已形成覆盖 **“接单评估 → 常规采集 → JS 逆向全技术栈 → 多轮对话示范 → 报错急救 → 现代高阶工程 → cURL 极速流水线 → 长期运维 SOP”** 的完整 8 册 AI 作战体系：

| 编号 | 提示词手册 | 一句话核心定位 | 最佳打开时机 |
| :---: | :--- | :--- | :--- |
| **`00`** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) | 接单红黄绿灯边界、三件套原则与 5 条防翻车铁律 | 每次接新单前必看 |
| **`01`** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) | 常规 HTML/JSON API/DrissionPage 监听/下载/清洗/Code Review 10 套模板 | 80% 普通与轻度单直接用 |
| **`02`** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) | JS 逆向黄金 4 步法 + 11 套标准化积木提示词 + 端到端演练 | 做 JS 逆向按步骤查模板 |
| **`03`** | [03_JS逆向分场景AI实战案例集.md](./03_JS逆向分场景AI实战案例集.md) | 60 秒脱敏清单 + 6 大高频场景多轮对话剧本 + 8 个神级追问话术 | 不知道怎么跟 AI 来回聊时照抄 |
| **`04`** | [04_JS逆向AI提示词速查卡与报错急救手册.md](./04_JS逆向AI提示词速查卡与报错急救手册.md) | 1 分钟症状选卡 + 15 大高频报错 AI 急救包 + 5 分钟逆向单报价评估 | 控制台爆红 / 急着估报价时查 |
| **`05`** | [05_AI逆向高阶工程与架构协同提示词.md](./05_AI逆向高阶工程与架构协同提示词.md) | H1–H8：WebCrypto/二进制/GraphQL/JWT-Nonce/位运算/高并发/单测/交付打包 | 从“跑通 1 页”升级“工业级交付” |
| **`06`** | [06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md](./06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md) | `Copy as cURL` → `curl_to_spec.py` → 5 大行业全链路流水线 + 10 项自检 | 拿到新站想 60 秒极速启动时用 |
| **`07`** | **本文件 (`07_AI逆向架构师指南_复杂前端排障与团队SOP.md`)** | A1–A6 前沿协议（Vite/SSE/Multipart/时钟/MsgPack/Storage）+ M1–M3 运维 SOP | 遇最新架构或维护多客户老单时用 |

### 配套学习与实战总入口
- **全套 35 案例 (`L1`–`L35`) 总控台与速查矩阵**：[`10_全套29个实战案例索引与按需求速查矩阵.md`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md)（已升级覆盖全部 `L1`–`L35`）
- **前沿架构原理深度指南**：[`11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md`](../02_js_reverse/docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md)
- **前沿 6 大靶场 (`L30`–`L35`)**：[L30 SSE加密流](../02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/README.md) · [L31 Multipart上传加签](../02_js_reverse/cases/L31_multipart_upload_sign_lab/README.md) · [L32 Vite ESM桥接](../02_js_reverse/cases/L32_vite_esm_bundle_lab/README.md) · [L33 时钟漂移自校准](../02_js_reverse/cases/L33_time_window_clock_skew_lab/README.md) · [L34 MessagePack二进制](../02_js_reverse/cases/L34_msgpack_binary_api_lab/README.md) · [L35 Storage动态密钥](../02_js_reverse/cases/L35_storage_stateful_key_lab/README.md)
- **15 关真实 Bug 排错验题场 (`C01`–`C15`)**：[`02_js_reverse/challenges/README.md`](../02_js_reverse/challenges/README.md) · [`reverse_doctor.py`](../02_js_reverse/tools/reverse_doctor.py)
