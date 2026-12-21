# 非标算法与企业协议专题：RC4、XXTEA、gRPC-Web、NDJSON 与 8 关 F12 进阶演练

> 欢迎来到本仓库 **50 关黄金实战体系**的收官专题手册！
> 在第一部分，我们继续带你通关本地离线 Chrome F12 靶场（[`../playground/`](../playground/README.md)）新增的 **Drills 5–8 进阶浏览器演练**；在第二部分，逐一拆解商业接单里虽“冷门但客单价极高”的 **4 大非标密码与流式/RPC 协议**（对应 [`L46`](../cases/L46_hmac_body_stream_chunked_lab/README.md)–[`L50`](../cases/L50_ultimate_polyglot_50th_milestone_lab/README.md) 与 `C23`–`C25`）。

---

## 第一部分：升级版 8 关本地 Chrome F12 靶场（Drills 5–8）操作指南

启动命令不变（前 4 关基础演练见 [`13_浏览器F12实操演练指南与进阶协议专题.md`](./13_浏览器F12实操演练指南与进阶协议专题.md)）：

```powershell
# 启动 8 关离线 Chrome F12 靶场（打开 http://127.0.0.1:8765）
.venv\Scripts\python.exe 02_js_reverse\playground\playground_server.py

# 一键自检全部 8 关接口（0 外网依赖、0 CDN）
.venv\Scripts\python.exe 02_js_reverse\playground\playground_server.py --self-test
```

### Drill 5：JSONP 动态 `<script>` 回调抓包（`/api/drill5/jsonp-stream`）

1. **核心陷阱**：JSONP 不是 XHR 也不是 fetch，它是动态往网页插入 `<script src="...&callback=pgJsonpCb_...">`！所以在 Network 里点 **`Fetch/XHR` 根本看不到它**，必须切到 **`JS`**（或 `All`）标签！
2. **演练动作**：点击页面 **Drill 5** 按钮 → 在 Network `JS` 标签看到带 `callback=pgJsonpCb_...&sign=...` 的请求 → 点 `Initiator` 一眼找到生成 `callback` 与计算 `sign` 的函数（验证改掉 `callback` 名字不重算签名会报 `403`）。

### Drill 6：OB 字符串数组 + 逗号表达式断点求值（`/api/drill6/obf-sign`）

1. **训练目标**：不靠肉眼心算，学会在 DevTools 断住后**框选表达式直接看真值**！
2. **演练动作**：在 Sources 找到 Drill 6 对应的混淆脚本 → 点左下角 **`{}`（Pretty-print）** 展开代码 → 在函数返回行打断点 → 点击 **Drill 6** 暂停后，鼠标框选 `_0xdec(...)` 悬停或粘进 Console 回车，10 秒看穿明文拼接规则！

### Drill 7：GraphQL 单入口多 `operationName` 精准筛选（`/api/drill7/graphql`）

1. **训练目标**：适应现代 React/Apollo 站点“十几个请求全叫同一个 URL”的抓包节奏。
2. **演练动作**：点击 **Drill 7** 按钮，Network 会同时蹦出 **2 条 URL 完全相同的 `POST /api/drill7/graphql`** → 分别点开两者的 **Payload** 对比 `operationName`（`GetConfig` vs `SearchCatalog`），再在顶部筛选框输入 `SearchCatalog` 体会如何瞬间定位带 `X-Gql-Sign` 的核心查询！

### Drill 8：真实浏览器 `Blob URL` `Web Worker` 跨线程调试（`/api/drill8/worker-sign`）

1. **训练目标**：当加密被藏进后台线程导致主线程断不住时，知道去哪抓它！
2. **演练动作**：
   - 先在 Console 注入只读观察 Hook：`const _pm = Worker.prototype.postMessage; Worker.prototype.postMessage = function(d){ console.log("[Worker OUT]", d); return _pm.apply(this, arguments); };`；
   - 点击 **Drill 8** 按钮，立刻看到主线程丢进 Worker 的原始参数，同时可在 **`Sources -> Threads`** 面板观察动态创建的 `Blob URL` Worker 线程！

> **配套实时 AI 教练**：打开 [`../../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md`](../../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md) 中的 **模板 F5**，边练 Drills 5–8 边让 AI 逐帧点评！

---

## 第二部分：4 大冷门高薪非标协议与密码精讲

### 专题 1：非标轻量化密码 `RC4` 与 `XXTEA`（3 秒魔数识别 + 32 位避坑）

不少老牌门户、小游戏后台、物联网与部分政企轻量接口不走 AES，而是手写几十行 **`RC4`** 或 **`XXTEA`** 嵌入前端 JS。因为代码极短，它们常常躲在混淆文件里让人摸不着头脑——其实只要记住下面两个 **3 秒源码指纹**：

| 算法 | 3 秒肉眼辨认指纹 | 加密特性与 Python 移植核心坑 | 对应靶场 & 挑战 |
| :--- | :--- | :--- | :--- |
| **`RC4`** | 源码里连续出现**两个 `for (i = 0; i < 256; i++)` 循环** + 经典 `S[i]` 与 `S[j]` 交换（KSA 初始化 256 字节 S 盒）+ 逐字节 `data[k] ^ S[(S[i] + S[j]) & 255]`（PRGA 密钥流异或） | 流加密（无填充，密文长度 == 明文长度），且**加密与解密是同一个函数**！注意用 UTF-8 原始字节数组处理中文，别拿 JS 字符串字符码直接异或 | [`L49`](../cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md) · [`L50`](../cases/L50_ultimate_polyglot_50th_milestone_lab/README.md) |
| **`XXTEA`** | 源码出现黄金分割常量 **`0x9E3779B9`**（十进制 `2654435769` 或有符号 `-1640531527`）+ 轮数公式 **`Math.floor(6 + 52 / n)`** + 包含 `(z >>> 5 ^ y << 2) + (y >>> 3 ^ z << 4)` 的 `MX` 混合式 | **Python 移植头号坑（`C23`）**：JS 的每步 `>>>`、`<<`、`+` 全是 32 位无符号回绕；Python 必须对**每一步移位与加法都加 `& 0xFFFFFFFF`**，并确认小端 uint32 打包末尾是否写入原始字节长度！ | [`L49`](../cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md) · [`C23`](../challenges/README.md) |

---

### 专题 2：`gRPC-Web (application/grpc-web-text)` 5 字节帧头拆包原理

很多 Go / Java 微服务后台会通过 Envoy 网关直接向浏览器暴露 **`gRPC-Web`** 接口。抓包特征非常明显：URL 像 `POST /pkg.CatalogService/ListItems`，`Content-Type` 是 **`application/grpc-web-text`**，请求和响应体都是 Base64 字符串！

**⚠️ 新手 99% 会踩的坑（对应 `C24`）**：把 Base64 解码后的字节直接喂给 Protobuf 解析器，立刻报解析失败！因为 gRPC-Web 在 Protobuf 外面套了一层 **5 字节定长帧头**：

```text
Base64 解码后的原始字节流 = [数据帧] + [Trailer 状态尾帧]

数据帧（Flags = 0x00）：
  +------+--------------------+---------------------------+
  | 0x00 | 4B Big-Endian Len  |   N 字节标准 Protobuf 体   |
  +------+--------------------+---------------------------+

Trailer 尾帧（Flags = 0x80）：
  +------+--------------------+-------------------------------------------+
  | 0x80 | 4B Big-Endian Len  |  "grpc-status:0\r\ngrpc-message:OK\r\n"   |
  +------+--------------------+-------------------------------------------+
```

- **Python 通用 6 行拆帧循环**（完整双语言实现见 [`../cases/L48_grpc_web_text_frame_lab/README.md`](../cases/L48_grpc_web_text_frame_lab/README.md)）：
  ```python
  import base64, struct

  def parse_grpc_web_text(b64_body: str) -> list[tuple[int, bytes]]:
      raw, pos, frames = base64.b64decode(b64_body), 0, []
      while pos + 5 <= len(raw):
          flags, length = struct.unpack(">BI", raw[pos:pos + 5])
          frames.append((flags, raw[pos + 5:pos + 5 + length]))
          pos += 5 + length
      return frames  # flags==0x00 取 Protobuf 数据，flags==0x80 验 grpc-status:0
  ```

---

### 专题 3：`Transfer-Encoding: chunked` & 加密 `NDJSON` 逐行流式响应

大批量导出或流式搜索接口常返回 `Content-Type: application/x-ndjson`（每行一个独立 JSON，用 `\n` 分隔），并配合 HTTP `Transfer-Encoding: chunked` 边算边吐：

1. **为什么 `resp.json()` 会爆 `JSONDecodeError: Extra data`？** 因为 `{"seq":1,...}\n{"seq":2,...}\n` 是多条拼接的 JSON，不是一个 JSON 数组！
2. **为什么直接对网络收到的每个 `chunk` 调用 `json.loads()` 会随机报错？** 因为 TCP/HTTP 分块边界随时可能把一行 JSON 从中间拦腰截断！
3. **工程标准解法**：维护一个 `buf = b""` 缓冲区，每收到一段 bytes 就 `buf += chunk`，循环 `while b"\n" in buf: line, buf = buf.split(b"\n", 1)` 取出完整一行 → 逐行验 `mac` + AES 解密 → 读到末尾 `trailer` 行校验总条数与 SHA-256 摘要（详见 [`../cases/L46_hmac_body_stream_chunked_lab/README.md`](../cases/L46_hmac_body_stream_chunked_lab/README.md)）。

---

### 专题 4：浏览器指纹哈希原理认知与严格合规边界

现代 Web 应用常在前端采集一组静态/渲染特征（如 `screen.width/height`、`Intl.DateTimeFormat().resolvedOptions().timeZone`、`navigator.language`、`canvas.toDataURL()` 渲染摘要等），拼接后算一个确定性哈希 `fpHash = SHA256(...)`，并在会话初始化时向后端登记，用来检测同一会话期间客户端环境是否发生异常突变。

- **技术原理学习重点**（见隔离沙箱实验 [`../cases/L47_browser_fingerprint_canvas_audio_study_lab/README.md`](../cases/L47_browser_fingerprint_canvas_audio_study_lab/README.md)）：
  1. 理解为什么 `Proxy` 监控器能一眼列出脚本究竟读取了哪几个环境 getter；
  2. 理解合法合规采集时，在同一个 `Session` 生命周期内保持固定一致的客户端参数，就能避免触发无谓的会话过期重置。
- **⛔ 严正合规边界声明**：
  - 本专题与 `L47` 严格限于**本地隔离沙箱原理认知与合法授权接口的会话一致性排查**；
  - **严禁将指纹伪造用于绕过任何商业反爬风控、人机验证码（滑块/点选/Turnstile/reCAPTCHA）或未授权访问控制**——商业接单遇到此类拦截请严格遵守红灯止损原则！

---

## 第三部分：50 关大满贯导航直达

- 逐行加密 NDJSON 流式分块实战：[`../cases/L46_hmac_body_stream_chunked_lab/README.md`](../cases/L46_hmac_body_stream_chunked_lab/README.md)
- 浏览器指纹机理与 Proxy 观测教学实验：[`../cases/L47_browser_fingerprint_canvas_audio_study_lab/README.md`](../cases/L47_browser_fingerprint_canvas_audio_study_lab/README.md)
- `gRPC-Web` 5 字节帧头 + Protobuf + Trailer 实战：[`../cases/L48_grpc_web_text_frame_lab/README.md`](../cases/L48_grpc_web_text_frame_lab/README.md)
- `RC4` & `XXTEA (0x9E3779B9)` 非标密码双向还原：[`../cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md`](../cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md)
- **第 50 关多协议大满贯综合压轴**：[`../cases/L50_ultimate_polyglot_50th_milestone_lab/README.md`](../cases/L50_ultimate_polyglot_50th_milestone_lab/README.md)
- 25 关互动排错挑战场（含 `C21`–`C25`）：[`../challenges/README.md`](../challenges/README.md)
- 非标算法与 50 关毕业提示词总典（模板 F1–F6）：[`../../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md`](../../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md)
- 回到全仓 **50 案例 + 25 挑战 + 8 关 F12 靶场** 终极总控台：[`10_全套29个实战案例索引与按需求速查矩阵.md`](./10_全套29个实战案例索引与按需求速查矩阵.md)
