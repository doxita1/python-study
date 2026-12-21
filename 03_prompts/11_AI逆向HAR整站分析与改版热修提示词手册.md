# AI 逆向 HAR 整站分析与改版热修提示词手册（`L51`–`L55` + `har_analyzer` + 10 关 F12）

> **定位**：面向真实接单的**“整站抓包筛靶 + 冷门密码与高级二进制排坑 + 目标站改版 15 秒热修 + 10 关离线 Chrome F12 实战终极闭环”**专属提示词手册！
> - **模板 R1**：联动全新 [`toolkit/har_analyzer.py`](../02_js_reverse/toolkit/har_analyzer.py)，10 秒从 100 条整站 `.har` 抓包里自动过滤静态噪音、全量脱敏凭证、自动串联 `/init -> /list` 依赖并让 AI 画出整站逆向作战地图；
> - **模板 R2–R4**：直击 3 类现代高频硬骨头——`OAuth2 + PKCE (S256)` 与 `Ed25519` 确定性签名（`L51`–`L52`）、`AES-CFB (segment_size=128)` / `AES-OFB` / `ZeroPadding` 跨语言巨坑（`L53`）、Protobuf `ZigZag` 有符号整数 + `float`/`double` + `packed repeated` 进阶线型解码（`L54`）；
> - **模板 R5**：掌握生产维护必杀技——SourceMap (`.js.map` Base64-VLQ) 源码还原定位 & 目标网站前端 `v1 -> v2` 改版 15 秒外科手术式 Diff 热修（`L55`）；
> - **模板 R6**：配合升级至 **10 关的离线 Chrome F12 靶场（Drills 9–10）** 实战浏览器原生 SSE 流式解密与内联 WebAssembly 线性内存断点观察！
> - 配套深度手册：[`15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`](../02_js_reverse/docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md) · [`10_全套实战案例索引与按需求速查矩阵`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md)

---

## 一、6 套 HAR 整站分析、进阶加密与改版热修提示词模板（`R1`–`R6`）

> **安全与合规底线**：导出 `.har` 后**严禁直接把原始 `.har` 文件喂给任何外部 AI**！请务必先用本地离线脚本 [`har_analyzer.py`](../02_js_reverse/toolkit/har_analyzer.py) 自动滤除静态噪音并 **100% 脱敏 `Cookie` / `Set-Cookie` / `Authorization` / `Token` / `X-Api-Key`**；本手册所有模板严格限定于**合法公开数据采集、教学研究与个人已交付项目的合规维护**，**严禁用于验证码破解、商业 WAF 绕过或未授权侵入**。

---

### 模板 R1 · 整站 `.har` 多接口链路分析提示词（联动 `toolkit/har_analyzer.py`）

#### 【使用时机】
面对一个刚打开的陌生单页应用（SPA），Chrome `Network` 面板瞬间刷出 80–200 条请求——图片、CSS、字体、埋点、预检、初始化、鉴权、业务列表混作一团，你完全分不清**“哪个才是真正要抓的数据接口？谁是前置拿公钥/时间戳的 `/init` 接口？哪些 `Cookie` 是服务端种的 `HttpOnly` 免逆向？”**时，用这套模板配合 `har_analyzer.py` 30 秒看清全局！

```powershell
# 在 Chrome DevTools -> Network 右键选 "Save all as HAR with content" 保存为本地 capture.har，再脱敏分析：
.\.venv\Scripts\python.exe 02_js_reverse\toolkit\har_analyzer.py --har capture.har
```

#### 【最小原材料】
1. 仅粘贴 `har_analyzer.py` 终端输出的**已自动脱敏 Markdown/文本报告**（已剔除静态资源并把所有真实凭证替换为 `[MASKED]`）；
2. 一句话说明你要采集的业务目标（例如：“采集商品列表的标题、价格、库存”）。

#### 【直接复制给 AI 的提示词】
````text
我用 Chrome Network 导出了整站抓包 `.har`，并已通过本仓库离线脚本 `02_js_reverse/toolkit/har_analyzer.py` 自动过滤掉图片/CSS/埋点且完成 100% 凭证脱敏。
请参考本仓库 `02_js_reverse/docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`，帮我用 30 秒画出整站多接口逆向作战地图！

【我的合法业务采集目标】
- 目标页面数据：【例如：商品列表页的标题、价格、更新时间，分页翻取】

【`har_analyzer.py` 脱敏整站分析报告】
```text
【完整粘贴 har_analyzer.py 输出的脱敏报告（确认无真实 Cookie/Authorization）】
```

【请严格按以下 4 项输出分诊结论】
1. **红黄绿灯先验判定**：基于报告里的状态码、Header 特征、是否出现 `HttpOnly` 或商业风控盾特征，给出先验评估（若疑似商业 WAF/人机验证红灯站点，立刻提醒我停损！）；
2. **多接口调用依赖链（Dependency Graph）**：按先后顺序标出：
   - **前置初始化接口**（如 `/init`、`/pubkey`、`/server-time`、`/oauth/token`）；
   - **核心业务数据接口**（真正返回目标数据的接口）；
   - **可忽略噪音接口**（埋点、心跳、配置项）；
3. **参数与 Cookie 逆向清单（做减法！）**：
   - 明确列出**必须逆向的动态加密字段**（如 `X-Sign`、`token`、加密 `data`）及初步算法特征；
   - 明确标出**免逆向字段**（服务端 `Set-Cookie` 带 `HttpOnly` 的会话 Cookie、可直接 `Session` 自动透传的参数）；
   - 若报告提示存在 `.js.map` / `sourceMappingURL`，直接提醒我优先转用模板 R5；
4. **下一步 F12 最快 1 步定位动作**：告诉我接下来在 DevTools 里应该给哪个精确 URL 下 XHR 断点，以及需要扣哪一小段 JS 回来给你！
````

#### 【实战避坑提醒】
- **绝对红线**：原始 `.har` 文件里完整存着你的登录 `Cookie`、`Authorization: Bearer` 甚至请求体明文密码！**永远先跑 `har_analyzer.py` 检查无明文凭证后**，只把脱敏摘要发给 AI，且**绝不要把 `.har` 文件留在仓库目录或提交到 Git**！

---

### 模板 R2 · `OAuth2 + PKCE (S256)` 授权流与 `Ed25519` 确定性数字签名还原提示词

#### 【使用时机】
抓现代开放平台、云服务控制台、金融/Web3 或前后端分离 SPA 时，遇到两类新一代标准鉴权：
1. **场景 A（`OAuth2 + PKCE S256`）**：看到 `/oauth/authorize` 带 `code_challenge` + `code_challenge_method=S256` + `state`，随后 `POST /oauth/token` 提交 `code` + `code_verifier` 换取 `access_token`（稍微写错一个 `=` 填充就直接报 `HTTP 400 invalid_grant`！）；
2. **场景 B（`Ed25519` 分离式签名）**：请求头带固定 **64 字节（128 位 Hex 或 86–88 位 Base64）** 的非对称签名，且**同一条请求签名两次得到完全一模一样的字节**（不像 ECDSA 每次随机跳变！）。

#### 【最小原材料】
1. **若为 OAuth2 + PKCE**：3 步脱敏请求路径与参数结构（`/oauth/authorize` → `/oauth/token` → `/api/...`）+ 前端生成 `code_verifier` / `code_challenge` 的 15–40 行 JS；
2. **若为 Ed25519**：1 组本地测试公私钥（或测试向量）、待签规范串拼接规则 JS（20–60 行）、以及 1 组浏览器/Node 产出的 64 字节签名样本。

#### 【直接复制给 AI 的提示词】
````text
我遇到了现代标准鉴权场景：【二选一：A. OAuth2 + PKCE (S256) 三步授权流 / B. Ed25519 确定性非对称签名】。
请参考本仓库 `02_js_reverse/cases/L51_oauth2_pkce_spa_flow_lab/`（OAuth2+PKCE）与 `02_js_reverse/cases/L52_ed25519_detached_sig_lab/`（Ed25519），帮我写出零误差的纯 Python 实现并做 Python == Node 字节级对拍！

【抓包流程与核心前端代码（已脱敏，严禁贴真实私钥/生产 Token）】
- 协议类型与接口路径：`【例如 GET /oauth/authorize -> POST /oauth/token -> GET /api/me/orders，或 POST /api/v1/tx + X-Ed25519-Sig】`
- 核心签名/PKCE 生成 JS（15~60 行）：
```javascript
【粘贴前端生成 code_challenge / state 或调用 Ed25519 签名的核心 JS】
```
- 固定测试样本（脱敏/本地测试向量）：
  - 输入（`code_verifier` 或待签规范串）：`【...】`
  - 浏览器/JS 期望输出（`code_challenge` 或 64B 签名 Hex/Base64）：`【...】`

【请严格按以下 4 步诊断并输出代码】
1. **关键编码与防坑核查**：
   - 若为 **OAuth2 + PKCE (S256)**：严格检查 **`Base64URL` 无填充编码**——`base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")`（明确排查 `+`/`/` 是否替换成 `-`/`_`、末尾 `=` 是否彻底剥离！），同时检查 `state` 原样透传与一次性授权码 `code` 不可复用；
   - 若为 **Ed25519**：检查私钥/公钥格式（原始 32 字节 raw seed vs PKCS8/SPKI PEM）、消息编码（UTF-8 原始字节，**注意 Ed25519 内置 SHA-512，不要在外部多做一次 SHA-256**，除非前端代码显式预哈希！）；
2. **纯 Python 实现**：
   - PKCE 仅用标准库 `hashlib` + `base64` + `secrets`；
   - Ed25519 使用 `cryptography.hazmat.primitives.asymmetric.ed25519` 实现零误差签名与验签（与 Node 内置 `crypto.sign(null, ...)` / `crypto.verify(null, ...)` 100% 确定性字节一致）；
3. **反向坑位验证**：给我一段简短自测断言——验证固定输入下 **Python == JS 逐字节一致**（且在 PKCE 场景下展示带上 `=` 填充为何会导致比对失败）；
4. 给出安全对接 `01_crawler_starter` 会话刷新的最小封装建议（所有密钥/凭据一律从 `.env` 读取）。
````

#### 【实战避坑提醒】
- **PKCE 最高发 400 坑**：直接调用 `base64.b64encode(...)` 既保留了 `+`/`/` 又带着末尾的 `=`，服务端按 RFC 7636 校验必报 `HTTP 400 invalid_grant`！必须用 **`urlsafe_b64encode(...).rstrip(b"=")`**。
- **Ed25519 vs ECDSA 一秒辨别**：对相同输入和同一把私钥签名两次——**每次结果都变**的是 ECDSA（对应 `L42`），**每次 64 字节完全一模一样**的是确定性 Ed25519（对应 `L52`），而且 Ed25519 **没有 DER vs P1363 转换坑**，天然省心！

---

### 模板 R3 · 冷门对称模式排坑：`AES-CFB (segment_size=128)` / `AES-OFB` / `ZeroPadding` 跨语言对齐提示词

#### 【使用时机】
你已经确认算法是标准 AES（密钥 16/24/32 字节、IV 16 字节也全对），但用 Python `pycryptodome` 写出来后：
- 看到 JS 里写着 **`CryptoJS.mode.CFB`**，结果 Python `AES.new(key, AES.MODE_CFB, iv)` 只有前几个字节像那么回事、后面全乱码；
- 或看到 JS 里写着 **`CryptoJS.mode.OFB`**；
- 或看到 JS 里写着 **`CryptoJS.pad.ZeroPadding`**，结果 Python `unpad(pt, 16, style="pkcs7")` 直接炸出 **`ValueError: Padding is incorrect`**！

#### 【最小原材料】
1. 前端包含 `CryptoJS.AES.encrypt/decrypt`（或 `mode` / `padding` 配置）的 15–50 行核心 JS；
2. 1 组含中文的固定测试样本（Key、IV、明文 JSON、浏览器/JS 真实密文 Hex/Base64）。

#### 【直接复制给 AI 的提示词】
````text
我遇到了冷门对称加密模式的 Python (`pycryptodome`) 与前端 `CryptoJS` 跨语言对不齐问题：【勾选：AES-CFB / AES-OFB / AES-CBC + ZeroPadding】！
请参考本仓库 `02_js_reverse/cases/L53_aes_cfb_ofb_and_zero_padding_lab/`，帮我逐项排坑并写出 100% 字节级一致的 Python 双向加解密代码！

【前端 JS 加密/解密片段（15~50 行）】
```javascript
【粘贴含 CryptoJS.mode.CFB / OFB 或 CryptoJS.pad.ZeroPadding 的 JS 代码】
```

【浏览器固定对拍样本（已脱敏）】
- Key（及编码，UTF-8/Hex）：`【...】`
- IV（及编码，UTF-8/Hex）：`【...】`
- 明文样本（含中文更佳）：`【例如 {"page":1,"city":"上海"}】`
- 浏览器真实密文（Hex/Base64）：`【...】`

【请严格按以下 4 项排查与实现】
1. **定位 3 大跨语言隐形巨坑**：
   - **`AES-CFB` 分段位宽坑**：明确核查 `pycryptodome` 是否把默认的 `segment_size=8` 改成了 **`segment_size=128`**（`AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)`），以 100% 对齐 `CryptoJS.mode.CFB` / OpenSSL `aes-128-cfb`！
   - **`AES-OFB` 流模式校验**：确认无填充直接流加密（`AES.new(key, AES.MODE_OFB, iv=iv)`），密文字节长度 == 明文 UTF-8 字节长度；
   - **`ZeroPadding` 非 PKCS7 坑**：严禁对 `ZeroPadding` 调用 `unpad(..., style="pkcs7")`！给出正确的 16 字节对齐零填充函数（注意核实“明文刚好是 16 字节整数倍时，`CryptoJS.pad.ZeroPadding` 是否不额外追加 16 个 `\x00`”）以及解密后 `rstrip(b"\x00")` 还原 UTF-8 JSON；
2. **输出纯 Python `encrypt` / `decrypt` 函数**（使用 `Crypto.Cipher.AES`）；
3. **给出与 `CryptoJS` 固定样本的逐字节断言**（包含中文 UTF-8 与 16 字节边界测试）；
4. 如果我有实测差异，附带用 `02_js_reverse/toolkit/diff_debugger.py` 快速比对十六进制的命令。
````

#### 【实战避坑提醒】
- **`segment_size=128` 救命口诀**：在 `pycryptodome` 里，**`MODE_CFB` 的默认参数是 `segment_size=8`（CFB-8）**，而几乎所有前端库（`CryptoJS` / Node `crypto` `aes-128-cfb` / Java `AES/CFB/NoPadding`）默认全都是 **CFB-128**！只要忘了写 `segment_size=128`，密文从第 2 个字节开始就会彻底雪崩！
- **`ZeroPadding` 特别注意**：如果解密后的数据是纯文本/JSON，`decrypted.rstrip(b"\x00").decode("utf-8")` 非常安全；但如果是二进制图片/压缩包，盲目 `rstrip(b"\x00")` 可能误删末尾合法零字节——此时应查看外层协议是否携带原始长度字段。

---

### 模板 R4 · Protobuf 进阶线型反推提示词（`ZigZag` 有符号整数 + `float`/`double` + `packed repeated`）

#### 【使用时机】
抓到二进制 `application/x-protobuf` / WebSocket / gRPC 接口，但你用基础 Varint 解码脚本解析出来的数字全怪怪的：
- 页面上明明显示价格涨跌 **`-42`**，你的基础 Varint 脚本却解出个 **`83`**（这就是 **ZigZag `sint32`/`sint64`**！）；
- 页面显示经纬度 **`31.230416`** 或评分 **`9.5`**，抓包里却对应 8 字节（Wire Type `1` `double`）或 4 字节（Wire Type `5` `float`）小端序 IEEE 754 浮点数；
- 一个 Wire Type `2`（Length-delimited）字段既不是 UTF-8 字符串，又解不成子消息，里面其实挤着一串连续的 **`packed repeated uint32`** 数组！

#### 【最小原材料】
1. 1–2 条完整二进制请求体或响应体的 Hex（已脱敏）；
2. 页面上实际展示出来的对应明文值（尤其是**负数、小数/经纬度、整数列表**，用来给 AI 做反推锚点！）；
3. 如有前端编译后的 `protobufjs` / `google-protobuf` 编解码片段（20–80 行），一并贴出。

#### 【直接复制给 AI 的提示词】
````text
我抓到了包含进阶 Protobuf 线型编码的二进制帧，基础 Varint 解码器把负数和浮点数全都解歪了！
请参考本仓库 `02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/`，帮我逐字节解剖 Hex 线型并写出零外部依赖的纯 Python 双向编解码器！

【原始二进制样本（Hex，已脱敏）】
```text
【粘贴原始 Hex，例如 08 53 11 ...】
```

【页面对应的真实业务明文（用于精准映射字段号与类型！）】
- 疑似有符号整数（负数/涨跌值）：`【例如 delta = -42, offset = -1024】`
- 疑似浮点数（经纬度/评分/单价）：`【例如 lat = 31.230416, lng = 121.473701, score = 9.5】`
- 疑似整数数组/标签 ID 列表：`【例如 tag_ids = [101, 205, 309, 412]】`
- 字符串字段：`【例如 title = "示例商品"】`

【可选：前端 Protobuf 编解码片段（20~80 行）】
```javascript
【如有则粘贴 reader.sint32() / reader.double() / reader.float() / packed 数组代码，没有则写"无"】
```

【请严格按以下 4 步完成解剖与编码】
1. **逐字节 Tag + Wire Type 拆解表**：列出每个字段的 `Tag = (field_num << 3) | wire_type`、原始 Hex 切片和推导出的 Protobuf 字段类型：
   - **WT=0 (`sint32`/`sint64`)**：演示 **ZigZag 编解码公式**（编码 `(n << 1) ^ (n >> 31)`，解码 `(u >> 1) ^ -(u & 1)`），核对原始无符号 Varint 如何准确还原出负数；
   - **WT=1 (`double`, 8B 小端)** & **WT=5 (`float`, 4B 小端)**：用 `struct.unpack("<d", ...)` / `struct.unpack("<f", ...)` 精确验算小数；
   - **WT=2 (`packed repeated`)**：拆分长度前缀后的连续 Varint 字节流，还原整数数组；
2. **输出等价 `.proto`（proto3）Schema 草案**；
3. **输出零外部依赖的纯 Python `encode_message()` 与 `decode_message()` 函数**（与 Node `DataView` / `Buffer` 100% 字节级一致）；
4. **往返（Round-Trip）断言**：用我给的样本做 `decode -> encode == 原始 Hex` 严格断言，确认 1 个字节都不差！
````

#### 【实战避坑提醒】
- **一眼认出 ZigZag `sint32` 的小技巧**：在 Protobuf ZigZag 映射里，正负数交替排成 `0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, 2 -> 4, ..., -42 -> 83`——只要你看到页面上是小负数 `-k`，而普通 Varint 解出来恰好等于 **`2*k - 1`**，100% 就是 `sint32`/`sint64`！
- **JS 与 Python 的浮点字节序**：Protobuf 规定 `float`/`double` 永远是 **小端序（Little-Endian）**，Python 用 `<f` / `<d`，JS `DataView` 第二个参数必须传 `true`（`setFloat64(0, val, true)`），忘了传 `true` 会变成大端序直接解出天文数字！

---

### 模板 R5 · SourceMap (`.js.map`) 源码还原 & 网站前端 `v1 -> v2` 改版 15 秒外科手术式热修提示词

#### 【使用时机】
遇到以下两个极其真实的生产提效/救火场景：
1. **场景 A（捡到宝了！目标站泄露 `.js.map`）**：在 Chrome DevTools 或 `har_analyzer.py` 报告里看到 JS 文件末尾带着 `//# sourceMappingURL=app.xxx.js.map` 且能正常访问——直接还原真实源码文件、变量名与精确行号，**不用跟压缩成一行的 `a,b,c,d` 死磕**！
2. **场景 B（老订单突然全挂 `HTTP 403`！）**：昨天还好好的交单爬虫，今天突然全线返回 `403 Invalid Signature`！对比一看，目标网站前端发了新版本（`v1 -> v2`），把盐值、签名 Header 名或版本号参数悄悄改了一两处——用这套模板 **15 秒外科手术式精准热修**，绝不重头重写！

#### 【最小原材料】
1. **场景 A（SourceMap 定位）**：报错/断点的压缩代码坐标 `(line, column)` + 对应的 `.js.map` 关键片段（或用本仓库 `L55` 的 `sourcemap_vlq.py` 解码出的映射信息与对应源码函数）；
2. **场景 B（`v1 -> v2` 改版热修）**：你以前保存的旧版 `v1` 核心加密函数（30–80 行）+ 今天从 F12 新扣出的新版 `v2` 对应函数（30–80 行）+ 1 组新版浏览器真实请求与签名样本（已脱敏）。

#### 【直接复制给 AI 的提示词】
````text
【选择场景：A. SourceMap (.js.map) 源码定位 / B. 目标站前端 v1 -> v2 改版导致老爬虫突然 403，急需 15 秒最小热修】
请参考本仓库 `02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/`（含 `sourcemap_vlq.py` 与 `v1 -> v2` Diff 实战）帮我快速定位并最小改动修复！

【旧版正常工作的 v1 核心代码（Python 或旧 JS，30~80 行）】
```text
【粘贴旧版 v1 正常跑通的签名代码（若是场景 A，贴压缩代码行列号及 .js.map 映射信息）】
```

【今日新抓取的 v2 核心 JS（30~80 行）】
```javascript
【粘贴网站改版后新扣出的 v2 对应 JS 代码】
```

【新版 v2 浏览器固定对拍样本（已脱敏）】
- 新请求路径与签名头：`【例如 GET /api/v2/items | X-Sig-V2: ...】`
- 固定参数与时间戳：`【...】`
- 新版浏览器真实签名：`【...】`

【请严格执行外科手术式 Diff 与热修输出】
1. **忽略变量名混淆，只做逻辑级 Diff**：逐项列出 `v1 -> v2` 真正改动的点（例如：接口路径变化、盐值常量变化、新增版本号参数 `ver=2`、Header 名称变化、拼接顺序或摘要算法变更）；
2. **明确指出无需改动的部分**：告诉我原有爬虫的哪些模块（解析、清洗、存储、并发框架）完全不用动；
3. **输出最小热修补丁（Minimal Patch）**：只修改受影响的签名函数与请求头，并给出 **Python 补丁版 == `NodeRunner(v2.js)`** 的固定样本双向断言；
4. **防下次改版预案**：教我把此次变动字段抽成配置常量/版本化校验日志，下次目标站再升级 `v3` 时 1 分钟内就能发出精准告警！
````

#### 【实战避坑提醒】
- **接单交付一定要存档「v1 黄金快照」**：每次交付一个逆向单，务必把你当年扣出的**旧版核心 50 行 JS** 和 **1 组固定 Golden Fixture 样本**留档在自己的本地备忘里！网站改版时有 `v1` 和 `v2` 两份代码一做 Diff，AI 15 秒就能圈出改动的那 2 个常量；如果没有留旧版，就得重新翻整站源码！
- **SourceMap 小提醒**：并不是所有线上站都会暴露 `.js.map`（多数成熟生产构建会关闭它），但只要 `har_analyzer.py` 或 JS 末尾亮出了 `sourceMappingURL`，第一时间检查它往往能省下 90% 的调试时间！

---

### 模板 R6 · 10 关离线 Chrome F12 靶场（Drills 9–10：原生 SSE 流 + 内联 WASM 线性内存）实时联调教练提示词

#### 【使用时机】
你已经用 [09 模板 P1](./09_AI逆向进阶协议与浏览器联调实战提示词.md#模板-p1--配合本地离线-f12-靶场02_js_reverseplayground的实时手把手浏览器联调教练) 打通了 Drills 1–4、用 [10 模板 F5](./10_AI逆向非标算法与全栈50关毕业提示词总典.md#模板-f5--升级版-8-关本地-chrome-f12-靶场drills-58jsonp--ob--graphql--blob-worker实时私教提示词) 打通了 Drills 5–8，现在要攻克最新升级的 **终极两关（Drills 9–10）**，亲手在真实 Chrome DevTools 里看懂 **浏览器原生加密 SSE 流** 和 **浏览器内联 WebAssembly 线性内存**！

```powershell
.\.venv\Scripts\python.exe 02_js_reverse\playground\playground_server.py
```

#### 【最小原材料】
1. 已在 Chrome 打开 `http://127.0.0.1:8765` 并定位到 **Drill 9（SSE 加密流）** 或 **Drill 10（内联 WASM 线性内存签名）**；
2. 你当前在 Chrome DevTools 看到的现象（Network 响应头、流式 `event: chunk` 内容、`Sources` 面板中加载的 `wasm_drill.js` 或 `wasm://` 模块）。

#### 【直接复制给 AI 的提示词】
````text
我正在挑战本仓库 100% 离线 Chrome F12 靶场 `http://127.0.0.1:8765` 的终极两关：【二选一：Drill 9 (浏览器原生 fetch SSE 加密流与逐帧解密) / Drill 10 (浏览器内联 WebAssembly.instantiate 线性内存计算 X-Wasm-Token)】！
（配套靶场在 `02_js_reverse/playground/`，操作精讲见 `02_js_reverse/docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`。）

【我当前在 Chrome F12 看到的画面】
- 【粘贴你在 Network / Sources 面板看到的请求头、流帧片段或暂停位置】

【严格 1 对 1 实时教练规则】
1. **每次只给我 1 步精准点击/观察指令**：
   - 若选 **Drill 9**：指导我在 Network 里核对 `Content-Type: text/event-stream` 与签名头 `X-Stream-Sign`，观察 3 帧增量加密 `event: chunk` 如何逐步到达并在前端 JS 里被逐条解密渲染；
   - 若选 **Drill 10**：指导我在 `Sources` 里打开 `static/wasm_drill.js`，在 `WebAssembly.instantiate(...)` 之后的内存写入/导出函数调用处下断点，并在 Console 里用 `new Uint8Array(memory.buffer, ptr, len)` 亲眼读取 WASM 线性内存里的明文输入与输出字节！
2. **严禁直接剧透最终源码和答案**，等我把亲手在 F12 查到的真实数值发给你，再解锁下一步；
3. 本关通关后，告诉我它对应的本仓库完整靶场（`L30` / `L44`）与巩固自检命令！
````

#### 【实战避坑提醒】
- **Drill 9 看不到 `EventStream` 标签别慌**：Chrome DevTools 的 `EventStream` 专属标签通常只对 `new EventSource(...)` 显示；如果页面用的是 `fetch()` + `ReadableStream` 读取 `text/event-stream`（因为需要携带自定义签名头 `X-Stream-Sign`，而原生 `EventSource` 不能加自定义请求头！），直接在 Network 点开 `Response` 标签并在 `fetch` 的 `reader.read()` 循环处下断点就能清晰看到每一帧明文与密文！
- **Drill 10 看 WASM 内存最省力姿势**：别去硬啃 `.wat` 汇编！在 JS 胶水代码把字符串写进 `WebAssembly.Memory` **前后各下 1 个断点**，用 `new TextDecoder().decode(new Uint8Array(mem.buffer, ptr, len))` 瞬间把输入输出全看穿！

---

## 二、`03_prompts/` 全套 12 份提示词体系（`00`–`11`）终极总览

至此，本仓库 `03_prompts/` 已形成 **12 册完整闭环的 AI 辅助 JS 逆向与爬虫接单提示词体系**，全面对应 `02_js_reverse/` 的 **55 个可运行靶场 (`L1`–`L55`) + 25 关交互排错 (`C01`–`C25`) + 10 关离线 Chrome F12 靶场 + `har_analyzer.py` + 16 册深度手册 (`docs/00`–`15`)**：

| 编号 | 提示词手册 | 核心武器 | 最佳使用时机 |
| :---: | :--- | :--- | :--- |
| **`00`** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) | 红黄绿灯接单矩阵、30 秒识红灯、防翻车 5 条铁律 | 每次评估新单前必看 |
| **`01`** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) | 脚手架约束头 + 常规静态/API/监听/下载/清洗/安检 | 80% 常规单与清洗交付 |
| **`02`** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) | 黄金 4 步法 + 11 套核心逆向积木模板 + `spa2` 演练 | JS 逆向按步骤查标准模板 |
| **`03`** | [03_JS逆向分场景AI实战案例集.md](./03_JS逆向分场景AI实战案例集.md) | 60 秒脱敏清单 + 6 大高频场景多轮对话剧本 + 8 大追问神句 | 第一次跟 AI 多轮配合实战 |
| **`04`** | [04_JS逆向AI提示词速查卡与报错急救手册.md](./04_JS逆向AI提示词速查卡与报错急救手册.md) | 1 分钟选卡表 + 新手 15 大高频报错急救包 + 5 分钟逆向报价 | 报错急救 / 快速估工时报价 |
| **`05`** | [05_AI逆向高阶工程与架构协同提示词.md](./05_AI逆向高阶工程与架构协同提示词.md) | H1–H8：WebCrypto/二进制/GraphQL/JWT/位运算/高并发/单测/交付 | 升级高并发与工业级交付 |
| **`06`** | [06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md](./06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md) | `Copy as cURL` → `curl_to_spec.py` → 5 大行业流水线 + 10 项自检 | 拿到单接口 60 秒发车 |
| **`07`** | [07_AI逆向架构师指南_复杂前端排障与团队SOP.md](./07_AI逆向架构师指南_复杂前端排障与团队SOP.md) | A1–A6（Vite/SSE/Multipart/时钟/MsgPack/Storage）+ M1–M3 运维 SOP | 遇现代前沿架构或长期运维 |
| **`08`** | [08_AI辅助代码精读与逐行反编译提示词指南.md](./08_AI辅助代码精读与逐行反编译提示词指南.md) | T1–T5 逐行精读与前沿专题 + T6 苏格拉底逆向私教模式 | 看懂混淆源码、练成独立功底 |
| **`09`** | [09_AI逆向进阶协议与浏览器联调实战提示词.md](./09_AI逆向进阶协议与浏览器联调实战提示词.md) | P1 离线 F12 靶场教练（Drills 1–4）+ P2–P6 企业进阶协议 | 实操 F12 靶场与攻克 SigV4/ECDSA/WASM |
| **`10`** | [10_AI逆向非标算法与全栈50关毕业提示词总典.md](./10_AI逆向非标算法与全栈50关毕业提示词总典.md) | F1–F4（NDJSON/指纹观测/gRPC-Web/RC4/XXTEA）+ F5（Drills 5–8）+ F6 求职接单 | 攻克冷门非标单与求职变现 |
| **`11`** | **本文件 (`11_AI逆向HAR整站分析与改版热修提示词手册.md`)** | R1 整站 HAR 分析 + R2–R4（PKCE/Ed25519/CFB-128/ZigZag）+ R5 改版热修 + R6（Drills 9–10） | 整站抓包筛靶与生产改版救火 |

### 55 关 + HAR 分析 + 10 关离线 F12 一键验证命令

```powershell
# 1. 一键体验整站 HAR 过滤、100% 脱敏与链路体检自测
.\.venv\Scripts\python.exe 02_js_reverse\toolkit\har_analyzer.py --self-test

# 2. 启动 10 关 100% 离线 Chrome F12 靶场（含全新 Drill 9 SSE + Drill 10 WASM，http://127.0.0.1:8765）
.\.venv\Scripts\python.exe 02_js_reverse\playground\playground_server.py

# 3. 全套 55 个实战案例一键回归（断网环境加 --skip-network 跑 52 个本地靶场）
.\.venv\Scripts\python.exe 02_js_reverse\tools\run_all_cases.py --skip-network

# 4. 全仓库终极健康体检（16 册文档 / 55 个靶场 / 25 关闯关 / 10 关 F12 / 12 册提示词 / HAR 分析器）
.\.venv\Scripts\python.exe 02_js_reverse\tools\reverse_doctor.py --full
```

- **整站 HAR 分析器与 10 关离线 F12 靶场**：[`toolkit/har_analyzer.py`](../02_js_reverse/toolkit/har_analyzer.py) · [`playground/README.md`](../02_js_reverse/playground/README.md)
- **全套 55 案例总控台 & HAR/SourceMap/冷门加密专题手册**：[`10_全套29个实战案例索引与按需求速查矩阵.md`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md) · [`15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`](../02_js_reverse/docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)
- **Wave 10 进阶实战 5 大实验室 (`L51`–`L55`)**：[L51 OAuth2+PKCE授权流](../02_js_reverse/cases/L51_oauth2_pkce_spa_flow_lab/README.md) · [L52 Ed25519确定性签名](../02_js_reverse/cases/L52_ed25519_detached_sig_lab/README.md) · [L53 AES-CFB128/OFB/ZeroPadding](../02_js_reverse/cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md) · [L54 Protobuf ZigZag/浮点/Packed](../02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/README.md) · [L55 SourceMap与v1→v2改版热修](../02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/README.md)
- **25 关交互排错场与仓库总入口**：[`02_js_reverse/challenges/README.md`](../02_js_reverse/challenges/README.md) · [`02_js_reverse/README.md`](../02_js_reverse/README.md)
