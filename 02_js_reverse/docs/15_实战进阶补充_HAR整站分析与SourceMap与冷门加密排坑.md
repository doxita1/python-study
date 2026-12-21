# 实战进阶补充：HAR 整站分析、SourceMap 热修与冷门加密排坑

> 当你的接单从“单接口实验”升级到**真实复杂网站（动辄 80+ 条混合请求、前置链路隐藏、冷门对称模式、以及上线后网站突然改版）**时，本手册为你补齐最后 3 块顶级实战拼图：
> 1. 用 [`../toolkit/har_analyzer.py`](../toolkit/har_analyzer.py) **10 秒从整站 `.har` 抓包里自动过滤噪声、脱敏并梳理多接口依赖**；
> 2. 10 关离线 Chrome F12 靶场新增 **Drills 9–10（原生 SSE 流 + 浏览器内联 WASM）** 演练指引；
> 3. **5 大高频疑难协议排坑**（`OAuth2+PKCE`、`Ed25519`、`AES-CFB-128 / OFB / ZeroPadding`、Protobuf `ZigZag/float/packed`、SourceMap & 改版 15 秒 Diff 热修，对应 [`L51`](../cases/L51_oauth2_pkce_spa_flow_lab/README.md)–[`L55`](../cases/L55_sourcemap_and_minified_diff_lab/README.md)）。

---

## 第一部分：用 `har_analyzer.py` 10 秒吃透 100 条整站抓包

只靠 `Copy as cURL`（单条请求）有一个盲区：如果目标站点存在 **`/server-time` → `/session/init` → `/public-key` → `/api/list`** 的多步隐式依赖，光贴最后一条 cURL 给 AI，AI 根本不知道前面发生过什么！

### 3 步整站 HAR 极速分析工作流

1. **浏览器一键导出整站抓包**：打开 Chrome `F12 -> Network`，勾选 **`Preserve log`**，在网页上走完一次“打开首页 → 筛选 → 翻第 2 页”操作，在请求列表空白处右键 → **`Save all as HAR with content`**，保存到仓库外的临时目录（⚠️ **严禁把含个人 Cookie 的 `.har` 放进 Git 仓库！**）。
2. **一行命令自动过滤 + 脱敏 + 体检**（工具源码见 [`../toolkit/har_analyzer.py`](../toolkit/har_analyzer.py)）：
   ```powershell
   # 对本地导出的整站 HAR 文件一键生成脱敏分析报告与 AI Handoff Card
   .venv\Scripts\python.exe 02_js_reverse\toolkit\har_analyzer.py --har <临时目录>/site.har

   # 先跑内置自检体验输出效果（12 条混合包自动滤剩 5 条核心接口 + 100% 脱敏）
   .venv\Scripts\python.exe 02_js_reverse\toolkit\har_analyzer.py --self-test
   ```
   工具会自动帮你干完 5 件脏活累活：
   - 滤掉 `.png`/`.jpg`/`.css`/`.woff`/埋点等 80% 静态噪声，只留真正业务 API；
   - **100% 脱敏** `Cookie` / `Set-Cookie` / `Authorization` / `Token` / `X-Api-Key` / `password`；
   - 自动标注 `Set-Cookie` 是否含 **`HttpOnly`**（一眼分辨哪些 Cookie 免逆向！）；
   - 自动调用 [`../toolkit/crypto_identifier.py`](../toolkit/crypto_identifier.py) 扫描所有可疑参数、动态头和密文响应，并顺手侦测是否暴露了 `.js.map` SourceMap 线索；
   - 自动按时间顺序串联出 `/init` / `/pubkey` / `/oauth` → 数据接口的前置依赖链！
3. **喂给 AI 30 秒出方案**：把脱敏报告直接贴进 [`../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md`](../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md) 的 **模板 R1**！

---

## 第二部分：10 关离线 Chrome F12 靶场新增 Drills 9–10 实操指引

本仓库本地靶场（[`../playground/README.md`](../playground/README.md)）现已升级至 **10 关全覆盖（100% 离线、0 CDN）**，启动后打开 `http://127.0.0.1:8765` 练完前 8 关，立刻继续冲最后 2 关硬核演练：

### Drill 9：浏览器原生 SSE 流式加密帧观察（`/api/drill9/sse-stream`）

1. 在 Network 选中 `/api/drill9/sse-stream`，先确认响应头 `Content-Type: text/event-stream` 与请求头 `X-Stream-Sign`；
2. 观察网页逐帧增量解密 3 条 `event: chunk` 密文并实时渲染到界面；
3. 在 `Sources` 里打开 `app_drills.js` 对 SSE 行缓冲解析和单帧解密函数下断点，亲手体会“为什么流式响应不能等整个包下完才 `resp.json()`”。

### Drill 10：浏览器内联 `WebAssembly.instantiate()` 与线性内存观察（`/api/drill10/wasm-sign`）

1. 打开 `Sources` 找到 `wasm_drill.js`（直接把极简 WASM 1.0 二进制嵌在 JS `Uint8Array` 中实例化，无需额外编译链）；
2. 在 `new Uint8Array(memory.buffer, ptr, len)` 写入明文前后各下一个断点，点击 **Drill 10** 触发请求；
3. 停住后在 Console 敲 `Array.from(new Uint8Array(memory.buffer, ptr, len))`，亲眼看到明文字节如何在调用 WASM 导出函数的一瞬间被原地变换成 `X-Wasm-Token`！

> **配套 AI 教练**：使用 [`../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md`](../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md) 中的 **模板 R6** 同步联调 Drills 9–10！

---

## 第三部分：5 大高频疑难与进阶协议排坑精讲（对照 `L51`–`L55`）

### 专题 1：`OAuth2 + PKCE (S256)` 现代 SPA 授权流（[`L51`](../cases/L51_oauth2_pkce_spa_flow_lab/README.md)）

现代开放平台与 SPA 登录/访客授权普遍采用 **OAuth2 + PKCE（Proof Key for Code Exchange）**：
1. 客户端生成随机高熵串 `code_verifier`（43–128 字符）；
2. 计算 **`code_challenge = Base64URL_NoPad(SHA256(code_verifier))`**，携带 `state` 访问 `/oauth/authorize` 换取一次性 `code`；
3. `POST /oauth/token` 提交 `{code, code_verifier}`，服务端重新算 `SHA256(code_verifier)` 与第 2 步存的 `code_challenge` 比对通过后发 `access_token`。
- **致命坑**：Python 标准 `base64.b64encode()` 会产生 `+`、`/` 以及末尾 `=`，**必报 `HTTP 400 invalid_grant`**！必须用 **`base64.urlsafe_b64encode(digest).decode().rstrip("=")`**！

---

### 专题 2：`Ed25519` 确定性非对称签名（[`L52`](../cases/L52_ed25519_detached_sig_lab/README.md)）

Web3、现代金融网关与新一代开放 API 正在用 **`Ed25519`** 快速替代笨重的 RSA 与易踩格式坑的 ECDSA：

| 对比维度 | RSA-2048 | ECDSA (P-256)（[`L42`](../cases/L42_ecdsa_p256_client_sign_lab/README.md)） | **Ed25519**（[`L52`](../cases/L52_ed25519_detached_sig_lab/README.md)） |
| :--- | :---: | :---: | :---: |
| 公钥 / 签名长度 | 公钥 ~294B / 签名 256B | 公钥 65B / 签名 64B(P1363) 或 70–72B(DER) | **公钥 32B / 签名固定 64B** |
| 同明文两次签名是否一样？ | PSS 每次不同 | 每次不同（随机 `k`） | **✅ 100% 确定性完全相同！** |
| Python ↔ Node 格式坑 | 注意 OAEP SHA1 vs SHA256 | 有 DER vs P1363 转换坑 | **零格式坑！** 两端原生输出一模一样的 64 字节 |

---

### 专题 3：`AES-CFB` / `OFB` 与 `ZeroPadding` 跨语言巨坑（[`L53`](../cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md)）

遇到非 CBC 的冷门对称模式时，小白几乎 100% 会在这两个隐蔽默认值上卡半天：

1. **🚨 `pycryptodome` `MODE_CFB` 的 `segment_size` 天坑**：
   - `CryptoJS.mode.CFB`、Node `aes-128-cfb` 与 OpenSSL 默认都是 **128-bit 分段（CFB128）**；
   - 而 Python `pycryptodome` 的 `AES.new(key, AES.MODE_CFB, iv)` **默认 `segment_size=8`（CFB8）**！漏写 `segment_size=128` 算出来的密文从第 2 字节起全错！
   - **唯一正确写法**：`AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)`！
2. **`AES-OFB`**：流模式、无填充，`AES.new(key, AES.MODE_OFB, iv=iv)` 与 `CryptoJS.mode.OFB` 直接对齐；
3. **`ZeroPadding`（非 PKCS7）**：老旧 PHP/Java 站爱用 `\x00` 补足 16 字节块，Python 调 `unpad(..., "pkcs7")` 必爆 `ValueError: Padding is incorrect` → 解密后改为 **`plain_bytes.rstrip(b"\x00")`**，加密时不足 16 字节用 `b"\x00" * ((16 - len(b) % 16) % 16)` 补齐！

---

### 专题 4：Protobuf 进阶线型编码（`ZigZag` + `packed` + 浮点，[`L54`](../cases/L54_protobuf_repeated_and_varint_signed_lab/README.md)）

在 `L12` 学会基础 Varint 和字符串后，真实行情/地图/订单 Protobuf 常包含 3 种进阶线型：

| Protobuf 类型 | `wire_type` | 核心编码特点与解码公式 | 典型踩坑表现 |
| :--- | :---: | :--- | :--- |
| **`sint32` / `sint64`（ZigZag）** | `0`（Varint） | 把正负数交错映射到小非负整数：`0→0, -1→1, 1→2, -2→3, ..., -42→83`<br>**解码公式**：`signed = (u >> 1) ^ -(u & 1)` | 误当普通 `uint32` 读时，价格跌 `-42` 会被错读成正数 `83`！ |
| **`float` / `double`** | `5`（32-bit） / `1`（64-bit） | 固定 4 字节 / 8 字节 **IEEE 754 小端（Little-Endian）**<br>Python：`struct.unpack("<f", b)` / `struct.unpack("<d", b)` | 误用大端 `>f`/`>d` 读出天文数字或 `NaN` |
| **`packed repeated`** | `2`（长度前缀） | 单个字段 Tag 下紧跟总字节长 `N`，内部连续塞满多个 Varint 元素 | 以为它是字符串直接 `.decode("utf-8")` 报乱码 |

---

### 专题 5：SourceMap（`.js.map` Base64-VLQ）与网站 `v1 -> v2` 改版 15 秒热修（[`L55`](../cases/L55_sourcemap_and_minified_diff_lab/README.md)）

1. **捡漏神器 SourceMap**：看线上压缩 JS 最末一行有没有 `//# sourceMappingURL=app.xxx.js.map`。如果网站发布时忘了屏蔽 `.map` 文件，里面直接包含未压缩的原始文件列表（`sources`）、原变量名（`names`）、甚至整份原始源码（`sourcesContent`），通过 **Base64-VLQ** 即可把压缩后的 `(line=1, col=...)` 精准还原成原始可读函数！
2. **自由职业长期维护神技（`v1 -> v2` 改版 15 秒热修）**：
   - 接了长期维护单，某天爬虫突然全线报 `HTTP 403`——**千万不要推倒重来！**
   - 把上次归档备份的旧版 JS（`site_v1_min.js`）与今天新下载的 `site_v2_min.js` 同时格式化后做 Diff（或喂给 `03_prompts/11_*` 模板 R5），90% 的前端小版本发版只改了 1~2 个盐值常量、Header 名称或新增版本号字段，15 秒精准替换即可原地复活 `HTTP 200`！

---

## 第四部分：配套实战与全仓终极导航

- 整站 HAR 一键脱敏分析器：[`../toolkit/har_analyzer.py`](../toolkit/har_analyzer.py)
- 10 关离线 Chrome F12 实战演练靶场：[`../playground/README.md`](../playground/README.md)
- Wave 10 五大进阶靶场：[`L51`](../cases/L51_oauth2_pkce_spa_flow_lab/README.md) · [`L52`](../cases/L52_ed25519_detached_sig_lab/README.md) · [`L53`](../cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md) · [`L54`](../cases/L54_protobuf_repeated_and_varint_signed_lab/README.md) · [`L55`](../cases/L55_sourcemap_and_minified_diff_lab/README.md)
- HAR 整站分析与改版热修专属 AI 提示词（模板 R1–R6）：[`../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md`](../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)
- 回到全仓 **55 案例 + 25 挑战 + 10 关 F12 靶场** 终极总控台：[`10_全套29个实战案例索引与按需求速查矩阵.md`](./10_全套29个实战案例索引与按需求速查矩阵.md)
