# AI 逆向 AST 多 Pass 流水线与冷门认证提示词指南（`L61`–`L65` + `ast_workbench` + 65 关进阶）

> **定位**：联动本仓库全新 **7-Pass 模块化 Babel AST 反混淆工作台（[`toolkit/ast_workbench.js`](../02_js_reverse/toolkit/ast_workbench.js)）** 与 **65 关全栈实战体系（`L61`–`L65`）**，专治“多层级混淆脚本难拆、64 位神秘哈希不是 SHA-256/SM3、单字段打包密文不会切、无头裸压缩流 `zlib` 报错、HTTP 401 Digest 质询认证、以及交单前全自动回归质检”六大高频痛点！
> - **模板 W1**：指挥 AI 配合 `ast_workbench.js`（7 个可开关 Pass + Pass 间自动重解析防作用域失效）定制新 AST Pass 并做 100% 语义等价验收（`docs/17` / `L65`）；
> - **模板 W2–W5**：攻克 4 大进阶加密与协议排坑——`SHA3-256` / `BLAKE2s-256` 64 位哈希速辨（`L61`）、单字段 `IV || CT || MAC` (`Encrypt-then-MAC`) 切片与先验 MAC（`L62`）、`Raw Deflate (wbits=-15)` 无头裸流解压（`L63`）、`HTTP 401 WWW-Authenticate: Digest` (RFC 7616) 与 `nc` 防重放（`L64`）；
> - **模板 W6**：交付前一键生成 **「`ast_workbench` + `cipher_trial` + Golden Fixture + 正反例自动化回归质检包」**（`L65`）；
> - 配套深度手册：[`17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md`](../02_js_reverse/docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md) · [`10_全套实战案例索引与按需求速查矩阵`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md)

---

## 一、6 套 AST 多 Pass 流水线与冷门协议认证提示词模板（`W1`–`W6`）

> **安全与合规底线**：粘贴给 AI 的混淆片段与测试样本务必先脱敏（**严禁粘贴真实账号密码、生产密钥、Digest 真实凭据或用户隐私**）；本指南所有模板严格限定于**合法公开数据工程、合规接单质量验收与逆向原理教学**，**严禁用于验证码破解、商业 WAF 绕过或任何未授权访问**。

---

### 模板 W1 · 指挥 AI 配合 `toolkit/ast_workbench.js` 定制新 AST Pass 与语义等价验收提示词

#### 【使用时机】
你已经用本仓库的 `toolkit/ast_workbench.js` 跑完了内置 7 个标准 Pass（`hex-unicode` / `const-fold` / `member-dot` / `seq-split` / `dead-branch` / `string-array` / `ctrl-flow`），代码已经清爽了 80%，但目标混淆器还有 1–2 个专属花招（例如：自写的二元运算代理函数 `_0xProxy(a, b) { return a + b; }`、自定义偏移移位的字符串表解密器、或反常的 `switch` 嵌套），需要让 AI 帮你**精准扩展 1 个可插拔的新 Pass**，并且必须证明还原前后运行结果 100% 等价！

```powershell
# 先用内置 7-Pass 工作台一键洗一遍并查看每个 Pass 的命中统计（JSON）：
node 02_js_reverse\toolkit\ast_workbench.js --in target_obf.js --out target_clean.js --passes all --json
```

#### 【最小原材料】
1. `ast_workbench.js --passes all --json` 运行后的 JSON 统计信息 + 残留未化简的 **30–100 行典型混淆片段**；
2. 至少 **3 组确定性输入 → 原版混淆 JS 输出** 的 Golden Fixture 样本（用来给新 Pass 做语义等价硬门禁！）。

#### 【直接复制给 AI 的提示词】
````text
我已经用本仓库的 7-Pass 模块化工作台 `02_js_reverse/toolkit/ast_workbench.js`（参考 `02_js_reverse/docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md`）完成了基础反混淆，但还残留一种特定混淆模式！
请帮我按 `ast_workbench.js` 的插件规范编写 **1 个最小、安全、可独立开关的新 Babel AST Pass**，并附带语义等价验收脚本！

【内置 7-Pass 运行统计与残留混淆代码（30~100 行）】
- `ast_workbench.js --json` 命中统计：`【粘贴 stats.hits】`
- 仍未化简的残留 JS 片段：
```javascript
【粘贴 30~100 行残留混淆模式（例如代理函数、特殊字符串解码器等）】
```

【原版混淆代码已测得的 Golden Fixture 真值（严禁破坏！）】
1. 输入 `【...】` -> 原版输出 `【...】`
2. 输入 `【...】` -> 原版输出 `【...】`
3. 输入 `【...】` -> 原版输出 `【...】`

【严格工程规范】
1. **严格对齐工作台接口**：使用仓库已安装的 `@babel/{parser,traverse,generator,types}`，实现独立的 `passCustomXxx(ast, stats)`，严禁在一个 Pass 里硬塞无关变换；
2. **杜绝作用域绑定过期（Stale Scope）**：若新 Pass 依赖上一 Pass 的折叠结果或修改了声明节点，明确标注它在 7-Pass 流水线中的执行顺序，并坚持 **Pass 之间 `generate -> reparse`** 保证 `path.scope` 100% 准确；
3. **只删“确认为纯常量/无副作用”的节点**：严禁盲目 `eval()` 未校验的含副作用代码或误删真实分支；
4. **100% 语义等价门禁**：输出基于 `deobfuscateSource()` 与 Node `vm` 的验证代码，证明 3 组 Golden Fixture 上 `原版输出 === 清洗后输出` 完全一致，并打印前后行数/节点数对比！
````

#### 【实战避坑提醒】
- **最致命的新手 AST 坑**：把 5 个变换塞进同一个 `traverse()` 一次性跑完——前一个 visitor 改了变量声明，后一个 visitor 还在读旧的 `path.scope.bindings`，瞬间把代码改坏！记住 `ast_workbench.js` 的黄金铁律：**每跑完一个 Pass 就 `generate -> reparse` 重新建立干净 AST**，慢 10 毫秒但稳 100 倍！

---

### 模板 W2 · 64 位神秘哈希速辨：`SHA3-256` / `BLAKE2s-256` / `SM3` / `SHA-256` 排查提示词

#### 【使用时机】
抓到一条 64 位十六进制（32 字节）签名或正文摘要（如 `X-Sha3-Sign` / `X-Digest`），你已经 100% 确认明文拼接串与密钥分毫不差，结果把 **`SHA-256`、`HMAC-SHA256` 和国密 `SM3` 全试了一遍全对不上**！先别急着怀疑人生——现代安全网关、Web3 及高性能后端越来越多地使用同样输出 64 位 Hex 的 **`SHA3-256`（Keccak-256 变体需留意！）** 或 **`BLAKE2s-256`**！

> **5 秒速查锚点（对 `"123456"` 的 64 位 Hex 前 16 位对照）**：
> - `SHA-256` → `8d969eef6ecad3c2...` · `SM3` → `207cf410532f92a4...` · **`SHA3-256`** → `d7190eb194ff9494...` · **`BLAKE2s-256`** → `ba2649757ec72ed0...`

#### 【最小原材料】
1. 浏览器/JS 算出的 1 组**固定明文输入 → 64 位 Hex 输出**（越短越纯粹越好，比如 `"123456"` 或脱敏 JSON）；
2. 如有前端压缩代码里的哈希调用或魔数常量片段（20–60 行），一并粘贴（例如 `sha3_256`、`keccak256`、`blake2s`、`0x6a09e667`、`0x7380166f` 等）。

#### 【直接复制给 AI 的提示词】
````text
我抓到了一个 64 位十六进制签名/摘要，已经确认明文与密钥拼接规则无误，但用标准 `SHA-256` 和国密 `SM3` 都对不上！
请参考本仓库 `02_js_reverse/cases/L61_bip_hkdf_and_hmac_sha512_256_lab/`，帮我极速排查它是不是 `SHA3-256`、`HMAC-SHA3-256`、`Keccak-256` 或 `BLAKE2s-256`（含零额外依赖的 Python 与 Node 双语核验）！

【固定对拍样本（已脱敏）】
- 原始待哈希明文：`【...】`
- 若为 HMAC，疑似密钥 Key：`【...，无则写“无”】`
- 浏览器真实 64 位 Hex 输出：`【粘贴 64 位 Hex】`

【可选：前端核心哈希 JS 片段或魔数线索（20~60 行）】
```javascript
【粘贴前端调用或内部常量数组，没有则写“无”】
```

【请严格按以下 4 步诊断与输出】
1. **全 64-Hex 家族批量盲测脚本**：生成 1 段纯标准库 Python 诊断代码，一次性横向比对：
   - `hashlib.sha256` / `hmac(..., sha256)`
   - `hashlib.sha3_256` / `hmac(..., sha3_256)`（**提醒区分 NIST `SHA3-256` [padding `0x06`] vs 以太坊 `Keccak-256` [padding `0x01`]！**）
   - `hashlib.blake2s`（默认 32B = 64 Hex，以及带 `key=...` 的 keyed BLAKE2s！）
   - `hashlib.blake2b(..., digest_size=32)` 与 `gmssl.sm3`；
2. **定位匹配算法与 UTF-8 细节**：如果我贴了 JS 片段，直接从常量/置换轮数确诊算法族；
3. **Python stdlib ↔ Node v24 内置 `crypto` 100% 字节对齐**：给出 Python (`hashlib.sha3_256` / `hashlib.blake2s`) 与 Node (`crypto.createHash('sha3-256')` / `createHmac('sha3-256', ...)` / `createHash('blake2s256')`) 零外部依赖的双向对拍断言（覆盖中文 UTF-8 JSON）；
4. 如果全家族均不命中，告诉我下一步排查“加盐顺序 / 大小写 / 魔改 IV”的最快 2 步法。
````

#### 【实战避坑提醒】
- **最大高频暗坑：`SHA3-256` ≠ `Keccak-256`！** 很多前端库（尤其是 Web3 / 某些旧版 `crypto-js` 的 `SHA3` 默认配置）名字叫 `SHA3`，实际算的是老标准 `Keccak-256`（填充字节 `0x01`），而 Python `hashlib.sha3_256` 和 Node `crypto.createHash('sha3-256')` 实现的是 NIST 正式标准（填充字节 `0x06`）！两者同输入结果完全不同，务必第一时间核对！

---

### 模板 W3 · 单字段打包密文 `IV || CT || MAC` (`Encrypt-then-MAC`) 字节切片与先验 MAC 提示词

#### 【使用时机】
抓金融、企业门户或类 Fernet 风格接口时，JSON 响应/请求体里**既没有独立的 `iv` 字段，也没有独立的 `mac`/`sign` 字段**，只有一个孤零零的 Base64 大字符串 `payload`！你把 `payload` 解开 Base64 后发现总字节长度满足 **`len = 16 + 16k + 32`（至少 64 字节且是 16 的整数倍）**，且无论你改动哪个字节服务端都秒回 `HTTP 403 mac_verification_failed`——这正是教科书级的 **单字段打包 `Encrypt-then-MAC` (`IV[16B] || AES-CBC-CT[16k B] || HMAC-SHA256[32B]`)**！

#### 【最小原材料】
1. 1 条完整脱敏 `payload` Base64 字符串及其总字节数；
2. 前端负责拼接/切片 `IV`、`CT`、`MAC` 及调用 AES + HMAC 的 25–70 行核心 JS（注明 `enc_key` 与 `mac_key` 是否分离！）。

#### 【直接复制给 AI 的提示词】
````text
目标接口把加密与防篡改打包进了单个不透明 Base64 字段 `payload`（无独立 `iv`/`mac` 字段），疑似 `Encrypt-then-MAC`（`IV || CT || MAC`）！
请参考本仓库 `02_js_reverse/cases/L62_cbc_hmac_encrypt_then_mac_lab/`，帮我拆解精确字节切片布局并写出【强制先验 MAC、再解密】的纯 Python 双向编解码器！

【抓包样本与布局线索（已脱敏）】
- `payload` Base64：`【粘贴脱敏 Base64】`（解码后总字节长度：`【例如 96 字节】`）
- 疑似密钥（说明是单密钥还是 `enc_key` + `mac_key` 双密钥分离）：`【脱敏测试密钥】`

【前端打包/拆包核心 JS（25~70 行）】
```javascript
【粘贴前端 Buffer.concat / slice 切分 IV、密文、HMAC 与 AES-CBC 加解密的 JS】
```

【请严格按以下 4 项实现与核验】
1. **精确字节切片解剖**：确认各段顺序与字节长度（常见 `iv = raw[:16]`, `ct = raw[16:-32]`, `mac = raw[-32:]`，但也需核查是否存在版本号前缀字节或把 MAC 放在开头的情况！）以及 **MAC 覆盖范围究竟是 `IV || CT` 还是仅 `CT`**；
2. **强制「先常量时间验 MAC，再触碰 AES 解密」铁律**：
   - 解包时必须先用 **`hmac.compare_digest(actual_mac, expected_mac)`** 校验 MAC；
   - MAC 不一致立刻抛出 `MacVerificationError`（绝不进入 `AES.decrypt` 和 `unpad`，彻底避免 Padding Oracle 与脏数据！）；
3. **Python (`pycryptodome` + `hmac`) ↔ Node (`crypto`) 双向互测**：给出固定 IV 逐字节一致断言 + 随机 IV 双向加解密闭环 + 篡改 1 bit（改 IV 或改 CT）触发 MAC 拦截的负向断言；
4. 给出可直接复用于 `01_crawler_starter` 的精简 `pack_etm()` / `unpack_etm()` 工具类。
````

#### 【实战避坑提醒】
- **切片验算口诀**：如果 `raw = base64.b64decode(payload)`，发现 `len(raw) >= 64` 且 `(len(raw) - 16 - 32) % 16 == 0`，先看前端有没有把 `raw.subarray(0, 16)` 喂给 `iv`、把 `raw.subarray(-32)` 拿去比对 `HMAC-SHA256`！另外务必看清 **MAC 是算在 `IV + CT` 上，还是算在 `Base64(IV + CT)` 上**——差这一步 100% 验不过！

---

### 模板 W4 · `Raw Deflate (wbits=-15)` / `pako.deflateRaw` 无头裸流解压排坑提示词

#### 【使用时机】
你千辛万苦把 AES / SM4 / RC4 密文解密成了字节流 `decrypted`，满心欢喜以为会看到 `{"code":200,...}`，结果吐出来一堆二进制乱码！你以为是 Gzip 或 Zlib 压缩，试了 `gzip.decompress()` 报 **`BadGzipFile: Not a gzipped file`**，试了 `zlib.decompress()` 又炸出 **`zlib.error: Error -3 while decompressing data: incorrect header check`**！回头翻前端压缩 JS，隐约看到 **`pako.deflateRaw` / `pako.inflateRaw` / `zlib.deflateRawSync`**——恭喜，你撞上了 **无头裸流 `Raw Deflate`（必须传 `wbits=-15`）**！

> **Python `zlib` 终极 `wbits` 救命口诀**：
> `wbits=15`（标准 Zlib，魔数 `78 9c`/`78 da`）｜`wbits=31`（Gzip，魔数 `1f 8b`）｜**`wbits=-15`（Raw Deflate 无头裸流，对应 `pako.deflateRaw`）**｜`wbits=47`（自动兼容 Zlib + Gzip）

#### 【最小原材料】
1. 解密后尚未解压的原始二进制前 32 字节 Hex（或完整脱敏 Hex 样本）；
2. 前端压缩/解压调用的 10–40 行 JS（如 `pako.inflateRaw`、`fflate.decompressSync` 或 Node `zlib.inflateRawSync`）。

#### 【直接复制给 AI 的提示词】
````text
我解密出了二进制字节流，但它既不是 `1f 8b`（Gzip）也不是 `78 9c`（Zlib），直接调 `zlib.decompress()` 报 `incorrect header check`！疑似前端用了无头裸流 `Raw Deflate`（如 `pako.deflateRaw` / `inflateRaw`）。
请参考本仓库 `02_js_reverse/cases/L63_brotli_and_deflate_raw_stream_lab/`，帮我确诊压缩格式并写出零外部依赖的 Python 双向【压缩 ↔ 加密】闭环代码！

【解密后原始二进制样本（Hex，已脱敏）】
- 前 32 字节（或完整）Hex：`【粘贴 Hex】`
- 外层对称加密方式：`【例如 AES-128-CBC + PKCS7】`

【前端压缩/解压 JS 片段（10~40 行）】
```javascript
【粘贴含 pako.deflateRaw / inflateRaw / deflate / gzip 等调用的 JS 片段】
```

【请严格按以下 4 步排坑与实现】
1. **一键三模式嗅探诊断**：写一段简短 Python 嗅探函数，依次识别魔数 `1f 8b`（`wbits=31` Gzip）、`78 01/5e/9c/da`（`wbits=15` Zlib），以及无头裸流 **`zlib.decompress(data, -15)`（Raw Deflate）**，确认到底命中哪一种；
2. **明确压缩与加密的先后顺序**：确认究竟是「先压缩、后加密」（主流，因为密文不可压缩）还是反向封装；
3. **Python `zlib` ↔ Node `zlib` 双向互通实现**：
   - Raw Deflate 压缩务必使用 `comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)` + `comp.compress(b) + comp.flush()`（注意 Python `zlib.compress()` 快捷函数不能直接传负 `wbits`！）；
   - 解压使用 `zlib.decompress(raw, -15)`；
   - 给出与 Node `deflateRawSync` / `inflateRawSync` 在 UTF-8 中文 JSON 上 100% 互通的断言测试；
4. 附带清晰的错误处理（防误把未正确解密的随机噪声丢进解压器崩溃）。
````

#### 【实战避坑提醒】
- **Python 压缩 Raw Deflate 的经典 API 坑**：解压可以直接写 `zlib.decompress(data, -15)`，但**压缩时 `zlib.compress(data)` 的 `wbits` 参数在老版本或不传 `compressobj` 时容易写错**！最稳妥、全版本通吃的写法永远是 `c = zlib.compressobj(wbits=-15); out = c.compress(data) + c.flush()`！

---

### 模板 W5 · `HTTP 401 WWW-Authenticate: Digest` (RFC 7616) 质询-应答认证与 `nc` 计数器提示词

#### 【使用时机】
抓企业内网门户、监控数据网关、政企老接口或工业设备 API 时，你的第一次请求返回 **`HTTP 401 Unauthorized`**，但响应头里清晰地带着一条：
`WWW-Authenticate: Digest realm="data-portal", qop="auth", nonce="...", opaque="...", algorithm=SHA-256`！
接着浏览器自动发出第二次请求，请求头带上了一长串 `Authorization: Digest username="...", realm="...", nonce="...", uri="...", nc=00000001, cnonce="...", qop=auth, response="..."` 立刻拿到 `HTTP 200`——而且只要翻页时忘了递增 `nc`（重用 `nc=00000001`），立刻再遭 **`HTTP 401 stale_nc`** 拒绝！

#### 【最小原材料】
1. 脱敏后的 `HTTP 401` 响应头中完整的 `WWW-Authenticate: Digest ...` 文本；
2. 脱敏后的第 2 次成功请求中的 `Authorization: Digest ...` 头结构（**严禁粘贴真实生产账号密码！用 `demo_user` / `demo_pass` 占位即可**）以及请求方法与完整 `URI`（含 query string！）。

#### 【直接复制给 AI 的提示词】
````text
目标接口使用了标准质询-应答认证 `HTTP 401 WWW-Authenticate: Digest`（RFC 7616），且服务端严格校验单调递增的 `nc` 防重放计数器！
请参考本仓库 `02_js_reverse/cases/L64_http_digest_and_hawk_auth_lab/`，帮我写出零额外依赖的 Python `DigestAuthClient`（完整支持 `SHA-256` 与 `MD5` 自动适配、`nc` 单调递增、`stale=true` 自动续签）！

【脱敏后的 401 质询头与成功应答头结构】
- 服务端 `WWW-Authenticate` 响应头：`【粘贴脱敏 Digest realm/qop/nonce/opaque/algorithm 头】`
- 浏览器 `Authorization` 请求头结构：`【粘贴脱敏结构（不含真实密码）】`
- 请求方法与完整 URI：`【例如 GET /api/v1/records?page=1&size=20】`

【请严格按 RFC 7616 实现以下 4 项】
1. **健壮解析 `WWW-Authenticate: Digest`**：正确解析带引号与不带引号的键值（`realm`, `qop`, `nonce`, `opaque`, `algorithm`, `stale`），自动兼容 `MD5` 与 `SHA-256`（区分 `SHA-256` 与 `SHA-256-sess`）；
2. **精确计算三步公式**：
   - `HA1 = H(f"{username}:{realm}:{password}")`
   - `HA2 = H(f"{method}:{uri}")`（**关键坑：`uri` 必须包含完整 path + query string，与 HTTP 请求行完全一致！**）
   - `response = H(f"{HA1}:{nonce}:{nc}:{cnonce}:{qop}:{HA2}")`
3. **单调递增 `nc` 状态机与 `stale=true` 续签**：
   - 同一 `nonce` 下每发一次翻页请求自动把 `nc` 格式化为 **8 位小写十六进制**（`00000001` → `00000002` → `00000003`，绝不重复！）；
   - 当服务端 `nonce` 过期返回 `401` 且带 `stale=true` 时，自动刷新 `nonce` 并将 `nc` 重置为 `1` 重试一次（最多重试 1 次防死循环）；
4. **Python ↔ Node 核验与安全注入**：凭证统一从 `.env` 读取，附带固定 `nonce`/`cnonce`/`nc` 下的确定性自测断言！
````

#### 【实战避坑提醒】
- **RFC 7616 Digest 两大高频 401 坑**：
  1. **`uri` 漏掉 Query 参数**：请求的是 `GET /api/data?page=2`，结果算 `HA2` 时只传了 `/api/data`，跟请求行不一致直接 `401`！
  2. **`qop` 和 `nc` 的引号规则**：在 `Authorization: Digest` 头里，标准规范要求 `qop=auth` 和 `nc=00000001` **不加双引号**（而 `username`、`realm`、`nonce`、`uri`、`cnonce`、`response`、`opaque` 加双引号），格式写歪某些严格网关会直接拒签！

---

### 模板 W6 · 交付前一键生成「Golden Fixture + 正反例自动化回归质检包」提示词

#### 【使用时机】
你终于把一个商业逆向爬虫单从头到尾跑通了，准备打包发给甲方！但普通新手“肉眼看一眼能跑就直接发源码”，结果甲方一换分页、一到跨天时间戳或者目标站微调就炸锅返工。用这套模板（对照第 65 关压轴质检框架 `L65`），让 AI 在 **5 分钟内帮你生成一套「自动化交单质检包（QA Harness）」**——跑通打印一份硬核 **QA 验收报告**，专业度直接碾压同行！

#### 【最小原材料】
1. 你写好的纯 Python 签名/解密模块核心代码（以及可选的原始扣出 JS / 混淆 JS）；
2. 3–5 组脱敏 Golden Fixture 样本（输入参数 + 期望签名/明文）与目标接口的正常/异常状态码预期。

#### 【直接复制给 AI 的提示词】
````text
我的逆向采集脚本已经开发完成，准备正式交付甲方！
请参考本仓库第 65 关质检压轴项目 `02_js_reverse/cases/L65_client_replay_test_harness_capstone_lab/`（串联 `ast_workbench.js` + `cipher_trial.py` + Golden Fixture 双语回归 + 正反例验证），帮我一键生成 1 份独立的交单前自动化回归质检脚本 `tests/qa_harness_【订单名】.py`！

【待质检模块信息（已脱敏）】
- 签名/解密模块路径：`【例如 01_crawler_starter/utils/crypto_order_xxx.py】`
- 可选参考 JS 路径：`【例如扣出的 signer.js，无则写“纯 Python”】`
- 3~5 组脱敏 Golden Fixture 样本：
```python
【粘贴 3~5 组含边界条件（英文/中文/特殊符号/翻页参数）的输入与期望输出】
```

【自动化质检包必须覆盖的 5 道硬门禁】
1. **门禁 1 · 离线 Golden Fixture 跨语言等价断言**：验证 `纯 Python 签名器 == NodeRunner(原版 JS)`（若经 `ast_workbench.js` 反混淆则三方校验 `原版 JS == 清洗版 JS == Python`），所有 5 组样本必须 **100% 字节级一致**；
2. **门禁 2 · 响应解密配方二次核验**：对接 `02_js_reverse/toolkit/cipher_trial.py` 或双向加解密往返断言，确认响应密文解码为完整合法 UTF-8 JSON；
3. **门禁 3 · 正向 + 3 类负向抗异常测试（基于本地临时 Mock 或离线桩，不骚扰线上服务器！）**：
   - 正向：连续翻页采样，校验字段完整率、长 ID 字符串类型与去重率；
   - 负向 1（签名篡改 / 403）：确认客户端清晰抛出签名失效告警而不是静默存空表；
   - 负向 2（时间戳过期 / 401）：确认触发时钟校验或安全重签日志；
   - 负向 3（损坏密文 / 400）：确认错误被记入 `failures.jsonl` 失败队列不崩溃；
4. **门禁 4 · 零临时文件 & 零进程泄漏**：所有临时产物严格放入 `tempfile.TemporaryDirectory()` 自动清理；若使用 `PersistentNodeWorker`，退出后强制断言 `not worker.is_alive()`；
5. **门禁 5 · 输出客户可读的《交付质检证书（QA Certificate）》**：全部通过打印清晰通过摘要与退出码 `0`，任意一项失败以非零码退出并高亮失败原因！
````

#### 【实战避坑提醒】
- **绝不用线上真实服务器跑「负向暴力篡改测试」！** 故意发错误签名、过期时间戳、畸形密文去测错误处理逻辑时，**一定要在本地 `http.server` Mock 桩上跑**（正如 `L65` 示范的做法），既 0 毫秒跑完、又绝不触发目标站风控限流！

---

## 二、`03_prompts/` 全套 14 份提示词体系（`00`–`13`）全景索引

至此，本仓库 `03_prompts/` 已构筑起 **14 册覆盖「接单评估 → 抓包分析 → AST 反混淆 → 全栈协议还原 → 工程质检交付 → 改版热修 → 求职变现」的完整 AI 提示词知识库**，全面联动 `02_js_reverse/` 的 **65 个可运行靶场 (`L1`–`L65`) + 30 关交互排错 (`C01`–`C30`) + 10 关离线 Chrome F12 靶场 + 13 大工程神器（含 `ast_workbench.js`、`cipher_trial.py`、`har_analyzer.py`）+ 18 册深度手册 (`docs/00`–`17`)**：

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
| **`11`** | [11_AI逆向HAR整站分析与改版热修提示词手册.md](./11_AI逆向HAR整站分析与改版热修提示词手册.md) | R1 整站 HAR 分析 + R2–R4（PKCE/Ed25519/CFB-128/ZigZag）+ R5 改版热修 + R6（Drills 9–10） | 整站抓包筛靶与生产改版救火 |
| **`12`** | [12_AI逆向盲测解密与插件化多站交付提示词指南.md](./12_AI逆向盲测解密与插件化多站交付提示词指南.md) | S1 盲测封装 + S2–S4（JWE/scrypt/嵌套幂等/SVG）+ S5 插件化 SDK + S6 14 天冲刺课表 | 盲测解密、多站架构升级与系统冲刺 |
| **`13`** | **本文件 (`13_AI逆向AST多Pass流水线与冷门认证提示词指南.md`)** | W1 AST 定制 Pass + W2–W5（SHA3/EtM/RawDeflate/Digest）+ W6 自动化质检包 | 多层混淆反编译、冷门认证排坑与交付质检 |

### 65 关 + AST 多 Pass 工作台一键验证命令

```powershell
# 1. 一键运行 7-Pass 模块化 Babel AST 工作台内置自测（验证 7 层混淆还原后语义 100% 等价）
node 02_js_reverse\toolkit\ast_workbench.js --self-test

# 2. 全套 65 个实战靶场一键回归（断网环境加 --skip-network 跑 62 个本地靶场）
.\.venv\Scripts\python.exe 02_js_reverse\tools\run_all_cases.py --skip-network

# 3. 全仓库终极健康体检（18 册文档 / 65 个靶场 / 30 关闯关 / 10 关 F12 / 14 册提示词 / 13 大神器）
.\.venv\Scripts\python.exe 02_js_reverse\tools\reverse_doctor.py --full
```

- **7-Pass Babel AST 工作台 & 专题手册**：[`toolkit/ast_workbench.js`](../02_js_reverse/toolkit/ast_workbench.js) · [`17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md`](../02_js_reverse/docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)
- **全套 65 案例速查总控台**：[`10_全套29个实战案例索引与按需求速查矩阵.md`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md)
- **Wave 12 进阶密码与质检压轴 5 大实验室 (`L61`–`L65`)**：[L61 SHA3-256与BLAKE2s](../02_js_reverse/cases/L61_bip_hkdf_and_hmac_sha512_256_lab/README.md) · [L62 Encrypt-then-MAC单字段密文](../02_js_reverse/cases/L62_cbc_hmac_encrypt_then_mac_lab/README.md) · [L63 Raw Deflate无头裸流](../02_js_reverse/cases/L63_brotli_and_deflate_raw_stream_lab/README.md) · [L64 HTTP 401 Digest认证](../02_js_reverse/cases/L64_http_digest_and_hawk_auth_lab/README.md) · [L65 AST+盲测+Golden Fixture质检框架](../02_js_reverse/cases/L65_client_replay_test_harness_capstone_lab/README.md)
- **30 关交互排错场 (`C01`–`C30`)、10 关离线 F12 靶场与总入口**：[`02_js_reverse/challenges/README.md`](../02_js_reverse/challenges/README.md) · [`02_js_reverse/playground/README.md`](../02_js_reverse/playground/README.md) · [`02_js_reverse/README.md`](../02_js_reverse/README.md)
