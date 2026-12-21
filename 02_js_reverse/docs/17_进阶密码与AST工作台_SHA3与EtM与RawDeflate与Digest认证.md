# 进阶密码与 AST 工作台：SHA3/BLAKE2s、Encrypt-then-MAC、Raw Deflate 与 Digest 认证

> 欢迎来到本仓库 **65 关实战体系 + 13 套工程工具** 的进阶密码与工程质检指南！
> 本文分为两部分：第一部分系统讲解全新 **7-Pass 模块化 Babel AST 反混淆工作台**（[`../toolkit/ast_workbench.js`](../toolkit/ast_workbench.js)），把 `JS逆向2622期` 的多 Pass 渐进降噪思想落地成一条可自由开关、带统计指标的 CLI 命令；第二部分精讲商业抓包中极易卡壳的 **5 大疑难协议与交付质检专题**（`SHA3-256`/`BLAKE2s-256`、`Encrypt-then-MAC`、`Raw Deflate wbits=-15`、`HTTP 401 Digest` 认证与 `Golden Fixture` 回归质检，对应 [`L61`](../cases/L61_bip_hkdf_and_hmac_sha512_256_lab/README.md)–[`L65`](../cases/L65_client_replay_test_harness_capstone_lab/README.md)）。

---

## 第一部分：`toolkit/ast_workbench.js` 7-Pass 模块化 AST 反混淆工作台

在 [`05_混淆反混淆与补环境深度指南.md`](./05_混淆反混淆与补环境深度指南.md) 里我们讲过 AST 的基本原理。但在真实商业接单中，直接把所有转换逻辑塞进同一个 `traverse` 大循环，经常会因为**前面删了节点、后面还拿着过期的 Scope 绑定**而报错甚至把签名算歪。

[`../toolkit/ast_workbench.js`](../toolkit/ast_workbench.js) 采用 **`generate -> reparse`（每跑完 1 个 Pass 重新生成并解析 AST）** 的安全流水线架构，内置 **7 个可独立开关的标准化 Pass**：

| 默认顺序 | Pass 名称 | 核心还原动作（做了什么） | 典型输入 -> 输出示例 |
| :---: | :--- | :--- | :--- |
| 1 | `hex-unicode` | 还原 `\x..` / `\u....` 字符串原始转义与十六进制数值字面量 | `"\x73\x69\x67\x6e"`, `0x1f` -> `"sign"`, `31` |
| 2 | `string-array` | 内联不可变字符串数组常量下标并清理无用数组声明 | `const _a=["salt"]; _a[0]` -> `"salt"` |
| 3 | `const-fold` | 折叠常量二元与一元表达式 | `"a"+"b"`, `1+2*3`, `![]`, `!![]`, `void 0` -> `"ab"`, `7`, `false`, `true`, `undefined` |
| 4 | `member-dot` | 把合法标识符的中括号属性访问转为点号访问 | `obj["split"]` -> `obj.split` |
| 5 | `dead-branch` | 剪枝永真/永假常量分支与三目死代码 | `if (false) { ... } else { ok(); }` -> `ok();` |
| 6 | `ctrl-flow` | 展开标准 `while (true) { switch (order[idx++]) { ... } break; }` 状态机 | 按真实执行顺序平铺还原为直线语句 |
| 7 | `seq-split` | 展开 `ExpressionStatement` / `ReturnStatement` 中的逗号表达式链 | `a=1, b=2, a+b;` -> 拆成独立语句 + 清晰 `return` |

### 1. 常用 CLI 命令与 `--json` 统计指标

```powershell
# 1. 运行内置 7 层混淆夹具自检（自动核验 orig() === clean() 语义等价，退出码 0 即通过）
node 02_js_reverse\toolkit\ast_workbench.js --self-test

# 2. 全开 7 个 Pass 还原目标混淆文件，并以 --json 输出前后行数/AST 节点数/命中次数
node 02_js_reverse\toolkit\ast_workbench.js --in target_obf.js --out target_clean.js --passes all --json

# 3. 排错二分法：只开前 3 个安全低风险 Pass，确认输出仍与原函数等价后再逐步加 Pass
node 02_js_reverse\toolkit\ast_workbench.js --in target_obf.js --out step1.js --passes hex-unicode,const-fold,member-dot
```

加上 `--json` 后，工具会输出单行结构化 JSON，方便被自动化质检脚本（如 [`L65`](../cases/L65_client_replay_test_harness_capstone_lab/README.md)）直接解析：

```json
{
  "ok": true,
  "passes_run": ["hex-unicode", "string-array", "const-fold", "member-dot", "dead-branch", "ctrl-flow", "seq-split"],
  "stats": { "lines_before": 48, "lines_after": 19, "nodes_before": 412, "nodes_after": 135, "hits": {} },
  "out_path": "target_clean.js"
}
```

### 2. 在 Node 脚本中直接 `require()` 编程调用

除了命令行，也可以在自定义工程脚本里直接引用导出函数 `deobfuscateSource(code, { passes })`：

```javascript
const { deobfuscateSource } = require("./02_js_reverse/toolkit/ast_workbench");

const sample = String.raw`const _a = ["\x73\x61\x6c\x74"]; if (!![]) { console["log"](_a[0]); }`;
const { code, stats } = deobfuscateSource(sample, {
  passes: ["hex-unicode", "string-array", "const-fold", "member-dot", "dead-branch"],
});
console.log(code, stats.hits);
```

> **排错黄金原则**：永远不要把反混淆后的代码直接上线！一旦开启 `--passes all` 后签名结果与原脚本不一致，立刻用 `--passes` **逐个开关二分定位**是哪一个 Pass 误伤了动态语义（比如被 `Proxy` 拦截或运行时篡改的数组），再把有问题的函数切片贴给 [`../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md`](../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md) 的 **模板 W1** 让 AI 定制专属安全 Pass。

---

## 第二部分：5 大疑难协议与工程质检专题精讲（对照 `L61`–`L65`）

### 专题 1：当 64 位十六进制哈希既不是 SHA-256 也不是 SM3——`SHA3-256` 与 `BLAKE2s-256` 速辨（[`L61`](../cases/L61_bip_hkdf_and_hmac_sha512_256_lab/README.md)）

很多新手看到请求头里有 64 位十六进制摘要，第一反应是 `SHA-256`，试不通就猜国密 `SM3`，如果两者都对不上就开始怀疑“是不是魔改了算法”——其实近年越来越多系统开始采用 **NIST 标准 `SHA3-256`** 或更高速的 **`BLAKE2s-256`**！

遇到固定已知输入（例如在 F12 断点里试传 `"123456"`），**5 秒对照下表即可一眼分真身**：

| 算法名称 | 输出长度 | 对 `"123456"` 的标准 64 位 Hex 摘要（前 16 位速认） | Python 写法（零额外依赖） | Node v24 内置 `crypto` 写法 |
| :--- | :---: | :--- | :--- | :--- |
| **SHA-256** | 64 hex | `8d969eef6ecad3c2...` (`...adc6c92`) | `hashlib.sha256(b).hexdigest()` | `crypto.createHash("sha256")` |
| **SM3 (国密)** | 64 hex | `207cf410532f92a4...` (`...043d018fb`) | `gmssl.sm3.sm3_hash(...)` | 第三方 `sm-crypto` |
| **SHA3-256** | 64 hex | `d7190eb194ff9494...` (`...2960a573e`) | `hashlib.sha3_256(b).hexdigest()` | `crypto.createHash("sha3-256")` |
| **BLAKE2s-256** | 64 hex | `ba2649757ec72ed0...` (`...aad6c771e0`) | `hashlib.blake2s(b).hexdigest()` | `crypto.createHash("blake2s256")` |

- **HMAC 变体同理**：`HMAC-SHA3-256` 在 Python 中是 `hmac.new(key, msg, hashlib.sha3_256).hexdigest()`，在 Node 中是 `crypto.createHmac("sha3-256", key).update(msg).digest("hex")`，**两者 UTF-8 字节 100% 一致**。
- **⚠️ 隐藏大坑（SHA3-256 ≠ Keccak-256）**：Python `hashlib.sha3_256` 与 Node `'sha3-256'` 都是正式 NIST FIPS 202 标准（域分隔填充字节 `0x06`）；而老版 `CryptoJS.SHA3(..., { outputLength: 256 })` 与以太坊 Web3 实现的其实是旧版 **Keccak-256**（填充字节 `0x01`），同一个 `"123456"` 算出来的完全不同！

---

### 专题 2：单字段拼接密文黑盒——`Encrypt-then-MAC` (`IV || CT || HMAC`) 切分法（[`L62`](../cases/L62_cbc_hmac_encrypt_then_mac_lab/README.md)）

在金融、企业后台或类 Fernet 令牌接口里，经常看不到独立的 `iv`、`cipher`、`sign` 三个字段，而是**把三段二进制直接首尾拼成一条不透明 Base64 字符串**塞在单个 `payload` 字段里：

```text
Base64 解码后的完整字节流（Encrypt-then-MAC 打包格式）：
┌──────────────────┬───────────────────────────────────┬────────────────────────────────┐
│   IV (前 16B)    │   AES-128-CBC-PKCS7 密文 (16k B)  │  HMAC-SHA256(mac_key, IV||CT)  │
│   blob[:16]      │   blob[16:-32]                    │  blob[-32:] (尾 32B)           │
└──────────────────┴───────────────────────────────────┴────────────────────────────────┘
```

- **长度指纹速判**：把 `payload` Base64 解码得到原始字节流 `blob`，如果满足 `len(blob) >= 64` 且 `(len(blob) - 48) % 16 == 0`（`48 = 16B IV + 32B HMAC`，且密文至少 1 块 16B），同时只改动密文任意 1 bit 就直接吃 `HTTP 403 mac_verification_failed`，极大概率就是 **Encrypt-then-MAC**！
- **为什么服务端必须「先验 MAC、再解密」？**
  1. 如果先解密再验 MAC（MAC-then-Encrypt），攻击者可以通过观察服务端是报“填充错误”还是“MAC 错误”发起 **Padding Oracle 密文填充预言机攻击**；
  2. 先对 `IV || CT` 整体做常量时间验签（`hmac.compare_digest`），无论改了 IV 还是改了密文都会在碰 AES 之前直接拒掉！

```python
import base64
import hashlib
import hmac

def split_and_verify_etm(payload_b64: str, mac_key: bytes) -> tuple[bytes, bytes]:
    blob = base64.b64decode(payload_b64)
    if len(blob) < 64 or (len(blob) - 48) % 16 != 0:
        raise ValueError("Invalid Encrypt-then-MAC blob length")
    iv, ct, recv_mac = blob[:16], blob[16:-32], blob[-32:]
    calc_mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(recv_mac, calc_mac):
        raise ValueError("MAC verification failed before decryption")
    return iv, ct
```

---

### 专题 3：Python `zlib` 三大 `wbits` 终极口诀——专治 `Raw Deflate` 无头裸流（[`L63`](../cases/L63_brotli_and_deflate_raw_stream_lab/README.md)）

在 [`L21`](../cases/L21_gzip_binary_response_lab/README.md) 里我们见过解密后开头是 `1f 8b`（Gzip）或 `78 9c`（Zlib）的压缩包。但很多新版前端喜欢调用 `pako.deflateRaw(...)` 或 Node `zlib.deflateRawSync(...)` 省掉头尾字节——**解密出来的二进制没有固定魔数**，一调 Python 默认的 `zlib.decompress(data)` 立刻爆：

> `zlib.error: Error -3 while decompressing data: incorrect header check`

记住这张 **`wbits` 四档终极口诀表**，这辈子不再踩压缩流坑：

| 压缩格式 | 二进制头部魔数 | 前端 `pako` / Node `zlib` 对应函数 | Python `zlib.decompress` 写法 | 一句话记忆口诀 |
| :--- | :---: | :--- | :--- | :--- |
| **Zlib** | `78 9c` / `78 da` | `pako.deflate` / `zlib.deflateSync` | `zlib.decompress(data, 15)`（默认） | **正 15**：标准 Zlib 头尾 |
| **Gzip** | `1f 8b` | `pako.gzip` / `zlib.gzipSync` | `zlib.decompress(data, 31)`（或 `gzip.decompress`） | **加 16 变 31**：专解 Gzip |
| **Raw Deflate** | **无固定魔数** | `pako.deflateRaw` / `zlib.deflateRawSync` | **`zlib.decompress(data, -15)`** | **负 15**：去头去尾裸流！ |
| **自动 Zlib/Gzip** | `78 xx` 或 `1f 8b` | Zlib 或 Gzip 二选一 | `zlib.decompress(data, 47)` (`32 + 15`) | **47 自动挡**：仍解不了裸流 |

> **实战排查顺序**：AES 解密后如果既不是合法 UTF-8 JSON，前两字节也不是 `78 9c` 或 `1f 8b`，**立刻试一行 `zlib.decompress(raw, -15)`**，90% 的前端 `pako.deflateRaw` 嵌套载荷都能 1 秒现原形！

---

### 专题 4：`HTTP 401 WWW-Authenticate: Digest` (RFC 7616) 质询-应答认证（[`L64`](../cases/L64_http_digest_and_hawk_auth_lab/README.md)）

在企业内网数据门户、硬件网关 API、WebDAV 和部分老牌开放接口中，第一次请求不带认证头会收到 **`HTTP 401 Unauthorized`**，但响应头里送来了一张“挑战考卷” `WWW-Authenticate: Digest ...`——这就是 **RFC 7616 HTTP Digest 认证**：

```mermaid
sequenceDiagram
    participant C as "采集客户端"
    participant S as "服务端 (RFC 7616)"
    C->>S: "1. GET /api/items?page=1 (无认证头)"
    S-->>C: "2. HTTP 401 + WWW-Authenticate: Digest realm, nonce, qop=auth, algorithm=SHA-256"
    C->>C: "3. 计算 HA1 -> HA2 -> response, 生成 cnonce 并递增 nc=00000001"
    C->>S: "4. GET /api/items?page=1 + Authorization: Digest ..."
    S-->>C: "5. 校验 response 与严格递增 nc -> HTTP 200 JSON"
```

- **核心三步哈希公式（以 `algorithm=SHA-256`、`qop="auth"` 为例）**：
  1. `HA1 = SHA256(f"{username}:{realm}:{password}")`
  2. `HA2 = SHA256(f"{method}:{uri}")`（注意：`uri` **必须包含查询参数**，如 `/api/items?page=1`！）
  3. `response = SHA256(f"{HA1}:{nonce}:{nc}:{cnonce}:{qop}:{HA2}")`
- **新手最容易翻车的 3 个细节**：
  1. **`nc`（Nonce Count）必须严格递增**：格式为 **8 位小写十六进制**（`00000001` -> `00000002` -> `00000003`），拿着旧 `nc` 重放请求会被服务端直接打回 `HTTP 401 stale_nc`！
  2. **引号规范**：在 `Authorization: Digest ...` 请求头中，`username`、`realm`、`nonce`、`uri`、`cnonce`、`response`、`opaque` 用双引号包住，而 **`qop=auth` 与 `nc=00000001` 不加双引号**。
  3. **`algorithm` 区分**：老系统可能是 `MD5`，现代系统（RFC 7616）常为 `SHA-256`，先看清 `WWW-Authenticate` 响应头里的 `algorithm` 字段再动手。

---

### 专题 5：商业交单零翻车——`Golden Fixture` 自动化回归质检框架（[`L65`](../cases/L65_client_replay_test_harness_capstone_lab/README.md)）

为什么很多新手在自己电脑上跑通 1 页就匆忙交单，结果交付给客户第二天就各种报 `403`、`401` 或乱码？因为缺少**交付前自动化质检闭环**！

[`L65_client_replay_test_harness_capstone_lab`](../cases/L65_client_replay_test_harness_capstone_lab/README.md) 把本仓库最硬核的工程工具串成了一条**4 步交单前质检流水线**：

```text
Step 1 · AST 降噪 ──▶ ast_workbench.js --passes all --json（在临时目录把多层混淆目标还原为可读代码）
Step 2 · 三端对表 ──▶ 5 组固定 Golden Fixture：原混淆 JS == AST 还原 JS == 纯 Python 签名（100% 字节相等）
Step 3 · 密文复核 ──▶ toolkit.cipher_trial.trial_decrypt() 自动二次印证响应解密算法与模式配方
Step 4 · 正反回归 ──▶ 1 组正常多页采集 (HTTP 200) + 3 组反例探针 (改签名 403 / 过期时间戳 401 / 坏密文 400)
```

把这套「Golden Fixture + 正反例回归质检包」固化为每个商业单的最后一步（配合 [`../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md`](../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md) **模板 W6** 一键生成），不仅交单底气十足，以后网站一改版跑一遍脚本 3 秒就知道究竟是签名变了还是响应加密变了！

---

## 第三部分：65 关全栈体系导航直达

- 7-Pass 模块化 AST 反混淆工作台：[`../toolkit/ast_workbench.js`](../toolkit/ast_workbench.js)
- Wave 12 五大疑难与质检压轴靶场：[`L61`](../cases/L61_bip_hkdf_and_hmac_sha512_256_lab/README.md) · [`L62`](../cases/L62_cbc_hmac_encrypt_then_mac_lab/README.md) · [`L63`](../cases/L63_brotli_and_deflate_raw_stream_lab/README.md) · [`L64`](../cases/L64_http_digest_and_hawk_auth_lab/README.md) · [`L65`](../cases/L65_client_replay_test_harness_capstone_lab/README.md)
- AST 多 Pass 与冷门认证 AI 提示词（模板 W1–W6）：[`../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md`](../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)
- 回到全仓 **65 案例 + 30 挑战 + 10 关 F12 靶场** 终极总控台：[`10_全套29个实战案例索引与按需求速查矩阵.md`](./10_全套29个实战案例索引与按需求速查矩阵.md)
