# 现代前端加密新趋势：Web Crypto、二进制压缩、GraphQL 与高并发工程化

> 学完基础的 MD5 / AES / RSA / Webpack 后，你在 **2025–2026 年的新上线商业网站** 上会越来越高频地遇到 4 类“现代前端新面孔”：
> 1. 不用 `CryptoJS`，改用浏览器内置异步 **`Web Crypto API` (`crypto.subtle`)** 做 `PBKDF2 + AES-GCM`；
> 2. 接口不再返回明文文本，而是 **`ArrayBuffer` 二进制流 + Gzip/Zlib 压缩嵌套**；
> 3. 全站所有接口都叫 **`POST /graphql`**，外加 **JWT 过期自动续期 + Nonce 防重放（`HTTP 409`）**；
> 4. 终于把签名还原通了，一爬 5,000 页却发现每页开一次 `Node` 子进程慢如蜗牛！
>
> 本文把这 4 类现代实战场景与 **JS vs Python 6 大隐形跨语言陷阱** 一次讲透，全部对应本仓库 [`L18`](../cases/L18_high_concurrency_sign_pool_lab/README.md)–[`L22`](../cases/L22_graphql_signed_query_lab/README.md) 实战靶场与 [`C06`–`C10`](../challenges/README.md) 排错关卡。

---

## 第一部分：现代浏览器原生 `Web Crypto API`（`crypto.subtle`）入门

越来越多现代站点不再打包笨重的第三方 `CryptoJS`，而是直接调用浏览器原生加密引擎 **`window.crypto.subtle`**。

### 1. 先认全浏览器二进制 3 兄弟（5 分钟打通）

`crypto.subtle` **不接受普通字符串**，所有入参和返回值都是二进制缓冲区：

| 对象 | 大白话比喻 | 逆向里怎么用？ |
| :--- | :--- | :--- |
| **`ArrayBuffer`** | 一块连续的原始内存砖块（只存字节，**不能直接用下标读写**） | `crypto.subtle.encrypt()` 返回的就是 `Promise<ArrayBuffer>` |
| **`Uint8Array`** | 给砖块装上“按单字节（`0~255`）读写的透明尺子” | 逆向最常用！转十六进制：`Array.from(u8).map(b => b.toString(16).padStart(2, '0')).join('')` |
| **`DataView`** | 支持指定大端/小端读 16/32 位整数的精密游标尺 | 遇到自定义二进制协议头（如前 4 字节存包长）时常见 |
| **`TextEncoder` / `TextDecoder`** | 字符串 ↔ `Uint8Array`（UTF-8）的官方翻译官 | `new TextEncoder().encode("中文")` ↔ `new TextDecoder().decode(u8)` |

### 2. `PBKDF2` 派生密钥 + `AES-GCM` 认证加密的 #1 跨语言暗坑

- **`PBKDF2` 派生**：前端常见写法是拿一段口令 + `salt` + 迭代次数（如 `100000`），通过 `crypto.subtle.importKey("raw", ...)` + `deriveKey("PBKDF2")` 算出真正的 32 字节 AES-256 密钥 → Python 只需一行 **`hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=32)`** 100% 对齐！
- **`AES-GCM` 认证加密（与 CBC 的 3 大核心区别）**：
  1. **无需 PKCS7 填充**（GCM 底层是流式计数器模式，密文主体长度与明文严格相等）；
  2. **标准 IV 长度为 12 字节**（96-bit，而 CBC 是 16 字节）；
  3. **⚠️ 小白必踩第一大坑（16 字节 AuthTag 拼接）**：
     - 浏览器 `crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plain)` 会把 **密文主体（`ct`）+ 16 字节认证标签（`tag`）直接拼成一个 `ArrayBuffer` 返回**！
     - 而 Python `pycryptodome` 的 `AES.MODE_GCM` 要求把 `ct` 和 `tag` **分开传**！如果整坨丢给 `.decrypt()` 必然报错或校验失败！
     - **正确拆法**（务必牢记，详见 [`L20_webcrypto_aes_gcm_promise_lab`](../cases/L20_webcrypto_aes_gcm_promise_lab/README.md) 与 [`C06`](../challenges/README.md)）：
       ```python
       from Crypto.Cipher import AES

       ct, tag = raw_bytes[:-16], raw_bytes[-16:]
       cipher = AES.new(key, AES.MODE_GCM, nonce=iv_12b)
       if aad:
           cipher.update(aad)  # 有 additionalData 时必须原样喂入，否则 MAC 校验必败！
       plaintext = cipher.decrypt_and_verify(ct, tag)
       ```

### 3. 如何在 DevTools 观测异步 `crypto.subtle` 调用？

因为 `crypto.subtle` 所有方法都返回 **`Promise`**，写观察型 Hook 时记得在 `.then()` 里打印结果，并用 `Uint8Array` 把缓冲区转成 Hex：

```javascript
(function () {
    const toHex = (buf) => Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, "0")).join("");
    const _encrypt = SubtleCrypto.prototype.encrypt;
    SubtleCrypto.prototype.encrypt = function (algo, key, data) {
        console.log("[Hook subtle.encrypt]", algo.name, "IV:", algo.iv ? toHex(algo.iv) : "-", "明文字节:", data.byteLength);
        return _encrypt.apply(this, arguments).then((out) => {
            console.log("[Hook subtle.encrypt 输出字节]", out.byteLength, "前16B:", toHex(out).slice(0, 32));
            return out;
        });
    };
})();
```

---

## 第二部分：二进制响应与压缩嵌套排查（3 秒魔数头识别）

当你把响应体做完 AES 解密，自信地调用 `.decode("utf-8")` 却爆出 **`UnicodeDecodeError: 'utf-8' codec can't decode byte 0x8b`**，或者 F12 Network 里的 `Response` 是一片乱码且 `JSON.parse` Hook 毫无动静时，**99% 是碰上了二进制压缩嵌套！**

### 1. 3 秒魔数头（Magic Bytes）体检表

遇到未知二进制字节，**先打印前 4 个字节的十六进制（`raw[:4].hex()`）**，对照下表 3 秒定性：

| 前几字节十六进制 | 格式识别 | Python 标准解压 / 解析方式 | 典型出现场景 |
| :---: | :--- | :--- | :--- |
| **`1f 8b`** | **Gzip 压缩** | `gzip.decompress(raw)` | 接口返回 `application/octet-stream` 或 AES 解密后的明文先被 Gzip 压缩过（见 [`L21`](../cases/L21_gzip_binary_response_lab/README.md) Endpoint A） |
| **`78 9c`** / **`78 01`** / **`78 da`** | **Zlib 压缩**（Deflate） | `zlib.decompress(raw)` | 前端使用 `pako.inflate()` 解压（见 [`L21`](../cases/L21_gzip_binary_response_lab/README.md) Endpoint B） |
| **`50 4b 03 04`** | **ZIP 归档** | `zipfile.ZipFile(io.BytesIO(raw))` | 批量数据包接口下载 |
| **`08 ..` / `0a ..` / `12 ..`** | **疑似 Protobuf Wire Format** | 按 `Tag = (field << 3) \| wire_type` 解码或 `*_pb2.py` | WebSocket 弹幕帧、RPC 二进制响应（见 [`L12`](../cases/L12_websocket_protobuf_lab/README.md)） |
| **完全随机高熵 + 长度为 16 字节整数倍** | **原始 AES / SM4 密文**（头部可能带 16B IV） | 先尝试拆 IV + AES/SM4 解密，解完再查前 2 字节是不是 `1f 8b`！ | 二进制加密接口 |

### 2. 分清两种嵌套顺序（解反了必报错！）

```text
顺序 A（先压缩后加密）：JSON ──▶ gzip (1f 8b) ──▶ AES-CBC ──▶ 二进制响应
  └─ 还原顺序必须反过来：收原始 bytes ──▶ AES 解密 ──▶ 看到 1f 8b ──▶ gzip.decompress() ──▶ UTF-8 JSON

顺序 B（先加密后压缩）：JSON ──▶ AES-CBC ──▶ zlib (78 9c) ──▶ Base64 响应
  └─ 还原顺序必须反过来：Base64 解码 ──▶ 看到 78 9c ──▶ zlib.decompress() ──▶ AES 解密 ──▶ UTF-8 JSON
```

- **DevTools 定位技巧**：当二进制流还没到 `JSON.parse` 就已经卡住时，改在源码搜 `pako`、`inflate`、`ungzip`、`TextDecoder`，或 Hook `TextDecoder.prototype.decode`——它在二进制解压成字符串的那一瞬间就能精准断住！

---

## 第三部分：GraphQL 单入口逆向与 JWT + Nonce 生命周期

### 1. 面对满屏一模一样的 `POST /graphql` 怎么精准定位？

现代 React / Next.js / Apollo 站点喜欢把全站几十个接口合并成同一个 URL：**`POST /graphql`**。小白第一次抓包会崩溃：“全叫 `/graphql`，哪条才是我要的商品列表？”

1. **按 `operationName` 过滤**：点开每个 `/graphql` 的 **Payload**，都能看到类似 `{"operationName": "SearchProducts", "variables": {...}, "extensions": {...}}`。在 Network 面板顶部筛选框里直接输入 `SearchProducts`（或者用 `Ctrl+Shift+F` 搜它）就能瞬间锁定目标包！
2. **认出 Persisted Query（持久化查询）**：为了省流量和防随意查库，请求体里可能没有 `query { ... }` 语句，而是传了一个 **`extensions.persistedQuery.sha256Hash`**——你在 Python 里必须**原样带上这个 `sha256Hash`**，改错一位服务器就会返回 `PersistedQueryNotFound`（完整实操见 [`L22_graphql_signed_query_lab`](../cases/L22_graphql_signed_query_lab/README.md)）。
3. **GraphQL 的加密常藏在哪？** 通常把查询条件加密成 `variables.cipher`，再对 `operationName + sha256Hash + cipher + ts` 算一个请求头签名 `X-Gql-Sign`。

### 2. JWT 自动续期 + Nonce 防重放（`HTTP 409`）状态机

很多新手抓包复制了完整的 `Authorization: Bearer <jwt>`、`X-Nonce`、`X-Sign`，跑第 1 次成功，**跑第 2 次就报 `HTTP 409 Replay Detected`，跑第 3 页就报 `HTTP 401 token_expired`**！

```mermaid
flowchart LR
    A["1. 获取访客/会话 JWT\nPOST /api/auth/guest\n解出 payload.jti 与 exp"] --> B["2. 每次发包生成全新 X-Nonce\n(uuid4 / 随机串，绝不复用！)"]
    B --> C["3. 绑定当前 jti + nonce + ts\n计算动态 X-Sign 并发包"]
    C --> D{"服务器状态码?"}
    D -- "200 OK" --> E["解析数据，继续下一页"]
    D -- "409 Replay" --> B2["说明 Nonce 被复用！\n检查是否误把旧 Header 写死"]
    D -- "401 Expired" --> F["4. 自动调 /api/auth/refresh\n换新 JWT (新 jti)"]
    F --> B
```

- **实操直通车**：运行 [`../cases/L19_jwt_nonce_replay_lab/README.md`](../cases/L19_jwt_nonce_replay_lab/README.md)，亲手跑通“免依赖 Base64URL 解析 JWT → 故意重放触发 `409` → 第 3 页自动捕获 `401` 刷新 Token 并无缝采完 4/4 页”的完整工程链路！

---

## 第四部分：JS 与 Python 跨语言 6 大“隐形陷阱”终极对照表

这是新手把 JS 算法转写成纯 Python 时，**最容易卡一整天、肉眼怎么看逻辑都一模一样、结果就是死活对不上**的 6 大隐形暗坑（全部在 [`../challenges/README.md`](../challenges/README.md) `C01`–`C10` 里有对应的真 Bug 闯关！）：

| 陷阱编号 | 坑在哪里（JS vs Python 差异） | 典型踩坑症状 | 100% 对齐的标准写法 | 对应挑战关 |
| :---: | :--- | :--- | :--- | :---: |
| **坑 1** | **JS 32 位位运算 vs Python 无限精度整数**<br>JS 的 `\|`, `&`, `^`, `<<`, `>>`, `>>>`, `Math.imul` 全部强行截断到 **32 位**；Python 整数永远不会溢出，且没有无符号右移 `>>>`！ | 搬运自定义哈希/魔改 MD5/位混合算法时，Python 算出一个几十位超大数或负数，签名全错 | 统一套用下方 `u32` / `i32` / `rshift_u32` / `imul` 4 个标准辅助函数 | `C09` · [`L17`](../cases/L17_custom_base64_and_mod_hash_lab/README.md) |
| **坑 2** | **JS UTF-16 `.length` vs Python UTF-8 字节长度**<br>JS `"中".length === 1`，Python `len("中".encode("utf-8")) === 3`；Emoji 在 JS 里 `.length === 2`（代理对），UTF-8 占 4 字节 | RSA `encryptLong` 按字符切 117 遇到中文立刻报 `Plaintext is too long`；或签名拼接长度字段对不上 | 涉及加密块长时一律先 `.encode("utf-8")` 按字节切；涉及模拟 JS `.length` 时用 `len(s.encode("utf-16-le")) // 2` | `C03` · [`L7`](../cases/L7_rsa_long_and_hybrid_lab/README.md) |
| **坑 3** | **`JSON.stringify` 紧凑格式 vs Python `json.dumps` 空格与转义**<br>Python 默认在逗号和冒号后加空格（`", "`, `": "`）且把中文转成 `\u4e2d` | `MD5(json_str)` / `Content-MD5` 长度完全一致但字符全错！ | Python 必写：**`json.dumps(obj, separators=(",", ":"), ensure_ascii=False)`** | `C01` · [`L6`](../cases/L6_dynamic_header_hmac_lab/README.md) |
| **坑 4** | **`encodeURIComponent`（空格 `%20`）vs Python `urlencode`（空格 `+`）**<br>JS 把空格编码为 `%20`，而 Python 默认 `urlencode` 编码成 `+` | 查询关键词含空格（如 `"apple watch"`）时，Canonical String HMAC 必错 | Python 必写：**`urllib.parse.urlencode(items, quote_via=urllib.parse.quote)`**，且先对键名 `sorted()` | `C08` · [`L6`](../cases/L6_dynamic_header_hmac_lab/README.md) |
| **坑 5** | **JS 浮点大整数精度截断**<br>JS `Number` 最大安全整数是 `2**53 - 1`（`9007199254740991`，16 位）；19 位雪花 ID 在 JS 里会被悄悄抹零！ | 19 位商品 ID 在浏览器 JSON 解析后末尾几位变成 `000`，拿去算签名和后端不匹配 | 核对浏览器 Console 里实际参与运算的 ID 字符串，若后端下发的是字符串就全程用 `str`，别盲转 `int` | 实战高频 |
| **坑 6** | **`undefined` / `null` / 布尔值序列化差异**<br>JS `JSON.stringify({a: 1, b: undefined})` 会**直接删掉键 `b`**；布尔为小写 `true`/`false` | Python 把 `None` 序列化成 `"b":null`，或 `str(True)` 拼出大写 `"True"` 导致签名全错 | 序列化前剔除模拟 `undefined` 的键；拼字符串时显式转 `"true"`/`"false"` | 实战高频 |

### 收藏即用：Python 无损复刻 JS 32 位位运算 4 件套

把下面 4 个函数放进工具文件，转写任何 JS 位运算混合函数都能一次对齐：

```python
def u32(x: int) -> int:
    """模拟 JS 无符号 32 位截断（等价于 JS 的 x >>> 0）"""
    return x & 0xFFFFFFFF

def i32(x: int) -> int:
    """模拟 JS 有符号 32 位截断（等价于 JS 的 x | 0）"""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x

def rshift_u32(val: int, bits: int) -> int:
    """模拟 JS 无符号右移 val >>> bits"""
    return (val & 0xFFFFFFFF) >> (bits & 31)

def imul(a: int, b: int) -> int:
    """模拟 JS Math.imul(a, b)"""
    return i32(u32(a) * u32(b))
```

---

## 第五部分：高并发签名工程化 4 级选型（从 1 页到 100,000 页不卡顿）

单页测试跑通后，一旦客户要采 **5,000 页甚至 10 万条数据**，用最简单的 `subprocess` 每次重新冷启动一次 `node.exe`（每次约 60–150ms），光启动进程就要白白耗掉十几分钟！

按你的订单采集量级，照下表直接选型：

| 方案层级 | 核心机制 | 单次签名参考延迟 | 参考吞吐（QPS） | 工程复杂度 | 最适合什么场景？ | 本仓库直接复用入口 |
| :---: | :--- | :---: | :---: | :---: | :--- | :--- |
| **第 1 级：纯 Python 还原** | 零跨进程，直接 `hashlib`/`pycryptodome`/`gmssl` | **< 0.1 ms** | **10,000+** | 标准算法极低；魔改算法极高 | **所有标准加密的首选！**（MD5/SHA/HMAC/AES/RSA/GCM/SM） | [`../algorithms/`](../algorithms/test_all_algorithms.py) |
| **第 2 级：单次 `NodeRunner`** | 每次调用起一个短生命周期 `node` 子进程 | 60 ~ 150 ms | 6 ~ 15 | 极低（1 行调用） | 调试验证、几页~百来页的小单 | [`../toolkit/node_runner.py`](../toolkit/node_runner.py) |
| **第 3 级：持久管道 `PersistentNodeWorker`** | 只起 **1 个常驻 Node 进程**，通过 stdin/stdout NDJSON 管道高频收发（支持自动崩恢复与线程锁） | **0.5 ~ 2 ms** | **500 ~ 2,000** | 极低（`with PersistentNodeWorker(...) as w:`） | **中大规模单子性价比之王！**（扣 JS / Webpack / 魔改算法 / 补环境脚本跑几千~几万页） | [`../toolkit/node_sign_server.py`](../toolkit/node_sign_server.py) |
| **第 4 级：本地 Node HTTP 签名微服务 + `asyncio`** | 常驻 Node `http` 服务（可按 CPU 核数多实例），Python `aiohttp` + `Semaphore` 并发请求签名 | **1 ~ 3 ms** | **1,000 ~ 5,000+** | 低~中（需做好 `finally` 关闭子进程） | 分布式多机/多进程采集器共享一个独立签名服务 | [`../cases/L18_high_concurrency_sign_pool_lab/README.md`](../cases/L18_high_concurrency_sign_pool_lab/README.md) |

---

## 第六部分：配套实战案例与 AI 提效直通车

- 高并发 Node HTTP 签名服务 + `asyncio` 20 页并发实测：[`../cases/L18_high_concurrency_sign_pool_lab/README.md`](../cases/L18_high_concurrency_sign_pool_lab/README.md)
- JWT + Nonce 防重放 (`409`) + 过期自动续签 (`401`)：[`../cases/L19_jwt_nonce_replay_lab/README.md`](../cases/L19_jwt_nonce_replay_lab/README.md)
- `Web Crypto API` (`crypto.subtle`) PBKDF2 + AES-GCM 双向互通：[`../cases/L20_webcrypto_aes_gcm_promise_lab/README.md`](../cases/L20_webcrypto_aes_gcm_promise_lab/README.md)
- 二进制响应 `AES-CBC + Gzip (1f 8b) / Zlib (78 9c)` 双顺序还原：[`../cases/L21_gzip_binary_response_lab/README.md`](../cases/L21_gzip_binary_response_lab/README.md)
- GraphQL 单入口多 `operationName` + Persisted Query + 加密变量：[`../cases/L22_graphql_signed_query_lab/README.md`](../cases/L22_graphql_signed_query_lab/README.md)
- 反调试防御机制安全观测实验室（DevTools 合规操作）：[`../cases/L23_anti_debug_study_lab/README.md`](../cases/L23_anti_debug_study_lab/README.md)
- 高阶工程与现代前端专属 AI 提示词：[`../../03_prompts/05_AI逆向高阶工程与架构协同提示词.md`](../../03_prompts/05_AI逆向高阶工程与架构协同提示词.md)
- 下一步检验自己学得扎不扎实：[`08_JS逆向30天新手成长打卡表与自测题库.md`](./08_JS逆向30天新手成长打卡表与自测题库.md)
