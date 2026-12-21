# L56 · RFC 7516 企业级密文令牌：5 段式 `JWE (RSA-OAEP-256 + A256GCM)` 双向互通实战

> **适合谁**：抓包看到一串用 `.` 分隔的 Base64URL 长字符串，点开一看竟然不是 3 段（JWT/JWS）而是 **5 段**（4 个点 `.`），且解开第 1 段看到 `"alg":"RSA-OAEP-256","enc":"A256GCM"`，却不知道怎么用 Python / Node 互相加解密的同学。
> **核心技能**：彻底区分 **3 段式 JWS/JWT** 与 **5 段式 JWE (RFC 7516)**、掌握标准混合加密流程（RSA-OAEP-256 包裹随机 32 字节 CEK + AES-256-GCM 加密正文），以及最容易踩雷的 **`AAD = ASCII(protected_header_b64url)`** 规则！

---

## 1. 一张图分清：3 段式 JWT (JWS) vs 5 段式 JWE (RFC 7516)

```mermaid
flowchart TB
    subgraph JWS["3 段式 JWT / JWS（只防篡改，载荷明文可见）"]
        direction LR
        S1["1. Header<br/>Base64URL"] --> S2["2. Payload<br/>Base64URL 明文!"] --> S3["3. Signature<br/>HMAC / RSA / ECDSA"]
    end

    subgraph JWE["5 段式 JWE（全载荷加密 + 头部防篡改 AAD）"]
        direction LR
        E1["1. Protected Header<br/>Base64URL<br/>(也是 GCM 的 AAD!)"] --> E2["2. Encrypted CEK<br/>RSA-OAEP-256(32B CEK)"] --> E3["3. IV<br/>12B 随机 Nonce"] --> E4["4. Ciphertext<br/>AES-256-GCM 密文"] --> E5["5. Auth Tag<br/>16B 认证标签"]
    end
```

### 为什么需要 5 段？每一段装了什么？

| 段位 | 字段名 | 典型内容（本关示例） | 作用 |
| :---: | :--- | :--- | :--- |
| **第 1 段** | `Protected Header` | `b64url('{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"demo-rsa-2026"}')` | 声明密钥封装算法与正文加密算法，同时**原样作为 AES-GCM 的 AAD**！ |
| **第 2 段** | `Encrypted Key` | 256 字节（RSA-2048 OAEP-SHA256 密文） | 用服务端 `/api/jwks` 公钥包裹客户端临时生成的 32 字节随机对称密钥 **CEK** |
| **第 3 段** | `Initialization Vector` | 12 字节随机 Nonce | AES-256-GCM 每次加密使用的唯一随机数 |
| **第 4 段** | `Ciphertext` | 变长密文 | 用 32 字节 `CEK` + 12 字节 `IV` 加密后的业务 JSON 正文 |
| **第 5 段** | `Authentication Tag` | 16 字节 GCM 标签 | 同时认证 **第 1 段 Protected Header (AAD)** 与 **第 4 段 Ciphertext** 未被篡改 |

---

## 2. 逆向 JWE 最致命的 1 行坑：`AAD` 到底传什么？

很多同学用 `pycryptodome` 或 Node `crypto` 手搓 JWE 时，明明 `CEK`、`IV`、`Ciphertext`、`Tag` 全对，解密依然直接报 `MAC check failed`！

原因几乎 100% 是 **AAD 传错了**：
- **错误**：把解码后的 JSON 原文传给 `aad`，或者直接忘了调用 `cipher.update(aad)` / `cipher.setAAD(aad)`。
- **RFC 7516 Section 5.1 强制规定**：`AAD` 必须是 **第 1 段 Base64URL 字符串本身的 ASCII 字节**！

```python
# Python (pycryptodome)
aad = protected_b64.encode("ascii")
aes_cipher = AES.new(cek, AES.MODE_GCM, nonce=iv)
aes_cipher.update(aad)
ciphertext, tag = aes_cipher.encrypt_and_digest(plaintext.encode("utf-8"))
```

```javascript
// Node.js (内置 crypto)
const aad = Buffer.from(protectedB64, "ascii");
const cipher = crypto.createCipheriv("aes-256-gcm", cek, iv);
cipher.setAAD(aad);
```

因此只要攻击者试图修改第 1 段头部里的 `kid` 或 `alg` 哪怕 1 个字符，AES-256-GCM 认证标签就会瞬间失效，服务端直接拦截 `HTTP 403 invalid_jwe_aad`！

---

## 3. 本关文件结构

- [jwe_compact.js](jwe_compact.js)：Node.js 内置 `crypto` 实现 RFC 7516 5 段式 JWE 加解密（直接读取标准 JWK 公钥）
- [jwe_compact.py](jwe_compact.py)：Python `pycryptodome` 同等实现（`RSA-OAEP-256` + `A256GCM` + JWKS 解析）
- [mock_server_and_client.py](mock_server_and_client.py)：本地提供 `GET /api/jwks` 与 `POST /api/jwe/orders`，验证 Python <-> Node 双向互通、篡改 Protected Header 触发 `HTTP 403 invalid_jwe_aad`，以及通过 Python 与 [node_runner.py](../../toolkit/node_runner.py) 分别拉取订单

---

## 4. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js 与 Python JWE 引擎
node 02_js_reverse/cases/L56_jwe_compact_serialization_lab/jwe_compact.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L56_jwe_compact_serialization_lab/jwe_compact.py

# 2. 运行完整本地 JWKS + 5 段式 JWE 双向攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L56_jwe_compact_serialization_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L56
```

预期核心输出（摘要）：

```text
[L56 RFC 7516 5-Segment JWE (RSA-OAEP-256 + A256GCM) Lab] PASS
  1. Bidirectional RFC 7516 parity: Py->JS decrypt=OK | JS->Py decrypt=OK (5 segments)
  2. Protected Header AAD tamper check: HTTP 403 (invalid_jwe_aad)
  3. Page 1 (Python JWE): HTTP 200 | orders=3 | first='企业级 JWE 五段式密文令牌'
  4. Page 2 (NodeRunner JWE): HTTP 200 | orders=3 | first='NodeRunner 跨语言 JWE 互通'
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[L55 · SourceMap Base64-VLQ 还原与 v1 -> v2 改版热修](../L55_sourcemap_and_minified_diff_lab/README.md)
- 下一关：[L57 · scrypt (N/r/p) 慢哈希客户端密钥派生 + AES-256-GCM 实战](../L57_scrypt_argon2_client_kdf_lab/README.md)
- 同系列前置：[L19 · JWT + Nonce 鉴权](../L19_jwt_nonce_replay_lab/README.md) | [L20 · WebCrypto AES-GCM 实战](../L20_webcrypto_aes_gcm_promise_lab/README.md)
- 配套纠错靶场：[C29 · JWE Protected Header AAD 缺失修复挑战](../../challenges/challenge_29_jwe_aad_protected_header.py)
- 延伸进阶文档：[16 · 盲测解密与高阶专题：JWE / scrypt / SVG 数据 / 插件化架构](../../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md)
- AI 辅助提示词：[12 · AI 逆向盲测解密与插件化多站交付提示词指南（模板 S2）](../../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md)
