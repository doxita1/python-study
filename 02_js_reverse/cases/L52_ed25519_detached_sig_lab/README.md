# L52 · `Ed25519` 确定性非对称签名双向零误差实战

> **适合谁**：遇到 Web3 钱包 / 现代金融 OpenAPI / 区块链交易所 / Discord Webhook / Cloudflare Worker 等使用 **Ed25519（Curve25519 / EdDSA）** 做请求头 Detached 签名的接口，想知道如何用 Python `cryptography` 和 Node.js 内置 `crypto` 100% 字节级对齐的同学。
> **核心技能**：理解 Ed25519 与 RSA / ECDSA 的本质差异、掌握 Node `crypto.sign(null, ...)` 的 `null` 陷阱，以及 RFC 8410 PKCS#8 / SPKI PEM 与 32 字节原始种子的互转。

---

## 1. 一张表看懂：RSA-2048 vs ECDSA (P-256) vs Ed25519

在现代 API 签名里，**Ed25519 正快速取代 RSA 和 ECDSA**，原因看下面这张对比表一目了然：

| 对比维度 | RSA-2048 (PSS / PKCS#1 v1.5) | ECDSA (NIST P-256，见 L42) | Ed25519 (Curve25519 / RFC 8032) |
| :--- | :--- | :--- | :--- |
| **公钥 / 私钥长度** | 256 字节（很长） | 64B / 32B | **仅 32 字节 / 32 字节**（极短！） |
| **签名输出长度** | 256 字节（512 位 Hex） | 64 字节（P1363）或 70~72 字节（DER） | **固定 64 字节（128 位 Hex）** |
| **是否确定性签名？** | PSS 每次随机；v1.5 确定 | **每次签名都不同**（依赖随机数 `k`） | **100% 确定性！**（同私钥+同原文永远产出完全相同的 64 字节） |
| **跨语言格式深坑** | OAEP/PKCS1 填充不统一 | **经典大坑**：WebCrypto 吐 P1363，Python 默认吐 ASN.1 DER | **零格式坑**：全球统一 64 字节裸格式（`R \|\| S`） |
| **Node.js `crypto.sign` 第 1 参数** | `"sha256"` | `"sha256"` | **必须传 `null`！**（内部自带 SHA-512） |
| **典型真实场景** | 传统政企 / 银行老接口 | 银行 App / WebCrypto 浏览器签发 | 现代 OpenAPI / Discord / Web3 / SSH / 高并发网关 |

---

## 2. 逆向 Ed25519 最容易踩的 2 个小坑

1. **Node.js 必须传 `null` 作为算法名**：
   - 错误写法：`crypto.sign("sha512", buf, privKey)` -> 会直接报错！
   - 正确写法：`crypto.sign(null, buf, privKey)` 与 `crypto.verify(null, buf, pubKey, sigBuf)`。因为 PureEdDSA 规范把 SHA-512 内置进了曲线签名算法内部。
2. **前端 JS 给的是 32 字节 Hex/Base64 裸密钥，怎么交给 Node/Python `PEM` 加载？**
   - 只需要在 32 字节原始私钥前面拼上固定的 **16 字节 RFC 8410 PKCS#8 DER 头**（`302e020100300506032b657004220420`），即可被 Node `crypto.createPrivateKey` 直接识别！
   - Python `cryptography` 更省心，直接 `Ed25519PrivateKey.from_private_bytes(seed32)` 一行加载。

---

## 3. 本关文件结构

- [ed25519_sign.js](ed25519_sign.js)：Node.js 零依赖 Ed25519 签名/验签 + RFC 8032 Vector 1 向量自测
- [ed25519_sign.py](ed25519_sign.py)：Python `cryptography` 同等实现 + RFC 8032 Vector 1 向量自测
- [mock_server_and_client.py](mock_server_and_client.py)：本地 Detached Signature 验签服务端（`POST /api/v1/ledger`），验证：
  - Python 与 Node 产出的 64 字节签名 **100% 逐字节相等**
  - Python 公钥验 Node 签名 & Node 公钥验 Python 签名 **双向通过**
  - 篡改 1 字节 Body -> `HTTP 403 invalid_ed25519_signature`
  - Page 1（Python 签名）与 Page 2（[node_runner.py](../../toolkit/node_runner.py) 签名）均返回 `HTTP 200`

---

## 4. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js 与 Python Ed25519 引擎（均含 RFC 8032 官方测试向量）
node 02_js_reverse/cases/L52_ed25519_detached_sig_lab/ed25519_sign.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L52_ed25519_detached_sig_lab/ed25519_sign.py

# 2. 运行完整本地双向零误差验签实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L52_ed25519_detached_sig_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L52
```

预期核心输出（摘要）：

```text
[L52 Ed25519 Deterministic Detached Signature Lab] PASS
  1. Python == Node 64-byte deterministic parity: 100% EXACT MATCH (sig_bytes=64)
  2. Cross-verify: Py->JS=True | JS->Py=True
  3. Tampered body check: HTTP 403 (invalid_ed25519_signature)
  4. Page 1 (Python signed): HTTP 200 | items=3 | first='Ed25519 确定性签发凭证'
  5. Page 2 (NodeRunner signed): HTTP 200 | items=3 | first='NodeRunner 跨语言零误差调用'
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[L51 · OAuth2 + PKCE (S256) 无填充 Base64URL 实战](../L51_oauth2_pkce_spa_flow_lab/README.md)
- 下一关：[L53 · 冷门对称加密排坑：AES-CFB-128 / AES-OFB / ZeroPadding](../L53_aes_cfb_ofb_and_zero_padding_lab/README.md)
- 对比阅读：[L42 · ECDSA P-256 浏览器非对称签名实战（对比 DER vs P1363 坑）](../L42_ecdsa_p256_client_sign_lab/README.md)
- 延伸进阶文档：[15 · HAR 整站分析、SourceMap 与冷门加密排坑指南](../../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)
- AI 辅助提示词：[11 · AI 逆向 HAR 整站分析与改版热修提示词手册（模板 R2）](../../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)
