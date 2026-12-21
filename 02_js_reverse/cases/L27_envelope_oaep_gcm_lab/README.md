# L27 实战案例：企业级信封加密（`RSA-OAEP-SHA256` + `AES-256-GCM` 双向请求/响应加密）

> **难度**：★★★★★（现代企业级加密架构压轴关之一）  
> **运行模式**：100% 本地自闭环（Node 内置 `crypto` + Python `pycryptodome`，零外部网络）  
> **核心技能**：理解“数字信封（Envelope Encryption）”三层优势 -> 避开 `RSA-OAEP` `SHA-1` vs `SHA-256` 头号坑 -> 掌握服务端用客户端临时密钥反向加密响应的双向闭环  
> **前置阅读**：[L7 RSA 分段加密实战](../L7_rsa_long_and_hybrid_lab/README.md) · [L20 WebCrypto AES-256-GCM 实战](../L20_webcrypto_aes_gcm_promise_lab/README.md)

---

## 1. 什么是“数字信封加密（Envelope Encryption）”？

现代金融、政务与大型 SaaS 平台几乎都不再直接用 RSA 分段加密大段业务 JSON，而是采用**信封加密**——同时拿走 3 种密码学原语的最佳特性：

```text
[1] 客户端生成 32B 一次性随机 AES-256 会话密钥 K_session
[2] 用服务端 2048 位 RSA 公钥（RSA-OAEP-SHA256）把 K_session 锁进信封 -> encKey
[3] 用 K_session（AES-256-GCM + 12B IV + AAD）高速加密业务请求 JSON -> cipher (密文 || 16B AuthTag)
[4] 服务端用 RSA 私钥拆开 encKey 拿到 K_session -> 验签解密请求 -> 再用同一个 K_session 加密响应返回！
```

- **RSA 的密钥交换安全**：即使抓包截获请求，没有服务端私钥也拆不开 `encKey`；
- **AES 的速度与长度无上限**：再大的 JSON 也能瞬间加密；
- **GCM 的完整性防篡改**：自带 16 字节 `AuthTag` + `AAD`，无需再额外配一个 MD5/HMAC 签名头！

---

## 2. 实战 #1 巨坑：`RSA-OAEP` 的 `SHA-1` vs `SHA-256` 陷阱！

在 Python `pycryptodome` 里写 `PKCS1_OAEP.new(pub_key)` 时，如果你**忘传 `hashAlgo=SHA256`**：
- Python `pycryptodome` 默认使用古老的 **`SHA-1`**；
- 而现代浏览器 `crypto.subtle`（`RSA-OAEP` + `hash: "SHA-256"`）和后端 Java/Go/Node 大多要求 **`SHA-256`**！
- 加密阶段不会报任何错，发到服务端立刻 `HTTP 403`（本关 `mock_server_and_client.py` 专门复现了这个 `403` 陷阱）！

**正确跨语言对齐写法**：
- **Python (`pycryptodome`)**：`PKCS1_OAEP.new(pub, hashAlgo=SHA256)`
- **Node.js (`crypto`)**：`crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, buf)`

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node 版信封加密自测
node 02_js_reverse/cases/L27_envelope_oaep_gcm_lab/envelope_crypto.js

# 2) 独立运行 Python 版信封加密自测
.venv\Scripts\python.exe 02_js_reverse/cases/L27_envelope_oaep_gcm_lab/envelope_crypto.py

# 3) 运行本地双向信封加密靶场（OAEP-SHA1 403 对照 + Python P1 & Node P2 双向 200 解密）
.venv\Scripts\python.exe 02_js_reverse/cases/L27_envelope_oaep_gcm_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与下关直达

- [`envelope_crypto.js`](./envelope_crypto.js)：Node.js 内置 `crypto` 实现 `RSA-OAEP-SHA256` + `AES-256-GCM` 双向封包与解包。
- [`envelope_crypto.py`](./envelope_crypto.py)：Python `pycryptodome` 精确对等实现（含 `use_sha1_bug` 负向对照开关）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环靶场，验证公钥动态拉取、跨语言逐字节一致、SHA-1 拒收 403 与双端 200 采回。
- **下一关**：前往 [L28 毕业综合靶场 A（政企招投标 Webpack `portal-sign` + AES-CBC + `PersistentNodeWorker` 5 页高速采集）](../L28_gov_bidding_capstone_lab/README.md)！
