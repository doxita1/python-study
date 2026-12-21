# L61 · 64 位神秘哈希排坑：`SHA3-256` / `HMAC-SHA3-256` & `BLAKE2s-256` 新一代哈希跨语言实战

> **适合谁**：抓包看到一个 **64 位十六进制签名**，兴冲冲地试了 `SHA-256`、`HMAC-SHA256` 和国密 `SM3` 却**全部对不上**，怀疑网站魔改了哈希算法的同学！
> **核心技能**：5 秒钟辨认 4 大主流 64 位哈希（`SHA-256` / `SM3` / `SHA3-256` / `BLAKE2s-256`），并用 Python 标准库与 Node.js 内置 `crypto` 零依赖 100% 对齐。

---

## 1. 5 秒速辨表：四大 64 位十六进制哈希对 `"123456"` 的标准指纹

在浏览器控制台直接拿目标站点的哈希函数算一次 `"123456"`，对照下表一眼锁定真身（均为 64 位十六进制，本仓库实测对齐）：

| 哈希算法 | `"123456"` 的 64 位十六进制结果（前 16 位速看） | Python 标准库 / 常见库 | Node.js 内置 `crypto` | 常见前端 JS 特征关键词 |
| :--- | :--- | :--- | :--- | :--- |
| **SHA-256** | `8d969eef6ecad3c2...adc6c92` | `hashlib.sha256` | `createHash("sha256")` | `0x6a09e667`, `CryptoJS.SHA256` |
| **国密 SM3** | `207cf410532f92a4...43d018fb` | `gmssl.sm3`（见 L8） | `sm-crypto` | `0x7380166f`, `0x79cc4519` |
| **SHA3-256 (NIST)** | `d7190eb194ff9494...960a573e` | **`hashlib.sha3_256`** | **`createHash("sha3-256")`** | `sha3_256`, `@noble/hashes/sha3`, `0x06` |
| **BLAKE2s-256** | `ba2649757ec72ed0...6c771e0` | **`hashlib.blake2s`** | **`createHash("blake2s256")`** | `blake2s`, `0x6a09e667` + `SIGMA` 置换表 |

> **附赠高频避坑：NIST `SHA3-256` vs 以太坊 `Keccak-256`！**
> 两者底层都是 Keccak 海绵结构，但填充域分隔字节不同（NIST SHA3-256 用 `0x06`，Web3/以太坊 Keccak-256 用 `0x01`）！如果你在 `CryptoJS.SHA3(msg, { outputLength: 256 })` 看到结果和 Python `hashlib.sha3_256` 对不上，**那是因为老版 `CryptoJS.SHA3` 实现的是 Keccak-256 而不是标准 NIST SHA3-256！** Python 中标准 NIST SHA3 用 `hashlib.sha3_256`，以太坊 Keccak-256 用 `Crypto.Hash.keccak`（`pycryptodome` 自带）。

---

## 2. 本关文件结构

- [modern_hash.js](modern_hash.js)：Node.js 内置 `crypto` 版 `SHA3-256` / `HMAC-SHA3-256` / `BLAKE2s-256`（含 `"123456"` 标准向量自测）
- [modern_hash.py](modern_hash.py)：Python 标准库 `hashlib` / `hmac` 同等实现 + `HMAC-SHA256` 反例
- [mock_server_and_client.py](mock_server_and_client.py)：本地 `POST /api/v1/quotes` 服务端，强制校验 `X-Blake2-Digest`（BLAKE2s-256）与 `X-Sha3-Sign`（HMAC-SHA3-256），证明误用 64 位 `SHA-256` / `HMAC-SHA256` 被拒 `HTTP 403`，并用 Python 与 [node_runner.py](../../toolkit/node_runner.py) 跑通两页数据

---

## 3. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js 与 Python 新一代哈希引擎
node 02_js_reverse/cases/L61_bip_hkdf_and_hmac_sha512_256_lab/modern_hash.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L61_bip_hkdf_and_hmac_sha512_256_lab/modern_hash.py

# 2. 运行完整本地 SHA3-256 + BLAKE2s-256 攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L61_bip_hkdf_and_hmac_sha512_256_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L61
```

预期核心输出（摘要）：

```text
[L61 SHA3-256 / HMAC-SHA3-256 & BLAKE2s-256 Lab] PASS
  1. Python stdlib == Node v24 crypto parity (UTF-8 JSON): SHA3-256=MATCH | HMAC-SHA3-256=MATCH | BLAKE2s-256=MATCH
  2. 64-hex traps: HMAC-SHA256 -> HTTP 403 (invalid_modern_hash); SHA256 digest -> HTTP 403 (invalid_modern_hash)
  3. Page 1 (Python signed): HTTP 200 | quotes=3 | first='SHA3-256 实时行情凭证'
  4. Page 2 (NodeRunner signed): HTTP 200 | quotes=3 | first='Node v24 原生 sha3-256 对齐'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[L60 · 多站点插件化逆向签名 SDK 架构压轴](../L60_multi_tenant_plugin_sdk_capstone_lab/README.md)
- 下一关：[L62 · 单字段打包密文黑盒：Encrypt-then-MAC (`IV || CT || MAC`) 拆解实战](../L62_cbc_hmac_encrypt_then_mac_lab/README.md)
- 国密 64 位哈希对照：[L8 · 国密 SM2 / SM3 / SM4 实战](../L8_guomi_sm2_sm4_gov_lab/README.md)
- 延伸进阶文档：[17 · 进阶密码与 AST 工作台：SHA3 / EtM / RawDeflate / Digest 认证](../../docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)
- AI 辅助提示词：[13 · AI 逆向 AST 多 Pass 流水线与冷门认证提示词指南（模板 W2）](../../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)
