# L57 · 现代高安全慢哈希 KDF：`scrypt (N/r/p)` 客户端密钥派生 + `AES-256-GCM` 跨语言对齐实战

> **适合谁**：遇到密码登录、端到端加密云笔记、Web3 钱包或高安全金融接口，前端不再直接拿 `MD5(password)` 当 AES 密钥，而是调用 `scrypt(pass, salt, N, r, p, dkLen)` 派生 32 字节对称密钥的同学。
> **核心技能**：搞懂 `PBKDF2` vs `scrypt` vs `Argon2` 的差异、掌握 `N/r/p` 内存开销公式，以及避开 Python `hashlib.scrypt` 的 **`maxmem` 爆内存报错**与 **Hex 盐误当 UTF-8 编码**两大高频陷阱！

---

## 1. 为什么现代前端要从 PBKDF2 升级到 `scrypt` / `Argon2`？

| 派生算法 (KDF) | 核心参数 | 内存困难（抗 GPU/ASIC 暴力破解）？ | Python / Node 零依赖原生支持 | 典型前端实现 |
| :--- | :--- | :---: | :---: | :--- |
| **PBKDF2** | `iterations`（如 100,000） | 仅耗 CPU，不耗内存 | 均有 | `crypto.subtle.deriveBits` / `CryptoJS.PBKDF2` |
| **scrypt (RFC 7914)** | **`N`（CPU/内存成本）**、`r`（块大小）、`p`（并行度） | **强内存困难**：需 `128 * N * r` 字节 RAM | **Python `hashlib.scrypt` + Node `crypto.scryptSync`** | `scrypt-js` / `ethers.scrypt` / WASM |
| **Argon2id** | `memoryCost`、`timeCost`、`parallelism` | 最强内存困难（密码哈希竞赛冠军） | 需 `argon2-cffi` / WASM | `argon2-browser` / 密码管理器 |

### `scrypt` 三个核心参数白话拆解

- **`N`（必须是 2 的幂，如 `16384 = 2^14`、`32768 = 2^15`）**：总迭代与内存规模因子，翻倍则耗时和内存占用同时翻倍。
- **`r`（通常为 `8`）**：单个内存块大小参数（每块 `128 * r` 字节）。
- **`p`（通常为 `1`）**：并行混合通道数。
- **内存公式**：`约 128 × N × r 字节`。例如本关 `N=16384, r=8` 约消耗 `128 × 16384 × 8 = 16 MiB`；当网站把 `N` 调到 `32768` 时就会超过 **32 MiB**！

---

## 2. Python 还原 `scrypt` 必踩的 2 个大坑

1. **坑 ①：`maxmem` 默认上限过小直接抛异常！**
   - Python `hashlib.scrypt(..., maxmem=0)` 底层 OpenSSL 默认上限约 **32 MiB**。一旦目标网站用 `N=32768, r=8`（需要略超 32 MiB），就会瞬间报错 `ValueError: memory limit exceeded`！
   - **最佳实践**：Python 与 Node 统一显式传足够大的 `maxmem`（如 `maxmem=64 * 1024 * 1024` 或按 `256 * N * r` 动态计算）。
2. **坑 ②：把十六进制盐（`salt_hex`）直接当 UTF-8 字符串传进去！**
   - 服务端下发 `"salt_hex": "a1b2c3..."`（32 个十六进制字符），前端通常先 `hexToBytes` 转成 **16 字节原始二进制** 再交给 `scrypt`。
   - 如果 Python 写成 `salt_hex.encode("utf-8")`（变成 32 字节 ASCII），派生的密钥与前端 100% 不一致，服务端必返 `HTTP 403`！
   - **正确写法**：Python 用 `bytes.fromhex(salt_hex)`，Node 用 `Buffer.from(saltHex, "hex")`。

---

## 3. 本关文件结构

- [scrypt_kdf.js](scrypt_kdf.js)：Node.js 内置 `crypto.scryptSync` + `aes-256-gcm` 实现（含 RFC 7914 官方测试向量 2 校验）
- [scrypt_kdf.py](scrypt_kdf.py)：Python `hashlib.scrypt` + `pycryptodome` 同等实现 + UTF-8 盐反例
- [mock_server_and_client.py](mock_server_and_client.py)：本地提供 `GET /api/kdf/params` 与 `POST /api/kdf/vault`，验证 Python == Node 100% 字节级一致、拦截错 `N=8192` 与错 UTF-8 盐（`HTTP 403`），并用 Python 与 [node_runner.py](../../toolkit/node_runner.py) 双向完成加解密请求

---

## 4. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js 与 Python scrypt 引擎（含 RFC 7914 官方测试向量 2）
node 02_js_reverse/cases/L57_scrypt_argon2_client_kdf_lab/scrypt_kdf.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L57_scrypt_argon2_client_kdf_lab/scrypt_kdf.py

# 2. 运行完整本地 scrypt + AES-256-GCM 攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L57_scrypt_argon2_client_kdf_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L57
```

预期核心输出（摘要）：

```text
[L57 scrypt (N/r/p) Client KDF + AES-256-GCM Lab] PASS
  1. Python hashlib.scrypt == Node crypto.scryptSync (N=16384,r=8,p=1): 100% BYTE MATCH (32B)
  2. Trap checks: wrong N=8192 -> HTTP 403 (invalid_kdf_proof); UTF-8 hex salt -> HTTP 403 (invalid_kdf_proof)
  3. Page 1 (Python scrypt+GCM): HTTP 200 | records=3 | first='scrypt N=16384 内存困难派生'
  4. Page 2 (NodeRunner scrypt+GCM): HTTP 200 | records=3 | first='Node crypto.scryptSync 零误差对齐'
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[L56 · RFC 7516 5 段式 JWE (RSA-OAEP-256 + A256GCM) 双向互通实战](../L56_jwe_compact_serialization_lab/README.md)
- 下一关：[L58 · 嵌套 JSON 递归规范化签名与 Idempotency-Key 幂等防重实战](../L58_hmac_replay_sliding_nonce_batch_lab/README.md)
- 关联对称认证加密：[L20 · WebCrypto AES-GCM 实战](../L20_webcrypto_aes_gcm_promise_lab/README.md)
- 延伸进阶文档：[16 · 盲测解密与高阶专题：JWE / scrypt / SVG 数据 / 插件化架构](../../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md)
- AI 辅助提示词：[12 · AI 逆向盲测解密与插件化多站交付提示词指南（模板 S2）](../../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md)
