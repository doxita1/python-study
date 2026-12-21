# L37 实战案例：2026 前沿现代密码套件 —— `ECDH (P-256)` + `HKDF-SHA256` + `ChaCha20-Poly1305`

> **难度**：★★★★★（移动端 H5 / 高安全 SaaS / 现代 TLS 1.3 同款前沿密码组合！）  
> **运行环境**：100% 本地自闭环（Node v24 原生 `crypto` + Python `cryptography` / `pycryptodome` 零额外安装）  
> **核心技能**：理解 ECDH 前向安全密钥协商 -> 掌握 HKDF-SHA256 密钥派生 -> 区分 `ChaCha20-Poly1305` 与 `AES-GCM` 的 12B Nonce / AAD / 16B Tag 规范  
> **上一关**：[L36 Web Worker 多线程加密卸载实战](../L36_web_worker_postmessage_lab/README.md)

---

## 1. 为什么现代高安全接口偏爱“ECDH + HKDF + ChaCha20-Poly1305”？

```mermaid
flowchart LR
    C["客户端生成临时 P-256 密钥对<br/>发送 client_pub (04...)"] -->|"POST /api/ecdh/handshake"| S["服务端生成临时 P-256 密钥对<br/>返回 server_pub (04...)"]
    C --> K1["ECDH 算出共享秘密<br/>-> HKDF-SHA256 -> 32B 会话密钥"]
    S --> K2["ECDH 算出相同共享秘密<br/>-> HKDF-SHA256 -> 相同 32B 密钥"]
    K1 -->|"ChaCha20-Poly1305<br/>12B Nonce + AAD + 16B Tag"| S
```

1. **为什么 ECDH 比 RSA 公钥传密钥更安全？** 双方每次会话都现场生成临时密钥对、**公钥可以明文交换、私钥永不出本机**，即使未来服务器长期密钥泄露也无法解密历史抓包（**前向安全 Forward Secrecy**）！
2. **为什么 ECDH 之后必须接 `HKDF-SHA256`？** ECDH 直接算出的共享点 X 坐标熵分布不够均匀，RFC 5869 规定必须经 `HKDF(shared, salt, info)` 派生出标准 32 字节对称密钥（切忌直接拿原始共享秘密当密钥，见 [challenge_16](../../challenges/challenge_16_ecdh_hkdf_derivation.py)）！
3. **ChaCha20-Poly1305 vs AES-256-GCM ([L20](../L20_webcrypto_aes_gcm_promise_lab/README.md))**：两者都是 **AEAD（带认证的加密）**、都用 **12 字节 Nonce** + **AAD** + **尾部 16 字节 AuthTag**、都不需要 PKCS7 填充；ChaCha20 在无 AES 硬件指令的手机/纯 JS 环境速度更快（注意切忌错传 16 字节 IV，见 [challenge_17](../../challenges/challenge_17_chacha20_nonce_length.py)）！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js ECDH + HKDF + ChaCha20-Poly1305 自测
node 02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/ecdh_chacha.js

# 2) 独立运行 Python ECDH + HKDF + ChaCha20-Poly1305 自测
.venv\Scripts\python.exe 02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/ecdh_chacha.py

# 3) 运行本地握手与双向加密流靶场（跨端校验 + 篡改拦截 403 + Python/Node 各抓一页！）
.venv\Scripts\python.exe 02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L37 ECDH(P-256) + HKDF-SHA256 + ChaCha20-Poly1305 靶场] 全链路验证 PASS
  跨端一致性 : ECDH+HKDF 32B密钥 & ChaCha20-Poly1305(ct+tag16) Python == Node PASS
  防篡改测试 : 篡改Tag -> HTTP 403 | 篡改AAD -> HTTP 403
  双向加密流 : 纯Python握手采集(p1)->HTTP 200 | Node握手采集(p2)->HTTP 200 (共 6 条)
    1. #1 ECDH-P256 前向安全密钥协商 | 评分 99.2
    2. #4 12字节 Nonce 唯一性合规审计 | 评分 99.0
```

---

## 3. 本关文件说明

- [`ecdh_chacha.js`](./ecdh_chacha.js)：Node.js 原生 `createECDH('prime256v1')` + `hkdfSync` + `chacha20-poly1305`。
- [`ecdh_chacha.py`](./ecdh_chacha.py)：Python `cryptography` (`SECP256R1`/`HKDF`) + `pycryptodome` (`ChaCha20_Poly1305`) 逐字节等价实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地双接口握手 + 双向加密流靶场 + 篡改拦截验证。
- 下一关：前往 [L38 进阶混淆实战：`Proxy` 动态键名陷阱 + 逗号表达式 AST 联合还原](../L38_proxy_and_comma_obf_lab/README.md)！
