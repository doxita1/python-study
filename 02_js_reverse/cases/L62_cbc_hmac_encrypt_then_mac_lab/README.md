# L62 · 单字段打包密文黑盒：`Encrypt-then-MAC` (`IV || CT || HMAC`) 拆解与防篡改实战

> **适合谁**：抓包时发现请求/响应里根本没有单独的 `iv`、`sign` 或 `tag` 字段，只有一个孤零零的大 Base64 字符串 `{"payload": "AbCdEf..."}`，直接拿去 `AES-CBC` 解密却发现开头乱码、末尾多出 32 字节校验尾的同学！
> **核心技能**：学会用**长度指纹 (`16 + 16k + 32`)** 一眼识破单字段打包令牌、掌握精确字节切片，并彻底理解为什么企业级协议都要求 **先验 MAC 再解密（Encrypt-then-MAC）**。

---

## 1. 一张图看懂单字段黑盒密文怎么切

银行/金融/Fernet 风格接口常把随机 `IV`、密文主体 `CT` 与认证标签 `HMAC-SHA256` 拼成一整块二进制再做 Base64：

```text
raw = base64.b64decode(payload)   # 总长度 = 16 + 16*k + 32（永远 >= 64 且为 16 的整数倍！）

+------------------+-------------------------------+----------------------------------+
|   IV (16 字节)   |  AES-128-CBC 密文 (16*k 字节) |     HMAC-SHA256 标签 (32 字节)    |
+------------------+-------------------------------+----------------------------------+
  raw[:16]              raw[16:-32]                       raw[-32:]
  |<----------- HMAC 计算覆盖范围 raw[:-32] --------->|
```

### 逆向切分三步心法

1. **先做 Base64 解码看字节长度**：如果总字节数 `>= 64`、是 16 的倍数，且你拿整段密文去 AES-CBC 解密时发现「明文前 16 字节乱码、末尾还有 32 字节解出垃圾」，**90% 就是 `IV[16B] || CT || HMAC[32B]`！**
2. **用固定 3 行代码切片**：
   ```python
   iv  = raw[:16]
   ct  = raw[16:-32]
   tag = raw[-32:]
   ```
3. **验证 HMAC 覆盖范围**：Encrypt-then-MAC 必须把 **`IV` 和 `CT` 一起算进 HMAC**（`HMAC(mac_key, iv + ct)`），这样连篡改 1 bit 的 `IV` 也会被瞬间拦截！

---

## 2. 为什么 Encrypt-then-MAC 吊打 MAC-then-Encrypt？

| 方案 | 组合顺序 | 篡改密文 1 bit 时服务端行为 | 安全性结论 |
| :--- | :--- | :--- | :--- |
| **MAC-then-Encrypt**（旧 TLS 踩过坑） | 先算明文 MAC，再一起 AES-CBC 加密 | 服务端必须**先解密并检查 PKCS7 填充** -> 报错差异泄露填充信息（**Padding Oracle 漏洞**） | 已被现代标准弃用 |
| **Encrypt-then-MAC（本关）** | 先 AES-CBC 加密，再对 `IV \|\| CT` 算 HMAC | 服务端**先用 `hmac.compare_digest` 校验 MAC**，失败直接 `HTTP 403`，**根本不触碰 AES 解密！** | **现代工业标准**（与 AES-GCM 同样安全） |

---

## 3. 本关文件结构

- [etm_codec.js](etm_codec.js)：Node.js 内置 `crypto`（`aes-128-cbc` + `hmac-sha256` + `timingSafeEqual`）实现封包与先验后解
- [etm_codec.py](etm_codec.py)：Python `pycryptodome` + `hmac.compare_digest` 同等实现 + `flip_one_bit_in_b64` 篡改演示工具
- [mock_server_and_client.py](mock_server_and_client.py)：本地 `POST /api/etm/transfer` 服务端，验证固定 IV 逐字节一致、随机 IV 双向互通、翻转 IV/密文任意 1 bit 均返回 `HTTP 403 mac_verification_failed`，并用 Python 与 [node_runner.py](../../toolkit/node_runner.py) 完成双向加密通信

---

## 4. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js 与 Python EtM 编解码引擎
node 02_js_reverse/cases/L62_cbc_hmac_encrypt_then_mac_lab/etm_codec.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L62_cbc_hmac_encrypt_then_mac_lab/etm_codec.py

# 2. 运行完整本地 Encrypt-then-MAC 攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L62_cbc_hmac_encrypt_then_mac_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L62
```

预期核心输出（摘要）：

```text
[L62 Encrypt-then-MAC (IV || CT || HMAC) Lab] PASS
  1. Fixed-IV Py == Node exact parity: 100% MATCH (raw_len=96 = 16B IV + 48B CT + 32B MAC)
  2. Random-IV bidirectional parity: Py->JS=OK | JS->Py=OK
  3. Bit-flip traps: IV flip -> HTTP 403 (mac_verification_failed); CT flip -> HTTP 403 (mac_verification_failed)
  4. Page 1 (Python EtM): HTTP 200 | transfers=3 | first='Encrypt-then-MAC 单字段令牌'
  5. Page 2 (NodeRunner EtM): HTTP 200 | transfers=3 | first='NodeRunner 双向打包解包互通'
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[L61 · 64 位神秘哈希排坑：SHA3-256 / BLAKE2s-256 跨语言实战](../L61_bip_hkdf_and_hmac_sha512_256_lab/README.md)
- 下一关：[L63 · 现代二进制压缩三连坑：Deflate Raw (`wbits=-15`) / Zlib / Gzip + AES 嵌套](../L63_brotli_and_deflate_raw_stream_lab/README.md)
- 关联对称加密：[L3 · AES-CBC 请求签名与响应解密](../L3_aes_request_response_lab/README.md) | [L20 · WebCrypto AES-GCM 认证加密](../L20_webcrypto_aes_gcm_promise_lab/README.md)
- 延伸进阶文档：[17 · 进阶密码与 AST 工作台：SHA3 / EtM / RawDeflate / Digest 认证](../../docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)
- AI 辅助提示词：[13 · AI 逆向 AST 多 Pass 流水线与冷门认证提示词指南（模板 W3）](../../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)
