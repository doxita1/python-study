# L53 · 冷门对称加密排坑：`AES-128-CFB (segment_size=128)` / `AES-128-OFB` + `ZeroPadding`

> **适合谁**：明明已经从网页 JS 里抠出了正确的 `Key` 和 `IV`，但用 Python `pycryptodome` 算出来的密文就是跟网页不一样，或者解密直接报 `ValueError: Padding is incorrect.` 的同学！
> **核心技能**：一口气解决 JS (`CryptoJS`) 与 Python (`pycryptodome`) 跨语言还原中最臭名昭著的 **3 个冷门对称模式陷阱**。

---

## 1. 三大真实逆向高发坑点（一眼秒杀）

1. **大坑 ①：`AES-CFB` 的 `segment_size` 默认值冲突！**
   - `CryptoJS.mode.CFB` 与 OpenSSL 默认使用的是 **128-bit 分组反馈（CFB-128）**。
   - Python `pycryptodome` 的 `AES.new(key, AES.MODE_CFB, iv=iv)` **默认竟然是 `segment_size=8`（CFB-8）！**
   - 现象极具迷惑性：**密文第 1 个字节居然是对的，从第 2 个字节开始全盘乱码！**
   - **一招解决**：显式传 `segment_size=128`：`AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)`。
2. **大坑 ②：`ZeroPadding` 不是 `PKCS7`！**
   - 很多老政企站 / PHP 后端 / Vue 项目前端写的是 `padding: CryptoJS.pad.ZeroPadding`（末尾用 `0x00` 补齐 16 字节，且原文刚好 16 字节整倍数时不额外补块）。
   - 如果你在 Python 里习惯性调用 `unpad(raw, 16, style="pkcs7")`，由于最后一个字节是 `0x00`（非法 PKCS7 长度），**直接报错 `ValueError: Padding is incorrect.`**！
   - **一招解决**：加密手写 `raw + b"\x00" * ((-len(raw)) % 16)`，解密改用 `raw.rstrip(b"\x00")`（UTF-8 JSON/文本场景）。
3. **额外隐藏坑 ③：`CryptoJS` 的 CFB / OFB 如果没写 `NoPadding`，会偷偷补 PKCS7！**
   - 理论上 CFB / OFB / CTR 都是流模式，不需要填充；但 `CryptoJS` 默认配置里 `padding` 仍是 `Pkcs7`。
   - 抓包时务必看清网页 JS 代码里到底有没有传 `padding: CryptoJS.pad.NoPadding`：有传则直接不填充；**没传则 Python 侧需先 `pad(..., 16)` 再 CFB/OFB 加密！**

---

## 2. AES 常见模式与填充速查矩阵（建议收藏）

| 工作模式 | 需要 IV / Nonce？ | 需要填充（Padding）？ | Python (`pycryptodome`) 正确写法 | 常见逆向坑点 |
| :--- | :---: | :---: | :--- | :--- |
| **ECB** | 不需要 | 需要（默认 PKCS7） | `AES.new(key, AES.MODE_ECB)` | 密文长度必为 16 字节整倍数（见 L3） |
| **CBC** | 需要 16B `iv` | 需要（PKCS7 / Zero） | `AES.new(key, AES.MODE_CBC, iv=iv)` | 看清网页是 `Pkcs7` 还是 `ZeroPadding`！ |
| **CFB-128** | 需要 16B `iv` | 理论上不需要 | `AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)` | **必传 `segment_size=128`**，否则默认 8 错位！ |
| **OFB** | 需要 16B `iv` | 理论上不需要 | `AES.new(key, AES.MODE_OFB, iv=iv)` | 与 CFB-128 第 1 块相同，第 2 块起分叉 |
| **CTR** | 需要 `nonce` + 计数器 | 不需要 | `AES.new(key, AES.MODE_CTR, nonce=..., initial_value=...)` | 注意 16 字节大端计数器与初始值（见 L26） |
| **GCM** | 需要 12B `nonce` | 不需要（带 16B Tag） | `AES.new(key, AES.MODE_GCM, nonce=nonce)` | 密文末尾常拼接 16 字节 Auth Tag（见 L20） |

**三种填充方式速查：**

| 填充方式 | 补齐规则（以 16 字节块为例） | 原文恰好 16 字节时 | 典型识别特征 |
| :--- | :--- | :--- | :--- |
| **PKCS7**（最常见） | 缺 `N` 字节就补 `N` 个 `chr(N)`（如缺 3 字节补 `\x03\x03\x03`） | 额外追加整整 16 个 `\x10` | `CryptoJS.pad.Pkcs7`（默认值） |
| **ZeroPadding** | 缺 `N` 字节补 `N` 个 `\x00` | `CryptoJS` **补 0 字节**（不扩块） | 解密 `pkcs7 unpad` 报 `Padding is incorrect`，原文末尾带 `\x00` |
| **NoPadding** | 不补任何字节 | 原样加密 | 仅流模式（CFB/OFB/CTR/GCM）或原文已手工对齐 16 字节时使用 |

---

## 3. 本关文件结构

- [aes_modes_zero.js](aes_modes_zero.js)：`CryptoJS` 版 `CFB` / `OFB` / `CBC + ZeroPadding` 加密与解密（复用 `02_js_reverse/node_modules/crypto-js`）
- [aes_modes_zero.py](aes_modes_zero.py)：Python `pycryptodome` 字节级对齐版 + `segment_size=8` 反例 + `pkcs7 unpad` 报错复现
- [mock_server_and_client.py](mock_server_and_client.py)：本地三端点（`/api/cfb`、`/api/ofb`、`/api/cbc-zero`）服务端与双端客户端联调，验证 `segment_size=8` 被拒 `HTTP 403`，以及 Python 与 [node_runner.py](../../toolkit/node_runner.py) 全部 3 个模式 `HTTP 200` 双向加解密通过

---

## 4. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js (CryptoJS) 与 Python (pycryptodome) 加解密引擎
node 02_js_reverse/cases/L53_aes_cfb_ofb_and_zero_padding_lab/aes_modes_zero.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L53_aes_cfb_ofb_and_zero_padding_lab/aes_modes_zero.py

# 2. 运行完整本地三模式排坑攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L53_aes_cfb_ofb_and_zero_padding_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L53
```

预期核心输出（摘要）：

```text
[L53 AES-128-CFB-128 / OFB / ZeroPadding Lab] PASS
  1. Python == Node (CryptoJS) parity on UTF-8 Chinese JSON: CFB-128=MATCH | OFB=MATCH | CBC+ZeroPadding=MATCH
  2. Trap 1 (CFB default segment_size=8): rejected with HTTP 403 (decrypt_or_padding_mismatch)
  3. Trap 2 (ZeroPadding -> pkcs7 unpad): trapped ValueError('Padding is incorrect.'), manual ZeroPadding OK
  4. Python live endpoints: /api/cfb:200 | /api/ofb:200 | /api/cbc-zero:200
  5. NodeRunner live endpoints: /api/cfb:200 | /api/ofb:200 | /api/cbc-zero:200
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[L52 · Ed25519 确定性非对称签名双向零误差实战](../L52_ed25519_detached_sig_lab/README.md)
- 下一关：[L54 · Protobuf 进阶线型解码：ZigZag + Float/Double + Packed Repeated](../L54_protobuf_repeated_and_varint_signed_lab/README.md)
- 同系列对照：[L3 · AES-CBC 请求签名与响应解密](../L3_aes_request_response_lab/README.md) | [L20 · WebCrypto AES-GCM 实战](../L20_webcrypto_aes_gcm_promise_lab/README.md) | [L26 · AES-CTR 流模式实战](../L26_jsonp_and_aes_ctr_stream_lab/README.md)
- 延伸进阶文档：[15 · HAR 整站分析、SourceMap 与冷门加密排坑指南](../../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)
- AI 辅助提示词：[11 · AI 逆向 HAR 整站分析与改版热修提示词手册（模板 R3）](../../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)
