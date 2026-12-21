# L63 · 现代二进制压缩三连坑：`Deflate Raw (无头裸流 wbits=-15)` vs `Zlib (78 9c)` vs `Gzip (1f 8b)` + AES 嵌套实战

> **适合谁**：明明已经用正确密钥把响应体的 `AES` 密文解出来了，却发现解出来的不是 UTF-8 JSON 而是一堆二进制字节——用 `gzip.decompress` 报错，用 `zlib.decompress` 又报 **`Error -3 while decompressing data: incorrect header check`** 的同学！
> **核心技能**：死记一张 **`wbits` 终极速查表（`15` / `31` / `-15` / `47`）**，10 秒分辨 `Zlib`、`Gzip` 与 `pako.deflateRaw` 无头裸流，实现 Python 与 Node 双向零误差互通。

---

## 1. 终生难忘的 Python `zlib` 四大 `wbits` 速查表

当你解开 AES 密文后看到一串不可打印二进制字节，**先看前 2 个十六进制字节（`raw[:2].hex()`）**：

| 压缩格式 | 开头 2 字节魔数 | Python `zlib.decompress` `wbits` | Node.js 内置 `zlib` | 前端 JS (`pako`) 常见写法 |
| :--- | :---: | :---: | :--- | :--- |
| **Zlib**（默认） | **`78 9c`** / `78 da` / `78 01` | **`15`**（默认值，可省略） | `deflateSync` / `inflateSync` | `pako.deflate(data)` / `pako.inflate(data)` |
| **Gzip** | **`1f 8b`** | **`31`**（`16 + 15`）或 `gzip.decompress` | `gzipSync` / `gunzipSync` | `pako.gzip(data)` / `pako.ungzip(data)` |
| **Raw Deflate（大坑！）** | **无固定魔数！**（去掉了头尾） | **`-15`**（**负数！**） | **`deflateRawSync` / `inflateRawSync`** | **`pako.deflateRaw(data)` / `pako.inflateRaw(data)`** 或 `{ raw: true }` |
| **自动识别 Zlib / Gzip** | `78 xx` 或 `1f 8b` | **`47`**（`32 + 15`） | `unzipSync` | 不支持 Raw Deflate！ |

### 为什么 `Raw Deflate` 会报 `incorrect header check`？

`Raw Deflate`（RFC 1951 裸流）为了省去 6 字节 Zlib 头尾或 18 字节 Gzip 头尾，把魔数头和校验尾全都剥掉了。
Python 的 `zlib.decompress(data)` 默认 `wbits=15`，会死盯着前 2 字节去校验 Zlib 头（`78 9c`），找不到就直接崩溃：

```text
zlib.error: Error -3 while decompressing data: incorrect header check
```

**一秒破局**：把 `wbits` 改成 **`-15`**！

```python
plain_bytes = zlib.decompress(raw_deflate_bytes, -15)
```

### 在压缩后的前端 JS 里怎么一眼认出 `pako.deflateRaw`？

在 Chrome DevTools Sources 里全局搜索以下关键词即可秒定位：
- `inflateRaw` / `deflateRaw`
- `raw:!0` 或 `raw:true`（`pako.inflate(buf, { raw: true })`）
- `windowBits:-15` 或 `wbits:-15`

---

## 2. 本关文件结构

- [compress_modes.js](compress_modes.js)：Node.js 内置 `zlib`（`deflateRawSync` / `deflateSync` / `gzipSync`）+ `crypto` (`aes-128-cbc`) 三模式编解码
- [compress_modes.py](compress_modes.py)：Python 标准库 `zlib`（`wbits=-15 / 15 / 31`）+ `pycryptodome` 同等实现 + 默认 `wbits=15` 崩溃复现
- [mock_server_and_client.py](mock_server_and_client.py)：本地提供 `/api/raw-deflate`、`/api/zlib`、`/api/gzip` 三个加密压缩端点，验证 Python <-> Node 双向互通、现场触发 `incorrect header check` 陷阱再用 `wbits=-15` 恢复，并用 Python 与 [node_runner.py](../../toolkit/node_runner.py) 拉通全部 3 个端点

---

## 3. 一键运行与预期输出

```powershell
# 1. 独立自测 Node.js 与 Python 三模式压缩加密引擎
node 02_js_reverse/cases/L63_brotli_and_deflate_raw_stream_lab/compress_modes.js
.\.venv\Scripts\python.exe 02_js_reverse/cases/L63_brotli_and_deflate_raw_stream_lab/compress_modes.py

# 2. 运行完整本地三压缩模式 + AES 嵌套攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L63_brotli_and_deflate_raw_stream_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L63
```

预期核心输出（摘要）：

```text
[L63 Deflate Raw (wbits=-15) / Zlib / Gzip + AES Lab] PASS
  1. Bidirectional Py <-> Node parity across UTF-8 JSON: raw-deflate=OK | zlib=OK | gzip=OK
  2. Raw Deflate trap: default wbits=15 -> zlib.error('Error -3 while decompressing data: incorrect header check'); wbits=-15 -> OK
  3. Python fetched & decrypted: /api/raw-deflate:200 | /api/zlib:200 | /api/gzip:200
  4. NodeRunner fetched & decrypted: /api/raw-deflate:200 | /api/zlib:200 | /api/gzip:200
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[L62 · 单字段打包密文黑盒：Encrypt-then-MAC (`IV || CT || MAC`) 拆解实战](../L62_cbc_hmac_encrypt_then_mac_lab/README.md)
- 下一关：[L64 · HTTP 401 WWW-Authenticate: Digest (RFC 7616) 质询-应答认证实战](../L64_http_digest_and_hawk_auth_lab/README.md)
- 关联 AES-CBC 基础：[L3 · AES-CBC 请求签名与响应解密](../L3_aes_request_response_lab/README.md)
- 延伸进阶文档：[17 · 进阶密码与 AST 工作台：SHA3 / EtM / RawDeflate / Digest 认证](../../docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)
- AI 辅助提示词：[13 · AI 逆向 AST 多 Pass 流水线与冷门认证提示词指南（模板 W4）](../../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)
