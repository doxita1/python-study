# L21 实战案例：二进制响应与压缩嵌套逆向（`AES-CBC` + `Gzip 1f 8b` / `Zlib 78 9c`）

> **难度**：★★★★☆（二进制协议与压缩排错核心关）  
> **运行模式**：100% 本地自闭环（Node 内置 `crypto`/`zlib` + Python `gzip`/`zlib`/`pycryptodome`，零外部网络）  
> **核心技能**：3 秒凭魔数头识别二进制格式 -> 区分“先压缩后加密”与“先加密后压缩” -> 解决 AES 解密后直接 UTF-8 报错乱码 -> 掌握 `TextDecoder` / `pako.inflate` Hook 定位法  
> **前置阅读**：[现代前端加密新趋势：WebCrypto、GraphQL 与高并发工程化](../../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) · [L3 请求/响应双 AES 加密实战](../L3_aes_request_response_lab/README.md)

---

## 1. 为什么 AES 解密完还是“一堆乱码”，甚至直接报 `UnicodeDecodeError`？

新手做响应体解密时，最常遇到两种懵圈现场：
1. F12 里接口返回 `Content-Type: application/octet-stream`，Preview 面板直接显示二进制乱码，甚至用 `JSON.parse` Hook **根本断不到**——因为前端先对 `ArrayBuffer` 做 AES 解密，再调用 `pako.ungzip` 解压，最后才 `JSON.parse`！
2. 明明 AES Key、IV、Padding 全对，解密也不报 `Padding is incorrect`，但一调用 `.decode("utf-8")` 就抛出 `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x8b in position 1`！

看到 **`0x1f 0x8b`** 或 **`0x78 0x9c`** 就该立刻拍大腿：**这不是乱码，这是压缩包魔数头（Magic Bytes）！**

---

## 2. 3 秒魔数头速查表（把解密/Base64 后的前 4 字节 `.hex()` 打印出来）

| 前 2~4 字节 Hex | 真实格式 | Python 一行解压 | JS 常见库指纹 |
| --- | --- | --- | --- |
| **`1f 8b`** | **Gzip** | `gzip.decompress(raw)` | `pako.ungzip` / `DecompressionStream("gzip")` |
| **`78 9c`** / `78 01` / `78 da` | **Zlib (DEFLATE)** | `zlib.decompress(raw)` | `pako.inflate` / `zlib.inflateSync` |
| **`50 4b 03 04`** | **ZIP** | `zipfile.ZipFile(io.BytesIO(raw))` | `JSZip` |
| **`7b ...`** / **`5b ...`** | 明文 UTF-8 JSON（`{` / `[`） | `json.loads(raw.decode("utf-8"))` | `JSON.parse` |

---

## 3. 本关双通道对比：如何一眼判断“先压后加”还是“先加后压”？

```text
通道 A（/api/binary/enc-gzip）：先压缩后加密
  原始流 [16B IV][AES密文] ──(1. AES解密)──> [1f 8b ...] ──(2. gzip.decompress)──> 明文 JSON

通道 B（/api/binary/b64-zlib）：先加密后压缩
  Base64解码 ──> [78 9c ...] ──(1. zlib.decompress)──> [16的倍数 AES密文] ──(2. AES解密)──> 明文 JSON
```

**判断口诀**：
- **先看最外层字节**：如果 Base64 解码（或原始响应体）一上来就以 `1f 8b` / `78 9c` 开头 -> **先解压，再解密！**
- **如果最外层是 16 字节对齐的随机乱码（或头部拼了 16B IV）**：先 AES 解密，看解密后的前两字节是不是 `1f 8b` / `78 9c` -> **先解密，再解压！**

> **F12 定位小技巧**：当 `JSON.parse` 离解密逻辑太远时，直接 Hook `TextDecoder.prototype.decode` 或全局搜索 `pako` / `ungzip` / `inflate` / `Uint8Array`，一步就能抓到压缩与解密的衔接点！

---

## 4. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node 版二进制编解码自测
node 02_js_reverse/cases/L21_gzip_binary_response_lab/binary_codec.js

# 2) 独立运行 Python 版二进制编解码自测
.venv\Scripts\python.exe 02_js_reverse/cases/L21_gzip_binary_response_lab/binary_codec.py

# 3) 运行本地双模式二进制响应靶场（双向互验 + 1f 8b 直接 UTF-8 踩坑实证 + 双接口 HTTP 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L21_gzip_binary_response_lab/mock_server_and_client.py
```

---

## 5. 本关文件说明与下关直达

- [`binary_codec.js`](./binary_codec.js)：Node.js 内置 `crypto` + `zlib` 双模式实现与魔数识别。
- [`binary_codec.py`](./binary_codec.py)：Python 纯标准库 `gzip`/`zlib` + `pycryptodome` 对等实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环验证脚本，实证跨语言互解、`1f 8b` 踩坑与双通道 `HTTP 200`。
- **同步练手**：前往 [互动闯关 `challenge_07_gzip_order_and_magic.py`](../../challenges/README.md) 亲自修复一个 `1f 8b` 解码 Bug！
- **下一关**：前往 [L22 现代 GraphQL 单入口多 `operationName` + Persisted Query 签名实战](../L22_graphql_signed_query_lab/README.md)！
