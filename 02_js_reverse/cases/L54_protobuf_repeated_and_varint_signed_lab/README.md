# L54 实战案例：Protobuf 进阶 4 类线型解码（`ZigZag` 有符号整数 + `double`/`float` + `packed repeated`）

> **难度**：★★★★☆（二进制协议全覆盖进阶关）  
> **运行模式**：100% 本地自闭环（零外部 pip/npm 依赖，纯 Python & Node 100% 逐字节一致）  
> **核心技能**：彻底吃透 Protobuf 全部 4 种现代 Wire Type（`0`/`1`/`2`/`5`） -> 避开把 `sint32` 负价差误读成正数 `83` 的 ZigZag 陷阱 -> 掌握 IEEE 754 小端浮点与 `packed repeated` 紧凑数组拆包  
> **前置阅读**：[L12 WebSocket + 基础 Protobuf 实战](../L12_websocket_protobuf_lab/README.md) · [HAR 整站分析、SourceMap 与冷门加密排坑](../../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)

---

## 1. 为什么在 Protobuf 里明明是 `-42`，你解出来却变成了 `83`？

Protobuf 如果直接用普通 `int32` 存负数，二进制补码最高位全是 `1`，一个小小 `-1` 会膨胀成整整 **10 字节**！因此现代 Protobuf 协议在传输价格涨跌、经纬度差值、余额变动时，普遍使用 **`sint32` / `sint64`（ZigZag 编码）**：

```text
原始有符号数 :   0,  -1,   1,  -2,   2, ... , -42
ZigZag 无符号:   0,   1,   2,   3,   4, ... ,  83   (编码: (n << 1) ^ (n >> 31))
还原有符号数 :   (u >> 1) ^ -(u & 1)  ->  (83 >> 1) ^ -1 = 41 ^ -1 = -42 !
```

### Protobuf 全部 4 种现代 Wire Type 速查表

| Wire Type | 编码类型 | 字节长度 | Python 编解码 | Node (`DataView`) 编解码 |
| --- | --- | --- | --- | --- |
| **`0`** | `varint`（含 `sint32/64` ZigZag） | 1~10B | `encode_varint` + `zigzag_decode_32` | `BigInt` varint + `(u >>> 1) ^ -(u & 1)` |
| **`1`** | 64-bit `double` / `fixed64` | 固定 **8B 小端** | `struct.pack("<d", x)` | `view.setFloat64(0, x, true)` |
| **`2`** | `string` / `bytes` / **`packed repeated`** | `varint(len)` + N B | 先读长度，再循环拆 `varint` 数组 | 先读长度，再循环拆 `chunk` |
| **`5`** | 32-bit `float` / `fixed32` | 固定 **4B 小端** | `struct.pack("<f", x)` | `view.setFloat32(0, x, true)` |

---

## 2. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Python Protobuf 4 类线型编解码自测
.venv\Scripts\python.exe 02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/proto_advanced_codec.py

# 2) 独立运行 Node Protobuf 4 类线型编解码自测
node 02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/proto_advanced_codec.js

# 3) 运行本地二进制 Protobuf 收发靶场（Py==Node 逐字节一致 + ZigZag 误读实证 + 双端 HTTP 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/mock_server_and_client.py
```

---

## 3. 本关文件说明与下关直达

- [`proto_advanced_codec.py`](./proto_advanced_codec.py)：纯 Python 零依赖 4 类线型编码/解码器与 ZigZag 误读演示。
- [`proto_advanced_codec.js`](./proto_advanced_codec.js)：纯 Node.js `DataView` + `BigInt` 对等实现（与 Python 100% 逐字节相同）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环验证靶场，验证跨语言一致、无签名 `403` 与双端 `200` 收发。
- **下一关（第 55 关）**：前往 [L55 SourceMap (`.js.map` Base64-VLQ) 与网站前端 `v1 -> v2` 改版 15 秒 Diff 热修实战](../L55_sourcemap_and_minified_diff_lab/README.md)！
