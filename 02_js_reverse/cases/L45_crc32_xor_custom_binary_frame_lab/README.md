# L45 实战案例：私有二进制流协议（自定义封包 `DataView` vs `struct` + `CRC32` 校验）

> **难度**：★★★★★（行情 / 实时流 / 物联网二进制 WebSocket 协议终极实战）  
> **运行模式**：100% 本地自闭环（`aiohttp` 二进制 WebSocket + Node 原生 `DataView` + Python `struct`/`zlib.crc32`，零额外依赖）  
> **核心技能**：拆解自定义二进制帧头（Magic/Version/MsgType/Seq/BodyLen） -> 对齐 JS `DataView` 大端序与 Python `struct.pack(">HBBII")` -> 掌握跨语言无符号 CRC32 校验与 1-bit 篡改拦截  
> **前置阅读**：[浏览器 F12 实操演练指南与进阶协议专题](../../docs/13_浏览器F12实操演练指南与进阶协议专题.md) · [L12 WebSocket + Protobuf 实战](../L12_websocket_protobuf_lab/README.md) · [L44 WASM 线性内存胶水实战](../L44_wasm_memory_string_glue_lab/README.md)

---

## 1. 抓包在 WS 面板看到 `ab cd 01 01 00 00 03 e9 ...`，怎么 3 分钟反推出整套帧结构？

高频行情、直播长连与物联网 WebSocket 常不使用明文 JSON，而是采用**定长帧头 + 加密载荷 + 尾部校验码**的私有二进制封包。本关协议的十六进制解剖图如下：

```text
ab cd | 01 | 01 | 00 00 03 e9 | 00 00 00 30 | [48B AES-128-CBC 密文...] | xx xx xx xx
──┬──   ─┬   ─┬   ─────┬─────   ─────┬─────   ────────────┬────────────   ─────┬─────
Magic   Ver  Type     Seq=1001    BodyLen=48        Encrypted JSON           CRC32
(2B)   (1B)  (1B)      (4B)         (4B)               (N B)                 (4B)
```

---

## 2. JS `DataView` 与 Python `struct` 跨语言 100% 对齐速查表

| 概念 | 浏览器 / Node (`DataView`) | Python (`struct` / `zlib`) | 常见踩坑点 |
| --- | --- | --- | --- |
| **字节序（大端网络序）** | `view.setUint32(offset, val, false)`（第 3 参数 **`false`**！） | `struct.pack(">HBBII", ...)`（前缀 **`>`**！） | `DataView` 不传第 3 参数默认大端，但部分手写移位误用小端导致长度读成天价数字 |
| **2B 无符号整型** | `setUint16` / `getUint16` | `H` | 对应 Magic `0xABCD` |
| **1B 无符号整型** | `setUint8` / `getUint8` | `B` | 对应 Version / MsgType |
| **4B 无符号整型** | `setUint32` / `getUint32` | `I` | 对应 Seq / BodyLen / CRC32 |
| **无符号 CRC32** | 表驱动计算后末尾必须加 **`>>> 0`** | **`zlib.crc32(data) & 0xFFFFFFFF`** | JS 按位异或返回有符号 32 位负数，忘写 `>>> 0` 写入或打印全错！ |

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node DataView 封包与 CRC32 自测
node 02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/binary_frame.js

# 2) 独立运行 Python struct 封包与 CRC32 自测
.venv\Scripts\python.exe 02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/binary_frame.py

# 3) 运行本地二进制 WebSocket 靶场（Py==Node 逐字节互验 + 翻转 1bit 触发 CRC32 拦截 + 双端行情采回）
.venv\Scripts\python.exe 02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与全套 45 关总览

- [`binary_frame.js`](./binary_frame.js)：浏览器原生 `DataView` 大端封包/解包 + IEEE 802.3 无符号 CRC32 + AES-128-CBC。
- [`binary_frame.py`](./binary_frame.py)：Python `struct.Struct(">HBBII")` + `zlib.crc32` 精确对等实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地二进制 `aiohttp` WebSocket 靶场，验证跨语言帧逐字节一致、1-bit 翻转 CRC32 拦截与双端行情采回。
- **AI 提效与全景索引**：
  - 查阅 [AI 逆向进阶协议与浏览器联调实战提示词](../../../03_prompts/09_AI逆向进阶协议与浏览器联调实战提示词.md) 中的 **模板 P6（私有二进制封包与 CRC32 解析）**；
  - 随时前往 [离线 Chrome F12 实操靶场](../../playground/README.md) 亲手在浏览器里下断点练手，或查看 [全套实战案例索引与按需求速查矩阵（L1–L45）](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md)！
