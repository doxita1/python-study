# L12 实战案例：WebSocket 建链加签 + Protobuf 二进制帧实时解析

> **难度**：★★★★☆（直播弹幕 / 实时行情 / 聊天流采集合规核心技术，对应课程第 27–28 讲）  
> **运行环境**：100% 本地自闭环（`aiohttp` 原生 WS 服务端/客户端 + 纯 Python Protobuf Wire-Format 编解码，零额外依赖）  
> **核心技能**：F12 Network `WS` 抓包 -> 握手签名定位 -> 看懂二进制 Protobuf `Tag` 与 `Varint` 编码 -> 真实 `.proto` + `protoc` 工作流  
> **配套阅读**：[微信小程序、WebSocket 与商业接单避坑指南](../../docs/06_微信小程序WebSocket与商业接单避坑指南.md) ｜ **上一关**：[L11 本地 WebSocket RPC 实战](../L11_local_rpc_ws_lab/README.md)

---

## 1. 怎么在 Chrome F12 里抓 WebSocket 与 Protobuf？

打开目标直播或行情网页，按 `F12` -> **Network** -> 点击筛选标签 **`WS`** -> 刷新页面：

1. **先查建链握手（Headers）**：点进那条状态码 **`101 Switching Protocols`** 的请求，看它的 URL 参数（如 `?room_id=8801&ts=...&sign=...`）。在 Sources 全局搜 `new WebSocket(`（或用 [hook_snippets.js](../../toolkit/hook_snippets.js) 观察 `WebSocket` 构造）就能秒定位握手签名函数！
2. **再看消息流（Messages）**：切换到 **Messages** 面板：
   - **绿色向上箭头**：浏览器发给服务器的心跳/订阅帧；
   - **红色向下箭头**：服务器推下来的数据帧。如果显示 **`Binary Message (84 B)`**，点开后是一排 `08 d1 0f 12 07 ...` 十六进制字节，90% 就是 **Protobuf**（或 gzip 压缩后的 Protobuf）！

---

## 2. 3 分钟彻底看懂 Protobuf 二进制为什么长成 `08 ... 12 ... 1a ...`

本案例模拟的真实 `.proto` 结构如下：

```protobuf
syntax = "proto3";

message UserInfo {
  uint64 uid = 1;       // wire_type=0 (Varint)          -> tag = (1<<3)|0 = 0x08
  string nickname = 2;  // wire_type=2 (Length-delimited)-> tag = (2<<3)|2 = 0x12
  uint32 level = 3;     // wire_type=0 (Varint)          -> tag = (3<<3)|0 = 0x18
}

message LiveEvent {
  uint64 msg_id = 1;     // tag 0x08
  string event_type = 2; // tag 0x12 ("danmaku" | "gift" | "like")
  UserInfo sender = 3;   // tag 0x1a (嵌套子消息，同样是 Length-delimited!)
  string content = 4;    // tag 0x22
  uint32 value = 5;      // tag 0x28
  uint64 ts_ms = 6;      // tag 0x30
}
```

### 一眼读懂 Wire Tag 黄金公式

$$\text{Tag 字节} = (\text{字段编号 field\_num} \ll 3) \mid \text{线型 wire\_type}$$

| 常见首字节 | 拆解计算 | 含义 | 后面紧跟什么？ |
| :---: | :--- | :--- | :--- |
| **`0x08`** | `(1 << 3) \| 0` | 1 号字段，Varint 整数 | 变长 7-bit 整数（最高位为 `1` 表示继续读下一字节） |
| **`0x12`** | `(2 << 3) \| 2` | 2 号字段，变长字节/字符串 | 先读 1 个 Varint 长度 `L`，再读 `L` 字节 UTF-8 文本 |
| **`0x1a`** | `(3 << 3) \| 2` | 3 号字段，嵌套子消息 | 先读长度 `L`，里面又是一套 `08 ... 12 ...` 子字段！ |

> **真实商业接单提速技巧**：遇到几十个字段的复杂 Protobuf，不必手写解析器！把抓到的单帧二进制喂给 `protoc --decode_raw` 看清字段号，再结合前端 JS 里的 `protobufjs` 字段名写成 `.proto` 文件，执行 `protoc --python_out=. live.proto` 即可 1 秒自动生成 Python 解析类！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js 握手加签脚本
node 02_js_reverse/cases/L12_websocket_protobuf_lab/ws_sign.js

# 2) 独立运行纯 Python Protobuf Wire-Format 编解码与字段解剖
.venv\Scripts\python.exe 02_js_reverse/cases/L12_websocket_protobuf_lab/proto_codec.py

# 3) 启动本地 WS + Protobuf 全链路靶场（握手验签403 vs 200 + 实时收发解码5条二进制帧！）
.venv\Scripts\python.exe 02_js_reverse/cases/L12_websocket_protobuf_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L12 WebSocket 建链加签 + Protobuf 二进制帧靶场] 全链路验证 PASS
  本地WS靶场 : ws://127.0.0.1:58123/ws/live | Python == Node 握手签名: PASS
  握手鉴权   : 篡改签名 -> HTTP 403 (拒绝升级) | 合法签名 -> 建链成功
  首帧剖析   : 109 bytes | Hex=08 d1 0f 12 07 64 61 6e 6d 61 6b 75... | Tags=f1(0x08), f2(0x12), f3(0x1a), f4(0x22), f5(0x28), f6(0x30)
  解码统计   : 共收发并校验 5 条二进制 Protobuf 帧（弹幕/礼物/点赞），样本:
    1. [danmaku] 阿杰学爬虫(Lv.8) -> 终于看懂 Protobuf 里的 0x08 和 0x12 了！ (val=1)
    2. [gift   ] 星辰大海(Lv.23) -> 送出 火箭 x1 (val=1000)
    3. [like   ] 数据分析小张(Lv.5) -> 点亮小红心 (val=15)
```

---

## 4. 本关文件说明

- [`ws_sign.js`](./ws_sign.js)：模拟前端 `new WebSocket()` 建链前的 HMAC-SHA256 握手加签模块。
- [`proto_codec.py`](./proto_codec.py)：纯 Python 标准 Protobuf Wire-Format 编解码与 `--decode_raw` 式字段解剖器。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地 `aiohttp` WS 服务端 + 客户端端到端实测脚本。
- 下一关：前往 [L13 多 Chunk 异步 Webpack 与自动模块收集器实战](../L13_async_webpack_chunk_lab/README.md)！
