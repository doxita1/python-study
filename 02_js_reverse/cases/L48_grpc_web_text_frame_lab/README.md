# L48 实战案例：现代企业后台 `gRPC-Web (application/grpc-web-text)` 5 字节帧头 + Protobuf

> **难度**：★★★★☆（云原生 Go/Java + Envoy 企业管理后台高频协议！）  
> **运行环境**：100% 本地自闭环（零额外安装，纯手写标准 5B 帧头 + Protobuf Wire Format + Base64）  
> **核心技能**：在 F12 识别 `application/grpc-web-text` -> 拆解 **5 字节帧头 `[Flags 1B][Len 4B]`** -> 区分 `0x00` 数据帧与 `0x80` Trailer 状态帧  
> **配套阅读**：[非标算法与企业协议专题：RC4、XXTEA、gRPC-Web 与 NDJSON](../../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) ｜ **闯关题**：[C24 gRPC-Web 帧头排错](../../challenges/challenge_24_grpc_web_frame_header.py)

---

## 1. 怎么在 F12 里 3 秒认出 `gRPC-Web-Text`？

当你看到请求满足下面 3 个特征，就是标准的 **`gRPC-Web-Text`**：
1. URL 长得像 RPC 方法名：`POST /pkg.CatalogService/ListItems`；
2. 请求头和响应头都是 **`Content-Type: application/grpc-web-text`**；
3. 请求体和响应体都是一串以 **`AAAA...`** 开头的 Base64（因为 Base64 解码后的前几个字节通常是 `00 00 00 00 ...`！）。

### 帧结构解剖图（一定要先剥离 5 字节头再解 Protobuf！）

```text
Base64 解码后的原始字节流：
┌─────────────────────────────────────────────┐┌──────────────────────────────────────────┐
│ [0x00] [00 00 00 12]  [18 字节 Protobuf 体] ││ [0x80] [00 00 00 20] [grpc-status:0\r\n] │
│  1B帧标   4B大端长度       业务数据帧        ││  1B帧标   4B大端长度     尾部状态帧       │
└─────────────────────────────────────────────┘└──────────────────────────────────────────┘
```

- **常见踩坑**：直接 `base64.b64decode(resp)` 就喂给 Protobuf 解析器，会因为首字节 `0x00`（非法字段号 0）立刻报错！必须先按 **`struct.unpack_from(">BI", raw, pos)`** 剥离 5 字节头！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js gRPC-Web-Text 编解码器
node 02_js_reverse/cases/L48_grpc_web_text_frame_lab/grpc_web_codec.js

# 2) 独立运行 Python gRPC-Web-Text 编解码器（含漏剥5B头反面校验）
.venv\Scripts\python.exe 02_js_reverse/cases/L48_grpc_web_text_frame_lab/grpc_web_codec.py

# 3) 运行本地 gRPC-Web 企业后台靶场（跨端帧一致 + 403 鉴权 + 0x00/0x80 双帧解码！）
.venv\Scripts\python.exe 02_js_reverse/cases/L48_grpc_web_text_frame_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L48 企业后台 gRPC-Web-Text (5B帧头 + Protobuf + Trailer) 靶场] 全链路 PASS
  跨端逐字节 : Python == Node Base64 帧与签名完全一致 | 未签名拦截 HTTP 403 | 漏剥5B头陷阱=验证触发
  响应帧解剖 : 前10字节=00 00 00 00 ... (00=Data帧) | Trailer grpc-status=0 (OK)
  双页采集   : 纯Python(p1)->HTTP 200 | NodeRunner(p2)->HTTP 200 (共 6 条服务目录)
    1. [ID=101] 企业级 gRPC-Web 网关组件 | ¥199.00
    2. [ID=104] 微服务链路追踪探针 | ¥158.00
```

---

## 3. 本关文件说明

- [`grpc_web_codec.js`](./grpc_web_codec.js)：Node.js 5 字节帧头 + Protobuf + Base64 编解码实现。
- [`grpc_web_codec.py`](./grpc_web_codec.py)：Python `struct.pack(">BI")` 逐字节等价实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地 `gRPC-Web-Text` 服务端 + 双端实测与 Trailer 状态核验。
- 下一关：前往 [L49 非标轻量化密码：`RC4` & `XXTEA (0x9E3779B9)` 实战](../L49_rc4_and_xxtea_legacy_crypto_lab/README.md)！
