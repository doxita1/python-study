# A22 · 大厂 App 高频：移动端 `gRPC / gRPC-Web` 5 字节帧头 + Protobuf + `0x80` Trailer 实战

> **适合谁**：抓包看到接口路径形如 `/mobile.v1.FeedService/ListProducts`、`Content-Type: application/grpc-web+proto`，前 5 个字节总是 `00 00 00 00 xx`，直接扔给 Protobuf 解析器就报错，末尾还多出一截 `80 00 00 ... grpc-status: 0` 的同学！
> **核心技能**：彻底吃透 gRPC **5 字节大端长度前缀帧（`>BI`）** 拆包逻辑，精准分离 **`0x00` 数据帧** 与 **`0x80` Trailer 元数据帧**！

---

## 1. 一张图看懂 gRPC 二进制帧头（为什么必须剥掉前 5 字节？）

```text
+---------------+------------------------+-------------------------------------+
| flags (1 字节) | length (4 字节 大端 >I) |            payload (N 字节)          |
+---------------+------------------------+-------------------------------------+
  0x00 = 数据帧    后续 Protobuf 字节长度     真正的 Protobuf 二进制载荷
  0x80 = Trailer   后续 Trailer 文本长度     "grpc-status: 0\r\ngrpc-message: OK\r\n"
```

- 如果不剥前 5 字节直接把 `00 00 00 00 ...` 扔进 Protobuf 解析器，第 1 个字节 `0x00` 会被当成 `field_num = 0`（Protobuf 规范禁止 0 号字段），立刻报错！
- 正确拆包只需要 Python 1 行：`flags, length = struct.unpack_from(">BI", stream, pos)`！

---

## 2. 本关文件结构

- [GrpcClientStub.java](GrpcClientStub.java)：模拟 Android 客户端大端 `ByteBuffer` 封帧 + `X-Grpc-App-Sign` 元数据签名源码
- [mock_server_and_client.py](mock_server_and_client.py)：零额外依赖纯 Python gRPC 帧编解码 + Protobuf Wire + 本地服务端，验证未签名返回 `HTTP 403`、忘剥 5 字节帧头触发解码报错，并完整解析 `0x00` Data 帧与 `0x80` Trailer（`grpc-status=0`）连拉 2 页（`HTTP 200`，6 条商品）

---

## 3. 一键运行与预期输出

```powershell
# 1. 运行本关移动端 gRPC 5 字节帧头与 Trailer 解析实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A22_android_grpc_and_http2_mobile_api_lab/mock_server_and_client.py

# 2. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A22
```

预期核心输出（摘要）：

```text
[A22 Android gRPC 5-Byte Frame + Protobuf + 0x80 Trailer Lab] PASS
  1. Traps: unsigned -> HTTP 403 (invalid_grpc_sign); raw proto without stripping 5B prefix trapped=True
  2. Page 1 gRPC: HTTP 200 | grpc-status=0 | products=3 | first='gRPC 5 字节大端帧头解析实战'
  3. Page 2 gRPC: HTTP 200 | grpc-status=0 | products=3 | first='grpc-status 业务错误码核验指南'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A21 · Flutter (`libflutter.so`) 抓包认知与 Dart Dio 签名实战](../A21_android_flutter_dart_and_native_http_lab/README.md)
- 下一关：[A23 · Native SO 自定义 Base64 码表与魔改 MD5 魔数混合降维实战](../A23_android_jni_whitebox_and_custom_base64_so_lab/README.md)
- 配套纠错挑战：[AC17 · Android gRPC 5 字节长度前缀帧拆包排坑](../../challenges/README.md)
- 专题文档：[07 · 离线安卓仿真工作台与 Flutter / gRPC / MultiDex / Swift 专题](../../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- 配套 AI 提示词：[18 · 安卓与 iOS 进阶专题提示词（模板 M3）](../../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
