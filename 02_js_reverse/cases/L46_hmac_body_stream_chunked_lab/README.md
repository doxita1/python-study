# L46 实战案例：`Transfer-Encoding: chunked` + 逐行加密 `NDJSON` 流式响应还原

> **难度**：★★★★☆（大数据日志导出 / 实时流检索 / AI 批量推理接口常见流式格式！）  
> **运行环境**：100% 本地自闭环（`aiohttp` 分块流式服务端 + 客户端，零额外依赖）  
> **核心技能**：区分 NDJSON vs SSE vs 普通 JSON -> 避开 `json.loads` `Extra data` 报错 -> 编写抗不规则 TCP 分包的换行符缓冲解密器  
> **配套阅读**：[非标算法与企业协议专题：RC4、XXTEA、gRPC-Web 与 NDJSON](../../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) ｜ **上一关**：[L45 自定义二进制帧 + CRC32 校验实战](../L45_crc32_xor_custom_binary_frame_lab/README.md)

---

## 1. 为什么抓包看着全是 `{...}`，用 `resp.json()` 却立刻报 `JSONDecodeError: Extra data`？

因为接口返回的是 **`application/x-ndjson`（Newline-Delimited JSON）** —— **每一行都是一个独立的 JSON 对象，行与行之间没有 `[`、`]` 和逗号！**

```json
{"seq":1,"cipher":"8kM2p...==","mac":"a91f..."}
{"seq":2,"cipher":"tR7qL...==","mac":"3c4e..."}
{"type":"trailer","count":6,"digest":"e4b1..."}
```

### 流式解析的核心坑：网络分块 (`chunked`) 随时会把一行 JSON 从中间劈成两半！

绝对不能直接对 `iter_any()` 收到的每个 `chunk` 调 `json.loads(chunk)`！标准稳健写法是维护一个 `bytearray` 缓冲区，**每次只在看到 `\n` 时切出一整行**，再验 MAC + AES 解密！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js NDJSON 签名与逐行加解密脚本
node 02_js_reverse/cases/L46_hmac_body_stream_chunked_lab/ndjson_stream.js

# 2) 运行本地不规则分块 NDJSON 靶场（验证 Extra data 反面 + 逐行解密 + Trailer 摘要校验！）
.venv\Scripts\python.exe 02_js_reverse/cases/L46_hmac_body_stream_chunked_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L46 Chunked 逐行加密 NDJSON 流式响应靶场] 全链路验证 PASS
  跨端与拦禁 : Python == Node 签名/密文/MAC 一致 | 未签名拦截 HTTP 403
  拆包与反面 : 收到 23 个不规则网络分块 | 整包 resp.json() 触发预期 Extra data 报错
  流式解密   : 缓冲重组 6/6 行 + Trailer SHA-256 (...) 100% MATCH
  代表样本   : 首条 [ND-01] 分块流式索引初始化 | 末条 [ND-06] 尾部摘要校验准备就绪
```

---

## 3. 本关文件说明

- [`ndjson_stream.js`](./ndjson_stream.js)：Node.js 流鉴权与逐行 AES-128-CBC + MAC 封装模块。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：故意按 29B/47B/19B 跨行切分的本地 `aiohttp` NDJSON 服务端 + 换行缓冲客户端。
- 下一关：前往 [L47 浏览器指纹机理认知与只读 `Proxy` 观测实验](../L47_browser_fingerprint_canvas_audio_study_lab/README.md)！
