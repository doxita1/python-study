# A16 · 移动端省流量高频：OkHttp `Content-Encoding: gzip` + Protobuf 二进制双向还原实战

> **适合谁**：给大厂资讯、短视频或物流 App 抓包时，发现请求体和响应体既不是明文 JSON 也不是 Base64，而是 `Content-Type: application/x-protobuf` + `Content-Encoding: gzip` 的二进制字节流，一算签名就 403、一解响应就报错的同学！
> **核心技能**：死记移动端二进制接口黄金流水线 **`Protobuf 编码 -> 对未压缩字节算签名 -> Gzip 压缩发包 -> 响应先 gunzip 再 Protobuf 解码`**！

---

## 1. 两个最容易翻车的顺序坑

```text
正确发送顺序：  业务对象 ──▶ Protobuf 序列化 ──▶ 【先对 rawProto 算 HMAC！】 ──▶ Gzip 压缩 (1f 8b) ──▶ POST
正确接收顺序：  HTTP 响应体 (1f 8b) ──▶ 【先 gzip.decompress()！】 ──▶ Protobuf 解码 ──▶ 业务对象
```

1. **坑 ①：拿抓包看到的 Gzip 字节去算签名**：Charles / Reqable 默认抓到的是压缩后的字节，而 App 的业务签名代码运行在 OkHttp `GzipInterceptor` **之前**——对压缩后字节算 HMAC 必报 `HTTP 403 proto_sign_mismatch`！
2. **坑 ②：忘了 `gunzip` 直接扔进 Protobuf 解析器**：用 `urllib` 等底层库发请求时不会自动解压 `Content-Encoding: gzip`，看到响应开头 **`1f 8b`** 必须先 `gzip.decompress()`！

---

## 2. 本关文件结构

- [ProtoOkHttpClient.java](ProtoOkHttpClient.java)：模拟 JADX 反编译出的 OkHttp Protobuf 先签名、后 `GZIPOutputStream` 压缩实现
- [hook_protobuf_okhttp.js](hook_protobuf_okhttp.js)：严格只读观察型 Frida 脚本（对比打印压缩前 `rawProto` 与压缩后 `1f 8b` 长度，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：零额外依赖纯 Python Protobuf Wire 编解码 + Gzip + 本地服务端，验证错误顺序签名返回 `HTTP 403`、忘解压报错被捕获，以及完整链路连拉 2 页返回 `HTTP 200`（6 条记录）

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida Protobuf 观察脚本语法
node --check 05_android_reverse/cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/hook_protobuf_okhttp.js

# 2. 运行本关 OkHttp Gzip + Protobuf 双向攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A16
```

预期核心输出（摘要）：

```text
[A16 Android OkHttp Gzip + Protobuf Wire Lab] PASS
  1. Trap 1 (sign gzipped bytes instead of raw proto): HTTP 403 (proto_sign_mismatch)
  2. Trap 2 (decode gzip 1f8b without gunzip): trapped=True
  3. Page 1 proto+gzip round-trip: HTTP 200 | items=3 | first='OkHttp Gzip 压缩前置签名实战'
  4. Page 2 proto+gzip round-trip: HTTP 200 | items=3 | first='移动端二进制省流量协议剖析'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A15 · SharedPreferences 与动态 `/api/device/register` 初始化密钥链](../A15_android_sharedprefs_and_device_token_lab/README.md)
- 下一关：[A17 · Kotlin 协程状态机 (`invokeSuspend`) 与 `AES/GCM/NoPadding` 实战](../A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md)
- 配套纠错挑战：[AC12 · OkHttp Gzip 压缩前后签名顺序排坑](../../challenges/README.md)
- 配套 AI 提示词：[17 · 安卓逆向 Unidbg、Xposed 与毕业交付提示词指南（模板 U4）](../../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)
