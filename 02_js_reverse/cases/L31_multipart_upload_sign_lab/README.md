# L31 实战案例：`Multipart/Form-Data` 文件上传接口 + 二进制 `SHA-256` 摘要签名

> **难度**：★★★☆☆（文档解析 / 附件提交 / 招投标系统与表单自动化高频接口！）  
> **运行环境**：100% 本地自闭环（纯内存上传 CSV + 含非 UTF-8 字节的模拟 PDF，零磁盘脏文件）  
> **核心技能**：看懂 F12 `WebKitFormBoundary` 表单边界 -> 原始二进制字节算 `SHA-256` -> 用 `requests.post(files=..., data=..., headers=...)` 构造合法带签上传请求  
> **上一关**：[L30 SSE 加密流与 `Last-Event-ID` 断线续传实战](../L30_sse_stream_encrypted_chunks_lab/README.md)

---

## 1. 抓包看到 `------WebKitFormBoundary` 时，签名到底是怎么算的？

上传文件或表单数据时，浏览器用 `FormData` 构造 `Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...` 请求，前端往往会额外挂两个防篡改请求头：

1. **`X-File-Sha256`**：用 `FileReader` / `file.arrayBuffer()` 对**上传文件的原始二进制字节**计算 SHA-256（**切忌**先 `.decode("utf-8")` 或 Base64 再算哈希，否则遇到 PDF/图片/Excel 等二进制文件 100% 不一致！）；
2. **`X-Upload-Sign`**：把业务字段 `biz_type` + `filename` + `file_sha256` + `ts` 拼在一起计算 `HMAC-SHA256`。

### `requests` 构造带签 Multipart 的黄金写法

```python
file_bytes = Path("report.pdf").read_bytes()
file_sha256 = hashlib.sha256(file_bytes).hexdigest()
# 注意：不要手动写 Content-Type: multipart/form-data！让 requests 自动生成带 boundary 的请求头！
resp = requests.post(
    url,
    data={"biz_type": "tender_pdf"},
    files={"file": ("report.pdf", file_bytes, "application/pdf")},
    headers={"X-Timestamp": ts, "X-File-Sha256": file_sha256, "X-Upload-Sign": sign},
)
```

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js 上传摘要加签模块
node 02_js_reverse/cases/L31_multipart_upload_sign_lab/upload_sign.js

# 2) 运行本地 Multipart 上传靶场（篡改1字节拦403 + 纯内存上传CSV与PDF均200！）
.venv\Scripts\python.exe 02_js_reverse/cases/L31_multipart_upload_sign_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L31 Multipart/Form-Data 文件上传二进制摘要签名靶场] 全链路验证 PASS
  跨端验签   : Python == Node(upload_sign.js) 二进制 SHA-256 与 HMAC-SHA256 逐字节一致
  篡改拦截   : 修改上传文件 1 字节 -> HTTP 403 (file_hash_mismatch)
  上传成功 1 : orders_q1.csv (69B) -> HTTP 200 | sha256=...
  上传成功 2 : bid_spec_2026.pdf (63B, 含非UTF-8字节) -> HTTP 200 | sha256=...
```

---

## 3. 本关文件说明

- [`upload_sign.js`](./upload_sign.js)：模拟前端对二进制载荷计算 `X-File-Sha256` + `X-Upload-Sign`。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：基于标准库 `email.parser.BytesParser`（无弃用 `cgi` 依赖）的本地上传靶场 + 篡改拦截 + 双文档实测。
- 下一关：前往 [L32 2026 主流前端打包：`Vite / Rollup (ES Modules)` `.mjs` 抽取与桥接实战](../L32_vite_esm_bundle_lab/README.md)！
