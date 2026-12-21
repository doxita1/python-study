# L64 · 质询-应答认证头：`HTTP 401 WWW-Authenticate: Digest (RFC 7616 SHA-256)` + `nc` 递增防重放实战

> **适合人群**：在抓包中遇到「第一个请求返回 `401 Unauthorized`，响应头带 `WWW-Authenticate: Digest ...`，紧接着第二个请求带上超长 `Authorization: Digest username=..., nc=00000001, response=...` 才返回 `200`」的逆向初学者与接口对接开发者。

---

## 1. 什么是 HTTP Digest 质询-应答认证（RFC 7616）？

在企业内网数据平台、政企网关、物联网设备后台与老牌 REST API 中，经常会见到基于 **HTTP 标准认证协议（RFC 7616）** 的 `Digest` 认证：

- **对比 Basic Auth**：Basic 只把 `user:pass` 做 Base64 编码，抓包直接明文可见。
- **对比 Bearer Token / JWT**：Bearer 往往先走 `/login` 接口拿固定 Token，每次都发同一串凭证。
- **Digest 认证的核心优势**：客户端**永远不在线路上明文传输密码**，也**不把密码本身做一次静态哈希就完事**；而是先由服务端下发一次性随机挑战码 `nonce`，客户端结合请求路径 `uri`、客户端随机数 `cnonce` 以及**严格递增的请求计数器 `nc`** 算出动态摘要 `response`。

```text
  Client (浏览器 / Python 爬虫)                   Server (RFC 7616 Digest 网关)
  ────────────────────────────                    ────────────────────────────
  1) GET /api/digest/orders?page=1  ──────────▶   无 Authorization 头
                                    ◀──────────   HTTP 401 Unauthorized
                                                  WWW-Authenticate: Digest
                                                    realm="data-portal", qop="auth",
                                                    nonce="...", opaque="...",
                                                    algorithm=SHA-256

  2) 解析质询头，计算 HA1 / HA2 / response
     GET /api/digest/orders?page=1  ──────────▶   校验 response + 校验 nc(1) > last_nc(0)
     Authorization: Digest ..., nc=00000001       更新 last_nc = 1
                                    ◀──────────   HTTP 200 OK (Page 1, 3条)

  3) 若重放相同 nc=00000001         ──────────▶   发现 nc(1) <= last_nc(1)！
                                    ◀──────────   HTTP 401 Unauthorized (stale_nc)

  4) 递增 nc=00000002 / 00000003    ──────────▶   校验新 uri + 新 cnonce + 递增 nc 通过
                                    ◀──────────   HTTP 200 OK (Page 2 / Page 3)
```

---

## 2. Chrome F12 中如何一眼认出 Digest 认证？

在 Chrome DevTools 的 **Network（网络）** 面板中，看到以下 3 个特征即可秒判：

1. 同一个接口出现**成对的两条请求**：第一条红色 `401`，第二条正常 `200`；
2. 点击第一条 `401` 的 **Response Headers**，看到 `WWW-Authenticate: Digest realm="...", qop="auth", nonce="...", algorithm=SHA-256`；
3. 点击第二条 `200` 的 **Request Headers**，看到 `Authorization: Digest username="...", nc=00000001, cnonce="...", response="..."`。

---

## 3. 核心算法公式（RFC 7616 · `SHA-256` + `qop="auth"`）

记住这 **3 行黄金公式**，5 分钟就能纯手工复现：

```text
HA1      = SHA256( username + ":" + realm + ":" + password )
HA2      = SHA256( METHOD   + ":" + uri )
response = SHA256( HA1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + HA2 )
```

### 新手必避的 4 个经典深坑

| 坑位 | 常见错误写法 | RFC 7616 正确写法 |
| :--- | :--- | :--- |
| **坑 1：`algorithm` 误用 MD5** | 照抄老博客用 `hashlib.md5`（32 位 hex） | 看清响应头里的 `algorithm=SHA-256`，必须用 `SHA-256`（64 位 hex） |
| **坑 2：`uri` 漏掉查询参数** | 只传 `/api/digest/orders` | 必须包含完整路径 + 查询串：`/api/digest/orders?page=1` |
| **坑 3：`nc` 格式与引号** | 写成 `nc="1"` 或十进制 `nc=10` | **无引号的 8 位小写十六进制**：`nc=00000001`、`nc=0000000a`，且每次请求必须严格递增 |
| **坑 4：`qop` 的引号差异** | 把 `qop="auth"` 原样照搬到请求头 | `WWW-Authenticate` 里常带引号 `qop="auth"`，但 `Authorization` 请求头里是**无引号 token** `qop=auth` |

---

## 4. 本案例文件清单

- [`digest_auth.py`](./digest_auth.py)：纯 Python 标准库版 RFC 7616 SHA-256 Digest 解析与签名实现（含独立自测）。
- [`digest_auth.js`](./digest_auth.js)：Node.js 内置 `crypto` 版 RFC 7616 Digest 实现（与 Python 版输出逐字节一致）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：内置本地 RFC 7616 服务端（含 `nc` 递增防重放）+ 客户端自动化验证脚本，证明：
  1. 无认证请求触发 `HTTP 401` + `WWW-Authenticate: Digest`；
  2. Python 与 `NodeRunner` (`digest_auth.js`) 生成的 `Authorization` 头 100% 逐字节相等；
  3. 重复提交 `nc=00000001` 立刻被拦截为 `HTTP 401 (stale_nc)`；
  4. 递增 `nc=00000001..00000003`（P1–P2 Python、P3 NodeRunner）顺利采回 3 页共 9 条数据。

---

## 5. 一键运行验证（Windows PowerShell）

```powershell
# 1. 单独验证 Node.js 版 Digest 签名引擎
node 02_js_reverse/cases/L64_http_digest_and_hawk_auth_lab/digest_auth.js

# 2. 单独验证 Python 版 Digest 编解码器
.\.venv\Scripts\python.exe 02_js_reverse/cases/L64_http_digest_and_hawk_auth_lab/digest_auth.py

# 3. 运行完整本地闭环（401 质询 -> 双语等价 -> nc 重放拦截 -> 3 页递增采集）
.\.venv\Scripts\python.exe 02_js_reverse/cases/L64_http_digest_and_hawk_auth_lab/mock_server_and_client.py

# 4. 通过统一回归运行器验证
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L64
```

---

## 6. 延伸阅读与上下游衔接

- 配套原理解析：[17 · 进阶密码与 AST 工作台（SHA3 / EtM / Raw Deflate / Digest 认证）](../../docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)
- AI 提示词速查：[13 · AI 逆向 AST 多 Pass 流水线与冷门认证提示词指南（模板 W5）](../../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)
- 跨语言调用器：[toolkit/node_runner.py](../../toolkit/node_runner.py)
- 下一关压轴：[L65 · 工程交付质检压轴：AST 反混淆 + cipher_trial + Golden Fixture 回归测试框架](../L65_client_replay_test_harness_capstone_lab/README.md)
- 全部案例速查：[10 · 全套实战案例索引与按需求速查矩阵](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md)
