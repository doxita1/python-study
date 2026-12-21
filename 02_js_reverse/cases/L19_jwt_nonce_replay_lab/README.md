# L19 实战案例：现代 SPA 认证链路（JWT 解析 + Nonce 防重放 `409` + 自动续签）

> **难度**：★★★☆☆（现代 SaaS / 资讯 / 电商 SPA 高频组合认证机制）  
> **运行环境**：100% 本地自闭环靶场（零外部依赖，完整还原 `409` 重放拦截与 `401 -> refresh -> 200` 无感续签）  
> **核心技能**：零依赖解析 JWT 三段结构 -> 理解 `X-Nonce` 防重放原理 -> 编写高可靠 `401` 自动续签与重签中间件  
> **上一关**：[L18 高并发本地 Node 签名微服务实战](../L18_high_concurrency_sign_pool_lab/README.md)

---

## 1. 为什么把浏览器里抓到的 Header 原样复制到 Python 里，跑一次就报 `409` 或 `401`？

现代 SPA 应用的鉴权通常是 **3 重联动**：

```mermaid
flowchart LR
    G["1. POST /api/auth/guest<br/>领取短周期 JWT + refresh_token"] --> D["2. Base64URL 解码 JWT 第2段<br/>提取会话标识 jti"]
    D --> S["3. 每次请求现造唯一 X-Nonce<br/>算 X-Sign = HMAC(jti|nonce|ts|page)"]
    S --> F["4. GET /api/protected/feed"]
    F -->|"旧 Nonce 重复使用"| E409["HTTP 409 Replay Detected"]
    F -->|"JWT 过期"| E401["HTTP 401 token_expired"]
    E401 -->|"自动调 /api/auth/refresh<br/>换新 jti + 新 Nonce 重试"| S
```

### 一眼看懂 JWT 三段结构（不需要服务端私钥也能读 Payload！）

JWT 永远是用英文句号 `.` 隔开的 3 段 **Base64URL** 字符串：
1. **Header（算法头）**：`{"alg":"HS256","typ":"JWT"}`
2. **Payload（明文载荷！）**：`{"sub":"guest","jti":"jti_init_a1b2","exp":1700000300}` —— **只是 Base64URL 编码，并非加密**！爬虫随时可解码提取 `jti`、`user_id`、`exp` 过期时间！
3. **Signature（防篡改签名）**：服务端用私钥签发，防止篡改前两段。

> **Base64URL 常见小坑**：JWT 把标准 Base64 的 `+`/`/` 换成了 `-`/`_`，且省略了末尾补齐的 `=`。解码前补齐 `(4 - len % 4) % 4` 个 `=` 再用 `urlsafe_b64decode` 即可！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js JWT 解码与加签脚本
node 02_js_reverse/cases/L19_jwt_nonce_replay_lab/auth_sign.js

# 2) 运行本地认证链路靶场（验证 409 重放拦截 + 第 3 页 401 无感续签 -> 4/4 页全部 200！）
.venv\Scripts\python.exe 02_js_reverse/cases/L19_jwt_nonce_replay_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L19 现代SPA认证：JWT解析 + Nonce防重放 + 自动续签] 全链路验证 PASS
  跨端验签   : Python == Node(auth_sign.js) X-Sign 逐字节一致 PASS | 初始 jti=jti_init_...
  防重放测试 : 重放第 1 页旧请求头 -> HTTP 409 (replay_detected)
  过期自动续签: 第 3 页触发 401 token_expired -> 自动 /api/auth/refresh 1 次 -> 新 jti=jti_ref_...
  连续采集   : 4/4 页全部 HTTP 200（共 12 条资讯），代表样本:
    1. [FEED-001] 现代 SPA 认证实战资讯 #1 (首令牌)
    2. [FEED-012] 现代 SPA 认证实战资讯 #12 (续签新令牌)
```

---

## 3. 本关文件说明

- [`auth_sign.js`](./auth_sign.js)：模拟前端零依赖 Base64URL JWT 解析 + `X-Nonce` + `X-Sign` 构造脚本。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地三接口认证服务端 + `ResilientSpaClient` 自动续签中间件全链路实测。
- 下一关：前往 [L20 2026 现代前端 `Web Crypto API` (`crypto.subtle`) PBKDF2 + AES-256-GCM 实战](../L20_webcrypto_aes_gcm_promise_lab/README.md)！
