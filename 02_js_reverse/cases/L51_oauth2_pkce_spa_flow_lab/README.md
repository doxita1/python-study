# L51 · OAuth2 + PKCE (S256) 无填充 Base64URL 校验 + `state` 授权全链路实战

> **适合谁**：遇到现代单页应用（React / Vue SPA）、开放平台登录授权或「无 `client_secret` 的三步换 Token」接口，一换 `access_token` 就报 `400 invalid_grant` 的同学。
> **核心技能**：彻底吃透 **RFC 7636 PKCE (`S256`)** 三步时序、`code_verifier` / `code_challenge` 生成、**无填充 Base64URL** 排坑以及 `state` 防 CSRF 校验。

---

## 1. 为什么现代 SPA 都用 OAuth2 + PKCE？

传统后端应用可以用 `client_secret` 去换 `access_token`，但浏览器里的 SPA（以及小程序 / 移动端 App）代码全部暴露给用户，**不可能把固定 `client_secret` 藏在前端 JS 里**。

于是 RFC 7636 引入了 **PKCE（Proof Key for Code Exchange）**：每次授权都在客户端临时生成一把**一次性密文钥匙 `code_verifier`**，先只把它的单向哈希 `code_challenge` 交出去，最后换 Token 时再拿出原钥匙验明正身。

```mermaid
sequenceDiagram
    autonumber
    participant Client as 浏览器 SPA / 爬虫客户端
    participant Auth as 授权端点 /oauth/authorize
    participant Token as 令牌端点 /oauth/token
    participant API as 业务接口 /api/me/orders

    Note over Client: 本地随机生成 code_verifier (43~128 字符)<br/>计算 code_challenge = base64url_nopad(SHA256(verifier))<br/>生成防 CSRF 随机数 state
    Client->>Auth: GET /oauth/authorize?client_id=...&code_challenge=...&code_challenge_method=S256&state=...
    Auth-->>Client: 返回一次性授权码 code + 原样回显 state
    Note over Client: 校验回显 state == 本地 state（防 CSRF 注入）
    Client->>Token: POST /oauth/token {client_id, code, code_verifier}
    Note over Token: 校验 base64url_nopad(SHA256(code_verifier)) == 存储的 code_challenge<br/>一次性 code 立即作废（防重放）
    Token-->>Client: 签发 access_token (Bearer)
    Client->>API: GET /api/me/orders (Authorization: Bearer <access_token>)
    API-->>Client: HTTP 200 返回业务订单数据
```

---

## 2. 逆向最高频深坑：为什么标准 Base64 会报 `400 invalid_grant`？

`SHA-256` 摘要固定是 **32 字节（256 bit）**。由于 `32 % 3 == 2`，用标准 Base64 编码后末尾**必然多出 1 个 `=` 填充符**（总长 44 字符），而且字符表里包含 `+` 和 `/`。

在 URL Query 参数 `?code_challenge=...` 中，这 3 个字符全是「URL 麻烦制造者」：

| 字符 | 标准 Base64 (`b64encode`) | 无填充 Base64URL (`urlsafe_b64encode().rstrip("=")`) | 为什么 URL 场景必须替换/去除？ |
| :--- | :---: | :---: | :--- |
| `+` | 保留 `+` | 替换为 `-` | 在 `application/x-www-form-urlencoded` 中 `+` 会被服务端解码成**空格**！ |
| `/` | 保留 `/` | 替换为 `_` | `/` 是 URL 路径分隔符，未转义易截断路由 |
| `=` | 末尾补 `=`（44 字符） | **彻底去掉 `=`（43 字符）** | `=` 是 Query 键值分隔符（`k=v`），RFC 7636 强制规定禁止带填充 |

**Python 与 Node.js 一行零误差对齐写法：**

```python
# Python（标准库）
digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
code_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
```

```javascript
// Node.js（内置 crypto）
const digest = crypto.createHash("sha256").update(codeVerifier, "ascii").digest();
const codeChallenge = digest
  .toString("base64")
  .replace(/\+/g, "-")
  .replace(/\//g, "_")
  .replace(/=+$/g, "");
```

> **实战口诀**：抓包看到 `code_challenge_method=S256` 且 `code_challenge` 长度恰好为 **43 位**、无 `=` 号，就直接套本关模板！如果长度不是 43 位或报 `invalid_grant`，90% 是忘了 `.rstrip("=")` 或错用了 `b64encode` 而非 `urlsafe_b64encode`。

---

## 3. 本关文件结构

- [pkce_flow.js](pkce_flow.js)：零依赖 Node.js 实现（含 RFC 7636 Appendix B 标准向量自测 + 错误填充反例）
- [mock_server_and_client.py](mock_server_and_client.py)：本地随机端口 3 步 OAuth2+PKCE 服务端与客户端联调（验证 Python == Node 100% 一致、拦截带 `=` 填充 / 错误 `verifier` / 重放 `code`，并分别用 Python 与 [node_runner.py](../../toolkit/node_runner.py) 拉通数据接口）

---

## 4. 一键运行与预期输出

```powershell
# 1. 单独验证 Node.js PKCE 引擎（含 RFC 7636 Appendix B 向量）
node 02_js_reverse/cases/L51_oauth2_pkce_spa_flow_lab/pkce_flow.js

# 2. 运行完整本地三步 OAuth2+PKCE 攻防实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L51_oauth2_pkce_spa_flow_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L51
```

预期核心输出（摘要）：

```text
[L51 OAuth2 + PKCE (S256) Lab] PASS
  1. Python == Node S256 parity: MATCH (RFC 7636 vector & live len=43, no '=')
  2. Trap checks: padded Base64 '=' -> HTTP 400 (invalid_grant); wrong verifier -> HTTP 400 (invalid_grant)
  3. Python 3-step flow (Page 1): HTTP 200 | orders=3 | first='OAuth2 PKCE 授权指南' (code replay blocked)
  4. NodeRunner 3-step flow (Page 2): HTTP 200 | orders=3 | first='CSRF State 校验原理图解' (state echoed OK)
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[L50 · 50 关终极综合里程碑实战](../L50_ultimate_polyglot_50th_milestone_lab/README.md)
- 下一关：[L52 · Ed25519 确定性非对称签名双向零误差实战](../L52_ed25519_detached_sig_lab/README.md)
- 关联登录态鉴权：[L19 · JWT + Nonce 防重放鉴权实战](../L19_jwt_nonce_replay_lab/README.md)
- 延伸进阶文档：[15 · HAR 整站分析、SourceMap 与冷门加密排坑指南](../../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)
- AI 辅助提示词：[11 · AI 逆向 HAR 整站分析与改版热修提示词手册（模板 R2）](../../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)
