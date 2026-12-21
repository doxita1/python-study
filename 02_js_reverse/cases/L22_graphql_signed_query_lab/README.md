# L22 实战案例：现代 React/Apollo `POST /graphql` 单入口多 `operationName` + Persisted Query 签名

> **难度**：★★★★☆（2026 现代前端 GraphQL 必会关）  
> **运行模式**：100% 本地自闭环（Node.js + Python `pycryptodome` + 本地 GraphQL 单入口靶场，零外部网络）  
> **核心技能**：在满屏相同的 `/graphql` 里按 `operationName` 精准捞出目标接口 -> 理解 Apollo Persisted Query `sha256Hash` -> 还原加密 `variables.cipher` 与 `X-Gql-Sign`  
> **前置阅读**：[现代前端加密新趋势：WebCrypto、GraphQL 与高并发工程化](../../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) · [L21 二进制响应与压缩嵌套逆向](../L21_gzip_binary_response_lab/README.md)

---

## 1. 为什么在现代 React/Next.js 网站抓包，Network 里全是同一个 `POST /graphql`？

传统 REST 接口每个业务有独立 URL（如 `/api/config`、`/api/search`、`/api/detail`）；而 **GraphQL** 把所有业务全都塞进**同一个 URL：`POST /graphql`**，改靠请求体 JSON 里的 **`operationName`** 区分业务：

```json
{
  "operationName": "SearchProducts",
  "variables": { "cipher": "f8a1...AES密文..." },
  "extensions": {
    "persistedQuery": {
      "version": 1,
      "sha256Hash": "a7f2...64位白名单查询哈希..."
    }
  }
}
```

### F12 30 秒过滤出目标 `/graphql` 的 2 个实用技巧

1. 在 Chrome DevTools -> **Network -> Filter** 栏直接输入 `graphql` 过滤出全部 GraphQL 请求；
2. 点击 **Search（放大镜，快捷键 `Ctrl + Shift + F`）**，直接搜 `operationName` 或列表里出现的某个商品关键词，立刻就能定位到真正返回列表数据的那一条 `POST /graphql`（例如本关的 `SearchProducts`，自动排除 `GetAppConfig` 等噪音）！

---

## 2. 什么是 Persisted Query（持久化查询）？为什么改错哈希会报 `PersistedQueryNotFound`？

在 Apollo Client 等现代前端框架中，为了节省带宽并防止随意构造任意查询语句，前端**不再发送大段 `query SearchProducts { ... }` 文本**，而是只发它的 SHA-256 指纹 `extensions.persistedQuery.sha256Hash`：

- 服务端维护一张 `{sha256Hash -> 合法查询模板}` 白名单；
- 你在爬虫里**必须原样携带抓包看到的 `sha256Hash`**（如果哈希错一位，服务端即便返回 HTTP 200，也会在 JSON 里吐出 `{"errors": [{"message": "PersistedQueryNotFound"}]}`！）；
- 同时，本关还叠加了真实商业站常见的两层保护：`variables.cipher`（AES-128-CBC 加密筛选/翻页条件）与请求头 `X-Gql-Sign = HMAC-SHA256(operationName | sha256Hash | cipher | ts)`。

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行前端 GraphQL 加签与 variables 加密自测
node 02_js_reverse/cases/L22_graphql_signed_query_lab/gql_sign.js

# 2) 运行本地单入口 GraphQL 全链路靶场（双端互验 + 负向 PersistedQueryNotFound/403 + 3 操作 HTTP 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L22_graphql_signed_query_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与下关直达

- [`gql_sign.js`](./gql_sign.js)：模拟前端构造 Apollo Persisted Query 请求体、加密 `variables.cipher` 与 `X-Gql-Sign` 请求头。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地单入口 `/graphql` 靶场（同时承载 `GetAppConfig` / `SearchProducts` / `GetProductDetail`）+ Python/Node 双端验算。
- **AI 提效联动**：直接套用 [AI 逆向高阶工程与架构协同提示词](../../../03_prompts/05_AI逆向高阶工程与架构协同提示词.md) 中的 **模板 H3（GraphQL 抓包分析）** 快速生成采集脚本！
- **下一关（终章）**：前往 [L23 反调试防御机制认知与安全观测实战](../L23_anti_debug_study_lab/README.md)，彻底克服对无限 `debugger` 与耗时检测的恐惧！
