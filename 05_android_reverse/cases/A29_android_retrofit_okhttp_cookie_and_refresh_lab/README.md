# A29 · 高频 App 认证架构：`OkHttp CookieJar` + `Authenticator`（JWT `401` 自动续签 + `X-Nonce` 防重放 `409` + `+35s` 时钟校准）

> **痛点场景**：很多商业 App 爬虫「前 2 页跑得好好地，第 3 页突然报 `401`」，或者「脚本刚起就报 `401 clock_skew` / 重试一次就报 `409 replay_detected`」——本关完整还原现代 Android `OkHttp3` 生产级弹性认证栈！

---

## 1. 弹性采集客户端的 4 根支柱

```text
  1) POST /api/auth/login       -> 下发短效 JWT #1 + refresh_token + Set-Cookie: app_sid=... (CookieJar 托管)
  2) GET  /api/mobile/time      -> RTT 测算远端时钟偏移 (+35,000 ms)，校准 X-App-Ts（消除 401 clock_skew）
  3) 每页签发全新 X-Nonce        -> 杜绝重试复用旧 Nonce 触发 409 replay_detected
  4) Authenticator 自动续签      -> 第 3 页命中 401 token_expired -> POST /api/auth/refresh -> 换 JWT #2 + 新 Nonce 无感重试 -> 200!
```

---

## 2. 本案例文件清单

- [`TokenAuthenticator.java`](./TokenAuthenticator.java)：Android `OkHttp3` `Authenticator` 源码参考（强调 401 续签重试时必须重生成 `X-Nonce` 并重算签名）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：零外部依赖本地闭环，实测未校准时钟 `401 (clock_skew)`、重复 Nonce `409 (replay_detected)`、以及 4 页采集中第 3 页无感触发 `401 -> /refresh -> retry -> 200`（共 12 条）。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 运行 A29 本地弹性认证全流程闭环
.\.venv\Scripts\python.exe 05_android_reverse/cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/mock_server_and_client.py

# 2. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A29
```

---

## 4. 延伸阅读与上下游衔接

- 专题指南：[08 · 跨平台 RN 与 Unity 结构认知、App 抓包体检及 30 关毕业总览](../../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)
- AI 提示词：[19 · 安卓与 iOS 全栈 30 关毕业提示词总典（模板 G4）](../../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)
- 对应闯关：[AC22 · `+35s` 时钟漂移与 `X-Nonce` 409 重放排雷](../../challenges/README.md)
- 第 30 关大满贯：[A30 · 第 30 关多 App 插件化签名 SDK (`AppSignerRegistry`) 与 Excel 商业交付压轴](../A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md)
