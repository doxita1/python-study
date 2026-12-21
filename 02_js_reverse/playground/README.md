# 本地离线 Chrome F12 实操演练靶场（10 关满配版 · `02_js_reverse/playground`）

> 学 JS 逆向最怕“看教程全懂，一打开真实网站就遇到验证码或封 IP”。
> 本目录提供一套 **100% 本地离线、零外部 CDN、零 `.wasm` 文件落地、零封号风险** 的真实浏览器 F12 演练站点，让你在 Chrome DevTools 里反复实操 **10 大最高频前端逆向调试技能**！

---

## 一、1 行命令启动靶场

```powershell
# 启动本地靶场服务（默认监听 http://127.0.0.1:8765）
.venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py
```

启动后在 Chrome 浏览器地址栏打开 **`http://127.0.0.1:8765`**，按 **`F12`** 打开 DevTools 即可开始 10 关实战演练！（终端按 `Ctrl+C` 随时关闭）

> 也可以先跑一键自动化自测（验证静态资源 200、0 外链 CDN、0 落地 `.wasm`、10 关未签名返回 `403`、合法签名返回 `200`）：
> ```powershell
> .venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py --self-test
> ```

---

## 二、10 关 Chrome F12 实操任务清单（Drills 1–10）

| 关卡 | 后端接口 | Sources 外链文件 | 专项演练技能与预期现象 |
| :---: | :--- | :--- | :--- |
| **Drill 1** | `GET /api/drill1/products` | [`static/app_drills.js`](./static/app_drills.js) | **Network 过滤 + XHR 断点 + Call Stack**：添加 XHR 断点 `/api/drill1/products`，沿调用栈上翻 1 帧定位 `buildDrill1Signature()` 与盐值 `f12_xhr_lab` |
| **Drill 2** | `GET /api/drill2/quotes` | [`static/app_drills.js`](./static/app_drills.js) | **`JSON.parse` 观察型 Hook**：粘贴 [`../toolkit/hook_snippets.js`](../toolkit/hook_snippets.js) 执行 `DevHooks.hookJSON("quotes", true)`，在解密后明文处瞬间断住 |
| **Drill 3** | `POST /api/drill3/session-init` + `GET /api/drill3/orders` | [`static/app_drills.js`](./static/app_drills.js) | **`document.cookie` & `localStorage` Hook**：`DevHooks.hookCookieSetter("_demo_v", true)` 捕获动态 Cookie，并在 Application 面板查看 `localStorage._sec_k` |
| **Drill 4** | `GET /api/drill4/webpack-search` | [`static/mini_webpack.js`](./static/mini_webpack.js) | **Webpack 条件断点模块收集**：在 `__webpack_require__` 首行设条件断点收集，从 10 个模块中精准筛出 2 个真实签名模块（过滤 8 个干扰模块） |
| **Drill 5** | `GET /api/drill5/jsonp-stream` | [`static/app_drills.js`](./static/app_drills.js) | **JSONP `<script>` 抓包**：切到 Network **JS** 过滤栏捕获动态 `<script>` 标签，验证修改 `callback` 名称必须重算 `sign` |
| **Drill 6** | `GET /api/drill6/obf-sign` | [`static/obf_drill.js`](./static/obf_drill.js) | **OB 字符串数组 + 逗号表达式断点求值**：在 `_0xsign6` 断住后于 Console 直接输入 `_0x3f(0)`、`_0x3f(2)`、`_0xraw` 秒解混淆盐值 |
| **Drill 7** | `POST /api/drill7/graphql` | [`static/app_drills.js`](./static/app_drills.js) | **GraphQL 单入口多 `operationName` 筛选**：从两条同 URL 请求中按 Payload 区分 `GetConfig`（干扰）与带 `X-Gql-Sign` 的 `SearchCatalog` |
| **Drill 8** | `GET /api/drill8/worker-sign` | [`static/app_drills.js`](./static/app_drills.js) | **Blob URL `Web Worker` + `postMessage` Hook**：在 Console 观察 `Worker.prototype.postMessage` 或从 **Sources -> Threads** 追进后台线程加密 |
| **Drill 9** | `GET /api/drill9/sse-stream` | [`static/app_drills.js`](./static/app_drills.js) | **原生 SSE 流式加密帧（`EventStream`）**：通过 `fetch()` 携带 `X-Stream-Sign` 拉取 3 帧加密 `event: chunk`，在 `decryptDrill9Chunk` 下断点观察增量流解密 |
| **Drill 10** | `GET /api/drill10/wasm-sign` | [`static/wasm_drill.js`](./static/wasm_drill.js) | **内联 `WebAssembly.instantiate` 线性内存**：在 `computeDrill10WasmToken` 按 **F11** 步入真实 `wasm://` `mix_sign()`，检查线性内存 `0x0000`（明文）与 `0x0100`（XOR 缓冲） |

---

## 三、配套详解文档、整站 HAR 分析与 AI 联调提示词

- Drills 1–4 详解：[`../docs/13_浏览器F12实操演练指南与进阶协议专题.md`](../docs/13_浏览器F12实操演练指南与进阶协议专题.md)
- Drills 5–8 详解：[`../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md`](../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md)
- Drills 9–10 与 HAR 整站分析详解：[`../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`](../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)
- 演练完右键 **Save all as HAR** 丢给整站体检器：[`../toolkit/har_analyzer.py`](../toolkit/har_analyzer.py)
- DevTools 快捷键与 Hook 速查：[`../notes/01_DevTools调试与Hook速查手册.md`](../notes/01_DevTools调试与Hook速查手册.md) · [`../toolkit/hook_snippets.js`](../toolkit/hook_snippets.js)
- 一边按 F12 一边让 AI 当实时联调教练：[`../../03_prompts/09_AI逆向进阶协议与浏览器联调实战提示词.md`](../../03_prompts/09_AI逆向进阶协议与浏览器联调实战提示词.md)（P1）· [`../../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md`](../../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md)（F5）· [`../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md`](../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)（R6）
