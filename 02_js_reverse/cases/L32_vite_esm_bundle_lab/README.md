# L32 实战案例：2026 主流前端打包 `Vite / Rollup (ES Modules)` `.mjs` 识别与桥接

> **难度**：★★★★☆（2025–2026 新建 Vue 3 / React / Next / Nuxt 站点标配，传统老课程很少讲！）  
> **运行环境**：100% 本地自闭环（Node 原生 `.mjs` + `NodeRunner` & `PersistentNodeWorker` 双重验证）  
> **核心技能**：区分 Vite ESM vs Webpack -> 保留 `.mjs` 原貌免改写 -> 5 行 `await import()` CJS 桥接器接入 Python 高并发持久管道  
> **配套阅读**：[现代 Web 前端进阶：Vite、SSE、MessagePack 与状态存储逆向指南](../../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) ｜ **上一关**：[L31 Multipart 文件上传签名实战](../L31_multipart_upload_sign_lab/README.md)

---

## 1. 为什么在 2026 年的新网站里，全局搜 `webpackJsonp` 什么都搜不到？

| 对比维度 | 传统 Webpack ([L4](../L4_webpack_bundle_lab/README.md) / [L13](../L13_async_webpack_chunk_lab/README.md)) | 现代 Vite / Rollup ESM（本案例） |
| :--- | :--- | :--- |
| **HTML 引入标签** | `<script src="/js/app.xxxx.js">` | **`<script type="module" src="/assets/index-xxxx.js">`** |
| **模块组织方式** | `!function(e){...}({ "id": fn })` + `webpackChunk*.push` | 原生 **`import { _h, _k } from "./vendor-xxxx.js"`** 与 **`export { fn as ... }`** |
| **变量压缩风格** | 模块 ID 字典 + `r("7d92")` 加载器 | Rollup Tree-Shaking 直接展平，导出短别名（如 `_k`、`_h`） |
| **Node.js 扣代码常见报错** | `window is not defined` / 缺模块 | 直接 `require()` 报 **`ERR_REQUIRE_ESM`** 或 `SyntaxError: Cannot use import statement outside a module` |

---

## 2. 5 行极速破局：不改写 ESM 源码，用 `esm_bridge.js` 动态 `await import()`！

```mermaid
flowchart LR
    PY["Python 爬虫<br/>NodeRunner / PersistentNodeWorker"] -->|"require('esm_bridge.js')"| BR["5行薄壳 esm_bridge.js<br/>async -> await import(...)"]
    BR -->|"原生 ESM import"| E["vite_chunk_entry.mjs<br/>export function signViteRequest"]
    E -->|"原生 ESM import"| V["vite_chunk_vendor.mjs<br/>export _k, _c, _h"]
```

- **好处**：从 F12 扣下来的 Vite ESM 文件只需改名成 `.mjs`，**一行 `import`/`export` 都不用手改成 `require`/`module.exports`**，外面包一层 5 行 `esm_bridge.js` 即可直接交给 [node_runner.py](../../toolkit/node_runner.py) 或高性能 [node_sign_server.py](../../toolkit/node_sign_server.py)！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行原生 Vite ESM 入口模块 (.mjs)
node 02_js_reverse/cases/L32_vite_esm_bundle_lab/vite_chunk_entry.mjs

# 2) 独立运行 CJS -> ESM 动态桥接器
node 02_js_reverse/cases/L32_vite_esm_bundle_lab/esm_bridge.js

# 3) Python 端同时用 NodeRunner + PersistentNodeWorker 与纯 Python 三端逐字节验算！
.venv\Scripts\python.exe 02_js_reverse/cases/L32_vite_esm_bundle_lab/demo.py
```

**预期输出示例**：

```text
[L32 Vite/Rollup ES Modules (.mjs) 抽取与桥接实战] 三端验算 PASS
  架构特征   : <script type='module'> + 原生 import/export（无 webpackJsonp / 无 module.exports）
  桥接验证   : NodeRunner == PersistentNodeWorker(await import) == Pure Python (3/3 逐字节一致)
  资源回收   : PersistentNodeWorker 退出状态 is_alive=False (0 残留子进程)
    1. /api/v5/products   -> esm1....
    2. /api/v5/analytics  -> esm1....
    3. /api/v5/orders     -> esm1....
```

---

## 4. 本关文件说明

- [`vite_chunk_vendor.mjs`](./vite_chunk_vendor.mjs) & [`vite_chunk_entry.mjs`](./vite_chunk_entry.mjs)：模拟 Vite/Rollup Tree-Shaking 打包后的原生 `.mjs` 模块对。
- [`esm_bridge.js`](./esm_bridge.js)：极简 CommonJS -> ESM 动态 `await import()` 适配器。
- [`demo.py`](./demo.py)：`NodeRunner` + `PersistentNodeWorker` + 纯 Python 三端逐字节验算脚本。
- 下一关：前往 [L33 严格时间窗与本地时钟漂移自校准实战](../L33_time_window_clock_skew_lab/README.md)！
