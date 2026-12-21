# L10 实战案例：浏览器补环境与原型链检测（`Proxy` 探针 -> 原型链补齐 -> HTTP 200）

> **难度**：★★★★☆（补环境思维分水岭）  
> **运行模式**：100% 本地自闭环（Node.js `vm` + ES6 `Proxy` + Python 本地校验靶场，零网络依赖）  
> **核心技能**：识破“不报错却吐假签名”的静默投毒 -> 用增强 `Proxy` 抓属性/Symbol/原型链探查 -> 构造高保真原型链与 `[native code]` 伪装 -> 学会补环境止损线  
> **前置阅读**：[ES6 Proxy 观察模板](../../toolkit/env_proxy_template.js) · [OB 混淆 AST 还原（L9）](../L9_ob_ast_deobfuscation_lab/README.md)

---

## 1. 为什么“随手补几个 `{}` 空对象”经常让你卡一天？

新手第一次把网站 JS 抠进 Node.js 时，看到报 `window is not defined`、`document is not defined`，本能反应是：

```js
// 新手最常写的“纸糊补环境”
const window = {};
const document = { cookie: "" };
const navigator = { userAgent: "Mozilla/5.0 ..." };
const location = { hostname: "shop.lab.local" };
```

跑起来一看：**居然不报错了，还吐出一串 32 位签名！** 可发给接口却永远是 `HTTP 403`。

为什么？因为现代前端反爬脚本会做**静默环境检测（Silent Poisoning）**——一旦发现你补的是粗糙 `{}`，它**故意不抛异常**，而是暗中把标志位记错，吐给你一个格式一模一样的**假签名（本靶标中的 `fake_...`）**！

---

## 2. 本关靶标内置的 7 项经典浏览器环境检测

打开 [`env_protected_target.js`](./env_protected_target.js)，里面完整复现了实战中最高频的 7 个环境暗坑：

| 序号 | 检测项 | 粗糙 `{}` 为什么会挂？ | 浏览器真实表现 & 精准补法 |
| --- | --- | --- | --- |
| 1 | `window === globalThis && window.self === window` | `const window = {}` 不等于全局顶层对象 | 在 `vm` 沙箱里设 `globalThis.window = globalThis; globalThis.self = globalThis` |
| 2 | `document.cookie` 读写闭环 | 没带会话 `sid`，或只读不写回 | 在 `Document.prototype` 上用 `getter/setter` + `Map` 实现 Cookie 读写 |
| 3 | `navigator.userAgent` 与 `navigator.webdriver === false` | 没补 `webdriver` 时读出来是 `undefined`，严格等于 `false` 失败 | 显式定义 `webdriver` 返回布尔 `false`（自动化工具常为 `true`） |
| 4 | `location.href` 与 `location.hostname` 一致性 | 只补了其中一个，或协议头不一致 | 成对构造 `https://shop.lab.local/products?page=1` 与 `shop.lab.local` |
| 5 | `Object.prototype.toString.call(navigator) === "[object Navigator]"` | 普通 `{}` 永远返回 `"[object Object]"`！ | 在 `Navigator.prototype` 上定义 `[Symbol.toStringTag]: "Navigator"` |
| 6 | `document instanceof Document && Object.getPrototypeOf(document) === Document.prototype` | 普通 `{}` 原型是 `Object.prototype`，且全局根本没有 `Document` 构造函数 | 定义 `function Document(){}` 并用 `Object.create(Document.prototype)` 创建 `document` |
| 7 | `Function.prototype.toString.call(document.getElementById)` 包含 `"[native code]"` | 你自己写的 JS 函数 `toString()` 会暴露源码文本！ | 用 `WeakMap` 保护 `Function.prototype.toString`，让指定方法返回 `function getElementById() { [native code] }` |

> **Node.js v21+（含当前 v24）避坑提醒**：新版 Node 已内置只读 getter 的 `globalThis.navigator`（UA 写着 `Node.js/24`）。直接写 `globalThis.navigator = ...` 会报只读错误；像 [`step2_patched_env.js`](./step2_patched_env.js) 这样用 **`vm.createContext()` 独立沙箱**，既不会撞车，又能完美满足 `window === globalThis`！

---

## 3. 如何读懂 `Proxy` 探针日志？（Step 1 -> Step 2）

运行 [`step1_proxy_probe.js`](./step1_proxy_probe.js)，它给粗糙的 `window / document / navigator / location` 挂上了增强 `Proxy`（不仅监听 `get`/`set`，还额外监听了 `Symbol.toStringTag` 与 `getPrototypeOf`）：

```text
[L10 Step 1 | Proxy 环境诊断探针] 粗糙 {} 环境运行完成
  返回签名     : fake_ced467cf764a9dd0fbdaf91514731013 (isFake=true, 暗中失败项=7/7)
  Proxy 捕获   : 共拦截 11 次环境访问，发现 8 处关键异常/缺失:
    - window.self
    - navigator.userAgent
    - navigator.webdriver
    - location.href
    - location.hostname
    - navigator.[Symbol.toStringTag]
    - document.__proto__
    - document.getElementById
  结论         : 脚本没报错但悄悄吐了 fake_ 假签名，必须按原型链 + native toString 精准补齐！
```

**看日志按图索骥的 3 条铁律**：
1. 看到 `xxx.prop` 缺失 -> 先补常规属性/方法；
2. 看到 `xxx.[Symbol.toStringTag]` 或 `xxx.__proto__` -> **立刻停止往普通 `{}` 上堆属性**，改用 `Object.create(Constructor.prototype)` + `Symbol.toStringTag` 补原型链；
3. 如果补完属性依然吐假签名 -> 重点排查 `Function.prototype.toString` 的 `[native code]` 检测和 `window === globalThis` 一致性！

---

## 4. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 裸 Node 运行靶标：观察“不报错却暗中吐出 fake_ 假签名”
node 02_js_reverse/cases/L10_proxy_env_patch_lab/env_protected_target.js

# 2) Step 1：挂上 Proxy 探针，一键揪出所有属性与原型链检测点
node 02_js_reverse/cases/L10_proxy_env_patch_lab/step1_proxy_probe.js

# 3) Step 2：运行原型链级精准补环境，生成 real_ 合法签名
node 02_js_reverse/cases/L10_proxy_env_patch_lab/step2_patched_env.js

# 4) 全链路实战验证（本地 HTTP 靶场：假签名 403 -> Proxy 诊断 -> 补环境 200 采回数据）
.venv\Scripts\python.exe 02_js_reverse/cases/L10_proxy_env_patch_lab/demo.py
```

---

## 5. 什么时候该“果断止损”，放弃补环境改用 RPC？

补环境不是越深越好！记住这条商业接单的**30 分钟止损原则**：

- **适合补环境**：`Proxy` 抓出来的缺口在 **10~20 个常见 BOM/DOM 属性**以内（如 `window/document/navigator/location/localStorage/atob/btoa` + 基础原型链），补一次长期稳定且并发极高。
- **立刻止损改用 RPC 或浏览器自动化**：当你补到 Canvas 像素指纹、WebGL 渲染器、AudioContext、几十层嵌套 DOM 树或重度动态 VMP 时，纯手工补环境的维护成本会爆炸——此时直接切到 **下一关 L11 本地 WebSocket RPC**，5 分钟就能跑通业务！

---

## 6. 本关文件说明与下关直达

- [`env_protected_target.js`](./env_protected_target.js)：含 7 项浏览器环境与原型链静默校验的签名靶标。
- [`step1_proxy_probe.js`](./step1_proxy_probe.js)：增强版 ES6 `Proxy` 探针，自动记录属性缺失、`Symbol.toStringTag` 与 `getPrototypeOf` 检查。
- [`step2_patched_env.js`](./step2_patched_env.js)：基于 `vm.createContext()` 的原型链级最小高保真补环境实现。
- [`demo.py`](./demo.py)：本地闭环 HTTP 验证靶场，完整演示 `403 失败 -> Proxy 发现 -> 原型链补齐 -> 200 成功`。
- **AI 提效联动**：把 `Proxy` 缺失日志直接喂给 AI 迭代补环境，参考 [JS 逆向分场景 AI 实战案例集](../../../03_prompts/03_JS逆向分场景AI实战案例集.md)。
- **下一关**：前往 [L11 本地 WebSocket RPC 实战（逃课大招）](../L11_local_rpc_ws_lab/README.md)，体验“一行加密算法都不还原，直接通过本地 WS 借用页面原生函数”的工程降维打击！
