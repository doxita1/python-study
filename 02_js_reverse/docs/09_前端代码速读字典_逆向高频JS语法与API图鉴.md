# 前端代码速读字典：逆向高频 36 个 JS 怪语法与原生 API 图鉴

> **小白看压缩/混淆 JS 专用“随手查字典”手册**！
> 打开 Chrome DevTools 看到 `!![]`、`void 0`、`(0, r.a)(x)`、`>>> 0`、`__esModule`、`TextEncoder`、`SubtleCrypto` 时，不用慌、不用去啃 800 页《JS 权威指南》——**直接 `Ctrl+F` 在本页搜你看到的符号，5 秒看懂大白话含义与逆向应对法！**

---

## 第一类：混淆怪写法与运算符（#01–#09）

| 编号 | 代码原样 | 大白话人话翻译 | 为什么逆向里老见到它？ | 1 行示例 |
| :---: | :--- | :--- | :--- | :--- |
| **#01** | `!![]` / `!0` / `!1` | `!![]` 和 `!0` 就是 **`true`**，`!1` 就是 **`false`** | 压缩工具（Terser）用 2 字符 `!0` 替代 4 字符 `true` 省体积；OB 混淆用 `!![]` 伪装成天书 | `while (!![]) { ... }` 等价 `while (true)` |
| **#02** | `void 0` | 就是 **`undefined`** | 老版 JS 里 `undefined` 有可能被局部覆盖，压缩工具一律用更短更安全的 `void 0` | `x === void 0` 等价 `x === undefined` |
| **#03** | `~arr.indexOf(x)` | 判断 `x` **在不在数组/字符串里**（在为真，不在为假） | `indexOf` 找不到返回 `-1`，按位取反 `~(-1)` 恰好等于 `0`（假），其他索引取反都非 0（真） | `if (~url.indexOf("api"))` 等价 `if (url.includes("api"))` |
| **#04** | `x >>> 0` / `x \| 0` / `Math.imul(a, b)` | 强行把数字截断成 **32 位无符号 / 有符号整数**（`imul` 为 32 位乘法） | JS 没有整数类型，所有加密/哈希/PRNG 位运算靠它模拟 C 语言 `uint32`/`int32`；**搬到 Python 必加 `& 0xFFFFFFFF`**（见 [`07_*`](./07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) 与 `C09`） | `(-1) >>> 0 === 4294967295` |
| **#05** | `(a = 1, b = 2, fn())` | **逗号表达式**：从左到右全跑一遍，只把**最后一项结果**当作返回值 | 压缩器把多行语句压进 `return` 或 `if` 条件里；也常用于 DevTools 条件断点 `console.log(x), 0` | `return (t = Date.now(), sign(t))` |
| **#06** | `(0, r.a)(x)` | 独立调用 `r.a(x)`，**剥离 `this` 指向**（`0,` 无业务含义！） | Webpack 编译 ES Module 导入函数时的标准模板，防止方法里的 `this` 指向模块对象 `r` | `(0, l.d)(pageNo)` 当 `l.d(pageNo)` 追即可 |
| **#07** | `a && b()` / `a \|\| b` | 短路求值：`a && b()` 等价 `if (a) b()`；`a \|\| b` 等价“a 为空就用默认值 b” | 压缩器用它大量替代 `if/else` 分支 | `headers && (headers.sign = s)` |
| **#08** | `obj["sp" + "lit"]` | 等价 `obj.split`（中括号里放字符串变量或表达式动态取属性） | OB 混淆把方法名拆碎或换成果解码器调用 `_0x2b(0x1)`，让全局搜索搜不到明文 | `str["sl" + "ice"](0, 8)` 等价 `str.slice(0, 8)` |
| **#09** | `0x1f` / `\x61` / `\u0061` | 就是普通数字 `31` 和普通字母 `"a"` 的**十六进制 / Unicode 转义写法** | 专门干扰人工阅读与 `Ctrl+Shift+F`；用 Babel AST 删掉 `node.extra` 一秒全部打回原形（见 [`L9`](../cases/L9_ob_ast_deobfuscation_lab/README.md)） | `"\x73\x68\x61"` 就是 `"sha"` |

---

## 第二类：函数、`this` 与对象黑魔法（#10–#18）

| 编号 | 代码原样 | 大白话人话翻译 | 为什么逆向里老见到它？ | 1 行示例 |
| :---: | :--- | :--- | :--- | :--- |
| **#10** | `!function(e){...}(args)` | **IIFE 自执行函数**：定义完立刻自己跑一次，顺便把内部变量藏进私密空间 | 几乎所有 Webpack 加载器、OB 混淆壳、Hook 脚本都用它做外层包裹 | `!(function(){ var secret = 1; })()` |
| **#11** | `arguments` / `Array.prototype.slice.call(arguments)` | 函数内部自动拿到的“所有传入实参列表”（第二句是把它转成真数组） | 混淆代码常故意省略形参名，用 `arguments[0]` 取参；写 Hook 透传参数也必用 | `return _orig.apply(this, arguments)` |
| **#12** | `fn.call(ctx, a, b)` / `fn.apply(ctx, [a, b])` / `fn.bind(ctx)` | 强行指定函数里的 `this` 是谁（`call` 散传参、`apply` 数组传参、`bind` 返回新函数） | Webpack 模块调用 `e[t].call(n.exports, ...)` 与 Hook 防止 `Illegal invocation` 的核心语法 | `_open.apply(this, arguments)` |
| **#13** | `Object.defineProperty(obj, key, {get, set})` | 给对象某个属性装“读写监控器”（一读触发 `get`，一写触发 `set`） | **Cookie Hook 第一神器**，也是补环境模拟只读属性（如 `navigator.webdriver`）与 `Symbol.toStringTag` 的核心 API | `Object.defineProperty(document, 'cookie', {set(v){debugger;}})` |
| **#14** | `Object.getOwnPropertyDescriptor(proto, key)` | 取出某个属性原本的 `getter`/`setter` 与 `configurable` 描述信息 | 写安全 Hook 时先保存原生 `Document.prototype` 的 `cookie` 描述符，防止覆写后写不进真 Cookie | `const d = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')` |
| **#15** | `new Proxy(target, handler)` / `Reflect.get(...)` | 给整座对象装“全自动摄像头”，不管访问哪个属性（即使不存在）都立刻报警 | **补环境吐日志核心神器**（见 [`env_proxy_template.js`](../toolkit/env_proxy_template.js) 与 [`L10`](../cases/L10_proxy_env_patch_lab/README.md)），`Reflect` 用于无副作用执行默认操作 | `new Proxy(obj, { get(t, k){ console.log(k); return Reflect.get(t, k); } })` |
| **#16** | `Symbol.toStringTag` | 决定 `Object.prototype.toString.call(obj)` 输出什么标签名 | 强环境检测靠它辨别你是不是用粗糙 `{}` 冒充 `navigator`/`document`（见 [`L10`](../cases/L10_proxy_env_patch_lab/README.md)） | `obj[Symbol.toStringTag] = "Navigator"` -> `"[object Navigator]"` |
| **#17** | `Function.prototype.toString` | 把一个函数打印成源代码字符串（浏览器原生方法返回 `function xxx() { [native code] }`） | 风控检测手写假方法是否带 `[native code]`；也是反格式化检测常见目标 | `Function.prototype.toString.call(document.getElementById)` |
| **#18** | `eval(code)` / `new Function("a", body)` | 把一段字符串**现场当成 JS 代码运行**（在 DevTools 里会产生匿名 `VMxxxx` 标签） | 动态下发解密逻辑、或者教学常见 `Function("debugger")()` 构造器陷阱（见 [`L23`](../cases/L23_anti_debug_study_lab/README.md)） | `new Function("x", "return x * 2")(21)` -> `42` |

---

## 第三类：编码与二进制数据处理（#19–#23）

| 编号 | 代码原样 | 大白话人话翻译 | 为什么逆向里老见到它？ | 1 行示例 |
| :---: | :--- | :--- | :--- | :--- |
| **#19** | `btoa(str)` / `atob(b64)` | 浏览器原生 **Base64 编码**（`btoa`）与 **解码**（`atob`） | 轻量 Token 包装（如 [`L1`](../cases/L1_spa2_sha1_token/README.md)）、隐藏明文配置；注意它只吃 Latin-1，中文前常配 `encodeURIComponent` | `atob("aGVsbG8=")` -> `"hello"` |
| **#20** | `encodeURIComponent(s)` / `decodeURIComponent(s)` | URL 参数编码/解码（**空格编成 `%20`**，保留字符也全编） | 构造 Canonical Query 签名串必见；**Python `urlencode` 默认把空格编成 `+`，必加 `quote_via=quote`**（见 `C08`） | `encodeURIComponent("a b")` -> `"a%20b"` |
| **#21** | `new TextEncoder()` / `new TextDecoder()` | 字符串 ↔ UTF-8 字节数组（`Uint8Array`）的浏览器官方转换器 | `Web Crypto` 加密前必把字符串转字节；二进制响应解压后必靠 `TextDecoder.decode` 还原文本（见 [`L20`](../cases/L20_webcrypto_aes_gcm_promise_lab/README.md)/[`L21`](../cases/L21_gzip_binary_response_lab/README.md)） | `new TextEncoder().encode("中")` -> `Uint8Array([228,184,173])` |
| **#22** | `ArrayBuffer` / `Uint8Array` / `DataView` | 原始内存块 / 单字节数组视图 / 大小端多字节读写器 | WASM 内存交互、Protobuf 二进制帧、Web Crypto 密钥与密文全部用它们承载 | `new Uint8Array(buf).slice(-16)` 取 GCM 尾部 16B Tag |
| **#23** | `Buffer.from(str, enc)` | **Node.js 专属**二进制对象（浏览器原生没有！） | 写本地 Node 解密脚本转 `hex`/`base64`/`utf8` 极顺手；但若留在补环境沙箱里会被脚本识破你在 Node 运行 | `Buffer.from("abc", "utf8").toString("base64")` |

---

## 第四类：现代打包与异步关键字（#24–#29）

| 编号 | 代码原样 | 大白话人话翻译 | 为什么逆向里老见到它？ | 1 行示例 |
| :---: | :--- | :--- | :--- | :--- |
| **#24** | `webpackJsonp` / `self.webpackChunk*.push` | Webpack 4/5 的**多文件异步分片注册队列** | 大型站点把加密代码拆成 `vendor`/`app`/`chunk-xxx` 多个文件，看到它立刻按 [`L13`](../cases/L13_async_webpack_chunk_lab/README.md) 走模块收集！ | `(self.webpackChunkApp = self.webpackChunkApp \|\| []).push([[1], {...}])` |
| **#25** | `__webpack_require__(id)`（常压缩成 `n(8)` / `r("6c27")`） | Webpack 内部的**模块加载器**（带缓存池 `installedModules` / `c`） | 顺着它把全局加载器挂到 `window.__req = n` 并清 `c = {}`，就能把整站加密模块直接抽出来跑（见 [`L4`](../cases/L4_webpack_bundle_lab/README.md)/[`L13`](../cases/L13_async_webpack_chunk_lab/README.md)） | `window.__require = __webpack_require__` |
| **#26** | `Object.defineProperty(e, "__esModule", { value: !0 })` | 声明“这是一个 ES6 模块”，导出内容常挂在 `.default` / `.a` / `.Z` 上 | Webpack 编译 `export default` 的固定标记；扣出模块后若直接调报错，记得试 `mod.default(...)` | `const fn = req("a417").default` |
| **#27** | `regeneratorRuntime.wrap` / `_invoke` / `switch (_context.next)` | 老版 Babel 把 `async/await` 翻译成的**状态机循环** | 五矿/老版 Vue 站点异步加密链路极常见；别狂按 F10，直接盯 `_context.next` 和 `_context.sent`（见 [`03_*`](./03_前端发包与异步调试保姆级详解.md)） | `case 2: pubKey = _context.sent;` |
| **#28** | `Promise.then()` / `async` / `await` | 异步任务回调链（先把请求发出去，等结果回来了再执行 `.then` 或 `await` 下一行） | 两步拉公钥（[`L7`](../cases/L7_rsa_long_and_hybrid_lab/README.md)）、Web Crypto（[`L20`](../cases/L20_webcrypto_aes_gcm_promise_lab/README.md)）、Axios 拦截器全靠它；忘了 `await` 就会拿到 `"[object Promise]"`（`C10`） | `const sig = await signAsync(params);` |
| **#29** | `new WeakMap()` | 键只能是对象、且不会妨碍内存回收的“隐形私密字典” | 现代框架用来藏私有状态；我们在补环境里也用它给假原生函数做无痕 `[native code]` 伪装（[`L10`](../cases/L10_proxy_env_patch_lab/README.md)） | `const nativeMap = new WeakMap(); nativeMap.set(fn, "getElementById");` |

---

## 第五类：现代加密与网络原生 API（#30–#36）

| 编号 | 代码原样 | 大白话人话翻译 | 为什么逆向里老见到它？ | 1 行示例 |
| :---: | :--- | :--- | :--- | :--- |
| **#30** | `window.crypto.subtle` | 浏览器内置原生高速加密引擎（支持 `PBKDF2`/`AES-GCM`/`RSA-OAEP`/`SHA-256`） | 2025–2026 新站替代 `CryptoJS` 的趋势；**全部返回 `Promise`**，且 AES-GCM 末尾自带 16B AuthTag（见 [`L20`](../cases/L20_webcrypto_aes_gcm_promise_lab/README.md)） | `await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, buf)` |
| **#31** | `XMLHttpRequest.prototype.open / send / setRequestHeader` | 浏览器老牌发包引擎的 3 个核心步骤（Axios / jQuery 底层都走它） | **请求加密与动态 Header 签名最高频 Hook 靶点**（见 [`../toolkit/hook_snippets.js`](../toolkit/hook_snippets.js) 与 [`L6`](../cases/L6_dynamic_header_hmac_lab/README.md)） | `XMLHttpRequest.prototype.setRequestHeader = function(k, v){ ... }` |
| **#32** | `window.fetch(url, init)` | 浏览器现代发包 API（原生返回 `Promise<Response>`） | 新式 React/Next.js 站点与 GraphQL 常用；只 Hook XHR 漏抓包时必查 `fetch`（见 [`../notes/01_DevTools调试与Hook速查手册.md`](../notes/01_DevTools调试与Hook速查手册.md)） | `fetch("/graphql", { method: "POST", headers, body })` |
| **#33** | `new WebSocket(url)` / `ws.send(data)` | 双向长连接实时通信通道（`ws://` / `wss://`） | 直播弹幕、股市行情、以及我们的**本地 RPC 桥梁**核心协议（见 [`L11`](../cases/L11_local_rpc_ws_lab/README.md)/[`L12`](../cases/L12_websocket_protobuf_lab/README.md)） | `const ws = new WebSocket("wss://example.com/ws?sign=...")` |
| **#34** | `document.cookie` | 前端读写非 `HttpOnly` Cookie 的入口（读出是 `k1=v1; k2=v2`，写入是单条赋值） | 区分服务端 `Set-Cookie` 与前端动态 Cookie 的分水岭，用 `Object.defineProperty` 抓现行（见 [`L16`](../cases/L16_cookie_triage_and_js_cookie_lab/README.md)） | `document.cookie = "_v_token=" + sig + "; path=/"` |
| **#35** | `localStorage` / `sessionStorage` | 浏览器本地持久化 / 会话级键值存储 | 许多 SPA 把访客 `uuid`、JWT `refresh_token`、设备 ID 存在这里并取出参与签名 | `localStorage.getItem("device_uuid")` |
| **#36** | `new URLSearchParams(obj)` | 浏览器原生把对象拼成 `k1=v1&k2=v2` 查询字符串的工具 | 构造排序 Query 签名串时高频出现；注意它把空格编码成 `+`，与 `encodeURIComponent` 的 `%20` 不同！ | `new URLSearchParams({ a: "1", b: "2" }).toString()` -> `"a=1&b=2"` |

---

## 配套直达

- 遇到看不懂的整段代码，把片段与定位单交给 AI：[`../../03_prompts/02_JS逆向专项AI提示词库.md`](../../03_prompts/02_JS逆向专项AI提示词库.md) · [`../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md`](../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md)
- 按需求秒查全仓库 29 个可运行实战案例与 10 道闯关题：[`10_全套29个实战案例索引与按需求速查矩阵.md`](./10_全套29个实战案例索引与按需求速查矩阵.md)
- 系统精学前端发包与异步调试：[`03_前端发包与异步调试保姆级详解.md`](./03_前端发包与异步调试保姆级详解.md)
