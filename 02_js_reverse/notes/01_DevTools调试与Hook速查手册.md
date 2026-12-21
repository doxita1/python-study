# Chrome DevTools 调试与观察型 Hook 速查手册（小白口袋版）

> **这本手册怎么用？**
> AI 能帮你秒写解密代码，但 **AI 看不到你电脑浏览器里正在跑的 F12**。你只要掌握本手册里的 **“5 招定位 + 6 个单步按钮 + 6 段观察型 Hook”**，就能在 5 分钟内把网页的加密入口精准挖出来，交给 AI 极速还原！
>
> 本手册综合提炼了课程第 03–06、15–16、18、35 讲与 2622 期 `find-crypto-entry` / `browser-hook-snippets` 的实战精华；完整可加载脚本另见 [`../toolkit/hook_snippets.js`](../toolkit/hook_snippets.js)。

---

## 一、打开 F12 前的 4 个必勾设置（少走 80% 弯路）

按 `F12`（或 `Ctrl+Shift+I`）打开 Chrome DevTools 后，在 **Network（网络）** 面板第一时间确认这 4 项：

1. **筛选 `Fetch/XHR`**：过滤掉成百上千的图片、CSS、埋点，只看真正吐数据的异步接口。
2. **勾选 `Preserve log`（保留日志）**：防止页面跳转或刷新后，刚抓到的加密请求瞬间消失。
3. **勾选 `Disable cache`（停用缓存）**：确保刷新时重新下载线上 JS，防止浏览器读旧缓存导致断点对不上。
4. **切到 Sources 面板看压缩 JS 时，点击左下角 `{}`（Pretty-print 格式化）**：把挤成一行的代码展开成正常缩进，否则没法在具体某一行打断点。

> **看请求 4 个位置**：选中一条接口后，依次看 **Headers**（URL / 请求头动态签名）、**Payload**（查询参数 Query / 表单或加密 JSON 请求体）、**Response**（明文还是密文乱码）、**Initiator**（是谁发起了这个请求）。

---

## 二、定位加密参数 / 解密点的 5 招标准流程（按成本从低到高）

前端网站的加密代码通常藏在 3 个地方：**① 业务接口函数里直接算**、**② Axios/Fetch 拦截器里统一加签或解密**、**③ 外部安全 SDK 挂载在 `window` 上**。按以下 5 招依次出击，90% 的加密点都能 5 分钟内抓到：

### 招式 1：全局关键字搜索 `Ctrl + Shift + F`（最快，优先试！）

1. 在 DevTools 任意界面按 `Ctrl + Shift + F` 打开底部 **Search** 面板。
2. **搜什么关键词最准？**
   - 请求头/参数名加标点：如 `"x-signature"`、`portal-sign`、`token:`、`sign =`、`setRequestHeader`；
   - 响应解密常用词：`decrypt(`、`AES.decrypt`、`CryptoJS`、`JSON.parse(`、`interceptors.response`；
   - 接口路径最后一段（不含域名与参数）：如 `/api/content/list`。
3. **⚠️ OB 混淆避坑**：如果目标文件里满屏都是 `_0x4a2f`、超大字符串数组，**文件里的明文字符串全被加密了，全局搜索必搜不到**！此时不要硬搜，直接改用**招式 2（Initiator）**或**招式 3（XHR 断点）**，从没有混淆的业务调用方切入。

### 招式 2：Network `Initiator`（发起程序）调用链直达

1. 在 Network 面板把鼠标悬停在目标接口的 **Initiator** 列（或点开接口详情切到 `Initiator` 标签页）。
2. 会看到一条从上到下的 **Request call stack（请求调用栈）**：
   - 最底部通常是 `xhr` / `axios` / `dispatchXhrRequest` 等通用框架代码（**跳过不看**）；
   - 往上找名字像业务模块的文件（如 `app.xxx.js`、`chunk-xxx.js`、`request.js`），直接点击右侧的 `文件名:行号`，就会瞬间跳进发包前的核心业务代码！

### 招式 3：XHR / fetch 断点（专门对付“搜不到参数名”）

1. 切到 **Sources（源代码）** 面板，看右侧栏的 **XHR/fetch Breakpoints**。
2. 点 `+` 号，输入目标接口 URL 的**局部特征字符串**（例如 `currencyranklist` 或 `by-lx-page`，不要贴带动态时间戳的整条 URL）。
3. 再次点击网页的“下一页”或“搜索”，浏览器会在发起请求的 `xhr.send()` 瞬间自动暂停。
4. **看右侧 Call Stack（调用堆栈）**：
   - 停住的位置是底层 `send()`，**不要在这里盲目往下单步**；
   - 顺着 Call Stack **自上而下依次点选上一层函数帧**，把鼠标悬停在变量上（或看右侧 `Scope` 作用域面板），找到 **“参数刚变成密文的那一帧”** 与 **“参数还是明文的上一帧”**——加密函数就夹在这两帧之间！
   - 若是分析**响应解密**（后端返回密文），因为 XHR 断点停在发请求前，需继续向下执行进入响应拦截器/回调，或直接用下方 **Hook `JSON.parse`** 一步到位。

### 招式 4：3 种行内断点 + DOM / Event 断点（精准控场）

在 Sources 代码行号处**右键**，你会看到最常用的 3 种断点：

| 断点类型 | 怎么触发 | 典型逆向实战用法 |
| :--- | :--- | :--- |
| **普通断点**（Add breakpoint） | 执行到该行无条件暂停 | 已知精确加密函数体时使用 |
| **条件断点**（Add conditional breakpoint） | 填一个 JS 表达式，**为真才停** | ① 只在特定请求头时暂停：`key.toLowerCase() === 'sign'`<br>② **填 `console.log(arg), false`** 相当于无侵入打印<br>③ **Webpack 自动收集模块神技**：在加载器分发处下条件断点 `window.__mods[e] = modules[e], false`，翻一页自动把所有依赖模块全收进全局变量！ |
| **日志点**（Add logpoint） | **不暂停代码**，只往 Console 打印表达式的值 | 高频循环或异步链路里观察中间变量，避免打断页面超时 |

**小白下断点 2 大避坑（来自第 04 讲笔记）**：
1. 断点要打在**函数执行体的第一行可执行语句**上，不要打在空行或仅声明处；
2. JS 中创建一个纯对象字面量（如 `{ a: 1, b: 2 }`）时，断点无法断在纯静态键值对内部，要断在**赋值或函数调用行**。

> **DOM / Event Listener Breakpoints（在 Sources 右侧栏）**：当你想知道“点某个按钮后到底执行了哪段 JS 才发请求”，展开 `Event Listener Breakpoints -> Mouse -> click` 勾选后点击按钮，就能从点击事件源头一路跟进去。

### 招式 5：Local Overrides（本地替换线上 JS，改码调试不丢失）

当线上 JS 有干扰逻辑，或你想往某段压缩代码里加几句 `console.log` 再刷新观察时：

1. 打开 **Sources -> Overrides** 子标签，点 `+ Select folder for overrides`，选一个本地纯英文空文件夹并点页面顶部 **允许** 授权。
2. 在 **Network** 面板右键目标 `.js` 文件 → **Override content（替换内容）**。
3. 此时该 JS 会自动保存到你的本地文件夹并带紫色小圆点；你在 DevTools 里修改并 `Ctrl+S` 保存后，**刷新页面 Chrome 会直接加载你改过的本地 JS**！
4. 调试结束后，记得取消勾选 `Enable Local Overrides`，防止以后访问正常网页出现异常。

---

## 三、Debug 控制栏 6 个按钮怎么按不迷路？

代码断住后，Sources 右上角有一排 6 个控制图标（括号内为快捷键）：

| 图标顺序 | 名称与快捷键 | 大白话作用 | 小白实战建议 |
| :---: | :--- | :--- | :--- |
| 1 | **Resume (`F8`)** | 继续跑，直到撞上下一个断点（没有就结束暂停） | 确认这一轮不是目标请求时，直接 `F8` 放行 |
| 2 | **Step over (`F10`)** | **单步跳过**：执行当前行；如果这行是函数调用，直接算完结果，**不钻进去** | **最常用！** 逐行看哪一行执行完后变量突然变成密文 |
| 3 | **Step into (`F11`)** | **单步进入**：钻进当前行调用的函数内部细看 | **慎用！** 确认这行就是加密函数再按 `F11`，否则很容易一头扎进 Vue/React 框架源码迷路 |
| 4 | **Step out (`Shift+F11`)** | **跳出当前函数**：立刻执行完当前函数，退回上一层调用者 | 一不小心按 `F11` 钻进无关工具函数/框架时，立刻按它逃出来 |
| 5 | **Step (`F9`)** | 更细粒度的单步（含异步微任务），容易把新手绕晕 | 日常很少用，优先用 `F10` / `F11` |
| 6 | **Deactivate breakpoints (`Ctrl+F8`)** | 一键临时关闭所有断点（变蓝），再点恢复 | 想先把网页操作到第 3 页再开始抓包时非常好用 |

> **黄金排查节奏**：遇到断点先看右侧 **Scope** 和 **Watch** 里变量的值 → 在下方 **Console** 面板可以直接敲当前作用域里的变量名验证取值（例如输入 `JSON.stringify(e)`）→ **多用 `F10` 少用 `F11`**，看到目标行再钻进去！

---

## 四、高频观察型 Console / Snippets Hook 速查库

### 什么是 Hook？什么时候注入？

**Hook（钩子）** 就是在不改网站源码的前提下，用一小段 JS 把浏览器原生方法或属性“包一层”——**原功能照常执行，但在经过时帮你打个日志或在满足条件时自动 `debugger` 停住**，让你顺着 Call Stack 一眼揪出幕后黑手。

**3 种注入位置（按时机从早到晚）**：
1. **Tampermonkey 油猴（`@run-at document-start`）**：页面还没跑第一行 JS 就生效，适合 Hook 页面初始化时立刻写入的 Cookie 或加密环境。
2. **Sources -> Snippets（代码段）**：在 DevTools 里保存成常用脚本片段，按 `Ctrl+Enter` 一键运行（可先在第一行脚本下断点，停住后跑 Snippet，再 `F8` 放行）。
3. **Console 控制台直接粘贴回车**：适合页面加载完之后，再点翻页/搜索才触发的接口加签与响应解密 Hook。

> **编写 Hook 两条保命原则**：
> 1. **必须先保存原函数引用**（如 `const _parse = JSON.parse;`），且宿主方法（`XMLHttpRequest.prototype.open` 等）调用时用 `.apply(this, arguments)`，否则会报 `Illegal invocation` 或陷入死递归；
> 2. **默认只观察不篡改返回值**，保持网站正常运行；下面所有代码均可直接用于合法学习与调试定位。

---

### Hook 1：定位前端写入 `document.cookie`（如动态令牌类 Cookie）

先去 **Application -> Storage -> Cookies** 看目标 Cookie 的 **`HttpOnly`** 列：
- **打了勾（`✓`）**：一定是服务器通过响应头 `Set-Cookie` 种下的，JS 读不到也写不了，直接去 Network 搜首次返回它的请求即可；
- **没打勾**：很可能是前端 JS 通过 `document.cookie = ...` 算出来的，用下面 Hook 抓现行：

```javascript
(function () {
    const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')
        || Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie');
    if (!desc || !desc.configurable) {
        console.warn('[Hook] document.cookie 不可配置，请改用更早时机注入');
        return;
    }
    const targetKey = 'token'; // 改成你要盯的 Cookie 键名，留空 '' 则监控全部
    Object.defineProperty(document, 'cookie', {
        configurable: true,
        get: function () {
            return desc.get.call(this);
        },
        set: function (val) {
            if (!targetKey || String(val).indexOf(targetKey) !== -1) {
                console.log('[Hook Cookie 写入] key 命中:', String(val).split('=')[0]);
                debugger; // 命中后看右侧 Call Stack 即可定位生成函数
            }
            return desc.set.call(this, val);
        }
    });
    console.log('[Hook] document.cookie 监控已启动');
})();
```

---

### Hook 2：`JSON.parse` / `JSON.stringify`（响应解密 & 请求打包通杀！）

**为什么它是小白第一神技？**
- 后端返回 AES/DES/SM4 密文 → 前端 JS 解密后得到明文 JSON 字符串 → **几乎一定会调 `JSON.parse()` 转成对象渲染页面**！
- 前端发加密请求前 → **经常先把业务对象 `JSON.stringify()` 成字符串再送去加密**！

```javascript
(function () {
    const _parse = JSON.parse;
    const keyword = 'list'; // 改成响应明文中可能出现的字段名（如 'data' / 'rows' / 'total'）
    JSON.parse = function (text, reviver) {
        if (typeof text === 'string' && (!keyword || text.indexOf(keyword) !== -1)) {
            console.log('[Hook JSON.parse] 长度:', text.length, '前80字符:', text.slice(0, 80));
            debugger; // 停住后往 Call Stack 上翻 1~2 帧，就是解密函数！
        }
        return _parse.call(this, text, reviver);
    };

    const _stringify = JSON.stringify;
    JSON.stringify = function (value, replacer, space) {
        const res = _stringify.call(this, value, replacer, space);
        if (typeof res === 'string' && keyword && res.indexOf(keyword) !== -1) {
            console.log('[Hook JSON.stringify] 长度:', res.length, '前80字符:', res.slice(0, 80));
            // 需要断请求打包时取消下一行注释：
            // debugger;
        }
        return res;
    };
    console.log('[Hook] JSON.parse / JSON.stringify 观察器已启动');
})();
```

---

### Hook 3：`XMLHttpRequest` 请求 URL 与动态 Header（精准抓请求头签名）

当请求头里出现 `x-signature`、`portal-sign`、`sign` 等动态值，但全局搜索搜不到时，直接 Hook `setRequestHeader`（对应第 15–16 讲观鸟记录核心思路）：

```javascript
(function () {
    const _open = XMLHttpRequest.prototype.open;
    const _setHeader = XMLHttpRequest.prototype.setRequestHeader;
    const targetUrlPart = '';       // 如 '/api/list'，留空监控所有 XHR
    const targetHeaderKey = 'sign'; // 改成目标请求头关键词（不区分大小写）

    XMLHttpRequest.prototype.open = function (method, url) {
        this.__hookUrl = String(url);
        if (targetUrlPart && this.__hookUrl.indexOf(targetUrlPart) !== -1) {
            console.log('[Hook XHR.open]', method, this.__hookUrl);
            debugger;
        }
        return _open.apply(this, arguments);
    };

    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
        if (String(name).toLowerCase().indexOf(targetHeaderKey.toLowerCase()) !== -1) {
            console.log('[Hook XHR.setRequestHeader]', name, '长度:', String(value).length, 'URL:', this.__hookUrl);
            debugger; // 停住后看 Call Stack，一秒定位请求头签名函数
        }
        return _setHeader.apply(this, arguments);
    };
    console.log('[Hook] XHR open & setRequestHeader 监控已启动');
})();
```

---

### Hook 4：`fetch` API 请求观察（现代 SPA 站点常用）

不少新网站不用 `XMLHttpRequest`，改用原生 `window.fetch()`：

```javascript
(function () {
    const _fetch = window.fetch;
    const urlPart = '/api/'; // 改成你要观察的接口路径片段
    window.fetch = function (input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (!urlPart || url.indexOf(urlPart) !== -1) {
            console.log('[Hook fetch]', (init && init.method) || 'GET', url);
            debugger;
        }
        return _fetch.apply(this, arguments);
    };
    console.log('[Hook] window.fetch 监控已启动');
})();
```

---

### Hook 5：`btoa` / `atob`（Base64）与 `eval` / `Function` 动态脚本观察

适合排查 Base64 拼装参数（如 `L1_spa2`）以及动态下发执行的代码片段：

```javascript
(function () {
    const _btoa = window.btoa;
    window.btoa = function (str) {
        console.log('[Hook btoa] 输入前60字符:', String(str).slice(0, 60));
        // debugger;
        return _btoa.call(this, str);
    };

    const _eval = window.eval;
    window.eval = function (code) {
        console.log('[Hook eval] 代码长度:', String(code).length, '预览:', String(code).slice(0, 80));
        return _eval.call(this, code);
    };
    console.log('[Hook] btoa / eval 观察器已启动');
})();
```

---

### 附：调试时遇到页面循环 `debugger` 怎么办？

部分前端脚本会通过 `setInterval` 或 `Function("debugger")` 不断触发断点，干扰正常排错。常规学习调试中有 3 种安全、温和的处理方式：

1. **最简单（零代码）**：停在 `debugger` 那一行时，**右键该行行号 → 选择 `Never pause here`（一律不在此处暂停）**，或者加一个**条件断点填 `false`**，再按 `F8` 即可恢复流畅调试。
2. **构造器来源识别**：如果是通过 `Function("debugger")()` 动态生成的匿名 VM 断点，先往 Call Stack 上翻 1 层找到触发它的定时器/调用处，在源头行用 `Never pause here` 处理即可。
3. **合规提醒**：如果某站点不仅有无限 `debugger`，还伴随强风控人机验证、滑块或 412/403 WAF 拦截，请直接按红灯止损原则停止调试，不要尝试绕过安全校验。

---

## 五、定位完怎么把材料“干净地喂给 AI”？（黄金交接清单）

**千万不要**把整份 5MB 的压缩 JS 或整段含个人 Cookie 的原始请求头直接糊给 AI！

按照 2622 期 `find-crypto-entry` 的最佳实践，你在 F12 里只需整理出这 **6 行最小线索**，就能让 AI 一次写对：

```markdown
1. 目标参数名与位置：例如 Header 中的 `x-signature`（或 Response 中的 `data` 密文）
2. 定位到的脚本与位置：`app.xxxx.js`（格式化后第 1420 行），函数名 `buildSign(config)`
3. 调用链摘要：`onSearchClick -> fetchList -> axios request interceptor -> buildSign`
4. 核心代码片段：只截取该函数及直接调用的子函数（通常 30~150 行即可）
5. 一组脱敏后的输入/输出对照样本（去掉 Cookie 与个人身份字段）：
   - 输入明文/参数：`page=1, ts=1700000000`
   - 浏览器实测结果：`a1b2c3...`（长度 32 位十六进制）
6. 你的目标：优先纯 Python 还原，若非标准算法则封装成精简 Node 脚本对接 `node_runner.py`
```

拿到这 6 项后，直接套用 [`../../03_prompts/02_JS逆向专项AI提示词库.md`](../../03_prompts/02_JS逆向专项AI提示词库.md) 中的对应模板发给 AI，通常 5 分钟内就能拿到可运行、可验算的干净代码！

---

## 六、延伸阅读与实战练手

- 完整 Hook 脚本集合（可直接复制到 DevTools Snippets）：[`../toolkit/hook_snippets.js`](../toolkit/hook_snippets.js)
- 零基础 6 阶段学习地图与 40 讲 ROI 列表：[`../docs/00_JS逆向总览与小白学习路线.md`](../docs/00_JS逆向总览与小白学习路线.md)
- 40 讲全索引与 2622 期 AI 新资料目录：[`../docs/01_40讲课程全景与资料索引.md`](../docs/01_40讲课程全景与资料索引.md)
- 用 L1–L5 真实案例马上练手 F12 定位：[`../docs/02_小白零基础入门到实战阶梯教程.md`](../docs/02_小白零基础入门到实战阶梯教程.md)
