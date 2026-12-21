# JS 逆向专项 AI 提示词库（零基础小白实战版）

> **定位与配套关系**：
> - 本文档是 [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) 和 [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) 的 **JS 逆向深度进阶篇**；
> - 与 [02_js_reverse 脚手架与工具包](../02_js_reverse/README.md)、[小白零基础入门到实战阶梯教程](../02_js_reverse/docs/02_小白零基础入门到实战阶梯教程.md) 以及 [DevTools 调试与 Hook 速查手册](../02_js_reverse/notes/01_DevTools调试与Hook速查手册.md) 深度联动；
> - 提炼融合了多期一线 AI 辅助 JS 逆向实战方法论（阶段门禁、写边界追踪、最小侵入 Hook、分轮 AST Pass、Proxy 最早分叉点诊断、固定样本 Diff 验算），并专为**零基础新手 + 商业合规接单**做了降维拆解。

---

## 一、小白用 AI 做 JS 逆向「黄金 4 步法」

绝大多数新手用 AI 做 JS 逆向失败，不是 AI 能力不够，而是把一个 **5MB 的压缩混淆 JS 文件直接甩给 AI**，问一句：“帮我破解这个网站的 sign”。结果 AI 上下文瞬间被塞爆，只能开始一本正经地胡编算法。

**正确姿势是“人盯现场、AI 算逻辑”**：把复杂逆向拆成 **4 步**，每一步都满足退出条件再进下一步，成功率直接翻倍！

```text
第 1 步：人抓线索（Observe） ──▶ 第 2 步：人定落点（Capture） ──▶ 第 3 步：AI 拆算法/封装（Rebuild） ──▶ 第 4 步：样本验算+接入交单（Verify & Port）
   F12 看请求/载荷/Initiator       下断点或最小 Hook 截出             先判断标准算法还是魔改/Webpack/         用浏览器固定样本逐字对拍，
   确认到底要逆哪个字段              50~150 行核心 JS + 1 组真样本      WASM，再生成 Python 或 Node 封装        再接入 01_crawler_starter
```

### 1.1 人机分工速查表：你必须抓什么 vs AI 最擅长什么

| 环节 | 你必须亲自在浏览器 F12 完成的动作 | AI 最擅长帮你加速的动作 | 绝对不要让 AI 盲猜的事 |
| :--- | :--- | :--- | :--- |
| **1. 抓包定靶** | 打开 F12 Network，找到真实数据接口，复制**脱敏后的 cURL**、目标加密参数名、Initiator 调用栈截图/文本 | 识别参数形态（MD5/AES/Base64/时间戳）、判断属于 5 种前端架构中的哪一种、告诉你精准下断点与搜索关键词 | 盲猜网址接口、盲猜没贴出来的响应结构 |
| **2. 缩小战场** | 用 F12 XHR 断点、条件断点或运行 AI 生成的最小 Hook，停在加密/解密函数处，**只截取核心 50–150 行格式化 JS** | 帮你写带 URL/字段过滤条件的最小观察型 Hook；指导你在 Call Stack 里跳过 `vue`/`react`/`axios` 框架层 | 把 5MB 整包 `vendor.js` / `app.js` 整份糊进对话框 |
| **3. 还原与封装** | 在断点处抄下 **1 组确定性真样本**（同一时刻的原始入参、时间戳、随机串、中间值、浏览器最终算出的密文） | 识别标准算法与常量魔数、生成纯 Python 实现、写 Babel AST 分轮解混淆脚本、抽取 Webpack 模块、解读 Proxy 缺失日志 | 没有任何真实样本就让 AI 凭空验证“对不对” |
| **4. 联调与交单** | 对比本地输出与浏览器真样本；跑 1 页真实接口验收（确认非硬编码 Cookie、能稳定翻页） | 3 分钟做字段/编码/字节级 Diff 定位最早差异点；把还原好的函数无缝接入 `01_crawler_starter` 基类 | 遇到连续 3 轮报错还反复让 AI 瞎改而不贴真实差异 |

### 1.2 严防塞爆 AI 上下文：怎么切出高质量 JS 片段（3 招）

1. **先格式化再截取**：在 Chrome DevTools 的 `Sources` 面板点击左下角 `{}`（Pretty-print）格式化单行压缩 JS，找到断点所在行号后，**只复制该函数及其直接调用的 1–3 个辅助函数（通常 50–150 行）**。
2. **用“写边界链”缩小范围**：不要满世界找加密，顺着以下 4 层倒推，告诉 AI 你目前卡在哪一层：
   `最终请求/响应体 ──▶ 写入点 (writer) ──▶ 构造器 (builder) ──▶ 入口函数 (entry) ──▶ 原始输入/种子 (source)`
3. **跨轮/跨会话必备《逆向交接卡》**：如果你要新开一个 AI 对话继续排查，把下面 6 行填好贴在最前面，AI 立刻无缝接棒，不丢任何上下文：

````text
【逆向交接卡】
- 目标接口与方法：POST /api/xxx（仅脱敏路径，不含真实 Cookie）
- 目标字段与位置：Header 中的 x-sign（40 位大写十六进制）
- 已确认的入口脚本与位置：app.xxxx.js 格式化后第 1420 行，函数 makeSign(config)
- 固定真样本（Fixture）：输入={page:1, ts:1710000000} -> 浏览器真值="4B4A2D..."
- 当前卡点 / 最早分叉点（First Divergence）：Node 侧拼接字符串一致，但 HmacSHA1 输出末尾不同
- 本轮明确目标：排查密钥编码与输出格式差异，实现与浏览器真值 100% 一致
````

### 1.3 新手必避的 6 大 AI 逆向反模式（血泪防坑清单）

1. **反模式 1 — 跳过入口定位直接补环境**：连参数在哪个脚本、哪个函数生成都没确认，就急着让 AI 补 `window`/`document`，100% 白忙活。
2. **反模式 2 — 把浏览器临时 Cookie/Sign 硬编码当成“逆向完成”**：把抓包抓到的 token 写死在 `headers` 里，过几小时失效交不了单；**合格交付必须能脱离浏览器独立动态生成参数**。
3. **反模式 3 — 跳过 Node 验算直接死磕 Python**：非标准/魔改 JS 逻辑，**先在 Node.js 里对照固定样本（Fixture）100% 跑平**，再决定是转纯 Python 还是用 `node_runner.py` 封装；严禁在算法还没对平前就用已淘汰的 `PyExecJS` 瞎调。
4. **反模式 4 — 一次同时改 5 处**：发现签名不对时，同时改了键排序、时间戳精度、编码方式、IV 和填充，彻底不知道哪一步改对了；**永远先找“最早分叉点（First Divergence）”，每次只验 1 个变量**。
5. **反模式 5 — 不看日志盲补全套浏览器环境**：看到报错就让 AI 一口气补上百行 DOM/Canvas 假对象，反而引入假差异或卡死；**必须先看 Proxy 诊断报告，缺什么补什么**。
6. **反模式 6 — 遇到响应加密不会用 `JSON.parse` 通杀思路**：接口返回密文但前端能正常渲染 JSON 数据时，解密后几乎必经 `JSON.parse`，盲搜整包代码不如直接定位 `JSON.parse` 或 `decrypt(`！

---

## 二、AI 辅助 JS 逆向「红黄绿灯」速查表（接单先看表！）

> **合规铁律**：本提示词库仅用于**公开数据的学习研究、授权测试及合法商业合规采集**。遇到**红灯场景**，无论对方出价多高，**立刻停损、绝不尝试绕过**！

| 信号灯 | 典型逆向场景 | 30 秒 F12 识别特征 | AI 辅助效果 & 建议策略 |
| :--- | :--- | :--- | :--- |
| 🟢 **绿灯**<br>（AI 主场，强烈推荐） | **1. 标准加密算法签名/解密**<br>（MD5 / SHA1 / SHA256 / HMAC / AES / DES / 3DES / RSA / 国密 SM2·SM3·SM4 / Base64） | 代码里能看到 `CryptoJS`、`JSEncrypt`、`encryptLong`、`sm-crypto`、`crypto.subtle` 或经典算法魔数；密文长度规整（32/40/64/128 位 Hex 或标准 Base64） | **成功率 90%+**：人定位核心 50–150 行，AI 秒出纯 Python（`hashlib`/`pycryptodome`/`gmssl`）实现并对齐浏览器样本（优先用 **模板 3 + 模板 4**） |
| 🟢 **绿灯**<br>（AI 主场） | **2. 常规 Webpack 打包扣模块**<br>（Webpack 4 IIFE / Webpack 5 `webpackChunk.push`） | 源码开头是 `!function(e){...}` 或 `(self.webpackChunk... = ...).push(...)`，核心加密包在某个模块 ID 里 | **成功率 85%+**：找到加载器和目标模块 ID，用 **模板 6** 抽取最小模块集合，通过 `node_runner.py` 封装调用 |
| 🟢 **绿灯**<br>（AI 主场） | **3. 响应数据加密解密**<br>（列表/详情接口返回加密字符串，前端解密后渲染） | Network 响应体是长段 Hex/Base64 字符串，网页却显示明文 | **成功率 90%+**：用 **模板 2** 挂 `JSON.parse` 观察 Hook 顺藤摸瓜找解密函数，再用 **模板 3 + 模板 4** 还原 |
| 🟢 **绿灯**<br>（AI 擅长） | **4. 独立轻量 WASM 函数 / 明文或标准加密 WebSocket** | Network 加载了 `.wasm` 文件且 JS 桥接层清晰；或 `WS` 面板可见文本/JSON 帧与规律心跳 | **成功率 80%+**：优先检查 `.wasm` 的 `imports/exports` 和 JS 桥接编码，用 **模板 9** 直接在 Node/Python 实例化调用，无需盲补 DOM |
| 🟡 **黄灯**<br>（人机协作，先算 ROI） | **5. 中度混淆 JS**<br>（OB 混淆 `_0x`、字符串数组、控制流平坦化 `while-switch`、SOJSON） | 变量名全为 `_0x1a2b`，开头有大字符串数组 + 自执行移位函数，静态搜不到明文参数名 | **先算账**：数据量 < 2 万条直接换 [模板 4（DrissionPage 接口监听）](./01_全场景接单提示词模板库.md#模板-4l3-前端加密--无限滚动--drissionpage-接口监听降维打击basebrowserorderspider) 降维打击！必须逆向时，从**未混淆的业务调用侧**切入，用 **模板 7** 分轮 AST 解混淆 |
| 🟡 **黄灯**<br>（人机协作） | **6. 轻中度魔改算法 / 基础补环境**<br>（魔改盐值/位运算、校验少量 `navigator`/`location`/`document.cookie`/SDK `init` 配置） | 算法非标准库能对齐，或扣出的 JS 在 Node 报 `window/document/navigator is not defined` | **策略**：不硬改 Python，直接用 **模板 5** 做 Node 子进程封装 + **模板 8** 按 Proxy 日志最小补齐；若连续 2 轮补丁无进展及时评估止损 |
| 🟡 **黄灯**<br>（人机协作） | **7. 异步 Promise / 请求拦截器多跳链路**<br>（如先请求 `/public` 拿动态 RSA 公钥，再 MD5+时间戳+RSA 分块加密提交） | Network 里前置有一个获取公钥/nonce/token 的接口，随后主业务接口才带上加密参数 | **策略**：先把前置接口与业务接口按时序理清，用 **模板 1 + 模板 10** 还原完整状态机，禁止把一次性公钥或 nonce 写死 |
| 🔴 **红灯**<br>（严禁触碰！立刻停损） | **8. 图形 / 滑块 / 点选 / 无感人机校验破解**<br>（CAPTCHA / reCAPTCHA / hCaptcha / Cloudflare Turnstile / 极验等） | 页面弹出“Verify you are human”、滑块拼图、文字点选或人机校验拦截 | **合规红线 — 严禁破解或绕过！** 绝不向 AI 索要验证码识别破解、轨迹伪造或人机校验绕过脚本；遇到人机验证拦截直接停止采集并向客户/用户如实报告阻断 |
| 🔴 **红灯**<br>（严禁触碰！立刻停损） | **9. 顶级商业 WAF 盾与强对抗防护绕过**<br>（瑞数 4/5/6 代、Akamai、Cloudflare 强 5 秒盾、阿里 Baxia/`x5sec` 等） | 首请求返回 `412`/`202`/`403` 挑战页、出现 `$_ts`、成对动态后缀 Cookie（如 `...80S`/`...80T`）、`_abck`/`cf_clearance`/`x5sec`、深度 JSVMP opcode 级环境探测 | **合规与工期双重红灯！** 不仅存在极高的合规与访问控制边界风险，而且纯对话补环境极易陷入死循环导致违约；新手看到信号 **30 秒果断拒单/停止** |
| 🔴 **红灯**<br>（法律红线！） | **10. 违法违规与越权抓取**<br>（个人手机号/身份证/简历库、绕过付费墙/内网越权、刷量抢票、破坏性高并发） | 客户索要公民隐私数据、要求绕过付费/权限墙、或抢购/刷单 | **绝对禁止！** 法律责任 100% 由个人承担，无论技术难易一律拒绝 |

---

## 三、11 套 JS 逆向专项 AI 提示词模板（直接复制填空）

> **通用使用约定**：
> - 复制提示词前，务必把 `【】` 中的占位符替换成你从 F12 采集的真实脱敏信息；
> - **敏感数据脱敏**：粘贴给外部 AI 前，把真实的 `Cookie`、`Authorization`、账号密码替换成 `<YOUR_COOKIE>`、`<YOUR_TOKEN>`；
> - 若你在支持读本地文件的 AI IDE（如 Antigravity / Cursor）中使用，直接让 AI 先读取本仓库对应工具文件（如 `02_js_reverse/toolkit/node_runner.py`），效果更精准。

---

### 模板 1：抓包分析与加密参数定位（让 AI 指导你在哪下断点）

#### 【使用时机】
刚打开目标网站 F12 Network，看到请求里带着看不懂的加密字段（如 `sign`、`token`、`x-signature`、`param`、`encData`），但页面加载了几十个 JS 文件，**不知道从哪搜、在哪下断点**。

#### 【你需要先准备的原材料】
1. 1 条目标接口的**脱敏请求信息**（Method、完整 URL Path 与 Query、Request Headers 里的可疑自定义头、Request Payload 原文）；
2. F12 Network 面板中该请求的 **Initiator（启动器）调用栈文本**（鼠标悬停在 Initiator 列上截图或抄下最上面的 3–5 个非框架 JS 文件名与行号）；
3. 是否存在前置接口（例如在它之前有没有 `/public`、`/config`、`/nonce` 这类请求）；
4. 响应体是明文 JSON 还是密文字符串（以及响应状态码是不是 `200`，若出现 `412`/`202`/人机验证页先对照上文红黄绿灯表！）。

#### 【直接复制给 AI 的提示词】
````text
我正在做合法合规的 JS 逆向分析（前端参数生成定位），请帮我做【Observe 阶段抓包诊断 + 精准断点定位指南】，暂时不要写还原代码。

【目标请求信息（已脱敏）】
- 请求方式与 URL：【例如 POST https://example.com/api/v1/list?page=1&token=ZmQxYj...】
- 疑似加密的请求头 / 查询参数 / 请求体字段：
  - 字段名：【例如 Header 中的 x-sign、x-nonce、x-date，或 Body 中的 param】
  - 真实样例值：【贴 1 个样本值，标注长度/字符集，例如 40 位大写十六进制 / Base64 字符串】
- 请求体原始 Payload：【粘贴 JSON 或表单参数，敏感字段已脱敏】
- 响应体状态：【例如 HTTP 200 明文 JSON / HTTP 200 加密字符串】
- 前置关联请求（如有）：【例如前面有个 POST /api/public 返回了公钥字符串；如无填“无”】

【Network -> Initiator 调用栈前 5 行】
```text
【把 Initiator 看到的 JS 文件名、函数名、行号粘贴在这里】
```

【请严格按以下 5 项输出】
1. **红黄绿灯初判**：是否存在需要立刻停损的商业 WAF 盾或人机校验特征？如果没有，评估当前属于哪种常见架构（① 业务代码直赋值 / ② Axios·Fetch 拦截器统一加签 / ③ 外部安全 SDK / ④ 响应体解密 / ⑤ 异步多跳取公钥）；
2. **最高效的 3 个搜索关键词**（按命中概率从高到低排，避免给我 `sign` 这种会搜出几千处的泛词，给我类似 `x-sign`、`interceptors.request`、`encryptLong`、`setRequestHeader` 或路径片段）；
3. **精准断点操作步骤**：我应该先下 XHR/Fetch 断点（填什么 URL 片段？），还是事件断点，还是直接去 Initiator 哪一行下断点？
4. **Call Stack 降噪清单**：断点断住后，我应该在 DevTools 里把哪些框架脚本加入 Ignore List（Blackbox），应该重点查看哪一层的业务调用帧与 Watch 变量？
5. **本轮退出标准**：告诉我下完断点后，我需要抄回哪 3 样东西（核心 JS 行数范围 + 固定样本字段）发给你，才能进入下一阶段。
````

#### 【防翻车提醒】
- **不要在 OB 混淆文件里死搜明文参数名**：如果某个 JS 里全是 `_0x` 变量名，里面的字符串大多被加密了，搜不到明文是正常的！听 AI 的建议，**从调用它的未混淆业务代码侧或 XHR 断点 Call Stack 往上翻**。
- **不要疯狂按 F11（Step Into）**：狂按单步步入会把你带进 `vue.js`、`react`、`axios` 源码深渊；正确做法是在右侧 `Call Stack` 里直接点击业务帧，用鼠标悬停或 Console 打印当前帧的局部变量！

---

### 模板 2：Hook 代码一键生成（Cookie / Header / JSON / XHR / eval 定位）

#### 【使用时机】
静态搜索搜不到加密字段（常见于字段名被拼接/混淆、响应数据在前端被解密、或者某个请求头/Cookie 不知道是在哪段代码里写入的），需要一段**最小侵入、可直接粘贴进 Chrome DevTools Console / Snippets 的观察型 Hook 脚本**帮你瞬间断住现场。

#### 【你需要先准备的原材料】
1. 明确你要盯的目标类型（五选一或组合）：
   - `Cookie 写入`（前端 JS 写入 `document.cookie` 中的某个 key）；
   - `请求头 / 请求发起`（`XMLHttpRequest` + `fetch` 双通道，按 URL 片段或 Header 名过滤）；
   - `响应解密出口`（`JSON.parse` / `JSON.stringify` 通杀定位）；
   - `动态代码 / 编码边界`（`eval` / `Function` / `atob` / `btoa` / `crypto.subtle`）；
2. 过滤关键字（例如目标 URL 片段 `/api/v1/list`、目标 Cookie 名 `session_sig`、目标 Header 名 `x-sign`、或明文 JSON 中必然出现的字段名 `"list"`）。

#### 【直接复制给 AI 的提示词】
````text
请帮我生成一段【最小侵入、观察型】浏览器 DevTools Hook 脚本，用于定位前端加解密调用栈。
你可以参考当前仓库的 `02_js_reverse/toolkit/hook_snippets.js` 风格保持一致。

【我的 Hook 目标】
- 观察对象类型：【选择：document.cookie / XHR+Fetch 请求与 Header / JSON.parse 响应解密 / JSON.stringify 加密前序列化 / eval·Function·btoa·atob·crypto.subtle】
- 精准过滤条件（必须加过滤，防止控制台刷屏）：【例如 URL 包含 "/api/content/list" / Header 名为 "x-signature" / 写入的 Cookie 包含 "token=" / JSON.parse 入参包含 "records"】
- 命中后期望动作：【选择：打印关键参数 + console.trace() 调用栈 / 触发一次性 debugger 断住】

【严格编码约束】
1. **默认只做观察与记录，严禁篡改原函数返回值或破坏页面正常逻辑**（也严禁生成任何绕过人机校验/验证码/WAF 的篡改代码）；
2. 保留原生函数引用并正确绑定 `this`（使用 `.apply(this, arguments)`），防止 `Illegal invocation` 报错或递归死循环；
3. 如果目标是请求追踪，请同时覆盖 `XMLHttpRequest` 和 `window.fetch` 双通道（避免漏抓）；
4. 如果目标是 `document.cookie`，请沿原型链查找 `cookie` 属性描述符，并在说明中提醒我区分“JS 写入”与“HTTP 响应头 Set-Cookie”；
5. 必须附带一个挂载在 `window.__unhook()` 的**一键恢复原函数方法**。

【请输出以下 4 项】
1. 可直接粘贴执行的最小 Hook 代码；
2. 最佳注入时机与位置（DevTools Console / Snippets / Sources 首脚本断住时注入，以及是否需要页面上下文注入）；
3. 命中后预期看到的日志形态，以及断住后我在 `Call Stack` 里该往哪看；
4. 如何关闭或恢复（回收方式）以及可能的副作用提示。
````

#### 【防翻车提醒】
- **先看 Network 响应头再 Hook `document.cookie`**：`document.cookie` Hook **只能抓到前端 JS 写的 Cookie**；如果该 Cookie 是服务端通过 HTTP 响应头 `Set-Cookie` 下发的，Hook 永远不会触发！
- **别忘了注入时机**：如果目标参数是在页面一加载时就算出来的，等页面加载完再去 Console 粘贴 Hook 已经晚了！必须在 DevTools `Sources` 里开启首次脚本暂停（或用 Snippets + 刷新前断住）再注入。
- **高频调用一定要带过滤条件**：不加 `if (url.includes(...))` 或 `if (text.includes(...))` 直接对 `JSON.parse` 下 `debugger`，页面会被无数次心跳/埋点日志卡死。

---

### 模板 3：加密算法识别与魔数诊断（标准算法 vs 魔改算法）

#### 【使用时机】
你已经通过断点或 Hook 扣出了 **30–200 行核心加解密 JS 代码**，但函数名和变量名被压缩成了 `a`、`t`、`n`、`e`，或者里面出现了一堆十六进制常量、位运算、S-box 数组，你想让 AI 先帮你**确诊它到底是什么算法、有没有被魔改、值不值得转纯 Python**。

#### 【你需要先准备的原材料】
1. 从 F12 格式化后截取的核心加解密 JS 代码（30–200 行，尽量包含密钥/IV/盐值赋值那几行）；
2. 1 组真实的输入明文与浏览器输出密文样例（以及密文的字符长度、字符集特征）。

#### 【直接复制给 AI 的提示词】
````text
我已通过 Chrome DevTools 断点扣出核心加解密 JS 片段，请先做【算法指纹识别 + 魔数诊断 + 还原路径决策】，暂时不要写完整爬虫代码。

【样本特征】
- 目标用途：【请求参数签名 / 请求体加密 / 响应体解密】
- 真实输入样例：【例如明文 JSON 字符串或拼接串】
- 真实输出样例：【粘贴浏览器生成的密文/签名，若含敏感业务内容请用测试关键词生成】
- 输出外观特征：【例如 32 位小写 Hex / 40 位大写 Hex / Base64 字符串长度 172 / 前缀固定为 04】

【扣出的核心 JS 片段】
```javascript
【粘贴 30~200 行定位到的核心加解密 JS 代码】
```

【请你逐项诊断并输出】
1. **算法定性**：判断它属于哪类算法？
   - 哈希/消息摘要：MD5 / SHA-1 / SHA-256 / SHA-512 / HMAC-* / 国密 SM3
   - 对称加密：AES / DES / 3DES / RC4 / 国密 SM4（明确判断模式 ECB/CBC/CTR/GCM 与填充 PKCS7/ZeroPadding/NoPadding）
   - 非对称加密：RSA / 国密 SM2（注意检查是否存在类似 `encryptLong` 的超长明文分块加密逻辑、以及 SM2 是 C1C3C2 还是 C1C2C3）
   - 编码/自定义：Base64（标准码表还是自定义换表？）/ 异或 / 自定义拼接盐值
2. **魔数与特征核对**：逐一检查代码里的初始化向量（如 MD5 的 `0x67452301`、SHA256 的 `0x6a09e667`、SM3 的 `0x7380166f`）、S-box 常量表、轮数、位移量、Base64 码表——**明确指出是“100% 标准算法”还是“魔改算法（具体改了哪一行）”**！
3. **关键入参清单**：提取算法依赖的全部要素（Key、IV、Salt、时间戳精度、随机数、编码格式 UTF-8/Hex/Latin1、大小写），如果我的片段里缺少某个参数（例如 Key 在外层作用域定义），**请直接列出来让我回浏览器抄，严禁猜测！**
4. **最优落地路径推荐**：
   - 选【路径 A：纯 Python 还原】（走模板 4），还是
   - 选【路径 B：保留原 JS + Node 子进程封装】（走模板 5）？给出 1 句核心理由。
````

#### 【防翻车提醒】
- **别被函数名骗了！** 很多前端代码会把函数名叫 `md5(str)`，但内部其实是 `SHA256(str + secret)` 或者把 MD5 的 4 个初始魔数改了 1 位；**一定要让 AI 核对常量魔数并用真实样本验算**。
- **遇到非标准魔改别硬转 Python**：如果 AI 诊断出算法里塞了大量自研位移魔改或 300 行复杂位运算，**直接走模板 5 用 Node 跑原 JS 最省时间**，不要花 3 小时硬翻译成 Python 还埋一堆位溢出（32 位有符号整数 `>>> 0`）的坑！

---

### 模板 4：标准算法纯 Python 还原（`hashlib` / `pycryptodome` / `gmssl` + 逐字验算）

#### 【使用时机】
经过模板 3 诊断，确认目标使用的是**标准加密算法**（如 MD5、SHA 系列、HMAC、AES、DES/3DES、RSA 分块、国密 SM2/SM3/SM4 或标准 Base64 组合），希望写成**零 Node 依赖、高并发、纯 Python** 的可复用模块，并与浏览器真样本逐字验算 100% 一致。

#### 【你需要先准备的原材料】
1. 模板 3 确认好的算法类型、模式、填充、Key/IV/公钥/盐值及输入拼接规则；
2. **至少 1 组（推荐 2 组）浏览器真实输入 → 输出对拍样本（Fixture）**（注意：如果涉及时间戳或随机数，必须在断点处抄下那一瞬间实际参与计算的**固定时间戳与固定随机串**，否则无法逐字对拍！）。

#### 【直接复制给 AI 的提示词】
````text
请把下面确认过的标准加密/解密逻辑，还原为干净、可直接集成的纯 Python 模块（风格可参考本仓库 `02_js_reverse/algorithms/` 目录下的算法模板）。

【算法规格说明】
- 模块建议命名：`utils/crypto_【站点短名】.py`（或用于测试的独立脚本）
- 功能目标：【请求参数签名 / 请求体加密 / 响应体解密】
- 已确认的算法与参数：
  - 算法名称与模式：【例如 AES-128-CBC + PKCS7 / HmacSHA1 / RSA PKCS1_v1_5 分块 50 字符 / SM4-CBC】
  - 密钥 Key（及编码）：【例如 UTF-8 字符串 "xxxx" 或 32 位 Hex；若需动态请求获取请说明】
  - 偏移量 IV（如有）：【例如 UTF-8 字符串 "xxxx"】
  - 拼装/预处理规则：【例如：参数按 key 字典序拼接 -> JSON.stringify 无空格 -> 拼上 "\n" 和 salt】
  - 输出编码格式：【例如 小写 Hex / 大写 Hex / 标准 Base64】

【核心 JS 参考代码】
```javascript
【粘贴核心加解密 JS 逻辑】
```

【浏览器真实对拍样本（Fixed Fixture，严禁修改）】
- 固定输入（含固定时间戳/随机串）：`【粘贴精确输入】`
- 浏览器实际输出结果：`【粘贴浏览器算出的精确密文或解密后明文】`

【编码与验算要求】
1. 优先使用 Python 标准库与本仓库已安装的加密库：`hashlib`、`hmac`、`base64`、`Crypto`（`pycryptodome`）、`gmssl`（国密），不引入冷门难以编译的包；
2. **重点核对 JS 与 Python 的常见语义差异**：
   - `JSON.stringify(obj)` 对应 Python `json.dumps(obj, separators=(",", ":"), ensure_ascii=False)`（去掉默认空格且保留中文原字符！）；
   - `CryptoJS.enc.Utf8.parse` vs `Hex.parse` vs `Base64.parse`；
   - RSA 长文本分块加密（`encryptLong`）的切片单位（按字符还是按 UTF-8 字节）与拼块方式；
   - 密钥/敏感配置留出参数接口，支持外部从 `.env` 注入，不把生产 Cookie 写死；
3. 必须附带 `if __name__ == "__main__":` 自测断言代码，**直接用我提供的【浏览器真实对拍样本】做 `assert result == expected`**，并打印清晰的对比结果。
````

#### 【防翻车提醒】
- **最经典的新手 1 号坑：`json.dumps` 的空格！** Python 默认 `json.dumps({"a": 1})` 产出 `{"a": 1}`（冒号和逗号后带空格），而浏览器 `JSON.stringify({"a": 1})` 产出 `{"a":1}`（**无空格**），少一个 `separators=(",", ":")` 就能让你对着完全不同的 MD5/AES 密文发呆一下午！
- **如果涉及中文明文，务必加 `ensure_ascii=False`**，否则 Python 默认把中文转成 `\u4e2d\u6587`，算出来的摘要必然跟浏览器不同。
- **对拍不通过时，不要反复让 AI 猜着改**，直接把中间结果贴进 **模板 10（联调排错 Diff）**！

---

### 模板 5：非标准/魔改 JS 扣代码 + Node 子进程封装（对接 `node_runner.py`）

#### 【使用时机】
遇到**魔改算法、超大位运算混淆逻辑、或者第三方加密库魔改版**，手写纯 Python 成本太高且容易出错。此时最稳的商业接单打法是：**保留扣出的原版 JS，先在 Node.js 里跑通固定样本，再通过仓库自带的 `02_js_reverse/toolkit/node_runner.py`（基于 `subprocess` + UTF-8 JSON 通信）从 Python 调用！**

#### 【你需要先准备的原材料】
1. 从 F12 扣出的目标 JS 片段及其依赖的辅助函数；
2. 1 组浏览器真实输入与输出样本（Fixture）；
3. 本地已安装 Node.js（可用 `python 02_js_reverse/toolkit/check_js_env.py` 一键体检）。

#### 【直接复制给 AI 的提示词】
````text
目标网站的加密逻辑属于【非标准/魔改 JS】，我不打算硬翻译成 Python，准备采用“扣出独立 JS + Node.js 子进程封装”方案。
请先阅读本仓库的 `02_js_reverse/toolkit/node_runner.py`，严格复用其调用接口和 JSON 协议（禁止使用已淘汰的 `PyExecJS`！）。

【扣出的原始 JS 代码】
```javascript
【粘贴扣出的核心加密 JS 与相关辅助函数】
```

【入口函数与输入输出约定】
- 期望封装的 JS 导出函数名：【例如 generateSign(payload)】
- 输入参数（JSON 对象）：【例如 {"url": "/api/list", "page": 1, "ts": 1710000000}】
- 浏览器真实输出样本（用于对拍验收）：`【粘贴精确输出】`
- 目标 JS 是否依赖外部 npm 包（如 `crypto-js` / `sm-crypto` / `node-forge`）：【否 / 是，请注明】

【请严格按“先 Node 验算、再 Python 接入”的两步输出】
1. **文件 1：`sign.js`**
   - 清理掉无关的页面 DOM 噪音，整理为无副作用的纯函数模块；
   - 导出 `module.exports = { generateSign }`（可直接被 `NodeRunner(js_file).call("generateSign", ...)` 或 `call_js_func(js_file, "generateSign", ...)` 调用，`node_runner.py` 会自动注入 `02_js_reverse/node_modules` 到 `NODE_PATH` 并隔离普通 `console.log`）；
   - 如同时需要命令行模式（供 `run_js_file(..., parse_json=True)` 调用），保持 `stdout` 只输出最终 UTF-8 JSON 结果，调试日志一律走 `console.error`。
2. **文件 2：Python 调用与验算脚本 `demo.py`**
   - 导入并复用 `02_js_reverse/toolkit/node_runner.py` 的 `NodeRunner`（`.call(func_name, *args)`）或 `call_js_func(js_file, func_name, *args)`（捕获 `NodeRunnerError` 并给出清晰提示）；
   - 带上 `timeout` 超时控制；
   - 在 `__main__` 中用我上面给的固定输入输出做 `assert` 100% 一致性验算。
3. **排查清单**：如果运行 `node sign.js` 报 `xxx is not defined`（缺函数或缺变量），告诉我应该回浏览器原 JS 里补扣哪几项。
````

#### 【防翻车提醒】
- **优先用 `NodeRunner.call()`，防 stdout 污染**：原 JS 代码里常残留 `console.log("debug...")`，如果自己手写 `subprocess` 很容易把 stdout JSON 弄坏；复用 `02_js_reverse/toolkit/node_runner.py` 的 `NodeRunner(js_file).call("fn", *args)` 可自动隔离 `console.log` 并注入 `node_modules`，若用 CLI 模式（`run_js_file` / `run_json`）仍需把调试输出改到 `console.error`。
- **高并发场景优化提醒**：单次 `subprocess` 启动 Node 耗时约 50–150ms，采几千条完全够用；如果单子要采 5 万条以上且 QPS 要求高，可以让 AI 帮你把 `sign.js` 套一层本机 `http.createServer` 常驻服务（仅监听 `127.0.0.1`）供 Python 复用连接池调用！
- **绝不使用 `PyExecJS`**：该项目已停止维护多年，在 Windows 下极易出现 GBK 编码乱码、不支持 ES6+/Promise 语法、以及性能雪崩问题。

---

### 模板 6：Webpack 模块定位与加载器抽取提示词

#### 【使用时机】
现代前端网站（Vue/React/Angular）90% 都用 Webpack 打包。你断点停在加密函数里，发现整个文件是一个巨大的 `!function(e){...}({...})`（Webpack 4）或 `(self.webpackChunk... = ...).push(...)`（Webpack 5），内部通过 `n("7d92")`、`r(12345)` 互相调用其他模块，直接单扣函数根本跑不起来。

#### 【你需要先准备的原材料】
1. **Webpack 加载器（Runtime）代码片段**：通常是文件最顶部或 `runtime.xxxx.js` 中包含 `installedModules`、`__webpack_require__` 或 `n.m = e` 的那段 50–150 行代码；
2. **目标加密模块的完整代码**：即断点所在模块 ` "7d92": function(e, t, n) { ... }`（记下模块 ID！）；
3. 浏览器里调用该模块时的真实输入和输出样本。

#### 【直接复制给 AI 的提示词】
````text
我遇到一个 Webpack 打包的前端加密模块，需要你帮我抽取【最小可运行的 Webpack 加载器 + 目标模块骨架】，让我能在 Node.js 中脱离浏览器直接导出并调用目标加密函数。
请参考本仓库 `02_js_reverse/toolkit/webpack_loader_template.js` 和 `02_js_reverse/cases/L4_webpack_bundle_lab/` 的清晰结构来组织代码。

【我已定位的 Webpack 信息】
- Webpack 形态：【选择：Webpack 4 IIFE 数组/对象模式 / Webpack 5 chunk push 模式 / 不确定，请根据下面代码判断】
- 入口目标模块 ID：【例如 "7d92" 或 12345】
- 目标导出方法名：【例如 moduleExports.encryptData 或 moduleExports.default】
- 固定测试输入与浏览器真实输出：【输入=... -> 期望输出=...】

【片段 1：Webpack 加载器（Runtime）代码】
```javascript
【粘贴包含模块缓存与加载函数（如 r(t) / __webpack_require__）的加载器代码，约 50~150 行】
```

【片段 2：目标加密模块（以及我已经顺手扣出的几个依赖模块）】
```javascript
【粘贴目标模块代码，例如 "7d92": function(e, t, n) { ... }】
```

【请你完成以下 4 件事】
1. **静态依赖扫描**：扫描我粘贴的模块代码里所有加载器调用（如 `n("xxxx")`、`r(123)`），列出我还需要回浏览器补扣哪些缺失的模块 ID（标明哪些是标准库如 `crypto-js`/`md5` 可以直接替换成 npm 包，无需傻傻手扣！）；
2. **改造最小加载器**：把加载器精简为干净的 `extracted_loader.js`，把加载函数挂载到 `global.__export_module`（或直接 `module.exports`），并保留原模块缓存逻辑；
3. **加装“缺模块雷达”**：在加载器函数里加一行检测——如果遇到 `modules[id]` 不存在，立刻抛出清晰报错 `[缺失模块 ID]: xxx`，方便我按图索骥精准补齐，不用猜；
4. **给出一键验证命令**：附带 Node 测试入口代码，验证调用导出函数能得到与浏览器样本一致的结果。
````

#### 【防翻车提醒】
- **能用标准 npm 包替代的依赖模块，千万别全扣！** 比如 Webpack 里 `n("c123")` 实际上只是 `crypto-js` 或 `sm-crypto` 或 `jsencrypt`，AI 帮你在模块字典里一行 `"c123": (m) => { m.exports = require("crypto-js"); }` 就能省掉扣 3000 行垃圾代码的时间！
- **多 Chunk 异步加载注意**：如果目标模块在另一个 `chunk-xxxx.js` 里，加载器往往只挂在 `runtime.js` 或 `app.js` 里，记得把 `chunk` 里的模块对象合并进你的 `modules` 字典里。

---

### 模板 7：混淆 JS（OB / 控制流平坦化 / 字符串数组）可读性还原与 AST 脚本生成提示词

#### 【使用时机】
核心加密函数虽然已经定位到了，但代码被 **JavaScript Obfuscator（OB 混淆）**、**SOJSON** 或 **控制流平坦化（`while(true){switch(...)}`）** 搅得面目全非：满屏 `_0x4f2a('0x1b')`、`'\x65\x6e\x63'`、无意义的逗号表达式和花指令，肉眼根本没法看懂算法逻辑。

#### 【你需要先准备的原材料】
1. 混淆 JS 的局部核心片段（或需要还原的独立混淆文件，**若文件很大，先只贴文件头 80 行 + 目标加密函数 80 行让 AI 识别家族并写 AST 脚本，不要把几万行整文件塞进聊天框！**）；
2. 明确你的诉求：是要 **“阅读版输出”**（只把字符串、控制流还原到能看懂算法，不破坏原意），还是 **“可运行调用版”**；
3. 本仓库 `02_js_reverse/` 已内置 `@babel/parser`、`@babel/traverse`、`@babel/generator`、`@babel/types` 和起步脚手架 `02_js_reverse/toolkit/ast_deobf_starter.js`。

#### 【直接复制给 AI 的提示词】
````text
我有一段被混淆的 JS 加密代码，需要你帮我做【混淆家族诊断 + 基于 Babel AST 的分轮解混淆脚本】。
请参考本仓库 `02_js_reverse/toolkit/ast_deobf_starter.js` 的工具链配置（已在 `02_js_reverse/package.json` 中安装了 `@babel/parser` / `@babel/traverse` / `@babel/generator` / `@babel/types`）。

【我的目标模式】
- 交付目标：【选择：阅读版（优先还原可读性以人工/AI读懂算法，不做激进改写）/ 调用版（还原后还要保留可执行性）】
- 原始文件本地相对路径（如有）：【例如 temp_target.js；如只贴片段请填“仅片段”】

【混淆代码头部（前 60~100 行，含字符串数组/移位自执行函数）】
```javascript
【粘贴文件头部混淆定义】
```

【混淆代码目标加密区片段（60~120 行）】
```javascript
【粘贴需要看懂的混淆函数片段】
```

【请严格遵守以下 AST 工程原则输出】
1. **Step 0 — 混淆家族诊断**：先判断属于哪种混淆特征（OB 混淆 `_0x` + 字符串数组 / SOJSON / 控制流平坦化 `while-switch` / 对象分发表 Dispatcher / 十六进制与 Unicode 转义 / 零宽字符等），不要盲写一个 500 行大杂烩脚本；
2. **分轮小 Pass 流水线**：按“低风险 → 高风险”拆分独立小 Visitor，并且**每轮大变换后执行 `generate -> reparse`**（避免 AST 作用域缓存失效与节点误删）：
   - Pass 1：字面量与编码还原（清理 `extra`，还原 `\x` / `\u` 字符串，合并常量拼接与布尔/二元常量折叠）；
   - Pass 2：字符串数组解密替换（仅针对确认无副作用的解密函数调用做安全替换）；
   - Pass 3：对象分发表（Dispatcher Object）内联与属性访问规范化（`a["split"]` → `a.split`）；
   - Pass 4：控制流平坦化还原（展开 `while(true){switch(arr[i++])}` 顺序表）与死代码（恒真/恒假 `if`）清理；
3. **保留中间回退产物**：生成的 Node 脚本需要把每轮结果输出为 `step1.js`、`step2.js`、`output_readable.js`，并打印每轮替换命中次数；
4. **残留说明**：明确告诉我哪些高度动态的结构脚本未处理、下一步我该如何阅读还原后的代码定位核心加密逻辑。
````

#### 【防翻车提醒】
- **如果只贴 50 行 OB 混淆片段给 AI“人工看懂”，可以不写 AST 直接让 AI 逐行注释；但如果文件超过 300 行，务必让 AI 写 Babel AST 脚本在本地跑**——AI 直接输出上千行人工反混淆代码一定会漏行、幻觉出错！
- **千万别把未解混淆的加密函数在 Node 里盲目 `eval`**：某些混淆代码包含防格式化检测（检测 `toString()` 里的换行符，命中就死循环卡爆内存），执行字符串解密函数前先检查里面有没有正则检测或死循环陷阱。
- **反混淆不是终点，是手段**：一旦还原到能看清 `CryptoJS.AES.encrypt(data, key, {iv, mode})` 就立刻停手，转去 **模板 4** 写纯 Python，不要追求 100% 完美还原整个前端工程！

---

### 模板 8：Proxy 补环境日志解读与最小补环境提示词

#### 【使用时机】
你已经把目标 JS 放进 Node.js 里跑，但它报 `window is not defined`、`navigator is not defined`、或者虽然不报错却算出空值/降级短签名。你挂上了仓库自带的 `02_js_reverse/toolkit/env_proxy_template.js` 跑出了一批 Proxy 监控日志，**面对几十行 `[Proxy GET] ... => undefined`，不知道哪些必须补、哪些可以忽略、补成什么样**。

#### 【你需要先准备的原材料】
1. 挂载 `02_js_reverse/toolkit/env_proxy_template.js` 运行目标 JS 后打印的 **Proxy 监控日志**（去重后粘贴前 50–100 行最关键的 `GET`/`SET`/`CALL` 与报错堆栈）；
2. 当前报错信息或输出结果对比（例如：浏览器输出长度 64 位，本地输出 `undefined` 或报错 `TypeError`）；
3. 如果目标是独立加载的外部安全 SDK，检查一下浏览器里有没有调用过 `SDK.init({...})`（很多时候不是缺环境，而是漏了 `init` 里的 `paths` 路径白名单导致静默跳过！）。

#### 【直接复制给 AI 的提示词】
````text
我正在把一段合规采集中定位到的前端签名 JS 迁移到 Node.js 本地运行，已接入 `02_js_reverse/toolkit/env_proxy_template.js` 进行属性读取监测。
请帮我按【最小补环境原则 + 最早分叉点（First Divergence）方法】解读日志，只补真正影响结果的最小集合！

【当前运行现象】
- 报错信息或异常结果：【例如 TypeError: Cannot read properties of undefined (reading 'indexOf') / 或无报错但返回 undefined / 签名长度与浏览器不符】
- 浏览器正常输出形态：【例如 64 位十六进制字符串，或具体固定样例】
- 目标 JS 是否为独立 SDK 且已确认初始化参数：【否 / 是，已确认 init 参数如下：...】

【Proxy 监测日志（已去重截取核心部分）】
```text
【粘贴 env_proxy_template.js 输出的 GET / SET / undefined 缺失属性日志】
```

【请严格按以下 4 步输出】
1. **缺失项三级分诊（严禁一上来全量硬补！）**：
   - 🔴 **必须立刻补（致命级）**：导致直接抛错中断、或参与签名计算的核心对象/方法（如 `location.href`、`document.cookie`、`navigator.userAgent`、`atob/btoa`、`crypto` 等）；
   - 🟡 **观察待补（高危级）**：被读取但当前未报错的宿主特征（如 `Object.prototype.toString` 标签、`Function.prototype.toString`、或需要“**显式存在但值为 `undefined`**”的探测字段）；
   - 🟢 **直接忽略（噪音项）**：Node 内部机制触发的属性（如 `Symbol.toPrimitive`、`inspect`、`then`）或纯埋点无关属性；
2. **给出最小补丁代码**：采用 `Object.defineProperty` / 轻量函数壳方式编写，尽量复用原模板结构，不盲目引入庞大 `jsdom`（除非你判断已涉及整套 DOM 树交互，需说明升级理由）；
3. **加载顺序检查**：如果涉及拦截 `XMLHttpRequest` / `fetch`，明确标注 `基础 env 补丁 → 模拟 XHR → 目标 JS → 捕获钩子 → init() → 触发` 的严格加载顺序；
4. **止损边界提示**：告诉我本轮补完后如何验证“最早分叉点是否前移”；如果出现深度商业 WAF / JSVMP 底层检测导致连续 2 轮无进展，请直接提示我停损而不是陷入死循环。
````

#### 【防翻车提醒】
- **严禁首轮把整个 `window` 递归全代理**：在复杂脚本里对全对象深层 Proxy 极易引发性能卡死、死循环或触发自检；正确节奏是先盯 `window` / `document` / `navigator` / `location` 4 个顶层对象，锁定范围后再对单个方法（如 `document.createElement`）定向追踪！
- **留意“静默不报错但不出结果”的两大暗坑**：
  1. 独立 SDK 没调用 `init(config)`（尤其是缺少 `paths` 路径白名单配置）；
  2. 目标 JS 内部有 `try { ... } catch(e) {}` 把真实缺失报错默默吞掉了——可以让 AI 指导你给关键块加日志排查，或者先看 `Proxy` 日志里最后一个被访问到的 `undefined` 属性！
- **严格守住红灯边界**：本模板仅用于普通前端业务签名所需的轻量环境（如 `location`、`navigator.userAgent`、`atob`、`localStorage`），**严禁用于对抗瑞数/Akamai/Baxia 等商业 WAF 盾或人机风控校验**。

---

### 模板 9：WASM / WebSocket 逆向分析提示词

本模板拆分为 **9A（WASM 参数加密）** 与 **9B（WebSocket 实时数据流）** 两套专用模板，按需选用。

#### 9A. WebAssembly（`.wasm`）参数加密调用模板

##### 【使用时机】
F12 Network 里看到了 `.wasm` 二进制文件，或者 JS 代码里出现 `WebAssembly.instantiate` / `WebAssembly.instantiateStreaming`，核心加密函数藏在 `.wasm` 里。**好消息：90% 的公开站 WASM 根本不需要你反汇编成 C++/Rust 源码，直接用 Node.js 或 Python 原生加载 `.wasm` 调用导出函数即可秒杀！**（可同步参考实战案例 [L5_spa14_wasm_encrypt](../02_js_reverse/cases/L5_spa14_wasm_encrypt/README.md)）

##### 【你需要先准备的原材料】
1. `.wasm` 文件的下载 URL（从 Network 面板过滤 `wasm` 直接拿到）；
2. JS 里加载并调用该 `.wasm` 的**桥接代码片段**（30–100 行，包含 `WebAssembly.instantiate(...)`、传入的 `importObject`、以及调用 `instance.exports.xxx(...)` 的那几行）；
3. 1 组浏览器传入的参数与 `.wasm` 返回的结果样本。

##### 【直接复制给 AI 的提示词】
````text
目标网站使用了 WebAssembly（`.wasm`）生成请求加密参数，请帮我分析 JS 桥接层并编写脱离浏览器的本地 WASM 调用脚本（参考本仓库 `02_js_reverse/cases/L5_spa14_wasm_encrypt/` 的清晰风格）。

【WASM 线索】
- `.wasm` 文件获取方式：【静态 URL，如 https://spa14.scrape.center/js/Wasm.wasm / 或内嵌 Base64】
- 浏览器真实调用样例：输入 `【例如 offset=10, ts=1710000000】` -> 输出 `【粘贴精确结果】`

【JS 侧加载与调用桥接代码（30~100 行）】
```javascript
【粘贴包含 WebAssembly.instantiate、importObject 和 instance.exports.xxx 调用的 JS 片段】
```

【请按以下 4 步输出】
1. **边界分析（不要盲补整套 DOM！）**：列出该 `.wasm` 实际需要哪些 `imports`（宿主导入函数/对象）、暴露了哪些 `exports`（导出函数与 `memory`），以及 JS 桥接层在传参前做了什么编码/内存写入（如 `TextEncoder`、字符串指针写入、时间戳缩放）；
2. **Node.js 独立调用脚本（`wasm_caller.js`）**：使用 Node.js 内置的 `WebAssembly.instantiate(fs.readFileSync(...), importObject)` 实现加载与调用，导出干净函数（支持 `02_js_reverse/toolkit/node_runner.py` 的 `call_js_func` / `run_json` 调用）；
3. **纯 Python 方案评估**：如果导出函数入参只是纯整数（如 `i32`/`i64`）且无复杂 JS `imports`，顺带告诉我是否可用 Python `wasmtime` 直接调用，还是用 Node 调用最稳妥；
4. **自测断言**：用我上面给的真实样例验证本地调用结果与浏览器 100% 一致。
````

---

#### 9B. WebSocket（`ws://` / `wss://`）实时协议分析模板

##### 【使用时机】
行情、直播弹幕、实时资讯、聊天室类网站不用普通 HTTP XHR，而是通过 F12 Network → `WS` 面板里的长连接推送数据，你需要搞清楚握手头、心跳包、订阅帧和下行数据解码方式。

##### 【你需要先准备的原材料】
1. F12 Network → `WS` 面板中 WebSocket 连接的 URL、请求头关键字段（如 `Origin`、子协议 `Sec-WebSocket-Protocol`，**Cookie/Token 请脱敏**）；
2. `Messages` 子面板里的前 5–10 条典型消息帧（标明 **↑ 上行发送** 和 **↓ 下行接收**，如果是二进制帧标注长度和前 32 字节 Hex）；
3. 若消息体被加密或压缩（如 Gzip/Zlib/Protobuf），附上你用 **模板 2**（`WebSocket.prototype.send` / `addEventListener('message')` Hook）定位到的编解码 JS 片段。

##### 【直接复制给 AI 的提示词】
````text
请帮我分析目标网站的 WebSocket 实时数据流协议，并编写一个稳定、带自动心跳与断线重连的 Python 异步采集脚本（使用 `websockets` 或 `aiohttp`）。

【WebSocket 连接信息（已脱敏）】
- WS URL：【例如 wss://example.com/ws/market?token=<YOUR_TOKEN>】
- 关键握手头：【例如 Origin / Sec-WebSocket-Protocol】
- 帧类型：【纯文本 JSON / 二进制 Binary（疑似 Gzip·Zlib·Protobuf·自定义包头）】

【F12 WS -> Messages 抓包样本】
```text
↑ 发送 1（疑似鉴权/订阅帧）：【粘贴】
↓ 接收 1（服务端确认帧）：【粘贴】
↑ 发送 2（疑似心跳帧，间隔约 X 秒）：【粘贴】
↓ 接收 2（真实业务数据帧）：【粘贴】
```

【编解码 JS 片段（如消息为明文 JSON 可填“无”）】
```javascript
【粘贴 Hook 定位到的帧打包/解包 JS 代码】
```

【请输出】
1. **协议状态机拆解**：连接握手 → 首次订阅/鉴权帧 → 定时心跳机制 → 业务数据帧解析规则；
2. **帧解码函数**：如涉及二进制解包（`struct`/`zlib`/`gzip`/Base64/自定义偏移），给出带样本断言的纯 Python 解码函数；
3. **健壮采集客户端**：支持优雅退出、断线指数退避重连、把解析后的结构化记录实时写入 JSONL（方便后续走 `01_crawler_starter` 的 `DataExporter` 导出 Excel）；
4. **反爬与稳定性提醒**：指出需要关注的连接时长限制、单 IP 最大连接数或心跳超时坑点。
````

#### 【防翻车提醒】
- **WASM 别忘了检查胶水层编码**：很多时候 `.wasm` 本身算得完全正确，但浏览器传进去的字符串先经过了 `TextEncoder` + `malloc` 写入线性内存，漏看 JS 桥接层里的两行编码代码会导致永远对不上结果！
- **WebSocket 一定要区分心跳帧与业务帧**：很多小白脚本连上 30 秒就莫名断开，99% 是没按服务端要求的间隔发送心跳帧（如 `"ping"` 或 `{"op": 2}`），或者没回 `"pong"`。

---

### 模板 10：联调排错 Diff 提示词（浏览器与本地结果不一致，3 分钟定位差异！）

#### 【使用时机】
最让人崩溃的瞬间：你的 Python 或 Node 代码**完全不报错**，也成功算出了一串看起来像模像样的 `sign` / `token` / 密文，但**一发请求就报“签名错误”**，或者肉眼对比发现**和浏览器算出来的不一样**！这时候千万别凭感觉乱改，用这个模板 **3 分钟揪出“最早分叉点（First Divergence）”**！

#### 【你需要先准备的原材料】
1. **锁定确定性输入（最关键！）**：在浏览器断点处和本地脚本里，**强行使用完全相同的固定入参**（相同的 URL、相同的业务参数、相同的固定时间戳 `ts`、相同的固定随机串 `nonce`）；
2. 浏览器中打印出的 **关键中间值**（哪怕只有 2 个：例如“加密前最终拼接的字符串”和“最终密文”）；
3. 你的本地 Python / Node 代码 + 本地打印出的对应中间值与最终结果。

#### 【直接复制给 AI 的提示词】
````text
我的本地签名/加解密代码运行不报错，但算出的结果与浏览器不一致。请帮我做【First Divergence（最早分叉点）精准 Diff 诊断】，不要一次给我改 5 个地方！

【确定性固定输入（两端已强制对齐）】
- 固定入参 / Payload：`【粘贴】`
- 固定时间戳（标注秒 10 位 / 毫秒 13 位）：`【例如 1710000000】`
- 固定随机串 Nonce（如有）：`【例如 abc12345】`

【浏览器真值 vs 本地计算值 对比表】
| 检查点 | 浏览器断点处真值 | 我本地 Python/Node 实际输出 |
| :--- | :--- | :--- |
| 1. 加密前拼接字符串（含长度） | `【贴浏览器 console 看到的字符串】` | `【贴本地 print 出来的字符串】` |
| 2. 参与计算的 Key / IV（含格式） | `【例如 Utf8 / Hex】` | `【贴本地实际值】` |
| 3. 最终密文 / 签名 | `【贴浏览器真值】` | `【贴本地输出】` |

【浏览器原版核心 JS】
```javascript
【粘贴 20~80 行浏览器原版加密代码】
```

【我当前的本地还原代码（Python 或 Node）】
```python
【粘贴你当前的加密函数代码】
```

【请严格按“7 步排查链”帮我逐项 Diff】
1. 原始入参类型（数字 `1` vs 字符串 `"1"`、`null` vs `""`、`undefined` 丢弃）；
2. 参数排序与序列化（字典序大小写、`JSON.stringify` 无空格 vs `json.dumps` 带空格、中文是否 `\uXXXX` 转义、URL 编码中空格是 `%20` 还是 `+`）；
3. 时间戳精度（10 位秒 vs 13 位毫秒、时区差异）；
4. 随机串 / Nonce 参与位置；
5. Key / Salt / IV 的字节解析方式（UTF-8 vs Hex vs Base64、AES 16/24/32 字节截断补零规则）；
6. 加密模式与填充（ECB/CBC、PKCS7 vs ZeroPadding、RSA 填充与分块单位、SM2 C1C3C2 顺序与 `04` 前缀）；
7. 最终输出编码与大小写（Hex 大/小写、Base64 标准 vs URL-Safe `-_`，末尾 `=` 是否被裁掉）。

【输出要求】
- **第一句直接指明最早分叉点（First Divergence）出在上面 7 步中的哪一步**；
- 如果我提供的中间值还不够定位，告诉我**只需要在浏览器 Console 里多打印哪 1 个变量**即可锁定；
- 给出**最小精准修复代码**，确保改完后与浏览器真值逐字 100% 一致！
````

#### 【防翻车提醒】
- **永远不要用“会变的当前时间”去做对比！** 浏览器 10:00:01 算的签名，你本地 10:00:05 跑一遍肯定不一样；必须把时间戳和随机数在本地临时写死成浏览器断点里的同一瞬间值，对平之后再换回动态 `int(time.time())`。
- **高频隐形杀手 Top 5**：① `json.dumps` 多了空格；② `urlencode` 把空格编成 `+` 而 JS `encodeURIComponent` 编成 `%20`；③ MD5/SHA 输出大小写不一致；④ `CryptoJS` 默认输出 `WordArray` 转字符串默认是 Hex，而 `AES.encrypt().toString()` 默认却是 OpenSSL 格式 Base64（`U2FsdGVkX1...`）；⑤ Python 字节切片与 JS UTF-16 `length` 在中文上长度不同。

---

### 模板 11：把还原好的签名函数直接接入 `01_crawler_starter` 脚手架交单提示词

#### 【使用时机】
恭喜！你的加密/解密模块已经通过了浏览器样本 100% 对拍验算，现在要把这个“实验品”升级成**能跑全量、能断点续爬、能自动重试、能导出精美多 Sheet Excel 并一键脱敏打包发给甲方**的商业级接单代码！

#### 【你需要先准备的原材料】
1. 已验算通过的加解密模块代码（纯 Python 模块，或搭配 `02_js_reverse/toolkit/node_runner.py` 的 `sign.js`）；
2. 目标接口的翻页规律、响应 JSON 样例（1–2 条明文记录）；
3. 甲方要求的输出字段清单、中文表头与清洗口径。

#### 【直接复制给 AI 的提示词】
````text
我的 JS 逆向加解密逻辑已经 100% 验算通过，现在请帮我把它无缝接入本仓库的 `01_crawler_starter` 商业爬虫接单脚手架，用于正式交付！
请先阅读 `01_crawler_starter/spiders/base_template.py`、`01_crawler_starter/main.py` 和 `01_crawler_starter/config.py`，严格遵守脚手架架构规范。

【已验算通过的加解密模块】
- 实现形态：【选择：纯 Python 加密模块 / Node.js 脚本（通过 `node_runner` 调用）】
- 核心代码：
```python
【粘贴已验算通过的加密/解密函数代码】
```

【订单与接口规格】
- 订单英文短名（TASK_NAME）：`order_【订单名】`
- 推荐脚手架引擎：【选择：`BaseOrderSpider`（同步 `curl_cffi` TLS 伪装，适合几千条或需伪装指纹） / `BaseAsyncOrderSpider`（异步 `aiohttp` 高并发，适合上万条纯 Python 算法单）】
- 目标接口 URL 与分页规律：【例如 GET https://example.com/api/list，page=1,2,3，每页 20 条，空列表停止】
- 动态签名/加密接入位置：【例如每次请求前动态生成 `params["token"]` 与 `headers["x-sign"]`，请求返回后调用 `decrypt_response(resp_json["data"])` 解密】
- 去重唯一键 `DEDUP_KEY`：【例如 item_id】

【解密后的真实数据样例（1 条即可）】
```json
【粘贴 1 条解密/返回后的明文业务 JSON】
```

【甲方要求的输出字段与中文表头】
1. 【字段 1】 -> 中文表头：【...】，清洗规则：【例如转浮点 / 长 ID 强制文本】
2. 【字段 2】 -> ...

【严格工程与交单规范】
1. **严禁改动 `01_crawler_starter/utils/` 公共底座**，新增独立加密模块放到 `01_crawler_starter/utils/crypto_【订单名】.py`（若需 Node 脚本则放在同订单约定相对路径，**严禁硬编码盘符或个人路径**）；
2. 新增爬虫文件 `01_crawler_starter/spiders/order_【订单名】.py`，继承选定基类，复用 `utils/cleaners.py` 清洗函数，配置好 `COLUMN_RENAME` 和 `TEXT_COLUMNS`；
3. 所有密钥/Cookie/代理统一走 `config.py` 从 `.env` 读取，严禁写死在源码中；
4. 每次翻页动态重新计算签名（含实时时间戳/随机串），加入“解密失败/空数据/疑似签名失效”的清晰告警日志与 `self.storage.record_failure(...)` 失败队列落盘；
5. 给出：
   - `01_crawler_starter/main.py` 中 `SPIDER_REGISTRY` 的注册代码片段；
   - 先跑 1 页 MVP 验数的命令（`python main.py --spider 【短名】 --pages 1`）；
   - 商业源码脱敏打包交付命令（`python tools/package_delivery.py --mode source --task order_【订单名】`）。
````

#### 【防翻车提醒】
- **切记：签名必须在“每次翻页循环内部”实时重算！** 千万别把带时间戳的 `sign` 放在 `__init__` 里算一次然后所有页复用，跑 2 分钟时间戳过期直接全挂。
- **异步高并发 + Node 子进程要注意限流**：如果是 `BaseAsyncOrderSpider` 配合 Node 子进程签名，建议用 `asyncio.to_thread` 包装子进程调用并将 `--concurrency` 控制在 `3–5`，防止瞬间拉起 50 个 Node 进程把电脑内存打爆（纯 Python 加密则可轻松开到 `8–16` 并发！）。
- **交付前务必跑一遍安检**：对照 [01_全场景接单提示词模板库.md 模板 9B](./01_全场景接单提示词模板库.md#9b-源码交付前安检-code-review-提示词) 检查无硬编码密钥、无个人路径、Excel 长数字不科学计数法，再发给甲方！

---

## 四、端到端「小白真实对话演练示例」（以合法公开靶场 `spa2` 为例）

下面完整演示一名零基础小白，**仅用 4 轮对话**，如何配合本提示词库逆向合法公开练习靶场 `https://spa2.scrape.center/` 的动态加密参数 `token`，期间踩了一个真实新手最高发的坑并 3 分钟排掉，最后干净接入 `01_crawler_starter` 完成交付！（对应可运行源码见 [L1_spa2_sha1_token](../02_js_reverse/cases/L1_spa2_sha1_token/README.md)）

---

### 第 1 轮：抓包定靶（套用「模板 1」）

> **小白发给 AI**：
> 我在练习公开靶场 `https://spa2.scrape.center/`，用【模板 1】请你帮我做抓包诊断和断点指导：
> - 请求方式与 URL：`GET https://spa2.scrape.center/api/movie/?limit=10&offset=0&token=MTNjMTRiN2RhN2Nm...`
> - 疑似加密字段：`token`，每次刷新都在变，长度 68 位，字符集像 Base64；
> - 响应体：`HTTP 200` 明文 JSON，包含 `results` 电影列表；
> - Initiator 调用栈最上面两行是 `chunk-10192a00.243cb8b7.js:1` 和 `chunk-vendors.77daf991.js:1`。

> **AI 回复（精准指导）**：
> 1. **绿灯判定**：无 WAF 盾、无验证码，标准 SPA 前端参数签名，非常适合纯 Python 还原！
> 2. **架构判断**：调用栈第一帧就是业务 chunk（`chunk-10192a00...js`），大概率是业务请求函数里直接算的 `token`。
> 3. **最快定位步骤**：
>    - 在 DevTools `Sources` 面板右键 `XHR/fetch Breakpoints` → 点 `+` → 填入 URL 片段 `/api/movie`；
>    - 刷新页面，断点会自动停在发请求的位置；
>    - 右侧 `Call Stack` 跳过 `chunk-vendors`（`axios` 框架层），点击 `chunk-10192a00` 里的 `onFetchData` 这一帧；
>    - 点左下角 `{}` 格式化代码，把生成 `token` 那 20–40 行 JS 以及鼠标悬停看到的 `offset`、`token` 真值发给我！

---

### 第 2 轮：扣出核心 25 行 JS + 识算法（套用「模板 3」）

> **小白在 F12 照做后发给 AI**：
> 断住了！果然在 `chunk-10192a00` 里找到了调用 `o(this.$store.state.url.index, offset)`，点进去格式化后一共就这十来行核心 JS：
> ```javascript
> function r() {
>   for (var t = Math.round((new Date).getTime() / 1e3).toString(), e = arguments.length, r = new Array(e), i = 0; i < e; i++)
>     r[i] = arguments[i];
>   r.push(t);
>   var o = CryptoJS.SHA1(r.join(",")).toString(CryptoJS.enc.Hex);
>   var c = CryptoJS.enc.Base64.stringify(CryptoJS.enc.Utf8.parse([o, t].join(",")));
>   return c;
> }
> ```
> 我在断点处抄了一组真实样本：
> - 传入参数：`"/api/movie"` 和 `0`
> - 当时 `t`（时间戳）的值：`"1710000000"`
> - 浏览器算出的 `c`（即 `token`）：`"MTNjMTRiN2RhN2NmN2Q4NGI2MDIwMDcwMGVjMjU5NGU2NGUwYjUzNCwxNzEwMDAwMDAw"`（68 位 Base64）
>
> 请用【模板 3】帮我定性算法！

> **AI 回复（算法定性）**：
> 1. **100% 标准算法（绿灯秒杀）**：无魔改！完全由 `SHA-1` + `Base64` 组成：
>    - 第 1 步：取 **10 位秒级时间戳** `t`（`Math.round(ms / 1000)` 转字符串）；
>    - 第 2 步：把参数数组 `["/api/movie", 0, "1710000000"]` 用英文逗号 `,` 拼接成 `"/api/movie,0,1710000000"`；
>    - 第 3 步：对拼接串做 **标准 SHA-1** 并转小写 40 位十六进制 `o`；
>    - 第 4 步：把 `o + "," + t` 做 UTF-8 编码后再做 **标准 Base64**，即为最终 `token`！
> 2. **推荐路径**：直接走【模板 4】纯 Python（仅靠内置 `hashlib` + `base64`，零第三方依赖）！

---

### 第 3 轮：小白手写踩坑 → 用「模板 10」3 分钟 Diff 排错！

> **小白自己先试写了一版 Python，结果一对比对不上，立刻套用【模板 10】发给 AI**：
> 我试着写了 Python，但不报错、算出来的 `token` 和浏览器完全不一样！请按【模板 10】帮我 Diff：
> - 固定输入：`path="/api/movie", offset=0`（浏览器同一时刻的秒级时间戳是 `1710000000`）
> - 浏览器真值（68 位）：`MTNjMTRiN2RhN2NmN2Q4NGI2MDIwMDcwMGVjMjU5NGU2NGUwYjUzNCwxNzEwMDAwMDAw`
> - 我本地算出的值（72 位）：`NDc0ZDg2MzNkYWFlN2EyYTZjOGFiMGRkMTI2N2MyNjE5Y2U5OGQ0NiwxNzEwMDAwMDAwMDAw`
> - 我本地写的代码关键两行是：`ts = str(int(1710000000 * 1000))` 和 `raw = f"{path}, {offset}, {ts}"`。

> **AI 回复（精准揪出最早分叉点）**：
> **最早分叉点（First Divergence）出在排查链的第 2 步和第 3 步，一共 2 个经典坑：**
> 1. **坑 1（时间戳精度）**：原 JS `Math.round((new Date).getTime() / 1e3)` 是 **10 位秒级时间戳**，你乘以 `1000` 变成了 13 位毫秒（导致 Base64 长度从 68 变成 72）；
> 2. **坑 2（拼接空格）**：原 JS `r.join(",")` 逗号后**没有空格**，你手写 `", "` 多了空格，导致 SHA-1 摘要全变！
>
> 最小修复如下（附带你的固定样本断言）：
> ```python
> import base64
> import hashlib
> import time
>
> def generate_spa2_token(path: str = "/api/movie", offset: int = 0, ts: int | None = None) -> str:
>     timestamp = str(round(time.time()) if ts is None else ts)
>     raw = ",".join([path, str(offset), timestamp])
>     sha1_hex = hashlib.sha1(raw.encode("utf-8")).hexdigest()
>     token_raw = f"{sha1_hex},{timestamp}"
>     return base64.b64encode(token_raw.encode("utf-8")).decode("utf-8")
>
> # 对拍浏览器固定样本（可直接复制运行验证）
> expected = "MTNjMTRiN2RhN2NmN2Q4NGI2MDIwMDcwMGVjMjU5NGU2NGUwYjUzNCwxNzEwMDAwMDAw"
> actual = generate_spa2_token("/api/movie", 0, ts=1710000000)
> assert actual == expected, f"不匹配: {actual}"
> print("100% 验算通过！", actual)
> ```

---

### 第 4 轮：验算通过 → 接入 `01_crawler_starter` 交单（套用「模板 11」）

> **小白跑完断言立刻通过，接着套用【模板 11】发给 AI**：
> 断言 100% 通过了！我现在想把它做成商业脚手架爬虫 `order_spa2_movies`，使用同步基类 `BaseOrderSpider`（或异步 `BaseAsyncOrderSpider`），采前 3 页电影的 `id`、`name`、`score`、`published_at` 并导出中文表头 Excel。请按【模板 11】生成规范接入代码与运行命令！

> **AI 回复（规范落地交单）**：
> - 新增独立签名模块 `01_crawler_starter/utils/crypto_spa2.py`（只放纯 Python 签名函数，零外部依赖）；
> - 新增爬虫 `01_crawler_starter/spiders/order_spa2_movies.py`，继承 `BaseOrderSpider`，在 `fetch_list_page(self, client, page)` 内每次翻页动态计算 `offset = (page - 1) * 10` 和实时 `token`，调用 `client.get(api_url, params={"limit": 10, "offset": offset, "token": token})`；
> - 在 `01_crawler_starter/main.py` 的 `SPIDER_REGISTRY` 注册 `"spa2_movies": OrderSpa2MoviesSpider`；
> - 给出两步交付命令：
>   1. 跑 1 页 MVP 肉眼验数：`python main.py --spider spa2_movies --pages 1`
>   2. 全量跑完并脱敏打包：`python tools/package_delivery.py --mode source --task order_spa2_movies`

---

### 演练复盘：为什么这个流程又快又稳？
- **不贪心**：每轮只问 AI 一个明确阶段的窄问题（定位 → 诊断 → 排错 → 封装）；
- **有真样本**：永远用固定时间戳/固定输入做确定性断言，拒绝“大概差不多”；
- **能直接变现**：从第 1 行抓包到第 4 轮接进 `01_crawler_starter` 导出甲方 Excel，全程不到 20 分钟，且零浏览器常驻依赖、零硬编码 Cookie！

---

## 五、配套仓库资源速查索引

| 你现在需要什么 | 直接打开哪个文件 |
| :--- | :--- |
| **AST 7-Pass 流水线定制、SHA3/EtM/RawDeflate/Digest & 交单质检包（`00`–`13`）** | [13_AI逆向AST多Pass流水线与冷门认证提示词指南.md](./13_AI逆向AST多Pass流水线与冷门认证提示词指南.md) |
| **1 秒盲测解密封装、JWE/scrypt/SVG、插件化多站 SDK & 14 天冲刺课表（`00`–`12`）** | [12_AI逆向盲测解密与插件化多站交付提示词指南.md](./12_AI逆向盲测解密与插件化多站交付提示词指南.md) |
| **整站 HAR 链路分析、PKCE/Ed25519/CFB-128/ZigZag & `v1→v2` 改版热修（`00`–`11`）** | [11_AI逆向HAR整站分析与改版热修提示词手册.md](./11_AI逆向HAR整站分析与改版热修提示词手册.md) |
| **非标算法（RC4/XXTEA/gRPC-Web/NDJSON）& 50 关毕业求职接单总典（`00`–`10`）** | [10_AI逆向非标算法与全栈50关毕业提示词总典.md](./10_AI逆向非标算法与全栈50关毕业提示词总典.md) |
| **进阶协议（SigV4/ECDSA/iframe/WASM内存/CRC32）& 离线 F12 靶场教练** | [09_AI逆向进阶协议与浏览器联调实战提示词.md](./09_AI逆向进阶协议与浏览器联调实战提示词.md) |
| **代码逐行精读反编译 & 苏格拉底逆向私教模式（T1–T6）** | [08_AI辅助代码精读与逐行反编译提示词指南.md](./08_AI辅助代码精读与逐行反编译提示词指南.md) |
| **前沿架构排障（Vite/SSE/MsgPack/时钟/Storage）与长期运维 SOP** | [07_AI逆向架构师指南_复杂前端排障与团队SOP.md](./07_AI逆向架构师指南_复杂前端排障与团队SOP.md) |
| **从 `Copy as cURL` 到交单（5 大行业端到端流水线 + 10 项自检）** | [06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md](./06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md) |
| **高阶工程协同提示词（WebCrypto/二进制/GraphQL/JWT/高并发/交付）** | [05_AI逆向高阶工程与架构协同提示词.md](./05_AI逆向高阶工程与架构协同提示词.md) |
| **1 分钟场景选卡 + 15 大报错 AI 急救包 + 接单报价模板** | [04_JS逆向AI提示词速查卡与报错急救手册.md](./04_JS逆向AI提示词速查卡与报错急救手册.md) |
| **6 大高频商业场景多轮 AI 对话剧本（强力推荐配套！）** | [03_JS逆向分场景AI实战案例集.md](./03_JS逆向分场景AI实战案例集.md) |
| **接单前判断红黄绿灯、看避坑铁律** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) |
| **普通静态页/明文 API/DrissionPage 监听/清洗/Code Review 提示词** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) |
| **10 关离线 Chrome F12 实操靶场 & F12/非标/HAR/盲测/AST 进阶五手册** | [10关离线F12靶场](../02_js_reverse/playground/README.md) · [13_F12演练与进阶协议](../02_js_reverse/docs/13_浏览器F12实操演练指南与进阶协议专题.md) · [14_RC4/XXTEA/gRPC-Web/NDJSON](../02_js_reverse/docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) · [15_HAR整站分析与SourceMap与冷门加密](../02_js_reverse/docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md) · [16_盲测解密/JWE/scrypt/SVG/插件化](../02_js_reverse/docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md) · [17_AST工作台/SHA3/EtM/RawDeflate/Digest](../02_js_reverse/docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md) |
| **JS 逆向工具箱总入口、学习检索、全仓库体检与 L1–L65 回归** | [02_js_reverse/README.md](../02_js_reverse/README.md) · [study_tracker.py](../02_js_reverse/tools/study_tracker.py) · [reverse_doctor.py](../02_js_reverse/tools/reverse_doctor.py) · [check_js_env.py](../02_js_reverse/toolkit/check_js_env.py) · [run_all_cases.py](../02_js_reverse/tools/run_all_cases.py) |
| **零基础学习路线、40 讲 ROI 索引 & 全套 65 案例速查总控台** | [00_JS逆向总览与小白学习路线.md](../02_js_reverse/docs/00_JS逆向总览与小白学习路线.md) · [01_40讲课程全景与资料索引.md](../02_js_reverse/docs/01_40讲课程全景与资料索引.md) · [10_全套实战案例索引与按需求速查矩阵](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md) |
| **30 天打卡题库、怪语法字典、现代前沿指南 & 逐行读代码精讲集** | [08_30天新手成长打卡表与自测题库.md](../02_js_reverse/docs/08_JS逆向30天新手成长打卡表与自测题库.md) · [09_前端代码速读字典](../02_js_reverse/docs/09_前端代码速读字典_逆向高频JS语法与API图鉴.md) · [11_Vite与SSE与MsgPack与状态存储](../02_js_reverse/docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) · [12_新手逐行读代码精讲集](../02_js_reverse/docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md) |
| **前端发包/异步调试 & 30 秒算法识别定位深度手册** | [03_前端发包与异步调试保姆级详解.md](../02_js_reverse/docs/03_前端发包与异步调试保姆级详解.md) · [04_加密算法识别与参数定位实战手册.md](../02_js_reverse/docs/04_加密算法识别与参数定位实战手册.md) |
| **混淆补环境、WS/小程序接单 & WebCrypto/GraphQL/高并发指南** | [05_混淆反混淆与补环境深度指南.md](../02_js_reverse/docs/05_混淆反混淆与补环境深度指南.md) · [06_微信小程序WebSocket与商业接单避坑指南.md](../02_js_reverse/docs/06_微信小程序WebSocket与商业接单避坑指南.md) · [07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md](../02_js_reverse/docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) |
| **Chrome DevTools 断点与 Hook 口袋手册** | [01_DevTools调试与Hook速查手册.md](../02_js_reverse/notes/01_DevTools调试与Hook速查手册.md) · [hook_snippets.js](../02_js_reverse/toolkit/hook_snippets.js) |
| **零基础入门、cURL/HAR/盲测解密神器、密文/Diff 工具与 30 关排错场（C01–C30）** | [02_小白零基础入门到实战阶梯教程.md](../02_js_reverse/docs/02_小白零基础入门到实战阶梯教程.md) · [curl_to_spec.py](../02_js_reverse/toolkit/curl_to_spec.py) · [har_analyzer.py](../02_js_reverse/toolkit/har_analyzer.py) · [cipher_trial.py](../02_js_reverse/toolkit/cipher_trial.py) · [crypto_identifier.py](../02_js_reverse/toolkit/crypto_identifier.py) · [diff_debugger.py](../02_js_reverse/toolkit/diff_debugger.py) · [交互排错闯关（30关）](../02_js_reverse/challenges/README.md) |
| **进阶 6 大商业实战靶场（L6–L11）** | [L6 动态Header HMAC](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · [L7 动态公钥+RSA分段](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md) · [L8 国密SM2/3/4](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [L9 OB+AST还原](../02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md) · [L10 Proxy补环境](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · [L11 本地WS RPC](../02_js_reverse/cases/L11_local_rpc_ws_lab/README.md) |
| **高阶 6 大专项与交单闭环靶场（L12–L17）** | [L12 WS+Protobuf](../02_js_reverse/cases/L12_websocket_protobuf_lab/README.md) · [L13 多Chunk Webpack](../02_js_reverse/cases/L13_async_webpack_chunk_lab/README.md) · [L14 迷你JSVMP解剖](../02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/README.md) · [L15 商业接单闭环](../02_js_reverse/cases/L15_commercial_order_e2e_lab/README.md) · [L16 Cookie分诊](../02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/README.md) · [L17 魔改Base64/MD5](../02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/README.md) |
| **现代前端与高并发工程化靶场（L18–L23）** | [L18 高并发签名池](../02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/README.md) · [L19 JWT+Nonce防重放](../02_js_reverse/cases/L19_jwt_nonce_replay_lab/README.md) · [L20 WebCrypto AES-GCM](../02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/README.md) · [L21 Gzip二进制响应](../02_js_reverse/cases/L21_gzip_binary_response_lab/README.md) · [L22 GraphQL签名](../02_js_reverse/cases/L22_graphql_signed_query_lab/README.md) · [L23 反调试安全观测](../02_js_reverse/cases/L23_anti_debug_study_lab/README.md) |
| **行业专项与企业毕业压轴靶场（L24–L29）** | [L24 动态字体/CSS](../02_js_reverse/cases/L24_font_woff_and_css_offset_lab/README.md) · [L25 Canvas切块重组](../02_js_reverse/cases/L25_canvas_tile_descramble_lab/README.md) · [L26 JSONP+AES-CTR](../02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/README.md) · [L27 信封OAEP+GCM](../02_js_reverse/cases/L27_envelope_oaep_gcm_lab/README.md) · [L28 招投标毕业靶场](../02_js_reverse/cases/L28_gov_bidding_capstone_lab/README.md) · [L29 四字段国密压轴](../02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/README.md) |
| **前沿协议与现代 Web 专项靶场（L30–L35）** | [L30 SSE加密流](../02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/README.md) · [L31 Multipart上传加签](../02_js_reverse/cases/L31_multipart_upload_sign_lab/README.md) · [L32 Vite ESM桥接](../02_js_reverse/cases/L32_vite_esm_bundle_lab/README.md) · [L33 时钟漂移自校准](../02_js_reverse/cases/L33_time_window_clock_skew_lab/README.md) · [L34 MessagePack二进制](../02_js_reverse/cases/L34_msgpack_binary_api_lab/README.md) · [L35 Storage动态密钥](../02_js_reverse/cases/L35_storage_stateful_key_lab/README.md) |
| **旗舰全栈与毕业大满贯靶场（L36–L40）** | [L36 Web Worker跨线程](../02_js_reverse/cases/L36_web_worker_postmessage_lab/README.md) · [L37 ECDH+ChaCha20](../02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/README.md) · [L38 Proxy+逗号AST](../02_js_reverse/cases/L38_proxy_and_comma_obf_lab/README.md) · [L39 加密游标Checkpoint](../02_js_reverse/cases/L39_encrypted_cursor_checkpoint_lab/README.md) · [L40 40讲毕业大满贯](../02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/README.md) |
| **企业进阶密码与二进制流协议靶场（L41–L45）** | [L41 SigV4/TC3派生HMAC](../02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/README.md) · [L42 ECDSA DER↔P1363](../02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/README.md) · [L43 跨域iframe postMessage](../02_js_reverse/cases/L43_nested_iframe_postmessage_lab/README.md) · [L44 WASM线性内存胶水](../02_js_reverse/cases/L44_wasm_memory_string_glue_lab/README.md) · [L45 CRC32自定义二进制帧](../02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/README.md) |
| **非标算法与 50 关黄金大满贯靶场（L46–L50）** | [L46 加密NDJSON流](../02_js_reverse/cases/L46_hmac_body_stream_chunked_lab/README.md) · [L47 指纹机理Proxy观测](../02_js_reverse/cases/L47_browser_fingerprint_canvas_audio_study_lab/README.md) · [L48 gRPC-Web 5B帧头](../02_js_reverse/cases/L48_grpc_web_text_frame_lab/README.md) · [L49 RC4与XXTEA还原](../02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md) · [L50 50关多协议大满贯](../02_js_reverse/cases/L50_ultimate_polyglot_50th_milestone_lab/README.md) |
| **进阶鉴权、冷门模式与生产热修靶场（L51–L55）** | [L51 OAuth2+PKCE授权流](../02_js_reverse/cases/L51_oauth2_pkce_spa_flow_lab/README.md) · [L52 Ed25519确定性签名](../02_js_reverse/cases/L52_ed25519_detached_sig_lab/README.md) · [L53 AES-CFB128/OFB/ZeroPadding](../02_js_reverse/cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md) · [L54 Protobuf ZigZag/浮点/Packed](../02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/README.md) · [L55 SourceMap与v1→v2改版热修](../02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/README.md) |
| **高阶密文、可视化反爬与 60 关大成插件化靶场（L56–L60）** | [L56 五段式JWE](../02_js_reverse/cases/L56_jwe_compact_serialization_lab/README.md) · [L57 scrypt慢哈希KDF](../02_js_reverse/cases/L57_scrypt_argon2_client_kdf_lab/README.md) · [L58 嵌套JSON递归签名与幂等](../02_js_reverse/cases/L58_hmac_replay_sliding_nonce_batch_lab/README.md) · [L59 SVG折线与CSS Sprite反算](../02_js_reverse/cases/L59_svg_path_and_css_sprite_data_lab/README.md) · [L60 多站点插件化SignerRegistry SDK](../02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/README.md) |
| **进阶哈希、单字段 EtM、裸流压缩、Digest 与质检压轴靶场（L61–L65）** | [L61 SHA3-256与BLAKE2s](../02_js_reverse/cases/L61_bip_hkdf_and_hmac_sha512_256_lab/README.md) · [L62 Encrypt-then-MAC单字段密文](../02_js_reverse/cases/L62_cbc_hmac_encrypt_then_mac_lab/README.md) · [L63 Raw Deflate无头裸流](../02_js_reverse/cases/L63_brotli_and_deflate_raw_stream_lab/README.md) · [L64 HTTP 401 Digest认证](../02_js_reverse/cases/L64_http_digest_and_hawk_auth_lab/README.md) · [L65 AST+盲测+Golden Fixture质检框架](../02_js_reverse/cases/L65_client_replay_test_harness_capstone_lab/README.md) |
| **标准加密算法 Python + Node 对照模板** | [编码](../02_js_reverse/algorithms/01_encoding_base64_url.py) · [摘要](../02_js_reverse/algorithms/02_hash_md5_sha_hmac.py) · [对称](../02_js_reverse/algorithms/03_symmetric_aes_des.py) · [RSA](../02_js_reverse/algorithms/04_asymmetric_rsa.py) · [国密](../02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py) |
| **逆向工程脚手架核心组件（含 7-Pass AST 工作台与持久签名器）** | [node_runner.py](../02_js_reverse/toolkit/node_runner.py) · [node_sign_server.py](../02_js_reverse/toolkit/node_sign_server.py) · [webpack_loader_template.js](../02_js_reverse/toolkit/webpack_loader_template.js) · [ast_deobf_starter.js](../02_js_reverse/toolkit/ast_deobf_starter.js) · [ast_workbench.js](../02_js_reverse/toolkit/ast_workbench.js) · [env_proxy_template.js](../02_js_reverse/toolkit/env_proxy_template.js) |
| **商业爬虫交单底座（配套模板 11 & H8）** | [base_template.py](../01_crawler_starter/spiders/base_template.py) · [main.py](../01_crawler_starter/main.py) · [package_delivery.py](../01_crawler_starter/tools/package_delivery.py) |
