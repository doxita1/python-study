# WebSocket / Protobuf、Cookie 分诊、小程序与商业接单避坑指南

> 本手册是小白 JS 逆向系列文档的**专项拓展与商业落地收官篇**，把课程第 23、26–28、35、40 讲与 `年假作业合集` 的实战精华全部打通：
> 1. **WebSocket 与 Protobuf 二进制协议**（直播弹幕/实时行情高频）；
> 2. **Cookie 反爬 30 秒分诊图**（少走 90% 冤枉路，不把服务端 Cookie 当逆向死磕）；
> 3. **PC 端微信小程序逆向知识地图**（静态解包 vs 动态调试概念与合规边界）；
> 4. **`年假作业合集` 5 大综合靶场解题地图**（学完 L1–L17 后的毕业测验指南）；
> 5. **商业接单评估/报价/交付闭环 + 求职简历面试精要**。

---

## 第一部分：WebSocket 与 Protobuf 二进制协议入门（第 27–28 讲）

普通网页靠 HTTP（“问一句、答一句”）拿数据，而**直播弹幕、股市行情、即时聊天**需要服务端主动不停往浏览器推消息，用的就是 **WebSocket（`ws://` 或 `wss://`）长连接**。

### 1. Chrome F12 怎么抓 WebSocket 包？

1. 打开 `F12 -> Network`，顶部筛选按钮点击 **`WS`**（只看 WebSocket 连接）。
2. 刷新页面后点击左侧出现的 `wss://...` 连接项，再切到右侧的 **`Messages（消息）`** 子标签：
   - **绿色向上箭头（`↑`）**：浏览器发给服务器的**上行帧**（常见为心跳包 `ping`、订阅房间号指令）；
   - **红色向下箭头（`↓`）**：服务器推给浏览器的**下行帧**（弹幕、成交价等核心数据）；
   - **见到 `Binary Message`（二进制帧）**：点开看到一堆看似乱码的十六进制字节，**八成是 Protobuf（Protocol Buffers）压缩序列化后的二进制数据**（有时外层还套了一层 `gzip` 压缩，特征是开头两字节 `1f 8b`）！

### 2. WebSocket 建链签名怎么定位？

WS 建立连接的第一步，本质上仍然是发一次带 `Upgrade: websocket` 请求头的 **HTTP GET 握手请求**，URL 上常带有动态签名参数（如 `?room_id=1001&ts=...&sign=...`）：
- **定位法 1**：直接看该 WS 请求的 **`Initiator`** 调用栈，跳过框架帧就能跳到 `new WebSocket(signedUrl)` 的拼装处；
- **定位法 2**：在控制台 Hook `window.WebSocket` 构造器（观察传进来的 `url` 参数并在命中关键词时 `debugger`），瞬间定位签名函数。

### 3. 大白话看懂 Protobuf 二进制格式（Wire Format）

很多新手看到二进制字节 `08 96 01 12 05 68 65 6c 6c 6f` 就发懵，其实 Protobuf 底层原理简单到只有一条公式！

Protobuf **不传字段名**（省流量），只按 `Tag + Value` 一对对紧挨着拼：

```text
每个字段的开头字节 Tag = (字段编号 field_number << 3) | 类型编码 wire_type
```

**逆向最常碰到的 4 种 `wire_type`（低 3 位）**：

| `wire_type` | 含义 | 常见 `.proto` 类型 | 读取规则 |
| :---: | :--- | :--- | :--- |
| **`0`** | **Varint 变长整数** | `int32`, `int64`, `uint64`, `bool`, `enum` | 每字节**最高位（MSB）为 `1` 表示后面还有字节，为 `0` 表示结束**；低 7 位按小端拼出数值 |
| **`1`** | 固定 64 位 | `fixed64`, `double` | 直接往后读 8 字节 |
| **`2`** | **Length-delimited（长度前缀）** | **`string`, `bytes`, 嵌套子消息 `message`** | 先读 1 个 Varint 拿到长度 `N`，再往后读 `N` 字节就是内容！ |
| **`5`** | 固定 32 位 | `fixed32`, `float` | 直接往后读 4 字节 |

**30 秒手算拆解真实例子**：假设收到字节 `08 96 01 12 05 68 65 6c 6c 6f`：
1. 第一字节 `0x08`（二进制 `00001_000`）→ `field_number = 0x08 >> 3 = 1`，`wire_type = 0`（Varint 整数）；
2. 接着读 Varint：`0x96`（最高位是 1，留低 7 位 `0x16`）+ `0x01`（最高位是 0，结束！）→ `(0x01 << 7) | 0x16 = 150` → **1 号字段 = `150`**；
3. 下一字节 `0x12`（二进制 `00010_010`）→ `field_number = 2`，`wire_type = 2`（长度前缀）；
4. 接着读长度 `0x05`（5 字节）→ 后 5 字节 `68 65 6c 6c 6f` ASCII 解码正是 **`"hello"`** → **2 号字段 = `"hello"`**！

**工程落地标准流程（第 28 讲）**：
- 在网站 JS 源码里搜字段名或 Protobuf 生成代码特征，整理出 `.proto` 结构文件；
- 用官方编译器 `protoc --python_out=. target.proto` 生成 `target_pb2.py`，在 Python 里一行 `msg.ParseFromString(raw_bytes)` 就能干净解出全部字段！
- **立刻动手练手**：运行本仓库 [`../cases/L12_websocket_protobuf_lab/README.md`](../cases/L12_websocket_protobuf_lab/README.md)（本地自建 WS 加签服务端 + 实时解析 5 帧 Protobuf 弹幕二进制数据！）。

---

## 第二部分：Cookie 反爬 30 秒快速分诊流程图（第 35 讲）

很多小白一见接口报 `403` 或返回空页，发现请求头里多了一个陌生 Cookie，立刻急着去全网翻源码找生成逻辑——**结果找了 2 小时才发现那是服务器响应头直接发下来的！**

记住下面这张 **30 秒分诊图**，先看一眼 Chrome 的 **`Application -> Storage -> Cookies`**，立刻少走 90% 弯路：

```mermaid
flowchart TD
    A["接口缺少某个 Cookie 导致失败"] --> B["打开 Chrome F12\nApplication -> Cookies\n看目标 Cookie 的 HttpOnly 列"]
    B --> C{"HttpOnly 是否打了勾 ✓ ?"}
    C -- "是（✓ 打勾）" --> D["✅ 100% 是服务端 Set-Cookie 下发！\nJS 根本碰不到它 -> 免逆向！\n在 Network 搜首次下发它的前置请求\nPython 用 Session() 保持会话即可"]
    C -- "否（未打勾）" --> E["清空 Cookie 后刷新页面\n观察 Network 响应特征"]
    E --> F{"是否触发 412/强风控挑战页\n或滑块/人机验证码?"}
    F -- "是" --> G["⛔ 商业强 WAF / 验证码红灯！\n严禁破解或绕过 -> 立即止损并如实告知"]
    F -- "否（普通前端 JS 写入）" --> H["注入 document.cookie Hook\n(Object.defineProperty)\n命中 debugger 看 Call Stack"]
    H --> I["按标准算法 / NodeRunner 还原\n注入 Python Session.cookies 验通"]
```

> **立刻动手对照**：运行 [`../cases/L16_cookie_triage_and_js_cookie_lab/README.md`](../cases/L16_cookie_triage_and_js_cookie_lab/README.md)，亲眼对比 Endpoint A（`HttpOnly` 服务端 Cookie 零逆向直通）与 Endpoint B（前端 `document.cookie` 计算校验 Cookie 的 Hook 定位与还原）。

---

## 第三部分：PC 端微信小程序逆向知识地图（第 23 讲）

当甲方要采的数据“没有网页版，只在微信小程序里有”时（例如本地生活报价、部分房产/酒店公开目录），Windows PC 端微信是比手机 Root 抓包门槛低得多的切入点。第 23 讲系统介绍了两条路线（所有离线参考工具均归档在 `<本地资料目录>/爬虫逆向工具/` 与 `<本地资料目录>/js逆向/课程资料/js逆向23.../`）：

| 路线 | 核心思路 | 对应本地归档工具 | 适合什么时候用 |
| :--- | :--- | :--- | :--- |
| **路线 A：静态解包看源码** | PC 微信打开小程序后会在本地缓存加密的 `.wxapkg` 包；通过静态反编译工具解出源码目录（`app.js`、`app.json`、`chunk_*.appservice.js`、`vendors.js`），直接全局搜索接口路径与 `sign` 算法 | `<本地资料目录>/js逆向/课程资料/js逆向23.../` 中的 `UnpackMiniApp`、`Unveilr` | 加密算法逻辑清晰（如 MD5/AES/RSA），解包搜源码 5 分钟就能看懂公式 |
| **路线 B：动态开启小程序 DevTools** | 配合特定兼容版本的 PC 端 Windows 微信（如 `3.9.10.19`）与辅助工具开启小程序内置调试面板，直接像 Chrome F12 一样看 Network 抓包、下断点、看调用栈 | `<本地资料目录>/爬虫逆向工具/WeChatOpenDevTools-Python-main.zip` + 配套版 `WeChatSetup.exe` | 小程序逻辑经过混淆、静态搜不到明文，需要动态断点跟栈确认入参 |

**新手接触小程序逆向 3 条必守提醒**：
1. **环境强版本绑定**：动态开启 DevTools 严格依赖对应的 PC 微信版本号与小程序内核版本号（详见 `<本地资料目录>/爬虫逆向工具/WeChatOpenDevTools-Python-main.zip` 内的版本对照表），微信自动升级后易失效。
2. **先抓包再决定逆不逆**：很多小程序接口其实本身没有复杂签名（仅普通 HTTPS + JSON），用抓包工具（如 Reqable / Charles）看到明文接口后，先验证是否为公开数据接口，避免过度折腾。
3. **严格遵守合规边界**：仅限授权项目与公开信息学习测试；测试时注意账号安全隔离，**绝不绕过登录鉴权、绝不触碰用户隐私或付费受保护内容**。

---

## 第四部分：`年假作业合集` 5 大靶场解题思路地图（毕业测验指南）

当你把本仓库 **`L1`–`L17`** 实战案例跑通、并通关 [`../challenges/README.md`](../challenges/README.md) 里的 **5 关交互式排错挑战** 后，就可以拿出 `<本地资料目录>/js逆向/课程资料/年假作业合集/逆向作业合集.md` 里的 5 道真实作业当作**毕业实战模拟考**！

下表帮你提前画好每道题的“**定位起手式 + 本仓库直接对标的案例 + 最易踩的 2 个坑**”（动手前请先确认目标页面公开可访问、无验证码拦截）：

| 建议顺序 | 作业靶场 | 考察加密点 | 第一步从哪切入？ | 直接对标本仓库案例 & 工具 | 最容易踩的 2 个坑 |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **1** | **点点网** | Query 参数 `k` | 先跑 [`crypto_identifier.py`](../toolkit/crypto_identifier.py) 看 `k` 的长度与编码，再 `Ctrl+Shift+F` 或 XHR 断点找对称加密位置 | [`L3_aes_request_response_lab`](../cases/L3_aes_request_response_lab/README.md) · [`L17_custom_base64_and_mod_hash_lab`](../cases/L17_custom_base64_and_mod_hash_lab/README.md) | ① Query 参数常带 URL 编码（`%2B`/`%2F`/`%3D`），对比时先解码；② 确认 Key/IV 来源是否为接口前置下发或前端固定 |
| **2** | **福建公共资源电子平台** | 请求头 `portal-sign` + 响应体 `Data` | 请求侧用 `setRequestHeader` Hook 或搜 `portal-sign`；响应侧用 **`JSON.parse` Hook** 直达解密点 | [`L3_aes_request_response_lab`](../cases/L3_aes_request_response_lab/README.md) · [`L6_dynamic_header_hmac_lab`](../cases/L6_dynamic_header_hmac_lab/README.md) | ① 请求头签名参与拼接的字段顺序（字母升序与空值过滤）；② `Data` 解密时 Key/IV 与 `Padding`（PKCS7）对齐 |
| **3** | **艾曼指数** | 请求头 `uuid` + Query `sign` + 响应 `data` | XHR 断点停在 `send()` 往上看拦截器，一次看清 `uuid` 是否同时参与了 `sign` 生成和响应解密 | [`L3`](../cases/L3_aes_request_response_lab/README.md) · [`L6`](../cases/L6_dynamic_header_hmac_lab/README.md) · [`diff_debugger.py`](../toolkit/diff_debugger.py) | ① 忽略了 `uuid` 和 `sign` 的联动关系（改了 `uuid` 却没重算 `sign`）；② 中文关键词 `keyWord` 编码前后哪一版参与了签名 |
| **4** | **山西政府采购电子卖场** | 请求头 `nsssjss`、`sign` | 认出 Webpack 加载器结构，用 `L13` 的条件断点 `c={}` + 模块自动收集器抽出加密模块，验证 `NodeRunner` 调用 | [`L4_webpack_bundle_lab`](../cases/L4_webpack_bundle_lab/README.md) · [`L13_async_webpack_chunk_lab`](../cases/L13_async_webpack_chunk_lab/README.md) · [`webpack_loader_template.js`](../toolkit/webpack_loader_template.js) | ① 漏扣异步分片里的子模块导致 `TypeError: e[t] is not a function`；② 多余环境依赖触发 `window` 报错时需精简剥离 |
| **5** | **四川省农机购置补贴公开站**（压轴综合） | 请求头 `sign` + 载荷 `parameter` + 响应 `data` | 综合运用 Webpack 模块抽取 + 国密 SM 识别（先查源码 `0x7380166f`/`0xd6,0x90` 魔数），再按 `L8` 搭双国密全链路 | [`L8_guomi_sm2_sm4_gov_lab`](../cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [`L13_async_webpack_chunk_lab`](../cases/L13_async_webpack_chunk_lab/README.md) | ① 国密 SM2 `04` 前缀与 `C1C3C2`（`mode=1`）不匹配；② 题目要求分别尝试“Webpack 整抽”与“单扣 JS/纯算”，建议先跑通单扣验算再对比 Webpack |

---

## 第五部分：商业接单报价 / 排期 / 止损实战 & 求职面试精要（第 40 讲）

### 1. 接单前 10 分钟可行性评估与分级报价参考

接到客户发来的目标网址后，**切忌没抓包就一口答应报价**！先花 10 分钟做“红黄绿灯体检”（也可直接套用 [`../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md`](../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md) 里的报价评估提示词）：

| 难度等级 | 典型抓包特征 | 推荐技术方案 | 熟练后预计工时 | 接单建议 |
| :---: | :--- | :--- | :---: | :--- |
| **G1（绿灯极简）** | 明文 JSON / 服务端 `HttpOnly` Cookie / 简单 Base64+SHA1 | `01_crawler_starter` + 纯 Python | 1 ~ 3 小时 | ✅ **主力快单，优先接！** |
| **G2（绿灯标准加密）** | 动态 Header HMAC / AES-DES 响应解密 / RSA `encryptLong` / 国密 SM / 常规 Webpack | 纯 Python 或 `NodeRunner` + `01_crawler_starter` | 0.5 ~ 1.5 天 | ✅ **高性价比利润单，稳稳拿下！**（对标 `L3`–`L8`、`L13`） |
| **Y1（黄灯中度对抗）** | OB 混淆 / 魔改算法 / `.wasm` / 轻度 Proxy 补环境（缺口 ≤ 15 项）/ WebSocket Protobuf | AST 自动还原 / 扣 JS 调 Node / 本地 RPC / 浏览器拦包 | 1 ~ 3 天 | ⚠️ **报足工时与维护缓冲再接**；若仅一次性交付数千条数据，优先用 DrissionPage 拦包或本地 RPC 降维打击 |
| **R1（⛔红灯止损）** | 滑块/点选/图形/Turnstile 验证码、瑞数动态 412/强风控 WAF、重度 JSVMP + 频繁变动指纹、需突破未授权登录/隐私数据 | **不破解、不绕过** | 维护黑洞 / 合规风险 | ⛔ **果断拒绝或如实告知受阻**；绝不为几百块钱踩合规红线或陷入无限返工！ |

### 2. 打通“逆向 → 商业交付”的最后 1 公里

客户买的从来不是你终端里打印的一行 `sign = abc123`，而是**开箱即用的干净数据或可维护脚本**。完整闭环请直接运行观摩本仓库压轴示范案例 **[`../cases/L15_commercial_order_e2e_lab/README.md`](../cases/L15_commercial_order_e2e_lab/README.md)**：

1. **逆向解耦**：把签名/解密逻辑放进独立函数或 `NodeRunner` 封装，写单元测试验算与浏览器 100% 一致；
2. **接入脚手架**：接入 [`01_crawler_starter`](../../01_crawler_starter/README.md)（自动获得限速、重试、断点续爬、去重）；
3. **专业清洗交付**：去空值、统一价格/日期格式、去重后同时产出 **美化 Excel（`.xlsx`）+ 防中文乱码 CSV（`utf-8-sig`）+ 数据质量报告**；
4. **安全打包交源码**：用 `package_delivery.py --mode source` 自动剔除 `.env`、日志和本地缓存（详细 SOP 见 [`../../04_docs/03_爬虫接单与交付全流程SOP.md`](../../04_docs/03_爬虫接单与交付全流程SOP.md)）。

### 3. 求职简历与面试精要（提炼自第 40 讲柏汌笔记）

如果你计划投递**爬虫工程师 / 数据采集 / JS 逆向**岗位，第 40 讲核心方法论浓缩为 4 条可直接照搬的原则：

1. **技能清单按 4 档分层写（10–12 条，70% 紧扣目标岗位）**：
   - **精通/掌握**：Python 爬虫工程（`curl_cffi` / `aiohttp` / Scrapy / DrissionPage）、Chrome DevTools 断点与 Hook 定位、常见对称/非对称/国密算法还原、Webpack 模块抽取；
   - **熟悉**：Babel AST 反混淆、Node 补环境与 `Proxy` 诊断、MySQL/MongoDB/Redis 增量去重、Docker/Linux 定时部署；
   - **了解**：WebSocket + Protobuf 协议解析、WASM 调用、JSVMP 插桩思路、AI 辅助逆向工作流。
2. **项目经历严格套用“4 要素公式”**（不要只写“爬了某网站”！）：
   - **背景**（解决什么业务数据需求） → **技术栈** → **逆向与工程步骤**（怎么定位加密、怎么解决翻页/去重/限流） → **量化成果**（日采多少万条、成功率、耗时优化多少倍）。
   - *写法示范*：「针对招投标公开公告监测需求，使用 Chrome DevTools 与 `setRequestHeader` Hook 定位前端两步动态公钥 + RSA 分段加密链路，结合 `pycryptodome` 与 `aiohttp` 实现纯协议采集器，并接入断点续爬与数据质量校验管道，将单轮采集耗时从浏览器方案的 40 分钟压缩至 3 分钟，字段完整率达 99.6%。」
3. **大小厂面试策略差异**：
   - **大厂/中厂**：爱追问底层原理（HTTP/TLS 握手、事件循环、原型链、加密模式 ECB vs CBC 区别、去重与分布式架构）；
   - **中小厂/业务团队**：直奔**实战项目细节与交付速度**（重点准备好你最拿手的 **2 个完整项目**，面试官几乎 100% 会问“介绍一下你最近的两个项目，遇到最难的坑怎么排查的”）。
4. **投递漏斗心态**：按第 40 讲数据复盘，100 份有效沟通中，约 30%–50% 回复、10%–20% 要简历、10%–15% 约面试；若回复率过低优先优化在线简历头部的核心技能与项目量化成果。

---

## 第六部分：全仓库学习与实战终极导航

- 回到总览与 40 讲 ROI 观看清单：[`00_JS逆向总览与小白学习路线.md`](./00_JS逆向总览与小白学习路线.md) · [`01_40讲课程全景与资料索引.md`](./01_40讲课程全景与资料索引.md)
- 回顾手把手阶梯教程与基础保姆手册：[`02_小白零基础入门到实战阶梯教程.md`](./02_小白零基础入门到实战阶梯教程.md) · [`03_前端发包与异步调试保姆级详解.md`](./03_前端发包与异步调试保姆级详解.md) · [`04_加密算法识别与参数定位实战手册.md`](./04_加密算法识别与参数定位实战手册.md) · [`05_混淆反混淆与补环境深度指南.md`](./05_混淆反混淆与补环境深度指南.md)
- 一键跑通全套 17 个实战案例（`L1`–`L17`）：[`../tools/run_all_cases.py`](../tools/run_all_cases.py)
- 交互式新手排错挑战场（5 关真 Bug 闯关）：[`../challenges/README.md`](../challenges/README.md)
- AI 辅助三件套（模板库 + 6 大多轮案例 + 15 大报错急救卡）：[`../../03_prompts/02_JS逆向专项AI提示词库.md`](../../03_prompts/02_JS逆向专项AI提示词库.md) · [`../../03_prompts/03_JS逆向分场景AI实战案例集.md`](../../03_prompts/03_JS逆向分场景AI实战案例集.md) · [`../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md`](../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md)
- 商业接单红黄绿灯边界与完整 SOP：[`../../03_prompts/00_AI辅助做单总指南与适用边界.md`](../../03_prompts/00_AI辅助做单总指南与适用边界.md) · [`../../04_docs/03_爬虫接单与交付全流程SOP.md`](../../04_docs/03_爬虫接单与交付全流程SOP.md)
