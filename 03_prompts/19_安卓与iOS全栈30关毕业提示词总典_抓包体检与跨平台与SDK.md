# 安卓与 iOS 全栈 30 关毕业提示词总典（抓包体检 · 跨平台 · 多 App SDK）

> **定位**：庆祝 `05_android_reverse/` 正式达成与 30 讲课程 1:1 呼应的 **「30 个免真机实战靶场 (`A1`–`A30`) + 25 关安卓/iOS 真实排错题 (`AC01`–`AC25`) + 8 关 100% 离线安卓仿真工作台 (`playground/`) + 8 大纯 Python 核心工具（含 `mobile_capture_triage.py`）+ 10 套只读 Frida 脚本 + 9 册深度手册 (`docs/00`–`08`) + 20 册全仓库 AI 提示词总库 (`03_prompts/00`–`19`)」大满贯里程碑** 的收官总典！
> - **模板 G1**：联动全新 [`toolkit/mobile_capture_triage.py`](../05_android_reverse/toolkit/mobile_capture_triage.py)，10 秒把 Charles / Reqable 杂乱抓包变成 **100% 遮蔽 IMEI/OAID/IDFA/Cookie** 的高命中 AI 逆向交接卡（`docs/08`）；
> - **模板 G2–G3**：补齐跨平台最后两块版图——**React Native (`index.android.bundle` / Hermes HBC `c6 1f bc 03`) JS+Native 双签还原**（`A27`、`AC21`）与 **Unity IL2CPP (`global-metadata.dat` `0xFAB11BAF`) 严格合规结构认知及公开二进制接口分析**（`A28`）；
> - **模板 G4–G5**：打造工业级长期运行与多客户交付底座——**`OkHttp CookieJar` + `Authenticator` JWT 自动续签 / `X-Nonce` 防重放 / 时钟校准**（`A29`、`AC22`）以及 **多 App 插件化签名 SDK (`AppSignerRegistry`) + `01_crawler_starter` 美化 Excel 打包交付**（`A30`）；
> - **模板 G6**：升级版 **8 关离线安卓仿真台 Drills 7–8 实时教练**（Flutter/gRPC 5B + iOS Swift `SealedBox.combined`）+ **30 关移动端逆向求职面试官与自由职业报价复盘**！
> - 配套深度手册：[`08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md`](../05_android_reverse/docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md) · [`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)

---

## 一、6 套抓包体检、跨平台、弹性认证与 30 关毕业提示词模板（`G1`–`G6`）

> **绝对合规与隐私红线**：在把任何 Charles / Reqable App 抓包发给 AI 前，**务必先在本地跑一遍 [`mobile_capture_triage.py`](../05_android_reverse/toolkit/mobile_capture_triage.py) 彻底遮蔽 `IMEI`/`OAID`/`IDFA`/`Android-Id`/`Cookie`/`Authorization`/`Token`**！本总典所有模板严格限定于**合法公开数据工程、合规接口协议分析与原理教学**，**严禁用于验证码破解、商业强加固脱壳攻击、SSL Pinning 绕过利用、游戏外挂/内存篡改、付费 DRM 解除或隐私数据采集**。

---

### 模板 G1 · 联动 `toolkit/mobile_capture_triage.py` 一键把 Charles/Reqable App 抓包变成脱敏逆向方案

#### 【使用时机】
刚用 Charles 或 Reqable 导出了一份 App 整站抓包（`.har` 或一条长长的 `Copy as cURL`），里面塞满了图片、埋点、真实设备号（`IMEI`/`OAID`/`IDFA`）和登录 `Cookie`/`Bearer Token`——直接发给 AI 既危险又刷屏。先用本地离线脚本 `mobile_capture_triage.py` **10 秒过滤静态噪音 + 100% 自动脱敏 + 自动识别 `okhttp`/`Dalvik`/`CFNetwork`/`Dart` 技术栈**，再把脱敏报告交给 AI 直接生成完整作战方案！

```powershell
# 10 秒本地离线体检与 100% 设备号/凭证脱敏（支持 --har 或 --curl 或 --file）：
.\.venv\Scripts\python.exe 05_android_reverse\toolkit\mobile_capture_triage.py --har app_capture.har
```

#### 【最小原材料】
1. `mobile_capture_triage.py` 终端输出的**已自动脱敏报告与 AI Handoff Card**（确认不含任何真实设备号/凭证）；
2. 一句话说明你的合法公开数据采集目标（如：“采集公开商品目录与价格，约 1 万条”）。

#### 【直接复制给 AI 的提示词】
````text
我用 Charles / Reqable 导出了移动端 App 抓包，并已通过本仓库离线脚本 `05_android_reverse/toolkit/mobile_capture_triage.py` 自动过滤掉图片/埋点噪音、完成了 100% 凭证与设备 ID（IMEI/OAID/IDFA/Cookie）脱敏！
请参考 `05_android_reverse/docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md`，帮我用 30 秒制定精准的移动端逆向落地计划！

【我的合法公开数据采集目标】
- 目标数据与量级：【例如：公开商品/招投标目录，预计 10,000 条，导出中文表头 Excel】

【`mobile_capture_triage.py` 脱敏体检报告】
```text
【粘贴 mobile_capture_triage.py 完整脱敏输出（确认无真实 Cookie/Authorization/IMEI/OAID）】
```

【请严格按以下 4 项输出分诊作战卡】
1. **端技术栈与红黄绿灯初判**：根据识别出的 UA/协议栈（`okhttp`/`Dalvik`/`CFNetwork`/`Dart` Flutter/`ReactNative`）与接口形态（JSON / Protobuf / gRPC / Gzip），先做合规红黄绿灯评估（如见商业风控/人机验证红灯立刻叫停！）；
2. **多接口链路排序**：按先后顺序拆出“前置初始化/授时/登录刷新接口”与“核心目标业务接口”，顺手指出哪些字段是免逆向的常规头、哪些是必须逆向的动态签名头；
3. **本仓库最佳参考靶场与提示词组合**：直接点名对应 `05_android_reverse/cases/A1–A30` 中的 1–2 个最相似靶场和 `03_prompts/14`–`19` 对应模板号；
4. **下一步最快 1 步定位动作**：告诉我接下来只需用 `apk_inspector.py` / JADX / 哪 1 个只读 Frida 观察脚本把核心 50 行代码切回来给你！
````

#### 【实战避坑提醒】
- **千万别把 `.har` 原始抓包放进 Git 仓库！** App 的 `.har` 里几乎必然夹带真实 `Authorization`、`Cookie` 与设备标识——放在仓库外的临时目录跑完 `mobile_capture_triage.py` 后即可删除原始 `.har`，只保留脱敏后的分析摘要！

---

### 模板 G2 · React Native (`index.android.bundle` / Hermes HBC) 跨平台 JS+Native 双签分析提示词

#### 【使用时机】
跑 `apk_inspector.py` 时发现 App 命中了 **`ReactNative`（`libreactnativejni.so` / `assets/index.android.bundle`）**，甚至在 `assets/index.android.bundle` 开头看到了 Hermes 字节码魔数 **`c6 1f bc 03`**（`libhermes.so`）！更常见的是，RN 的业务 JS 先做一层 `encodeURIComponent` + 摘要，再通过 React Native **`NativeModules`** 调进 Java 原生模块（如 `RnSignModule.java`）叠加第 2 层签名——而且 RN JS 的 `encodeURIComponent`（空格编 `%20`）跟 Python `urlencode`（空格编 `+`）极易对不上（`AC21`）！

#### 【最小原材料】
1. `apk_inspector.py` 检出 `ReactNative` 的摘要 + `index.android.bundle` 开头类型（明文 JS Bundle vs Hermes HBC 字节码）；
2. 提取出的 RN JS 签名核心 20–50 行（若是 Hermes 字节码则是反汇编/只读观察拿到的明文逻辑）+ JADX 里对应的 `@ReactMethod` Java 原生模块代码（30–60 行）+ 1 组含空格与中文的固定真样本。

#### 【直接复制给 AI 的提示词】
````text
目标 App 使用了 **React Native**（检出 `libreactnativejni.so` / `index.android.bundle`），疑似采用 **RN JS 层 + Java `@ReactMethod` NativeModule 双层签名**！
请参考本仓库 `05_android_reverse/cases/A27_android_react_native_hermes_and_jsbundle_lab/` 与 `challenges/challenge_21_hermes_and_rn_unicode_escape.py`，帮我完整拆解双层签名并还原为 100% 字节级一致的纯 Python 代码！

【跨端核心代码片段（已脱敏）】
- Bundle 形态：`【选择：明文 index.android.bundle JS / Hermes 字节码 (魔数 c6 1f bc 03)】`
- RN JS 层逻辑（20~50 行）：
```javascript
【粘贴 RN JS 层参数编码与调用 NativeModules.xxx 的片段】
```
- Android Java `@ReactMethod` 原生模块（30~60 行）：
```java
【粘贴 JADX 找到的 ReactContextBaseJavaModule / @ReactMethod 签名方法】
```
- 含空格与中文的固定真样本：`【例如 keyword="hello 手机", page=1, ts=1710000000 -> 真值=...】`

【请严格按以下 4 项排查与输出】
1. **排查 RN JS vs Python 经典编码坑（避开 `AC21`！）**：
   - RN JS `encodeURIComponent()` 把空格编成 **`%20`**，Python 必须用 **`urllib.parse.quote(..., safe="")`**（严禁误用 `urlencode`/`quote_plus` 编成 `+`！）；
   - RN JS `JSON.stringify()` 保持中文原样且无空格，Python 必须用 **`json.dumps(..., ensure_ascii=False, separators=(",", ":"))`**；
2. **合并双层签名为纯 Python 函数**：清晰拆出 `layer1_rn_js()` 与 `layer2_native_module()` 两步，支持用 Node 跑原版 RN JS 做 Layer 1 字节级对拍；
3. **正反向断言自测**：证明只算 Layer 1 无法通过、用错 `+` 空格编码无法通过、完整双层还原与真样本 100% 一致；
4. 若为 Hermes 字节码且逻辑极复杂，给出只读观察 NativeModule 入参出参（确认接口边界）的合规评估建议！
````

#### 【实战避坑提醒】
- **秒找 RN 原生桥接类的绝招**：在 JADX 里直接全局搜索 **`@ReactMethod`** 或 RN JS 里 `NativeModules.<模块名>` 对应的 `getName()` 返回值字符串，10 秒就能从 RN JS 层精准跳到 Java 原生加密类！

---

### 模板 G3 · Unity IL2CPP (`global-metadata.dat` `0xFAB11BAF`) 结构认知与公开接口二进制协议分析提示词

#### 【使用时机】
你在做一个合法公开数据采集评估（例如公开赛事排行榜、公开图鉴资料库、或合规安全研究学习）时，`apk_inspector.py` 检出了 **`Unity`（`libil2cpp.so` + `assets/bin/Data/Managed/Metadata/global-metadata.dat`）**！你想理解 Unity IL2CPP 打包文件的标准头部格式（魔数 `0xFAB11BAF` 与版本号），并对已抓包获取的**合法公开只读排行榜/图鉴 HTTP 接口**的二进制报文结构进行纯协议层解析。

#### 【最小原材料】
1. `apk_inspector.py` 与 [`metadata_header_parser.py`](../05_android_reverse/cases/A28_android_unity_il2cpp_metadata_study_lab/README.md) 输出的元数据头只读体检信息（仅魔数 `0xFAB11BAF` 与版本号，严禁上传大型二进制包）；
2. 合法公开只读接口（如公开排行榜/公告列表）的 1–2 条脱敏抓包二进制响应 Hex 及公开展示字段说明。

#### 【直接复制给 AI 的提示词】
````text
我正在做【Unity IL2CPP 打包结构原理认知 & 合法公开只读接口（如公开排行榜/图鉴）的二进制报文协议解析】（参考本仓库教学实验 `05_android_reverse/cases/A28_android_unity_il2cpp_metadata_study_lab/`）。
**严格安全与合规红线声明**：
- 仅用于 APK 文件格式结构学习与**公开只读数据接口**的报文解包；
- **严禁生成任何游戏外挂、内存修改、加速/自动脚本、反作弊绕过、客户端篡改或商业 DRM 解除代码！**

【只读结构信息与脱敏公开报文样本】
- `apk_inspector.py` / `metadata_header_parser.py` 摘要：`【例如检出 libil2cpp.so，global-metadata.dat 魔数 0xFAB11BAF，版本 29】`
- 公开只读接口脱敏响应 Hex：`【粘贴 1~2 条脱敏二进制帧 Hex】`
- 公开展示的对应字段样例：`【例如 rank=1, title="示例条目", score=9850】`

【请严格按以下 4 项输出教学与纯协议解析代码】
1. **Unity IL2CPP 结构原理解析**：用大白话讲清 `libil2cpp.so` 与 `global-metadata.dat`（小端 4 字节魔数 `0xFAB11BAF` + 4 字节 `version`）的编译架构关系，以及为什么 JADX 看不到 C# 源码；
2. **合规红黄绿灯边界核查**：明确划清“公开只读资讯/排行榜协议分析（绿灯）”与“任何游戏对战/经济系统/外挂/内存篡改/防作弊绕过（绝对红灯，立刻拒绝！）”的界线；
3. **纯 Python `struct` 二进制协议解析器**：按字节序（大端 `>` vs 小端 `<`）、帧头长度与字段类型拆解公开二进制响应并核对摘要校验（如标准 HMAC-SHA256）；
4. **公开样本往返断言**：输出零外部依赖的纯 Python 解析函数与断言验证代码。
````

#### 【实战避坑提醒】
- **Unity 接单铁律**：只要客户需求沾边“刷榜、自动挂机、改金币、内存读取、过游戏反作弊/保护壳”，**100% 属于绝对红灯禁区，1 秒果断拒单**！本仓库 `A28` 与本模板严格只教标准文件头认知与合法公开榜单只读接口解码。

---

### 模板 G4 · `OkHttp CookieJar` + `Authenticator` (JWT 自动续签 + `X-Nonce` 防重放 + 时钟漂移校准) 弹性采集改造

#### 【使用时机】
你的移动端爬虫跑第 1、2 页一切完美，一跑长任务（几十上百页）就开始各种诡异中断：
- 跑 5 分钟短生命周期 JWT 过期返 **`HTTP 401 token_expired`**（需要像 `OkHttp Authenticator` 一样自动拿 `refresh_token` 续签并无缝重试当页！）；
- 本地电脑时间跟服务器差了 35 秒，狂返 **`HTTP 401 clock_skew`**（需要先向 `/api/mobile/time` 做 RTT 时钟偏移校准！）；
- 超时重试当页时不小心复用了上一次生成的 `X-Nonce`，被服务端直接打回 **`HTTP 409 replay_detected`**（`AC22`）！

#### 【最小原材料】
1. 服务端授时接口、刷新 Token 接口与业务接口的脱敏交互契约（状态码：`401 token_expired`、`401 clock_skew`、`409 replay_detected`）；
2. 你现有的单页采集核心函数（20–60 行，已脱敏）。

#### 【直接复制给 AI 的提示词】
````text
我的移动端爬虫在单页测试正常，但长任务翻页遇到了【短 JWT 过期 401 / 本地时钟漂移 401 / 重试复用 X-Nonce 报 409】三大稳定性痛点！
请参考本仓库 `05_android_reverse/cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/` 与 `challenges/challenge_22_okhttp_clock_skew_and_nonce.py`，帮我重构为具备 Android `OkHttp CookieJar + Authenticator` 同级弹性的 Python 会话客户端！

【脱敏认证与防重放接口契约】
- 授时接口（可选）：`【例如 GET /api/mobile/time 返回 {"server_time_ms": ...}】`
- 刷新接口：`【例如 POST /api/auth/refresh，使用 refresh_token 换取新 access_token】`
- 业务请求头要求：`【例如 Authorization: Bearer <jwt> | X-Timestamp | X-Nonce (一次性UUID) | X-App-Sign】`
- 服务端错误码：`【401 token_expired / 401 clock_skew / 409 replay_detected】`

【请严格实现以下 4 大弹性机制】
1. **RTT 时钟偏移校准器**：启动时（及遇到 `clock_skew` 时）计算 `offset_ms = server_time_ms - (t0 + t1) // 2`，后续所有签名时间戳均取 `int(time.time() * 1000) + offset_ms`；
2. **`OkHttp Authenticator` 式无感续签（加防死循环锁！）**：拦截 `401 token_expired` 自动调用 `/api/auth/refresh` 更新内存 JWT 与 CookieJar，并**仅自动重试当页 1 次**（若并发采集，用异步/线程锁防“10 个协程同时把同一个 `refresh_token` 刷爆”！）；
3. **每次尝试必换新 `X-Nonce` + 重新签名（避开 `AC22` 坑！）**：任何重试（含 401 续签后重试、429 退避重试）**必须生成全新 `uuid4().hex` 并重新计算 `X-App-Sign`**，彻底消灭 `HTTP 409 replay_detected`！
4. **给出可验证的 4 项模拟自测**：覆盖本地慢钟触发校准、复用 nonce 触发 409 告警、第 3 页自动 401 续签无感恢复、以及无硬编码凭据读取（全部走 `.env`）！
````

#### 【实战避坑提醒】
- **重试机制头号反坑**：千万别在 `for attempt in range(3):` 循环**外面**算好 `headers`（含 `X-Nonce` 和 `X-Timestamp`）然后循环里傻傻重发同一个 `headers`！**生成 `X-Nonce`、取校准时间、计算 `X-App-Sign` 这三步必须永远放在每一次重试尝试的循环内部！**

---

### 模板 G5 · 多 App 插件化签名 SDK（`AppSignerRegistry`）工程化重构与客户交付打包

#### 【使用时机】
当你同时接手了多个移动端合规数据采集单——客户 A 是政务双国密 App（`SM3 + SM4`）、客户 B 是现代 Kotlin App（`AES-256-GCM + Gson null 过滤`）、客户 C 需要走本地 iOS/Android RPC 网关——与其维护 5 套互相复制粘贴的混乱脚本，不如照着仓库第 30 关压轴架构 **`A30` (`AppSignerRegistry`)**，一次性抽成**多 App 插件化签名 SDK + `01_crawler_starter` 标准化交付流水线**！

#### 【最小原材料】
1. 需要统一纳管的 2–4 个 App 签名/解密协议摘要（例如 `gov_guomi` / `kotlin_gcm` / `ios_rpc`）；
2. 每个 App 的现有脱敏核心加解密片段与甲方要求的 Excel 中文表头字段。

#### 【直接复制给 AI 的提示词】
````text
我现在同时维护多个合规移动端数据采集项目，想参考本仓库第 30 关毕业压轴项目 `05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/`（`app_signer_registry.py` + `01_crawler_starter` 交付），将零散脚本重构为可扩展的【多 App 插件化逆向签名 SDK (`AppSignerRegistry`)】！

【需要统一纳管的 App 插件清单（已脱敏）】
1. `gov_guomi`：【例如：纯 Python SM3 签名 + SM4-CBC Base64.NO_WRAP 响应解密】
2. `kotlin_gcm`：【例如：纯 Python Kotlin null-omitted JSON + AES-256-GCM (ct||tag16 + AAD)】
3. `ios_rpc`：【例如：对接本地 `LocalMockRpcBridge` / Frida RPC 网关计算 iOS CCHmac 签名】

【请严格按以下 4 项工程架构输出】
1. **统一插件抽象与装饰器注册**：定义 `BaseAppSigner`（统一暴露 `sign_request(req)`、`decrypt_response(resp)`、`close()`），用 `@AppSignerRegistry.register("<app_id>")` 注册新 App，新增第 4 个 App 时**零修改调度主循环与导出层**；
2. **上下文管理器与零资源泄漏**：用 `with AppSignerRegistry.session(...) as registry:` 自动释放所有 RPC 连接/子进程，退出后断言无残留连接与临时文件；
3. **直连 `01_crawler_starter` 商业清洗导出（严禁改写其 `utils/` 底座！）**：为每个 App 输出经过 `cleaners` 清洗、按主键去重、`TEXT_COLUMNS` 防长 ID 科学计数法的美化 `.xlsx` + `.csv` + `.json` + 质量报告；
4. **交付前自动化体检与打包命令**：附带每个 App 的 Golden Fixture 回归测试脚本与 `01_crawler_starter/tools/package_delivery.py` 一键脱敏源码交付命令！
````

#### 【实战避坑提醒】
- **交源码单时严禁把其他客户的插件打包进去！** 插件化 SDK 的最大好处就是按客户隔离：给客户 A 交源码时，只导出 `registry_core.py` + `plugins/app_a.py` + 对应 `.env.example`，既保持代码优雅专业，又 100% 守护各客户之间的商业隔离！

---

### 模板 G6 · 30 关安卓/iOS 毕业大满贯：8 关离线仿真台 Drills 7–8 教练 + 移动端逆向模拟面试官与接单估价复盘

#### 【使用时机】
你已经用 [18 模板 M1](./18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md#模板-m1--配合-6-关离线安卓逆向仿真工作台05_android_reverseplayground的实时零真机陪练教练) 打通了离线安卓仿真工作台 Drills 1–6，现在要攻克全新升级的 **Drills 7–8（Flutter `jsonEncode` + Mobile gRPC 5B 帧头 & iOS Swift `CryptoKit` `SealedBox.combined`）**，并在完成全部 **30 关实战靶场（`A1`–`A30`）+ 25 关排错场（`AC01`–`AC25`）** 后，开启毕业终极模拟面试与自由职业接单估价复盘！

```powershell
# 启动升级版 8 关 100% 离线零真机安卓/iOS 仿真工作台（http://127.0.0.1:8766）：
.\.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py
```

#### 【最小原材料】
1. 勾选你要开启的模式（模式 A：仿真台 Drills 7–8 实时陪练 / 模式 B：30 关毕业技术模拟面试官 / 模式 C：自由职业历史询盘估价与交付复盘）；
2. 若选模式 A，贴出你在 `http://127.0.0.1:8766` Drills 7–8 看到的页面日志；若选模式 B/C，贴出你最熟悉的 3–5 个方向（如国密/Unidbg/Kotlin GCM/Swift CryptoKit/多 App SDK）。

#### 【直接复制给 AI 的提示词】
````text
我已完成本仓库 Android & iOS 全栈 30 关训练体系（`05_android_reverse`: `A1`–`A30` 30 个靶场、`AC01`–`AC25` 25 关排错题、8 关离线仿真台、`docs/00`–`08` 9 册手册，配套 `03_prompts/14`–`19`）。
请按我勾选的毕业冲刺模式对我进行 1 对 1 辅导：

【选择模式（可单选或组合）】
- [ ] **模式 A · 8 关离线仿真台 Drills 7–8 实时陪练**（【选择：Drill 7 Flutter jsonEncode + Mobile gRPC 5B帧头 / Drill 8 iOS Swift CryptoKit SealedBox.combined 字节切片】— 每次只给 1 步操作提示，严禁剧透通关参数！）
- [ ] **模式 B · 安卓/iOS 逆向高级面试官（5 轮连环深挖）**（覆盖：APK/AXML/DEX/ELF 结构、Java 有符号 byte 与 UTF-16、Smali/Frida/Unidbg 线程池化、LSPosed 动态 ClassLoader、Kotlin GCM/Swift CryptoKit、以及严格合规边界！）
- [ ] **模式 C · 自由职业接单估价与架构复盘顾问**（给出 3 道真实风格的移动端商业询盘模拟题，考我 3 分钟内给出红黄绿灯裁决、最高 ROI 路线、隐藏雷区与合理报价区间，再犀利点评！）

【我当前的页面状态或个人优势技能（如实填写）】
- 【粘贴 Drill 7/8 页面提示，或你最拿手的 3~5 个移动端技术栈】

【严格要求】
1. 全程保持 100% 合规专业视角（严禁涉及任何验证码破解、商业加固脱壳攻击、游戏外挂/DRM 解除或隐私数据采集）；
2. **交互式推进**：无论选哪种模式，**每次只抛 1 步操作或 1 道面试/估价题**，等我亲手回答后再打分、指出盲点并关联回仓库对应的 `A1`–`A30` / `AC01`–`AC25`！
````

#### 【实战避坑提醒】
- **用“讲得清坑点”证明你是真高手**：不管是进大厂面试还是跟甲方聊高客单价项目，能随口讲清 **“为什么 Flutter 不走系统代理、为什么 Java `byte[]` 中文会挂、为什么 Unidbg 必须池化、为什么看到商业强加固 30 秒就主动提醒客户换合规方案”**，信任度瞬间拉满！

---

## 二、`03_prompts/` 全仓库 20 册 AI 提示词总典（`00`–`19`）大满贯全景图

至此，本仓库 `03_prompts/` 已圆满建成 **20 册完整闭环的 AI 辅助爬虫与全栈逆向提示词总库**——左手 **Web JS 逆向 65 关 (`02_js_reverse/`)**，右手 **Android & iOS 移动端逆向 30 关 (`05_android_reverse/`)**，底座直连 **商业交付脚手架 (`01_crawler_starter/`)**！

| 领域 | 编号 | 提示词手册 | 核心武器 |
| :---: | :---: | :--- | :--- |
| **通用接单** | **`00`** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) | 红黄绿灯接单矩阵、30 秒识红灯、防翻车 5 铁律 |
| **通用接单** | **`01`** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) | 脚手架约束头 + 常规静态/API/监听/清洗/安检 |
| **Web JS (65 关)** | **`02`** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) | 黄金 4 步法 + 11 套核心 JS 积木模板 + `spa2` 演练 |
| **Web JS** | **`03`** | [03_JS逆向分场景AI实战案例集.md](./03_JS逆向分场景AI实战案例集.md) | 60 秒脱敏 + 6 大 Web 多轮剧本 + 8 大纠偏追问 |
| **Web JS** | **`04`** | [04_JS逆向AI提示词速查卡与报错急救手册.md](./04_JS逆向AI提示词速查卡与报错急救手册.md) | 1 分钟选卡 + 15 大 JS 报错急救包 + 5 分钟报价 |
| **Web JS** | **`05`** | [05_AI逆向高阶工程与架构协同提示词.md](./05_AI逆向高阶工程与架构协同提示词.md) | H1–H8：WebCrypto/二进制/GraphQL/JWT/高并发交付 |
| **Web JS** | **`06`** | [06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md](./06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md) | `Copy as cURL` → `curl_to_spec.py` → 5 行业流水线 |
| **Web JS** | **`07`** | [07_AI逆向架构师指南_复杂前端排障与团队SOP.md](./07_AI逆向架构师指南_复杂前端排障与团队SOP.md) | A1–A6（Vite/SSE/Multipart/时钟/MsgPack）+ M1–M3 SOP |
| **Web JS** | **`08`** | [08_AI辅助代码精读与逐行反编译提示词指南.md](./08_AI辅助代码精读与逐行反编译提示词指南.md) | T1–T5 逐行精读反编译 + T6 Web 苏格拉底私教 |
| **Web JS** | **`09`** | [09_AI逆向进阶协议与浏览器联调实战提示词.md](./09_AI逆向进阶协议与浏览器联调实战提示词.md) | P1 离线 F12 教练（Drills 1–4）+ SigV4/ECDSA/WASM |
| **Web JS** | **`10`** | [10_AI逆向非标算法与全栈50关毕业提示词总典.md](./10_AI逆向非标算法与全栈50关毕业提示词总典.md) | F1–F4（NDJSON/指纹观测/gRPC-Web/RC4/XXTEA）+ Drills 5–8 + F6 |
| **Web JS** | **`11`** | [11_AI逆向HAR整站分析与改版热修提示词手册.md](./11_AI逆向HAR整站分析与改版热修提示词手册.md) | R1 整站 HAR + PKCE/Ed25519/CFB-128/ZigZag + 改版热修 + Drills 9–10 |
| **Web JS** | **`12`** | [12_AI逆向盲测解密与插件化多站交付提示词指南.md](./12_AI逆向盲测解密与插件化多站交付提示词指南.md) | S1 `cipher_trial` 盲测 + JWE/scrypt/SVG + 插件化 SDK + 14 天课表 |
| **Web JS** | **`13`** | [13_AI逆向AST多Pass流水线与冷门认证提示词指南.md](./13_AI逆向AST多Pass流水线与冷门认证提示词指南.md) | W1 `ast_workbench` 7-Pass + SHA3/EtM/RawDeflate/Digest + 质检包 |
| **Android/iOS (30 关)** | **`14`** | [14_安卓逆向专项AI提示词库.md](./14_安卓逆向专项AI提示词库.md) | 移动端黄金 4 步法 + 红黄绿灯 + 12 套模板 + `SignUtil` 演练 |
| **Android/iOS** | **`15`** | [15_安卓逆向高频报错AI急救与选型速查卡.md](./15_安卓逆向高频报错AI急救与选型速查卡.md) | 1 分钟路由 + 15 大安卓报错急救包 + 5 分钟 App 报价 |
| **Android/iOS** | **`16`** | [16_安卓逆向分场景AI多轮实战案例集.md](./16_安卓逆向分场景AI多轮实战案例集.md) | 60 秒脱敏 + 6 大移动端多轮剧本 + 8 大纠偏话术 |
| **Android/iOS** | **`17`** | [17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md](./17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md) | U1–U2（Unidbg 池化/LSPosed 动态类）+ Kotlin/Gzip+PB/分布式 + U6 |
| **Android/iOS** | **`18`** | [18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md](./18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md) | M1 仿真台 Drills 1–6 + Flutter/gRPC/WS/MultiDex/魔改 SO/Swift |
| **Android/iOS** | **`19`** | **本文件 (`19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md`)** | G1 抓包脱敏体检 + RN/Unity认知/CookieJar/多App SDK + Drills 7–8 毕业面试 |

### 30 关大满贯一键自检与实战命令

```powershell
# 1. 一键运行 App 抓包体检与 100% 设备号/凭证脱敏神器自测
.\.venv\Scripts\python.exe 05_android_reverse\toolkit\mobile_capture_triage.py --self-test

# 2. 启动升级版 8 关 100% 离线零真机安卓/iOS 仿真工作台（http://127.0.0.1:8766）
.\.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py

# 3. 全套 30 个免真机安卓/iOS 实战靶场一键回归（A1–A30）
.\.venv\Scripts\python.exe 05_android_reverse\tools\run_all_android_cases.py

# 4. 挑战全套 25 关安卓/iOS 真实 Bug 排错场（--mode=buggy 自测 / --mode=solution 核对）
.\.venv\Scripts\python.exe 05_android_reverse\challenges\grade_android_challenges.py --mode=buggy

# 5. 安卓模块终极健康体检（9 册文档 / 8 关仿真台 / 8 大工具 / 10 Frida 脚本 / 30 靶场 / 25 闯关 / 6 册提示词）
.\.venv\Scripts\python.exe 05_android_reverse\tools\android_doctor.py --full
```

- **App 抓包体检神器、8 关离线仿真台与专题手册**：[`mobile_capture_triage.py`](../05_android_reverse/toolkit/mobile_capture_triage.py) · [`playground/README.md`](../05_android_reverse/playground/README.md) · [`08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md`](../05_android_reverse/docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md) · [`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- **Android Wave 5 收官 4 大毕业靶场 (`A27`–`A30`)**：[A27 React Native与Hermes双签](../05_android_reverse/cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md) · [A28 Unity IL2CPP结构与公开榜单协议](../05_android_reverse/cases/A28_android_unity_il2cpp_metadata_study_lab/README.md) · [A29 OkHttp CookieJar与JWT续签防重放](../05_android_reverse/cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md) · [A30 30关多App插件化SDK毕业大满贯](../05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md)
- **25 关交互排错场 (`AC01`–`AC25`) 与模块总首页**：[`05_android_reverse/challenges/README.md`](../05_android_reverse/challenges/README.md) · [`05_android_reverse/README.md`](../05_android_reverse/README.md)
