# 安卓逆向 Unidbg、Xposed 与毕业交付提示词指南（`A15`–`A20` + 20 关大满贯）

> **定位**：庆祝 `05_android_reverse/` 正式迈入 **「20 个本地免真机实战靶场 (`A1`–`A20`) + 15 关安卓真实排错题 (`AC01`–`AC15`) + 10 套只读 Frida 脚本 (`01`–`10`) + 7 大纯 Python 逆向工具 + 7 册深度手册 (`docs/00`–`06`) + 4 册移动端 AI 提示词 (`14`–`17`)」毕业大满贯里程碑** 的高阶工程与变现总指南！
> - **模板 U1–U2**：把 Unidbg 补环境升级为**多线程池化 SpringBoot HTTP 微服务**（杜绝 Unicorn 并发踩踏崩溃），把 Xposed/LSPosed 升级为**支持 MultiDex `Application.attach` 动态 `ClassLoader` 的 7×24 手机常驻网关**（`docs/05`、`A6`、`A7`、`A12`）；
> - **模板 U3–U4**：直击 2026 现代移动端高频协议——**Kotlin 协程 (`invokeSuspend` / `this.label`) + `AES/GCM/NoPadding` + Gson `null` 过滤**（`A17`、`AC11`、`AC14`）以及 **OkHttp `Gzip + Protobuf` 二进制流 + `SharedPreferences` `/device/register` 动态密钥链**（`A15`、`A16`、`AC12`）；
> - **模板 U5**：对应课程第 30 讲与第 20 关压轴架构——把签名微服务接入 **类 Scrapy-Redis 分布式去重队列 + `asyncio` 并发限速 + `01_crawler_starter` 美化 Excel 交单**（`A19`、`A20`）；
> - **模板 U6**：开启 **「苏格拉底式安卓逆向私教模式」** 联动 [`android_study_tracker.py`](../05_android_reverse/tools/android_study_tracker.py) 与 [20 天打卡表](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)，并一键包装高含金量**安卓逆向求职简历 / 模拟面试 / 自由职业作品集**！
> - 配套深度手册：[`05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md`](../05_android_reverse/docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md) · [`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)

---

## 一、6 套 Unidbg、Xposed、现代协议与毕业变现提示词模板（`U1`–`U6`）

> **安全与合规底线**：所有粘贴给 AI 的抓包、Unidbg 日志、反编译片段与测试样本务必先行脱敏（**严禁粘贴真实用户 Cookie/Token、生产私钥、IMEI/OAID 或本机盘符路径**）；本指南所有模板严格限定于**合法公开数据工程、合规接单交付与原理学习研究**，**严禁用于验证码破解、商业强加固脱壳攻击、SSL Pinning 绕过利用、付费 DRM/游戏外挂或隐私采集**。

---

### 模板 U1 · Unidbg `AbstractJni` 10 大高频补环境回调与 SpringBoot 并发线程池化改造

#### 【使用时机】
你在本地单线程里终于把 Unidbg 跑通了，但面临两大真实工业化痛点：
1. 换一台机器或触发新业务接口时，Unidbg 陆续抛出常见的 10 大系统 JNI 回调缺失（`getPackageName` / `getPackageManager` / `getPackageInfo` / `Signature` / `System.currentTimeMillis` / `UUID` / `Settings.Secure` / `AssetManager` / `File` / `Build`）；
2. 一旦把 Unidbg 挂进 SpringBoot 对外接并发请求，**2 个线程同时调同一个 `AndroidEmulator` 瞬间 SIGSEGV 崩溃**！用这套模板一步升级为**线程安全的 `ArrayBlockingQueue` 池化 HTTP 微服务**！

#### 【最小原材料】
1. 你当前能单线程跑通（或刚报错）的 Unidbg `AbstractJni` 核心 Java 代码（40–120 行）；
2. 当前遇到的真实 `UnsupportedOperationException` 报错栈（前 15 行）与目标并发需求（例如 QPS 10–30、仅限 `127.0.0.1` 调用）。

#### 【直接复制给 AI 的提示词】
````text
我正在把合法公开数据采集用的 Unidbg SO 签名模块从“单线程 Demo”升级为“生产可用的线程安全 HTTP 签名微服务”（参考本仓库 `05_android_reverse/docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md`、`cases/A6_unidbg_emulation_http_service_lab/` 与 `cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/`）。

【我当前的 Unidbg Runner 核心代码（40~120 行）】
```java
【粘贴继承 AbstractJni 的 Unidbg 核心类】
```

【当前待修复的缺失 JNI 报错栈（若已单线程跑通则写“单线程已跑通，直接做并发池化”）】
```text
【粘贴最近 1 条 UnsupportedOperationException 报错栈】
```

【请严格按以下 4 项工程规范输出】
1. **报错驱动的最小 `AbstractJni` 补丁**：若贴了缺失报错，只针对当前这一条精确 JNI 签名给出最小覆写分支（严格对照 10 大高频回调返回正确的 `StringObject` / `ByteArray` / `DvmObject`，**严禁盲补上百行假环境或生成反作弊/风控对抗逻辑**）；
2. **`ArrayBlockingQueue` 固定对象池并发隔离**：
   - 严禁多线程共享同一个 `AndroidEmulator` 实例！
   - 封装一个 `UnidbgWorkerPool`（池大小可配置如 `poolSize = 2~4`）：请求到达时 `borrowObject(timeout)` 借出空闲实例，在 `try ... finally` 中必定归还，杜绝内存踩踏与死锁；
3. **安全本地 HTTP 网关端点**：
   - 仅绑定 `127.0.0.1:<port>`（暴露 `GET /health` 与 `POST /unidbg/sign`），包含参数校验、超时熔断与干净关机销毁 `emulator.close()` 钩子；
4. **Python 并发压测自检脚本**：给我一段 10 行 Python `concurrent.futures` 脚本，验证 8 并发连续发 20 次签名 0 崩溃、且返回值与单线程基准 100% 一致！
````

#### 【实战避坑提醒】
- **内存与池大小黄金比例**：每个 64 位 Unidbg `AndroidEmulator` 实例约占 80–200MB 内存，**池大小设成 `2–4` 个就足以轻松撑起每秒几十到上百次签名**（单次签名通常 2–15ms），千万别把池大小设成 `50` 把服务器内存打爆！
- **别忘释放局部 JNI 引用**：在循环高频调用 `callStaticJniMethodObject` 后，及时清理不再使用的局部 `DvmObject` / 临时参数引用，避免跑满 24 小时后缓慢 OOM！

---

### 模板 U2 · Xposed / LSPosed `Application.attach` 动态 `ClassLoader` + 手机端常驻 RPC 模块生成

#### 【使用时机】
你的 Xposed/LSPosed 模块在简单单 DEX App 上一钩就中，但遇到**多 DEX（MultiDex）或运行期动态加载业务插件类的合法 App** 时，`handleLoadPackage` 一启动直接炸出 **`ClassNotFoundException`**！原因是模块在 `handleLoadPackage` 触发得太早，目标业务类还没被真正的 `ClassLoader` 加载进来——需要改在 **`Application.attach(Context)` 之后拿到真正的 `context.getClassLoader()` 再下 Hook 并拉起本地常驻 RPC 网关**！

#### 【最小原材料】
1. 目标 App 包名、主进程名、以及在 `handleLoadPackage` 里报 `ClassNotFoundException` 的目标签名类名与方法签名；
2. 本地 RPC 网关端口规划（如仅监听 `127.0.0.1:8899`，PC 端用 `adb forward` 接入）。

#### 【直接复制给 AI 的提示词】
````text
我在编写 Xposed / LSPosed 手机端持久化本地 RPC 模块时，在 `handleLoadPackage` 中直接 `findClass` 报了 `ClassNotFoundException`（疑似 MultiDex / 插件化延迟加载导致 `ClassLoader` 时机过早）！
请参考本仓库 `05_android_reverse/docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md` 与 `cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/XposedRpcEntry.java`，帮我升级为支持【`Application.attach` 动态 `ClassLoader` + 防重入常驻 HTTP RPC 网关】的稳定模块！

【目标 App 与签名方法信息（已脱敏）】
- 包名与主进程名：`【例如 com.demo.portal】`
- 延迟加载的目标类名与方法：`【例如 com.demo.plugin.SignEngine.sign(String body, long ts)】`
- 方法类型：`【static 静态方法 / 需缓存的实例方法】`
- 期望本地端口：`【127.0.0.1:8899】`

【请严格按以下 4 项输出代码与部署自检清单】
1. **延迟挂钩 `Application.attach(Context)` 获取真实 `ClassLoader`**：
   - 在 `handleLoadPackage` 中先严格校验 `lpparam.packageName` 与主进程名；
   - Hook `android.app.Application.attach(Context.class)` 的 `afterHookedMethod`，用 **`((Context) param.args[0]).getClassLoader()`** 去定位目标签名类（避免 `ClassNotFoundException`！）；
2. **单实例常驻轻量 HTTP RPC 网关**：
   - 用 `AtomicBoolean` 防止重复启动导致的 `BindException`；
   - 严格仅绑定 `127.0.0.1`，暴露 `GET /health` 与 `POST /xposed/sign`，所有反射调用加 `try/catch` 返回清晰 JSON 错误码（绝不让一次参数异常把宿主 App 搞闪退！）；
3. **严格合规约束**：仅用于合法公开数据工程的已定位本地签名函数封装，不生成任何绕过商业风控、强加固脱壳或越权修改代码；
4. **Windows PowerShell `adb forward` 转发 + Python 联通自检命令**。
````

#### 【实战避坑提醒】
- **多进程 App 最常见的 `BindException` 坑**：很多大型 App 同时开着主进程 `com.demo.app`、推送进程 `com.demo.app:push`、WebView 进程 `com.demo.app:webview`——`handleLoadPackage` 会对每个进程都执行一次！**务必判断 `lpparam.processName.equals(lpparam.packageName)` 只在主进程里起端口**，否则子进程一启动就抢端口报错！

---

### 模板 U3 · 现代 Kotlin 协程 (`invokeSuspend` / `this.label`) + `AES/GCM/NoPadding` + Gson `null` 过滤还原

#### 【使用时机】
2026 年新建的主流 Android App 几乎 80% 都是 **Kotlin + Coroutines（协程）+ `AES/GCM/NoPadding` + Gson** 写的！用 JADX 打开反编译出来的代码你会看到两个把纯 Java 新手看懵的画面：
1. 业务方法变成了满屏 `ContinuationImpl`、`this.label` 和 `switch (i)`（其实是 Kotlin `suspend fun` 编译后的状态机！）；
2. 即使你把 `AES-256-GCM` 算法写对了，服务端依然狂返 `HTTP 403`——因为 **① Java `Cipher("AES/GCM/NoPadding").doFinal()` 把 16 字节 `AuthTag` 拼在了密文末尾**（`AC11`），**② Kotlin Gson 序列化默认丢弃值为 `null` 的字段，而你的 Python `json.dumps` 却把 `"remark":null` 原样发了出去**（`AC14`）！

#### 【最小原材料】
1. JADX 反编译出的 Kotlin 协程类 `invokeSuspend(Object obj)` 片段（40–120 行）以及 `AES/GCM/NoPadding` / `GCMParameterSpec` 调用代码；
2. 1 组脱敏测试样本（含至少 1 个可选 `null` 字段的数据模型 + 12 字节 IV + AAD + Base64 密文 + 期望签名）。

#### 【直接复制给 AI 的提示词】
````text
我遇到了现代 Kotlin 协程 App，JADX 反编译满屏 `invokeSuspend` + `switch (this.label)`，而且它使用了 `AES/GCM/NoPadding` 与 Kotlin Gson 序列化！
请参考本仓库 `05_android_reverse/cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/`、`challenges/challenge_11_android_aes_gcm_tag_and_aad.py` 与 `challenge_14_kotlin_null_and_enum_serialize.py`，帮我剥离协程状态机外衣并 100% 字节级还原为纯 Python！

【JADX 反编译出的 Kotlin 协程与加密片段（40~120 行）】
```java
【粘贴 invokeSuspend / ContinuationImpl 与 Cipher("AES/GCM/NoPadding") 核心代码】
```

【脱敏对拍样本】
- 数据对象（注意标出哪些字段为空/null）：`【例如 {"page":1,"keyword":"手机","remark":null}】`
- IV (12B) / AAD / 密文或签名真值：`【...】`

【请严格按以下 4 步拆解与实现】
1. **剥离 Kotlin 协程状态机（还原成 10 行顺序伪代码）**：把 `label == 0 -> 1 -> 2`、`ResultKt.throwOnFailure`、`Intrinsics.checkNotNullParameter` 还原成直观的顺序业务步骤（请求前准备 → 加密 → 调 API → 解密）；
2. **精准排查 2 大 Kotlin/Android 必踩坑**：
   - **Gson `null` 过滤坑（`AC14`）**：确认 App 侧 Gson 未开 `serializeNulls()` 时，Python 侧在序列化签名前必须递归剔除值为 `None` 的键（`{k: v for k, v in d.items() if v is not None}`），并用 `separators=(",", ":"), ensure_ascii=False` 对齐；
   - **Java `AES/GCM/NoPadding` 尾部 16B Tag 与 AAD 坑（`AC11`）**：Java `doFinal()` 返回的是 `ciphertext || tag16`，Python `pycryptodome` 加密后必须手动拼接 **`ct + tag`**，解密前必须手动切片 **`ct, tag = raw[:-16], raw[-16:]`**，并按相同顺序调用 **`cipher.update(aad)`**！
3. **纯 Python 双向加解密实现与双样本断言**（包含 `null` 字段与篡改 AAD/Tag 触发验签失败的反向断言）；
4. 如果需要动态印证，附带最小只读 Frida Hook `GCMParameterSpec` 与 `Cipher.updateAAD` 的 10 行观察思路。
````

#### 【实战避坑提醒】
- **看 Kotlin 协程反编译的极简心法**：遇到 `switch (this.label)` 别慌，**只看 `case 0:`（第一次挂起前的逻辑）和 `case 1:`（拿到上一步异步结果后的逻辑）**，把所有 `COROUTINE_SUSPENDED`、`L$0`/`L$1` 存状态字段直接脑内跳过，1 分钟就能读出完整业务流！
- **别忘检查 Kotlin `Enum` 序列化**：Kotlin/Gson 默认把枚举序列化为枚举名大写字符串（如 `"DESC"`），而如果加了 `@SerializedName("desc")` 则是小写——对照抓包样本一眼就能核实！

---

### 模板 U4 · OkHttp `Gzip + Protobuf` 二进制协议与 `SharedPreferences` 动态密钥链还原

#### 【使用时机】
抓高频流媒体/电商/出行 App 时，你常常同时碰到两大现代工程设计：
1. **找不到硬编码密钥（`A15`）**：JADX 里翻遍了也没找到固定 AES Key，原来 App 首次启动会先调 `POST /api/device/register`，把服务端下发的动态 `deviceId` 与 `encSeed` 存在手机本地 **`SharedPreferences`（`*.xml`）** 里，后续请求再从中取出派生会话密钥！
2. **省流量二进制封包（`A16`）**：请求头带着 `Content-Type: application/x-protobuf` + `Content-Encoding: gzip` + `X-Proto-Sign`，你把压缩后的 Gzip 字节拿去算签名，服务端秒拒 **`HTTP 403 proto_sign_mismatch`**（因为 App 是在 **Gzip 压缩之前** 对裸 Protobuf 字节签名的！`AC12`）。

#### 【最小原材料】
1. 若为动态密钥链：[`09_sharedpreferences_and_sqlite_observer.js`](../05_android_reverse/toolkit/frida_scripts/09_sharedpreferences_and_sqlite_observer.js) 抓到的脱敏 `SharedPreferences` 读写键名 + `/device/register` 接口与 `DeviceSessionStore` 核心 JS/Java（30–80 行）；
2. 若为 Gzip+Protobuf：脱敏后的 1 条请求/响应二进制 Hex（解压后）+ `ProtoOkHttpClient` 拦截器里签名与 Gzip 压缩的先后顺序片段（20–60 行）。

#### 【直接复制给 AI 的提示词】
````text
我遇到了现代移动端双组合难题：【勾选：A. `SharedPreferences` + `/device/register` 动态密钥初始化链 / B. OkHttp `Content-Encoding: gzip` + `application/x-protobuf` 二进制双向协议】。
请参考本仓库 `05_android_reverse/cases/A15_android_sharedprefs_and_device_token_lab/`、`A16_android_okhttp_gzip_and_protobuf_wire_lab/` 与 `challenges/challenge_12_okhttp_gzip_before_vs_after_sign.py`，帮我写出完整、无状态硬编码的纯 Python 客户端！

【脱敏协议流程与核心代码片段（30~80 行）】
- 场景 A 初始化链路（如有）：`【例如 POST /api/device/register 返回 {deviceId, encSeed} 写入 SharedPreferences，再派生 AES-128 Key】`
- 场景 B 协议头与 Hex 样本（如有）：`【例如 POST /api/v2/pb-feed | Content-Encoding: gzip | X-Proto-Sign | 脱敏明文样本】`
```java
【粘贴 DeviceSessionStore 或 ProtoOkHttpClient 签名/压缩核心 Java 代码】
```

【请严格按以下 4 项设计与实现】
1. **动态会话状态机（杜绝写死临时设备种子！）**：若含场景 A，实现自动调用 `/device/register` 初始化并在内存中缓存 `deviceId` + 派生密钥的 `MobileSessionManager`（遇到 `401/403` 会话过期支持自动刷新 1 次）；
2. **严格锁定「先编码 → 再签名 → 后 Gzip」管线（避开 `AC12` 坑！）**：
   - 核对签名到底是对 **未压缩原始 Protobuf 字节** 还是 **Gzip 后字节** 计算（标准 OkHttp Gzip 拦截器几乎都在业务签名之后才压缩！）；
   - 响应端先判断 `Content-Encoding: gzip` 或魔数 `1f 8b` 执行 `gzip.decompress()`，再送入零外部依赖的纯 Python Protobuf Wire 解码器；
3. **正反向验证断言**：给出“对 Gzip 后字节误签名会失败、对裸 Protobuf 签名再压缩 100% 通过”与“跳过注册直接请求被拒、注册后连续翻页通过”的自测验证；
4. 给出安全对接 `01_crawler_starter` 的会话初始化钩子写法。
````

#### 【实战避坑提醒】
- **为什么 Gzip 压缩后的字节不能拿来复现跨端签名？** 因为不同系统/不同压缩级别（甚至 Gzip 头部自带的 `mtime` 时间戳字节！）编出来的 Gzip 字节流常常不一样！所以 App 服务端 99% 都是先解压拿到**确定性的裸 Protobuf/JSON 字节**再去验 `X-Proto-Sign`——抓包排查时千万盯紧签名拦截器和 `GzipRequestInterceptor` 谁排在前面！

---

### 模板 U5 · 分布式 App 采集（类 Scrapy-Redis 去重队列 + 签名微服务 + `01_crawler_starter` Excel 交单）架构设计

#### 【使用时机】
对应课程第 30 讲**「Scrapy-Redis 分布式爬虫」**与仓库压轴第 19、20 关（`A19` / `A20`）！当你接下一个 **10 万–100 万条量级的大单**，单线程脚本跑完要 3 天、遇到一次 `HTTP 429` 限流就丢数据，而且还要对接后端的 Unidbg / Xposed 签名微服务，最后把几十万条脏数据清洗、去重导出给甲方——用这套模板一次性设计出**高并发、自动重试、断点续爬、零重复、零进程泄漏**的分布式生产架构！

#### 【最小原材料】
1. 目标规模与瓶颈信息（总页数/任务数、签名方式：纯 Python / Unidbg 池 / Xposed 网关、目标站限流阈值如每秒 5 请求）；
2. 甲方最终交付格式要求（Excel / CSV / JSONL + 质量报告 + 去重主键字段）。

#### 【直接复制给 AI 的提示词】
````text
我接到了一个中大型合规移动端公开数据采集项目，需要参考本仓库 `05_android_reverse/cases/A19_android_scrapy_redis_distributed_pipeline_lab/`（类 Scrapy-Redis 去重队列 + `asyncio` 限速并发 + 429 重试）与 `A20_android_grand_capstone_20th_e2e_lab/`（端到端接入 `01_crawler_starter` 清洗导出），设计一套稳健的生产级架构！

【项目规模与约束条件】
- 预计采集总量与分页方式：`【例如 10 万条公开记录，游标翻页/关键词分片】`
- 签名服务形态：`【选择：纯 Python 签名 / 本地 Unidbg 池化 HTTP 微服务 / LSPosed 本地网关】`
- 目标站限流与容错要求：`【例如控制在 3~5 req/s，遇 HTTP 429 自动退避重试，支持中断后断点续爬】`
- 交付产物要求：`【清洗去重后的中文表头 Excel/CSV + 数据质量报告，主键字段为 item_id】`

【请严格按以下 5 项输出生产架构与核心代码】
1. **三层解耦架构图**：【任务去重队列层（Redis `LPUSH`/`RPOP`/`SADD` 或本地等价持久化队列）】→【异步限速消费 + 签名微服务调用层（`asyncio.Semaphore` + 指数退避重试 429）】→【`01_crawler_starter` 清洗/去重/导出层】；
2. **绝不重复采集 & 绝不丢页机制**：演示如何用 `SADD` 对任务键做入队去重、失败任务带 `retry_count <= 3` 重新入队、超限落盘 `failures.jsonl`；
3. **签名服务背压保护**：若后端是 Unidbg/手机 RPC，控制签名并发上限并与 HTTP 连接池超时严格对齐，防止把签名服务打挂；
4. **无缝复用 `01_crawler_starter`**：严禁改动 `01_crawler_starter/utils/` 公共文件，给出调用 `cleaners`、`JsonlCheckpointStorage`、`DataExporter`（含 `TEXT_COLUMNS` 防长 ID 科学计数法）的干净集成代码；
5. **上线前压测与交付前安检清单**（含 `package_delivery.py` 脱敏打包命令与零进程/零临时文件确认）。
````

#### 【实战避坑提醒】
- **先慢后快，礼貌限速**：哪怕你配了 Redis 分布式队列和 10 个协程消费者，也务必给目标站点设置合理的并发上限与请求间隔（`Semaphore` + 令牌桶/延时），一上来猛打几十并发不仅容易触发 `429` 限流，也违背合规礼貌采集原则！

---

### 模板 U6 · 「苏格拉底式安卓逆向私教模式」+ App 逆向求职面试与自由职业作品集包装

#### 【使用时机】
学完了 30 讲安卓 + 6 讲 iOS 课程、跑通了本仓库 `A1`–`A20` 全套本地免真机靶场与 `AC01`–`AC15` 排错题后，无论你是想**检验自己有没有真正吃透（而不是“复制粘贴党”）**，还是想**立刻冲刺高薪安卓/数据工程师面试或自由职业接单变现**，这套双模式模板帮你完成临门一脚！

```powershell
# 先用仓库学习路由 CLI 查看自己薄弱主题或今日 20 天打卡任务：
.\.venv\Scripts\python.exe 05_android_reverse\tools\android_study_tracker.py --day 1
.\.venv\Scripts\python.exe 05_android_reverse\tools\android_study_tracker.py --topic unidbg
```

#### 【最小原材料】
1. 你选择的模式（模式 A：苏格拉底式盲测私教 / 模式 B：求职简历精修 + 模拟技术面试 / 模式 C：自由职业接单作品集包装）；
2. 你已经亲手跑通并能讲清原理的 3–5 个代表性靶场/技术栈（如 `A1`–`A20` 中的具体项目）。

#### 【直接复制给 AI 的提示词】
````text
我已经系统学习了本仓库的 Android & iOS 逆向体系（覆盖 30 讲安卓 + 6 讲 iOS、`05_android_reverse` 20 个实战靶场 `A1`–`A20`、15 关排错题 `AC01`–`AC15`、10 套 Frida 观察脚本以及 `docs/06` 20 天打卡表）。
请你按我勾选的模式开启【1 对 1 毕业冲刺辅导】：

【我的选择（勾选 1 项或组合）】
- [ ] **模式 A：苏格拉底式安卓逆向私教**（给我出真实 Smali / Frida 报错 / Unidbg 日志 / 跨语言 Diff 诊断题，**严禁直接给答案！** 每次只给 1 条启发提示，逼我自己推理出根因！）
- [ ] **模式 B：求职简历重构 + 严格模拟面试官**（把我的实战提炼为 STAR 量化简历项目，并立刻切换成严格的技术面试官对我连环追问 5 轮核心原理！）
- [ ] **模式 C：自由职业接单作品集与服务清单包装**（打造专业、守法、高信任度的移动端公开数据采集与自动化报表服务主页、分层报价区间与标准化交付样本清单）

【我真正亲手跑通并吃透的技术栈（如实填写，严禁吹牛！）】
1. 【例如：APK/DEX/ELF/AXML 纯 Python 静态体检 + JADX/Smali 阅读 + Java 有符号 byte/Base64.NO_WRAP 精准还原】
2. 【例如：Frida Java 算法助手、Native SO RegisterNatives 观察、Frida RPC 与 Unidbg 池化 HTTP 微服务】
3. 【例如：Kotlin 协程 + AES-GCM、OkHttp Gzip+Protobuf、Xposed/LSPosed 持久化网关与 `01_crawler_starter` 清洗交付】
4. 【例如：iOS ObjC/CCCrypt 跨平台协议观察与严格合规红黄绿灯边界把控】

【严格输出规范】
1. **100% 合规铁律**：所有简历描述、面试回答与接单介绍严禁出现任何灰产词汇（绝不写“破解验证码/绕过商业盾/脱壳攻击/爬隐私”），主打合法公开数据工程、移动端协议分析、高并发稳定性与清晰合规边界意识；
2. **模式 A** 每次只抛 1 道实操诊断题，等我作答再点评；
3. **模式 B** 先输出 3 段高含金量 STAR 项目描述，随后立刻提出第 1 个深度连环追问（覆盖 Java 符号字节 / SO 小端序 / Unidbg 并发安全 / 合规选型）；
4. **模式 C** 输出可直接发客户的《移动端公开数据采集标准化服务与交付清单》（含 MVP 验数、断点续爬、质量报告与 App 升级维护边界）。
````

#### 【实战避坑提醒】
- **面试与接单第一铁律**：简历上写过的每一个词（比如 `Unidbg 线程池化`、`JNI RegisterNatives`、`Kotlin Gson null 过滤`、`SM2 C1C3C2`），面试前都先去 [`docs/06` 20 道自测考卷](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md) 和 `AC01`–`AC15` 排错题过一遍，确保每个细节都能脱口讲出实战踩坑案例！

---

## 二、`03_prompts/` 全仓库 18 册 AI 提示词总体系（`00`–`17`）全景地图

至此，本仓库 `03_prompts/` 已经构筑起 **横跨「通用接单与合规底座（`00`–`01`）+ Web JS 逆向全栈 65 关（`02`–`13`）+ Android & iOS 移动端逆向全栈 20 关（`14`–`17`）」的 18 册终极 AI 提示词知识库**！

### 2.1 通用商业接单与合规总纲（`00`–`01`）

| 编号 | 提示词手册 | 核心武器 | 最佳使用时机 |
| :---: | :--- | :--- | :--- |
| **`00`** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) | 红黄绿灯接单矩阵、30 秒识红灯、防翻车 5 条铁律 | 每次评估任何新单前必看 |
| **`01`** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) | 脚手架约束头 + 常规静态/API/监听/下载/清洗/交付安检 | 80% 常规 Web 单与数据清洗 |

### 2.2 Web JS 逆向专项体系（`02`–`13`，联动 `02_js_reverse/` 65 靶场 + 30 闯关 + 10 关离线 F12）

| 编号 | 提示词手册 | 核心武器 | 最佳使用时机 |
| :---: | :--- | :--- | :--- |
| **`02`** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) | 黄金 4 步法 + 11 套核心 JS 逆向积木模板 + `spa2` 演练 | Web JS 逆向按步骤查标准模板 |
| **`03`** | [03_JS逆向分场景AI实战案例集.md](./03_JS逆向分场景AI实战案例集.md) | 60 秒脱敏清单 + 6 大 Web 商业场景多轮剧本 + 8 大追问 | 第一次跟 AI 多轮配合做 Web 单 |
| **`04`** | [04_JS逆向AI提示词速查卡与报错急救手册.md](./04_JS逆向AI提示词速查卡与报错急救手册.md) | 1 分钟选卡 + 15 大 JS 报错急救包 + 5 分钟报价评估 | Web 报错急救 / 接单估工时 |
| **`05`** | [05_AI逆向高阶工程与架构协同提示词.md](./05_AI逆向高阶工程与架构协同提示词.md) | H1–H8：WebCrypto/二进制/GraphQL/JWT/高并发/单测交付 | 升级高并发与工业级交付 |
| **`06`** | [06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md](./06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md) | `Copy as cURL` → `curl_to_spec.py` → 5 大行业流水线 | 拿到单接口 60 秒标准化发车 |
| **`07`** | [07_AI逆向架构师指南_复杂前端排障与团队SOP.md](./07_AI逆向架构师指南_复杂前端排障与团队SOP.md) | A1–A6（Vite/SSE/Multipart/时钟/MsgPack）+ M1–M3 SOP | 现代前沿架构与多老单维护 |
| **`08`** | [08_AI辅助代码精读与逐行反编译提示词指南.md](./08_AI辅助代码精读与逐行反编译提示词指南.md) | T1–T5 逐行精读反编译 + T6 Web 苏格拉底私教模式 | 看懂混淆 JS、练成独立功底 |
| **`09`** | [09_AI逆向进阶协议与浏览器联调实战提示词.md](./09_AI逆向进阶协议与浏览器联调实战提示词.md) | P1 离线 F12 靶场教练（Drills 1–4）+ SigV4/ECDSA/WASM | F12 实操与企业进阶密码协议 |
| **`10`** | [10_AI逆向非标算法与全栈50关毕业提示词总典.md](./10_AI逆向非标算法与全栈50关毕业提示词总典.md) | F1–F4（NDJSON/指纹观测/gRPC-Web/RC4/XXTEA）+ Drills 5–8 + F6 | 冷门非标单与 Web 逆向求职 |
| **`11`** | [11_AI逆向HAR整站分析与改版热修提示词手册.md](./11_AI逆向HAR整站分析与改版热修提示词手册.md) | R1 整站 HAR 分析 + PKCE/Ed25519/CFB-128/ZigZag + 改版热修 + Drills 9–10 | 整站抓包筛靶与 `v1→v2` 救火 |
| **`12`** | [12_AI逆向盲测解密与插件化多站交付提示词指南.md](./12_AI逆向盲测解密与插件化多站交付提示词指南.md) | S1 `cipher_trial` 盲测封装 + JWE/scrypt/SVG + 插件化 SDK + 14 天课表 | 1 秒盲测解密与多站架构升级 |
| **`13`** | [13_AI逆向AST多Pass流水线与冷门认证提示词指南.md](./13_AI逆向AST多Pass流水线与冷门认证提示词指南.md) | W1 `ast_workbench` 7-Pass + SHA3/EtM/RawDeflate/Digest + 质检包 | 多层混淆反编译与交单质检 |

### 2.3 Android & iOS 移动端逆向专项体系（`14`–`17`，联动 `05_android_reverse/` 20 靶场 + 15 闯关 + 10 脚本）

| 编号 | 提示词手册 | 核心武器 | 最佳使用时机 |
| :---: | :--- | :--- | :--- |
| **`14`** | [14_安卓逆向专项AI提示词库.md](./14_安卓逆向专项AI提示词库.md) | 移动端黄金 4 步法 + 红黄绿灯 + 12 套核心模板 + `SignUtil` 演练 | 安卓/iOS 逆向按步骤查标准模板 |
| **`15`** | [15_安卓逆向高频报错AI急救与选型速查卡.md](./15_安卓逆向高频报错AI急救与选型速查卡.md) | 1 分钟症状路由 + 15 大安卓报错急救包 + 5 分钟 App 报价评估 | 安卓报错急救 / App 询盘报价 |
| **`16`** | [16_安卓逆向分场景AI多轮实战案例集.md](./16_安卓逆向分场景AI多轮实战案例集.md) | 60 秒脱敏清单 + 6 大移动端商业多轮剧本 + 8 大纠偏话术 | 实战跟 AI 多轮配合做移动端单 |
| **`17`** | **本文件 (`17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md`)** | U1–U2（Unidbg 池化/LSPosed 动态类加载）+ U3–U5（Kotlin/Gzip+PB/分布式）+ U6 私教与求职 | 高阶移动端工程部署与毕业变现 |

### 2.4 Android 20 关大满贯一键自检与实战入口

```powershell
# 1. 运行纯 Python 二进制 AXML Manifest 解析器自测
.\.venv\Scripts\python.exe 05_android_reverse\toolkit\axml_manifest_reader.py --self-test

# 2. 按 20 天打卡表或主题一键检索学习资源（--day 1..20 / --topic / --level）
.\.venv\Scripts\python.exe 05_android_reverse\tools\android_study_tracker.py --day 1

# 3. 全套 20 个免真机安卓/iOS 实战靶场一键回归（A1–A20）
.\.venv\Scripts\python.exe 05_android_reverse\tools\run_all_android_cases.py

# 4. 挑战全套 15 关安卓真实 Bug 排错场（--mode=buggy 自测 / --mode=solution 核对参考解）
.\.venv\Scripts\python.exe 05_android_reverse\challenges\grade_android_challenges.py --mode=buggy

# 5. 安卓模块终极健康体检（7 册文档 / 7 大工具 / 10 套 Frida 脚本 / 20 个靶场 / 15 关闯关 / 4 册提示词）
.\.venv\Scripts\python.exe 05_android_reverse\tools\android_doctor.py --full
```

- **安卓模块主页、学习路由与 20 天打卡总表**：[`05_android_reverse/README.md`](../05_android_reverse/README.md) · [`android_study_tracker.py`](../05_android_reverse/tools/android_study_tracker.py) · [`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- **Unidbg/Xposed 深度手册 & 二进制 AXML/新观察脚本**：[`05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md`](../05_android_reverse/docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md) · [`axml_manifest_reader.py`](../05_android_reverse/toolkit/axml_manifest_reader.py) · [`09_SharedPrefs与SQLite观察`](../05_android_reverse/toolkit/frida_scripts/09_sharedpreferences_and_sqlite_observer.js) · [`10_WebView与Gson观察`](../05_android_reverse/toolkit/frida_scripts/10_webview_and_gson_json_observer.js)
- **Android Wave 3 收官 6 大旗舰靶场 (`A15`–`A20`)**：[A15 SharedPrefs动态密钥](../05_android_reverse/cases/A15_android_sharedprefs_and_device_token_lab/README.md) · [A16 OkHttp Gzip+Protobuf](../05_android_reverse/cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/README.md) · [A17 Kotlin协程与AES-GCM](../05_android_reverse/cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md) · [A18 SO延迟加载RC4+CRC32](../05_android_reverse/cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/README.md) · [A19 分布式去重并发采集](../05_android_reverse/cases/A19_android_scrapy_redis_distributed_pipeline_lab/README.md) · [A20 20关全栈毕业大满贯](../05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/README.md)
- **15 关安卓交互排错场 (`AC01`–`AC15`)**：[`05_android_reverse/challenges/README.md`](../05_android_reverse/challenges/README.md) · [`grade_android_challenges.py`](../05_android_reverse/challenges/grade_android_challenges.py)
