# Unidbg 模拟执行与 Xposed / LSPosed RPC 深度指南

> 当你跨过 Java 层、遇到几百行被 OLLVM 控制流平坦化的 Native `.so`，或者客户要求 **7×24 小时无人值守高并发稳定采集** 时，纯手写算法和 USB Frida 往往力不从心。
> 本文深化外部课程 **第 22–30 讲** 核心工程精华，彻底讲透两大工业级方案——**Unidbg 无手机黑盒执行 SO**（对照 [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md)、[`A12`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)）与 **Xposed / LSPosed 持久化手机 RPC**（对照 [`A7`](../cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)），并衔接第 30 讲类 Scrapy-Redis 分布式采集架构（对照 [`A19`](../cases/A19_android_scrapy_redis_distributed_pipeline_lab/README.md)、[`A20`](../cases/A20_android_grand_capstone_20th_e2e_lab/README.md)）。
>
> **合规红线声明**：本文所有架构方法仅用于合法公开数据采集技术研究与自有授权测试环境学习；严禁用于对抗商业安全加固、破解验证码、绕过付费 DRM / 游戏反外挂或采集未授权数据。

---

## 第一部分：Unidbg 黑盒执行 SO 完全指南（对应第 22–24 讲）

### 1. 大白话理解：为什么 Unidbg 不用啃汇编也能直接跑 `.so`？

假设某 App 的签名函数藏在 `libsigncore.so` 里，用 IDA 打开一看全是 OLLVM 状态机和位运算，手动翻译成 Python 可能需要整整一周。

**Unidbg 的降维思路极其巧妙**：它用 Java 封装了轻量级 CPU 指令模拟器（**Unicorn** / **Dynarmic**）和虚拟安卓系统调用层（**DalvikVM** + Linux Syscall 模拟）——你只需把 APK 和 `.so` 加载进 Unidbg，**直接让电脑模拟 ARM64 CPU 原封不动地把 `.so` 里的函数跑一遍拿到签名结果**！

```mermaid
flowchart LR
    PY["Python 采集爬虫 / asyncio Worker"] <-->|"HTTP POST /unidbg/sign"| SB["SpringBoot 签名微服务 (池化队列)"]
    SB --> EMU["Unidbg AndroidEmulator (Unicorn / Dynarmic ARM64)"]
    EMU --> VM["DalvikVM + AbstractJni 补环境层"]
    VM <-->|"JNI 回调 (包名/签名/时间)"| SO["目标 lib*.so (JNI_OnLoad + nativeSign)"]
```

- **最大优势**：**彻底摆脱真机与 USB 线！** 打包成单个 `.jar` 就能直接部署到 Linux 服务器上高并发运行（对应安卓第 24 讲 `unidbg 打包和部署`）。
- **核心工作量**：`.so` 运行过程中偶尔会反过来调 Java 层的系统方法（如查包名、读签名证书、取时间戳），Unidbg 没实现的就会抛 `java.lang.UnsupportedOperationException: <类名>-><方法名><JNI签名>`——你只需要继承 **`AbstractJni`**，缺什么补什么！

### 2. Unidbg 10 大最高频 JNI 补环境回调速查表

对照安卓第 23 讲实战日志（大川、海南航空、唯品会），90% 的补环境报错都落在这 10 个方法里（遇到看不懂的 JNI 方法签名，先用 [`../toolkit/smali_and_jni_helper.py`](../toolkit/smali_and_jni_helper.py) 一键翻译）：

| 序号 | 报错里常见的 JNI 签名特征 | 需覆写的 `AbstractJni` 方法 | 常见用途与最小补法思路 |
| :---: | :--- | :--- | :--- |
| 1 | `Context->getPackageName()Ljava/lang/String;` | `callObjectMethodV` | `.so` 核验当前包名是否合法 → 返回 `new StringObject(vm, "com.demo.app")` |
| 2 | `Context->getPackageManager()Landroid/content/pm/PackageManager;` | `callObjectMethodV` | 获取包管理器准备查签名 → 返回 `vm.resolveClass("android/content/pm/PackageManager").newObject(null)` |
| 3 | `PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;` | `callObjectMethodV` | 查询 `versionName` 或应用签名 → 若加载了原 APK，可直接返回 `new PackageInfo(vm)` 或自定义对象 |
| 4 | `Signature->toByteArray()[B` / `toCharsString()Ljava/lang/String;` | `callObjectMethodV` | **签名校验最高频！** → Unidbg 启用 `setJni(this)` 且绑定 APK 后可自动解析，或手动返回合法证书字节 `new ByteArray(vm, certBytes)` |
| 5 | `java/lang/System->currentTimeMillis()J` | `callStaticLongMethodV` | 取毫秒级时间戳拼入签名 → 返回 `System.currentTimeMillis()`（或单测固定值便于 Golden Fixture 核对！） |
| 6 | `java/util/UUID->randomUUID()Ljava/util/UUID;` | `callStaticObjectMethodV` | 生成随机请求 Nonce → 返回 `vm.resolveClass("java/util/UUID").newObject(UUID.randomUUID())` |
| 7 | `Settings$Secure->getString(L...;Ljava/lang/String;)Ljava/lang/String;` | `callStaticObjectMethodV` | 读取 `android_id` → 核对第 2 个参数为 `"android_id"` 时返回固定合法 16 位测试 hex 字符串 |
| 8 | `Context->getAssets()Landroid/content/res/AssetManager;` | `callObjectMethodV` | `.so` 需要读取 `assets/` 下的密钥或配置表 → 传入真实 APK 路径并配置 `IOResolver` 映射读取 |
| 9 | `java/io/File->exists()Z` / `FileInputStream` | `callBooleanMethodV` + `IOResolver` | `.so` 探测本地配置或 `/proc/` 路径 → 通过 `emulator.getSyscallHandler().addIOResolver(...)` 返回受控模拟文件流 |
| 10 | `android/os/Build->MODEL:Ljava/lang/String;`（及 `BRAND`/`SDK_INT`） | `getStaticObjectField` / `getStaticIntField` | 获取机型与系统版本拼入设备摘要 → 返回标准设备常量（如 `"Pixel 4"` / `30`） |

> **补环境黄金口诀**：**永远按报错一条一条补，绝不要提前胡乱塞 50 个没用到的类！** 遇到报错直接复制堆栈最后 10 行给 [`17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md`](../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md) **模板 U1**，AI 10 秒写出精准覆写代码！

### 3. SpringBoot 生产并发部署第一大坑：`Emulator` 绝不能多线程共享！

很多新手把 Unidbg 包装成 SpringBoot HTTP 接口，自己浏览器测 1 次很顺利，一开 5 个爬虫线程并发压测瞬间 **JVM 闪退（`SIGSEGV` / Unicorn 内存越界）**！

**根本原因**：单个 `AndroidEmulator` 内部维护着独占的 CPU 寄存器、堆栈内存和内存映射表，**天生不是线程安全的**。

**工业级正确写法——`ArrayBlockingQueue` 对象池模式**：

```java
// 启动服务时预热 N 个独立 Worker（建议 N = CPU 核心数，如 4~8 个）
private final BlockingQueue<SignUnidbgWorker> pool = new ArrayBlockingQueue<>(4);

public String signSafely(String payload, long ts) throws InterruptedException {
    SignUnidbgWorker worker = pool.take();   // 1. 借出 1 个独占 Emulator 实例
    try {
        return worker.invokeNativeSign(payload, ts);
    } finally {
        pool.put(worker);                    // 2. 无论成功失败必须在 finally 归还！
    }
}
```

- **部署 3 个工程细节**：① JVM 启动参数预留足够堆与直接内存（如 `-Xms1g -Xmx2g`）；② 提供 `/health` 健康接口供 Python 端开机自检（对照 [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md)）；③ 遇到复杂 OLLVM `.so` 想探明内部算法时，配合 Unidbg `HookZz` / `traceCode` 打关键边界日志（对照 [`A12`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)）。

---

## 第二部分：Xposed / LSPosed 持久化 Hook 与手机端 RPC（对应第 25–29 讲）

### 1. 为什么 7×24 驻机采集首选 Xposed / LSPosed 而不是 USB Frida？

| 对比维度 | USB Frida RPC（[`A4`](../cases/A4_frida_rpc_active_invoke_lab/README.md)） | Xposed / LSPosed + 手机端 RPC（[`A7`](../cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)） |
| :--- | :--- | :--- |
| **开发与验证速度** | **极快（5 分钟改 JS 热生效）** | 较慢（需 Android Studio 编译模块 APK 安装生效） |
| **长周期挂机稳定性** | 依赖电脑 USB / `frida-server` 长连，跑几小时易断连或被杀 | **注入在系统 Zygote 层，App 重启自动重新生效，拔掉 USB 线也能走 Wi-Fi 稳跑数周** |
| **适用阶段** | 前期动态分析、急单小批量采集 | 算法极复杂无法纯算、Unidbg 补环境成本过高，但需要**长期稳定跑数据**的商业项目 |

### 2. 写好 Xposed 模块的 2 个关键骨架（含动态 `ClassLoader` 必踩坑）

1. **标准声明 3 件套**（对应安卓第 27 讲 `day27.zip`）：
   - `AndroidManifest.xml` 里声明 `xposedmodule=true`、`xposeddescription`、`xposedminversion`；
   - `assets/xposed_init` 文件里写入入口类全路径（如 `com.example.demo.XposedRpcEntry`）；
   - 入口类实现 `IXposedHookLoadPackage` 的 `handleLoadPackage(LoadPackageParam lpparam)`，首行先判断 `if (!TARGET_PKG.equals(lpparam.packageName)) return;`！
2. **⚠️ MultiDex / 插件化 App 找不到类的救命写法**：
   直接在 `handleLoadPackage` 里用 `lpparam.classLoader` Hook 业务类经常报 `ClassNotFoundError`，因为此时业务 DEX 还没加载完毕！**标准解法**：先 Hook `android.app.Application.attach(Context)`，在 `afterHookedMethod` 里通过 `Context ctx = (Context) param.args[0]; ClassLoader realLoader = ctx.getClassLoader();` 拿到完整 `ClassLoader` 后再去挂业务 Hook！

### 3. 手机端 RPC 网关部署两种经典方案（对照第 29 讲 & [`A7`](../cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)）

```text
方案 A（局域网/本机直连 NanoHTTPD）：
  Python 爬虫 ──▶ HTTP http://127.0.0.1:8899/rpc/sign ──▶ (adb forward tcp:8899 tcp:8899) ──▶ 手机 Xposed 模块内嵌轻量 HTTP 服务 ──▶ 调用目标 App SignUtil

方案 B（多机集群 Sekiro RPC，对应第 29 讲 day28(1).zip）：
  Python 爬虫 ──▶ HTTP http://<sekiro_host>:5612/business/invoke?group=demo&action=sign ──▶ Sekiro 服务端 ──▶ WebSocket 长连 ──▶ 多台手机 Xposed SekiroClient
```

- **真实排坑小贴士（来自第 29 讲笔记）**：
  1. 在 LSPosed 管理器里务必勾选**目标 App 的作用域（Scope）**；
  2. 修改模块代码重新安装后，如果发现日志没更新，**先强行停止目标 App 再重启**；仍无效果时直接重启测试机清缓存；
  3. 用 `adb logcat -s XposedRpc:D *:S` 单独盯着自己模块打印的 Tag，一眼看清初始化是否成功。

---

## 第三部分：4 大 App 逆向落地架构对比与第 30 讲分布式采集对接

### 1. 四大落地架构终极选型矩阵

| 架构路线 | 代表案例 | 硬件依赖 | 单机吞吐能力 | 开发耗时 | 维护成本 | 最佳适用单子 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **① 纯 Python 算法还原** | [`A1`](../cases/A1_apk_triage_and_jadx_static_lab/README.md)–[`A3`](../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md), [`A9`](../cases/A9_android_guomi_sm2_sm4_gov_app_lab/README.md)–[`A11`](../cases/A11_smali_obfuscated_control_flow_lab/README.md), [`A15`](../cases/A15_android_sharedprefs_and_device_token_lab/README.md)–[`A18`](../cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/README.md) | **0 手机** | 极高（数百 QPS） | 短–中 | 最低 | **所有标准/轻魔改算法的首选！** |
| **② Frida RPC 主动调用** | [`A4`](../cases/A4_frida_rpc_active_invoke_lab/README.md), iOS [`A14`](../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md) | 1 台测试机 | 中（5–20 QPS） | **极短（30 分钟）** | 中 | 急单、一次性小批量采集、快速出原型 |
| **③ Unidbg HTTP 微服务** | [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md), [`A12`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md) | **0 手机**（纯服务器） | 高（池化 50–200 QPS） | 中 | 低 | 复杂 Native `.so`、长期高并发云端采集 |
| **④ Xposed / LSPosed RPC** | [`A7`](../cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md) | 1–N 台驻机 | 中（单机 10–30 QPS） | 中 | 低–中 | 重度耦合 App 环境且需 7×24 稳跑的长单 |

### 2. 第 30 讲架构落地：分布式去重队列 + 签名微服务 + 脚手架交单

当客户要采几十万条公开 App 数据时，不要把“签名计算 + HTTP 采集 + 清洗落盘”全揉进一个单线程 `for` 循环——采用 **生产者 / 去重队列 / 并发消费者 / 签名服务 解耦架构**（零外部 Redis 本地可运行示范见 [`A19`](../cases/A19_android_scrapy_redis_distributed_pipeline_lab/README.md) 与毕业大满贯 [`A20`](../cases/A20_android_grand_capstone_20th_e2e_lab/README.md)）：

```text
1. 任务入队（LPUSH + SADD 指纹去重）──▶ 重复页码/商品 ID 自动拦截，断点重启不重采
2. asyncio 多消费者池（Semaphore 限速）──▶ 并发从队列 RPOP 领任务，遇 HTTP 429 自动退避重入队
3. 独立签名服务（Unidbg / RPC / 纯 Python）──▶ 专注算 X-App-Sign，与网络采集彻底解耦
4. 01_crawler_starter 标准化交单 ──▶ cleaners 清洗 + JsonlCheckpointStorage + DataExporter 导出美化 Excel & 质量报告
```

---

## 第四部分：延伸实战与 AI 提示词直达

- 工业级 Unidbg 微服务与 OLLVM Trace 靶场：[`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md) · [`A12`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)
- Xposed/LSPosed RPC + `01_crawler_starter` 商业交单闭环：[`A7`](../cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)
- 类 Scrapy-Redis 分布式队列与第 20 关毕业大满贯全栈：[`A19`](../cases/A19_android_scrapy_redis_distributed_pipeline_lab/README.md) · [`A20`](../cases/A20_android_grand_capstone_20th_e2e_lab/README.md)
- Unidbg / Xposed / Kotlin / 分布式毕业交付 AI 提示词（模板 U1–U6）：[`../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md`](../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)
- 20 天成长打卡表 + 20 题自测考卷 + 全套 20 案例速查总表：[`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](./06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
