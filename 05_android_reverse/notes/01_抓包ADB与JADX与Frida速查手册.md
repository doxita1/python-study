# 抓包、ADB、JADX 与 Frida 速查手册（小白口袋版）

> **这本手册怎么用？**
> 就像 Web 逆向的 F12 口袋手册一样，**AI 能帮你秒读反编译代码、秒写 Python 算法与排错，但 AI 摸不到你的手机、看不到你的 Charles 和 JADX 屏幕**。
> 把这本口袋手册放在手边：用 **ADB 连设备 → Charles 抓包看参数 → JADX 5 步找源码 → Frida/Objection 观察入参和返回**，最后把最小脱敏线索喂给 [`14_安卓逆向专项AI提示词库.md`](../../03_prompts/14_安卓逆向专项AI提示词库.md)，新手也能高效跑通商业级 App 逆向！

---

## 一、高频 15 条 ADB 命令速查（连手机 / 模拟器每天必敲）

打开 PowerShell，确保 `<外部软件目录>/platform-tools` 已加入 `PATH`（可用 [`../toolkit/check_android_env.py`](../toolkit/check_android_env.py) 一键自检）：

| 序号 | ADB 命令 | 大白话作用 | 常见实战场景 |
| :---: | :--- | :--- | :--- |
| 1 | `adb devices` | 查看已连接设备与状态 | 看到 `device` 正常；`unauthorized` 需在手机点“允许 USB 调试”；`offline` 重插或重启 adb |
| 2 | `adb kill-server; adb start-server` | 重启本地 ADB 守护进程 | 连接卡死、模拟器识别不到时一键急救 |
| 3 | `adb connect 127.0.0.1:62001` | 无线/端口连接本地模拟器 | 夜神默认 `62001`（多开 `62025` 等）；真机无线调试同理 |
| 4 | `adb install -r demo.apk` | 安装或覆盖安装 APK | 快速把练手 APK 或自编译测试包装进设备 |
| 5 | `adb shell pm list packages -3` | 列出所有**第三方**已装 App 包名 | 过滤掉上百个系统自带包，快速确认目标 `com.xxx.yyy` |
| 6 | `adb shell pm path com.example.app` | 查看某 App 的 APK 真实路径 | 找到 `base.apk` 位置准备拉回电脑给 JADX 分析 |
| 7 | `adb pull /data/app/.../base.apk ./target.apk` | 把手机里的文件拉到电脑 | 搭配第 6 条直接提取真机 APK（注意保存到仓库外临时目录！） |
| 8 | `adb push frida-server /data/local/tmp/` | 把电脑文件推送到手机临时目录 | 推送匹配架构的 `frida-server` 到 `/data/local/tmp/` |
| 9 | `adb shell dumpsys window \| findstr mCurrentFocus` | **查看当前前台正在显示的 App 包名与页面** | Windows 查包名神器！打开目标页面敲一下立刻拿到精准包名 |
| 10 | `adb shell getprop ro.product.cpu.abi` | 查看设备 CPU 架构（ABI） | 返回 `arm64-v8a` / `armeabi-v7a` / `x86_64`，下 `frida-server` 必须严格一致！ |
| 11 | `adb shell "chmod +x /data/local/tmp/frida-server"` | 给手机里的可执行程序加运行权限 | 推送 `frida-server` 后必执行，否则报 `Permission denied` |
| 12 | `adb forward tcp:27042 tcp:27042` | 将电脑本地端口转发到手机端口 | Frida Remote 模式或把手机端本地 RPC 服务映射给电脑 Python 调用 |
| 13 | `adb logcat -s MyTag:D *:S` | 只过滤特定 Tag 的安卓日志 | 调试自己写的 Xposed/LSPosed 模块日志（清爽不刷屏） |
| 14 | `adb shell ps -A \| findstr frida` | 检查手机后台 `frida-server` 是否存活 | Frida 报 `Failed to connect` 时第一时间排查服务端有没有启动 |
| 15 | `adb -s <设备序列号> shell ...` | 多台设备同时在线时指定某一台 | 当同时开了模拟器又插了真机时，用 `-s` 避免 `more than one device` 报错 |

---

## 二、App 抓包配置与合规排障清单

### 1. 标准代理抓包 4 步配通（Charles / Reqable）

1. **同一局域网**：确保电脑与手机连在同一个 Wi-Fi（或使用本机模拟器）。
2. **电脑端开代理端口**：在 Charles（`Proxy -> Proxy Settings`）或 Reqable 开启 HTTP 代理（默认 `8888` 或 `9000`），并开启 SSL Proxying（`Proxy -> SSL Proxying Settings` 添加 `*:443`）。
3. **手机端设代理**：手机 Wi-Fi 长按当前网络 → 修改网络 → 手动代理，主机填电脑局域网 IP（PowerShell 敲 `ipconfig` 查 `IPv4`），端口填 `8888`。
4. **安装抓包 CA 证书**：手机浏览器访问 `http://chls.pro/ssl`（Charles）或对应引导地址下载证书，在手机「设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书」完成安装。

### 2. 为什么 Android 7.0+ 很多 App 抓包没显示或提示网络错误？

这是安卓官方安全机制的正常演进，小白务必理解底层原理：

| 现象 | 底层原因 | 合规排查与应对建议 |
| :--- | :--- | :--- |
| 浏览器能抓 HTTPS，App 却报 `SSLHandshakeException` | **Android 7.0 (API 24) 起，App 默认只信任“系统根证书区”，不再默认信任“用户安装的 CA 证书”**（除非 App 的 `network_security_config.xml` 显式允许） | 在**个人自有测试机/合法授权测试环境**中，检查自己测试 App 的 `networkSecurityConfig` 配置，或在 Root 测试机系统证书目录按系统规范管理测试证书 |
| 抓包软件完全看不到某 App 的任何请求 | ① 该 App 设置了 `Proxy.NO_PROXY` 忽略系统 Wi-Fi 代理；<br>② 该 App 走了自定义 TCP/QUIC/长连接协议而非标准 HTTP | 先用 [`../toolkit/apk_inspector.py`](../toolkit/apk_inspector.py) 查看是否含 `cronet` / `flutter` / 自定义协议库；对照 [`A8`](../cases/A8_app_capture_tls_and_ios_bridge_lab/README.md) 理解抓包分诊思路 |
| 抓到接口但返回强风控、人机验证或启用商业级双向证书固定 | 属于高对抗商业安全边界 | **⛔ 遵守红灯止损原则**：不编写证书固定绕过利用、不破解验证码、不绕过风控，如实评估放弃 |

> **零手机练手提示**：如果你暂时没有配真机抓包环境，直接运行 [`A1`](../cases/A1_apk_triage_and_jadx_static_lab/README.md)–[`A8`](../cases/A8_app_capture_tls_and_ios_bridge_lab/README.md) 即可在本地完整模拟抓包 → 定位 → 还原全流程！

---

## 三、JADX 静态分析黄金 5 步法

拿到 APK 后，**先跑体检再开 JADX**：

```powershell
# 第 0 步：30 秒摸清 APK 架构（有无强壳、有几个 DEX、含哪些 ARM64 .so、用没用 OkHttp）
.venv\Scripts\python.exe 05_android_reverse\toolkit\apk_inspector.py --apk <样本.apk>
```

确认无强商业壳后，用 `jadx-gui` 打开 APK，按 **5 步精准定位加密点**：

1. **搜高区分度线索（快捷键 `Ctrl + Shift + F` 全局文本搜索）**：
   - ✅ **优先搜**：接口路径尾部（如 `"/api/v1/goods/list"`）、独特请求头名（如 `"X-App-Sign"`、`"portal-sign"`）、特殊错误文案（如 `"invalid sign"`）；
   - ❌ **不要搜**：`"sign"`、`"token"`、`"md5"`、`"data"` 这类太泛的词（会搜出几千条结果把你淹没）。
2. **顺着调用方向上/向下查引用（快捷键 `X`，Find Usage）**：
   - 选中字段名或方法名按 `X`，查看是谁在构造请求头（常见于 `OkHttp3` 的 `Interceptor.intercept(Chain chain)` 中调用 `request.newBuilder().addHeader(...)`）。
3. **速读反编译 Java（只抓“输入 → 算法 → 输出”三件事）**：
   - 重点看 `TreeMap`（自动按 Key 字典序排序）、`StringBuilder`（参数拼接）、`MessageDigest.getInstance("MD5")`、`Mac.getInstance("HmacSHA256")`、`Cipher.getInstance("AES/CBC/PKCS5Padding")`；
   - 遇到变量名全变成 `a`、`b`、`c` 的轻混淆代码，只复制这 **1 个 30–80 行的方法**交给 [`14_安卓逆向专项AI提示词库.md`](../../03_prompts/14_安卓逆向专项AI提示词库.md) 模板 2，AI 10 秒帮你重命名并还原 Python。
4. **一眼识别 `native` 分水岭**：
   - 如果追踪到底层方法前面带了 **`native`** 关键字（例如 `public static native String getSign(String data, long ts);`），且同一类里通常有 `System.loadLibrary("foo")` —— 说明核心逻辑不在 Java 里，而在 `lib/arm64-v8a/libfoo.so` 中！此时切入 [`A5`](../cases/A5_native_so_jni_register_natives_lab/README.md) / [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md) 路线。
5. **JADX 某方法反编译失败（出现 `/* JADX WARN: ... */`）怎么办？**
   - 别慌！点击 JADX 代码区底部的 **`Smali` 标签页**，看底层的寄存器指令（Smali 永远不会反编译失败），或者直接把那几十行 Smali 配合下方速查表喂给 AI 模板 3 还原。

---

## 四、Smali 与 JNI 类型描述符速查表（+ 命令行秒查）

写 Frida `overload(...)`、读 Smali 指令或看 Unidbg 报错（如 `getAppSign()Ljava/lang/String;`）时，**每天都要对照这张表**（也可用 [`../toolkit/smali_and_jni_helper.py`](../toolkit/smali_and_jni_helper.py) 一键转换）：

| Java 类型 | JNI / Smali 简写 | Frida `overload(...)` 写法 | 一句话记忆 |
| :--- | :---: | :--- | :--- |
| `void` | `V` | （仅用于返回值） | **V**oid |
| `boolean` | `Z` | `"boolean"` | **注意不是 B！** B 已被 byte 占了 |
| `byte` | `B` | `"byte"` | Java 有符号 `-128..127`（对应挑战 `AC01`！） |
| `short` | `S` | `"short"` | **S**hort |
| `char` | `C` | `"char"` | **C**har |
| `int` | `I` | `"int"` | **I**nt |
| `long` | `J` | `"long"` | **注意不是 L！** L 留给对象类了 |
| `float` / `double` | `F` / `D` | `"float"` / `"double"` | 首字母 |
| 引用类（如 `String`） | `Ljava/lang/String;` | `"java.lang.String"` | `L` 开头 + `/` 分隔 + **末尾必须有 `;`** |
| 基本数组（如 `byte[]`） | `[B` | `"[B"` | 一个 `[` 代表一维数组 |
| 对象数组（如 `String[]`） | `[Ljava/lang/String;` | `"[Ljava.lang.String;"` | 注意 Frida 里对象数组保留 `L` 和 `;`，点号分隔！ |

- **Smali 寄存器一眼分清 `p` 与 `v`**：
  - `p0`, `p1`, `p2`... 是**参数寄存器**：在**非静态方法**里 **`p0` 永远是 `this`**，第一个实参从 `p1` 开始；在 **`static` 静态方法**里没有 `this`，第一个实参就是 `p0`！
  - `v0`, `v1`, `v2`... 是**局部变量寄存器**。
- **ARM64 Native SO（JNI）寄存器一眼懂**：
  - 进入 C/C++ JNI 函数时：**`x0 = JNIEnv*`**、**`x1 = jobject / jclass`**，你在 Java 里传的**第 1 个业务参数是从 `x2` 开始的**（`x2`..`x7`），函数返回值放回 `x0`！

```powershell
# 用本仓库小工具 1 秒互转复杂方法签名与查看 ARM64 JNI 寄存器映射
.venv\Scripts\python.exe 05_android_reverse\toolkit\smali_and_jni_helper.py --method "(Ljava/lang/String;J[B)Ljava/lang/String;" --arm64
```

---

## 五、Frida 与 Objection 核心命令速查（仅限只读观察）

> **版本匹配铁律**：电脑端 Python `frida` 主次版本号（如 `16.5.x`）应与手机端 `frida-server` 版本保持一致，否则极易连接失败或闪退。

### 1. Frida 常用 CLI 命令

```powershell
# 1. 列出 USB 设备上已安装的所有 App（名称 + 包名 + PID）
frida-ps -Uai

# 2. Attach 模式：附着到当前正在前台运行的 App 并加载只读观察脚本
frida -U -F -l 05_android_reverse\toolkit\frida_scripts\01_java_crypto_tracer.js

# 3. Spawn 模式：冷启动目标 App 并从第一行开始注入观察（适合抓启动初始化加密）
frida -U -f com.example.demo -l 05_android_reverse\toolkit\frida_scripts\02_okhttp_interceptor_logger.js

# 4. Remote 模式：通过 adb forward 转发端口连接（适合自定义端口或稳定长连）
adb forward tcp:27042 tcp:27042
frida -H 127.0.0.1:27042 -F -l 05_android_reverse\toolkit\frida_scripts\03_java_method_hook_template.js

# 5. iOS / Native 常用：用 frida-trace 一键追踪系统加密函数（如 CommonCrypto CCCrypt）
frida-trace -U -i "CCCrypt" -f com.example.iosapp
```

### 2. 极简只读观察型 Frida Java Hook 模板（可直接套用）

更多开箱即用脚本见本仓库 [`../toolkit/frida_scripts/01_java_crypto_tracer.js`](../toolkit/frida_scripts/01_java_crypto_tracer.js) – [`06_ios_objc_hook_template.js`](../toolkit/frida_scripts/06_ios_objc_hook_template.js)：

```javascript
// 仅作只读观察：打印指定重载方法的入参、返回值与 Java 调用栈（不修改业务逻辑）
Java.perform(function () {
  var TargetCls = Java.use("com.example.app.SignUtil");
  TargetCls.buildSign.overload("java.lang.String", "long").implementation = function (payload, ts) {
    var result = this.buildSign(payload, ts);
    console.log("[SignUtil.buildSign] payload=" + payload + " ts=" + ts + " => " + result);
    var stack = Java.use("android.util.Log").getStackTraceString(Java.use("java.lang.Exception").$new());
    console.log(stack);
    return result;
  };
});
```

### 3. Objection 快速探索 5 条必会指令

不用手写 JS 就能在交互终端里快速摸清类结构与监控方法调用：

```powershell
# 启动 Objection 附着到指定包名
objection -g com.example.demo explore
```

进入 `objection` 交互命令行后常用 5 条指令：
1. `android hooking list classes` — 列出内存中已加载的类（可在末尾加关键词过滤）；
2. `android hooking search classes Sign` — 按关键词模糊搜索包含 `Sign` 的类名；
3. `android hooking list class_methods com.example.app.SignUtil` — 列出该类下所有方法与重载签名；
4. `android hooking watch class_method com.example.app.SignUtil.buildSign --dump-args --dump-return --dump-backtrace` — 一键监控入参、返回值与调用栈；
5. `android heap search instances com.example.app.ApiClient` — 查找内存中已存在的对象实例。

---

## 六、把线索喂给 AI 前的「最小 6 项脱敏 Handoff 清单」

**千万不要把整个反编译文件夹或带真实 Cookie / 手机号的原始日志直接丢给 AI！** 每次向 AI 提问前（配合 [`../../03_prompts/14_安卓逆向专项AI提示词库.md`](../../03_prompts/14_安卓逆向专项AI提示词库.md)），只整理这 6 项最小脱敏信息，还原成功率最高：

| 序号 | 必填线索项 | 怎么收集 | 脱敏提醒 |
| :---: | :--- | :--- | :--- |
| 1 | **APK 静态体检摘要** | `apk_inspector.py --apk <样本.apk>` 输出片段 | 确认无商业强壳、标明 `arm64-v8a` 等架构 |
| 2 | **脱敏后的目标请求样例** | Charles / Reqable 中 1 条正常请求的 URL 路径、Method、动态 Header/Query 名称与响应形态 | **必须把真实 Token / Cookie / 账号 / 手机号替换为 `<REDACTED>`** |
| 3 | **定位到的最小代码片段** | JADX 反编译出的 **1–2 个核心加密方法**（30–120 行）或对应 Smali / 伪 C 切片 | 只贴核心函数，不要贴几千行无关 UI 类 |
| 4 | **1 组只读观测样本（Golden Pair）** | Frida 打印出的「明文入参 → 真实签名/密文输出」1 组对照样本 | 用来让 AI 写完 Python 后做 100% 字节级断言验证 |
| 5 | **当前报错原文（若有）** | 完整的 Python / Frida / Unidbg 报错堆栈最后 15 行 | 对照 [`15_安卓逆向高频报错AI急救与选型速查卡.md`](../../03_prompts/15_安卓逆向高频报错AI急救与选型速查卡.md) 秒选急救提示词 |
| 6 | **目标交付形式** | 说明你想要纯 Python 还原、Frida RPC 桥接，还是直接接入 `01_crawler_starter` | 避免 AI 给出一堆跑不通的伪代码 |

---

## 七、延伸直达导航

- 返回全局学习路线与刷课表：[`../docs/00_安卓逆向总览与小白学习路线.md`](../docs/00_安卓逆向总览与小白学习路线.md)
- 查 30 讲安卓 + 6 讲 iOS 压缩包里具体有什么：[`../docs/01_30讲安卓与6讲iOS课程全景与资料索引.md`](../docs/01_30讲安卓与6讲iOS课程全景与资料索引.md)
- 边看边练手把手通关 `A1`–`A8`：[`../docs/02_小白零基础安卓逆向入门到实战阶梯教程.md`](../docs/02_小白零基础安卓逆向入门到实战阶梯教程.md)
- 5 关安卓高频真 Bug 排错挑战场（`AC01`–`AC05`）：[`../challenges/README.md`](../challenges/README.md)
- AI 逆向提示词库与报错急救卡：[`../../03_prompts/14_安卓逆向专项AI提示词库.md`](../../03_prompts/14_安卓逆向专项AI提示词库.md) · [`../../03_prompts/15_安卓逆向高频报错AI急救与选型速查卡.md`](../../03_prompts/15_安卓逆向高频报错AI急救与选型速查卡.md)
