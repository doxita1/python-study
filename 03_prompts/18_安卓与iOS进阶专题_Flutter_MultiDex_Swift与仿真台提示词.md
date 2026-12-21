# 安卓与 iOS 进阶专题：Flutter、MultiDex、Swift 与仿真台提示词（`A21`–`A26` + 6 关仿真台）

> **定位**：庆祝 `05_android_reverse/` 升级为 **「26 个本地免真机实战靶场 (`A1`–`A26`) + 20 关安卓/iOS 真实排错题 (`AC01`–`AC20`) + 6 关 100% 离线安卓逆向仿真工作台 (`playground/`) + 10 套只读 Frida 脚本 + 8 册深度手册 (`docs/00`–`07`) + 5 册移动端 AI 提示词 (`14`–`18`)」** 的进阶专题手册！
> - **模板 M1**：配合全新 **6 关零真机离线安卓逆向仿真工作台（[`05_android_reverse/playground/`](../05_android_reverse/playground/README.md)）**，让 AI 充当你的实时 1 对 1 陪练教练，边点网页边吃透 APK 体检、Smali 寄存器、Frida 算法助手、ARM64 `x0..x3`、Unidbg 补环境与 RPC 控制台；
> - **模板 M2–M5**：专攻现代大厂移动端 4 大进阶难点——**Flutter (`libflutter.so`) 合规分诊与 Dart `Dio` `jsonEncode` 签名**（`A21`、`AC16`）、**移动端 `gRPC` 5 字节帧头与 `OkHttp WebSocket` 二进制 Protobuf 流**（`A22`、`A24`、`AC17`）、**MultiDex (`classes2.dex`) 与动态插件 `DexClassLoader` 定位**（`A25`）、**Native SO 自定义 Base64 码表 / 魔改 MD5 / `>>>` 位移陷阱与混合降维策略**（`A23`、`AC18`、`AC20`）；
> - **模板 M6**：掌握现代 iOS **Swift `CryptoKit`（`P256 ECDH` + `HKDF-SHA256` + `AES.GCM.SealedBox.combined` `nonce12||ct||tag16`）** 与 Keychain 动态会话链追踪（`A26`、`AC19`）！
> - 配套深度手册：[`07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md`](../05_android_reverse/docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md) · [`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)

---

## 一、6 套零真机仿真台与移动端前沿专题提示词模板（`M1`–`M6`）

> **安全与合规底线**：所有粘贴给 AI 的抓包、日志与测试样本必须先脱敏（**严禁粘贴真实用户 Cookie/Token、生产私钥、Keychain 真密钥、IMEI/OAID 或本机盘符路径**）；本手册严格限定于**合法公开数据工程、合规技术教学与授权测试**，**严禁用于验证码破解、商业强加固脱壳攻击、SSL Pinning 绕过利用、付费 DRM/游戏外挂或隐私采集**。

---

### 模板 M1 · 配合 6 关离线安卓逆向仿真工作台（`05_android_reverse/playground/`）的实时零真机陪练教练

#### 【使用时机】
你手头**还没有 Root 安卓真机、不想折腾模拟器，但想今天晚上就亲手交互体验一遍完整的安卓逆向全流程**！用 1 行命令启动本仓库 100% 离线的 **6 关安卓逆向仿真工作台**（`http://127.0.0.1:8766`），把这套教练提示词贴给 AI，让它一步步带着你闯完 Drill 1 到 Drill 6！

```powershell
# 启动 6 关 100% 离线零真机安卓逆向仿真工作台（浏览器打开 http://127.0.0.1:8766）
.\.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py
```

#### 【最小原材料】
1. 已在浏览器打开 `http://127.0.0.1:8766` 并选定当前正在操作的关卡（Drill 1–Drill 6 任选其一）；
2. 你在仿真台页面里看到的当前输出日志、错误码或寄存器/补环境复选框状态。

#### 【直接复制给 AI 的提示词】
````text
我正在操作本仓库 100% 离线零真机【安卓逆向仿真工作台】`http://127.0.0.1:8766`（说明见 `05_android_reverse/playground/README.md` 与 `docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md`）。
我当前正在挑战：【选择：Drill 1 (APK/DEX/ELF体检与MD5) / Drill 2 (Smali寄存器单步与有符号byte) / Drill 3 (Frida算法助手与Base64.NO_WRAP) / Drill 4 (ARM64寄存器x0..x3与小端序) / Drill 5 (Unidbg AbstractJni逐项补环境) / Drill 6 (Android与iOS Frida RPC控制台)】！

【我当前在网页仿真台看到的现象 / 报错】
- 【粘贴你当前点击按钮后看到的 HTTP 400/403 提示、Smali 寄存器快照或 Unidbg 报错日志】

【严格 1 对 1 陪练教练规则】
1. **每次只给我 1 步具体操作引导**（告诉我点哪个开关、看哪一行寄存器/日志、以及这一步在真实 Root 手机 + JADX/Frida/Unidbg 里对应什么工具）；
2. **严禁直接剧透通关参数和最终代码**，等我把操作后的网页新反馈回复给你，再解锁下一步讲解；
3. 本关亮绿灯 `HTTP 200` 通关后，告诉我它对应的本仓库可运行实战靶场（`A1`–`A8`）与排错闯关题（`AC01`–`AC05`），帮我把“点网页”无缝衔接成“写代码”！
````

#### 【实战避坑提醒】
- **为什么仿真台对零基础价值极大？** 很多小白死在配环境（ADB 驱动、Magisk、Frida 版本对齐），还没见识过逆向原理就劝退了——先把这 6 关离线仿真台全部点通，脑子里建立起 **“APK 体检 → Smali → Frida 日志 → ARM64 寄存器 → Unidbg 补环境 → RPC”** 的完整全景图，再去配真机效率翻 5 倍！

---

### 模板 M2 · Flutter (`libflutter.so`) 抓包分诊与 Dart `Dio` `jsonEncode` 签名还原提示词

#### 【使用时机】
跑完 `apk_inspector.py` 报告赫然亮起 **`Flutter (libflutter.so / libapp.so)`**！你会发现两个让新手抓狂的经典现象：① 在手机 Wi-Fi 配了 Charles 代理后，**Flutter App 居然一条流量都没进 Charles**（因为 Dart 底层 `HttpClient` 默认无视 Android 系统代理！）；② 好不容易在合法测试环境拿到了 Dart `Dio` 拦截器签名逻辑，Python 还原出来后中文请求却狂报 **`HTTP 403`**——因为 Dart `jsonEncode()` 产出的是**无空格、不转义中文的紧凑 UTF-8 JSON**，而 Python 默认 `json.dumps()` 把中文转成了 `\u4e2d\u6587` 还带了空格（`AC16`）！

#### 【最小原材料】
1. `apk_inspector.py` 检出 `Flutter` 的报告摘要 + 同源 Web/H5 核查情况；
2. 合法测试环境观测到的 Dart `Dio` 请求/拦截器片段（20–60 行，已脱敏）+ 1 组含中文的固定对拍样本。

#### 【直接复制给 AI 的提示词】
````text
`apk_inspector.py` 检出目标 App 使用了 **Flutter (`libflutter.so` / `libapp.so`)**！
**严格合规声明**：仅用于合法公开数据工程与教学机理分析，**严禁提供任何绕过商业 SSL Pinning 证书固定、修改商业 APK 或对抗风控的利用代码**！
请参考本仓库 `05_android_reverse/cases/A21_android_flutter_dart_and_native_http_lab/` 与 `challenges/challenge_16_flutter_dio_canonical_json.py`，帮我完成以下分诊与 Dart `Dio` 签名还原！

【当前材料（已脱敏）】
- `apk_inspector.py` 报告摘要：`【粘贴检出 libflutter.so / libapp.so 的片段】`
- 是否有同源公开 Web / H5 / 小程序可平替：`【已查无替代 / 正在核查】`
- 脱敏的 Dart `Dio` 拦截器 / 签名逻辑与含中文固定样本：
```dart
【粘贴 Dart Dio 签名片段或脱敏请求头 X-Flutter-Sig 与 JSON 请求体】
```

【请严格按以下 4 项输出专业指导与代码】
1. **Flutter 架构合规认知与 ROI 分诊**：用大白话解释为什么 Dart `HttpClient` 不走 Android 系统 Wi-Fi 代理，说明合规测试环境下网卡层/本地可控环境抓包机理，并提醒我优先评估同源 Web/H5 替代方案（遇到商业强 Pinning 阻断立刻止损！）；
2. **避开 Dart `jsonEncode` vs Python `json.dumps` 经典坑（`AC16`）**：
   - Python 必须强制使用 **`json.dumps(payload, ensure_ascii=False, separators=(",", ":"))`**（禁止默认 `ensure_ascii=True` 把中文转成 `\uXXXX` 且禁止冒号逗号后插空格！）；
3. **纯 Python 双向实现**：还原 `X-Flutter-Sig` (`HMAC-SHA256`) 与响应解密逻辑；
4. **中文与空格对比断言**：证明默认 `json.dumps()` 与 Dart 不一致，而 `ensure_ascii=False, separators=(",", ":")` 与样本 **100% 字节级一致**！
````

#### 【实战避坑提醒】
- **接单遇到 `libflutter.so` 先给工时加权！** Flutter 业务代码编译成了 AOT 机器码藏在 `libapp.so` 里（JADX 根本看不到 Dart 源码！），报价前务必先查目标平台有没有同源 H5/小程序，不要按普通原生 Java App 的 3 小时工时低价乱报！

---

### 模板 M3 · 移动端 `gRPC` 5 字节帧头与 `OkHttp WebSocket` 二进制 Protobuf 实时流拆解提示词

#### 【使用时机】
抓大厂资讯、电商、直播弹幕或金融实时行情 App 时，接口不再是普通 REST JSON，而是两类高性能二进制协议：
1. **场景 A（移动端 `gRPC / gRPC-Web`）**：路径形如 `POST /mobile.v1.FeedService/ListProducts`，`Content-Type: application/grpc-web+proto`（或 `application/grpc-web-text`），直接把响应扔进 Protobuf 解码器立刻崩溃——因为前面多了 **5 字节 `[flags(1B) + len(4B 大端)]` 帧头**，末尾还拼着 **`0x80` Trailer 帧（含 `grpc-status: 0`）**（`A22`、`AC17`）；
2. **场景 B（`OkHttpClient.newWebSocket` 二进制实时流）**：握手请求带上动态签名头 `X-Ws-Sign`，建链后服务端持续推送二进制 Protobuf 弹幕/行情帧（`A24`）。

#### 【最小原材料】
1. **若为 gRPC**：脱敏后的 RPC 路径、`X-Grpc-App-Sign` 签名线索、1 条请求/响应原始十六进制（含 5B 帧头）；
2. **若为 OkHttp WebSocket**：握手 URL、自定义握手头与 `OkHttpWsClient` / `hook_okhttp_ws.js` 观察到的 1–2 帧脱敏二进制 Hex 及页面对应明文值。

#### 【直接复制给 AI 的提示词】
````text
我遇到了大厂移动端高性能二进制协议：【二选一：A. 移动端 gRPC / gRPC-Web (5B帧头 + Protobuf + 0x80 Trailer) / B. OkHttpClient.newWebSocket 建链签名 + 二进制 Protobuf 实时推送流】。
请参考本仓库 `05_android_reverse/cases/A22_android_grpc_and_http2_mobile_api_lab/`、`A24_android_websocket_live_danmaku_app_lab/` 与 `challenges/challenge_17_android_grpc_5byte_prefix.py`，帮我写出零额外依赖的纯 Python 客户端！

【脱敏抓包与协议样本】
- 协议类型与端点：`【例如 POST /mobile.v1.FeedService/ListProducts 或 wss://.../ws/live?room_id=1001】`
- 关键签名头：`【例如 X-Grpc-App-Sign 或 X-Ws-Sign】`
- 脱敏二进制帧 Hex 与对应页面业务明文：
```text
【粘贴 1~2 条原始 Hex 及对应的商品/弹幕/行情字段含义】
```

【请严格按以下 4 步拆解与实现】
1. **帧封装严格拆解（避开 `AC17` 经典坑！）**：
   - 若为 **gRPC**：先按 `struct.unpack(">BI", frame[:5])` 剥离 5 字节帧头，区分 **`0x00`（Protobuf 数据帧）** 与 **`0x80`（ASCII Trailer 帧，必须校验 `grpc-status == "0"`！）**，并核对签名是对**含 5B 帧头的完整帧**还是裸 Protobuf 计算；
   - 若为 **OkHttp WebSocket**：用 `aiohttp.ClientSession` 构造带实时 `X-Ws-Sign` 的握手头，异步循环读取 `WSMsgType.BINARY` 二进制帧（同时处理心跳与断线退避）；
2. **零外部依赖纯 Python Protobuf Wire 编解码器**：还原各字段号、Wire Type（Varint / ZigZag / Length-delimited UTF-8 / 嵌套消息）与等价 `.proto` 草案；
3. **正反向断言验证**：验证不剥 5 字节帧头会报错、剥离后完整解出中文字段且双向重编字节 100% 一致；
4. 给出安全对接 `01_crawler_starter` 流式落盘 JSONL 的最小结构。
````

#### 【实战避坑提醒】
- **gRPC 签名的微妙边界**：务必看清前端 `GrpcClientStub` 的签名函数到底发生在 **组装 5 字节帧头之前** 还是 **组装之后**（`A22` 演示了对含 5B 帧头的 `raw_grpc_frame` 加签），先核对 5B 帧头再算 HMAC，30 秒就能定位 403！

---

### 模板 M4 · MultiDex (`classes2.dex`) 与动态插件 `DexClassLoader` 加密类定位提示词

#### 【使用时机】
打开一个体积 50MB+ 的大型商业 App，你在 `classes.dex` 里把类列表翻了个底朝天，竟然连一个加密类都找不到——因为现代大型 Android App 普遍启用了 **MultiDex（拆成 `classes.dex`、`classes2.dex`、`classes3.dex`...）**，甚至在运行时通过 **`DexClassLoader` / `InMemoryDexClassLoader`** 动态加载业务插件类！直接用 `Java.use("com.plugin.CryptoCore")` 也会立刻炸出 **`ClassNotFoundException`**！

```powershell
# 第一步：用仓库工具跨全部 classes*.dex 一键扫描加密类名与字符串命中！
.\.venv\Scripts\python.exe 05_android_reverse\toolkit\dex_and_elf_inspector.py --apk <APK路径>
```

#### 【最小原材料】
1. `dex_and_elf_inspector.py --apk` 输出的多 DEX 扫描摘要（明确标出哪个 `classesN.dex` 命中了加密类）；
2. 若属于运行期动态插件加载，附上只读 [`07_dynamic_dex_classloader_tracer.js`](../05_android_reverse/toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js) 观测到的 `ClassLoader` 列表（已脱敏）。

#### 【直接复制给 AI 的提示词】
````text
我在分析一个大型 MultiDex / 插件化 Android App 时，在主 `classes.dex` 里搜不到签名类，使用默认 `Java.use(...)` 也报 `ClassNotFoundException`！
请参考本仓库 `05_android_reverse/cases/A25_android_multi_dex_and_plugin_loader_lab/`、`toolkit/dex_and_elf_inspector.py` 与 `toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js`，帮我制定精准定位与只读观察方案！

【`dex_and_elf_inspector.py` 多 DEX 扫描摘要 / ClassLoader 日志（已脱敏）】
```text
【粘贴多 DEX 命中摘要（例如 classes.dex 0 命中，classes2.dex 命中 Lcom/plugin/CryptoCore;）或 ClassLoader 枚举日志】
```

【请严格按以下 4 项输出排查步骤与脚本】
1. **MultiDex 静态排查**：告诉我如何在 JADX 中跨 `classes2.dex`/`classes3.dex` 定位目标类（以及如果看到商业强加固壳如何立刻停损，绝不涉足脱壳攻击！）；
2. **定制只读 `Java.enumerateClassLoaders` 观察脚本（必须通过 `node --check`）**：
   - 遍历内存中所有活体 `ClassLoader`，安全 `try { loader.findClass(targetClass); } catch (e) {}` 锁定真正加载了插件类的 `loader`；
   - 切换 `Java.classFactory.loader = targetLoader` 后再执行只读观察型 Hook 打印明文入参与返回值（严禁篡改业务行为！）；
3. **动态插件签名还原建议**：拿到插件核心 50 行 Java 代码后，判断应直接转写纯 Python 还是用延迟 `ClassLoader` 的 LSPosed RPC（`U2`）封装；
4. 给出 2 组固定样本的纯 Python 验收骨架。
````

#### 【实战避坑提醒】
- **区分合法 MultiDex 插件 vs 商业加固壳**：`classes2.dex`、`classes3.dex` 是 Android 突破单 DEX 65535 方法数上限的完全正常机制（直接就能被 JADX 和 `dex_and_elf_inspector.py` 看清源码！）；但如果 `apk_inspector.py` 同时检出商业强加固特征，立刻遵循红灯规则评估合规替代，绝不硬刚脱壳！

---

### 模板 M5 · Native SO 自定义 Base64 码表 / 魔改 MD5 魔数识别与混合降维策略提示词

#### 【使用时机】
你用 IDA/Ghidra 打开了一个 Native `.so` 的签名函数，初看长得很像标准 MD5 + Base64，但拿 Python `hashlib.md5` 和 `base64.b64encode` 怎么算都返回 **`HTTP 403`**！再定睛一看伪 C 代码：
- 静态字符串表里赫然躺着一段**顺序被打乱的 64 字符自定义 Base64 码表**（不是 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`！对应 `AC18`）；
- 或者 MD5 四个初始化魔数 `A/B/C/D` 里，原本的 `0x67452301` 被作者悄悄改成了 **`0x13579bdf`**（对应 `A23`）；
- 或者 C/Dalvik 代码里用了无符号右移 `>>>`，你在 Python 里随手写成 `>>` 导致负数高位全补 `1`（对应 `AC20`）！

#### 【最小原材料】
1. 从 IDA/Ghidra 截取的 30–100 行伪 C 片段（含可疑 64 字符码表、魔数常量或位移逻辑）；
2. 1–2 组只读 Frida Hook 抓出的固定输入与 SO 真值输出样本。

#### 【直接复制给 AI 的提示词】
````text
我怀疑目标 Android Native SO 做了【自定义 Base64 码表 / 魔改 MD5 初值或轮常数 / 魔改位运算】，标准库完全对不上！
请参考本仓库 `05_android_reverse/cases/A23_android_jni_whitebox_and_custom_base64_so_lab/`、`challenges/challenge_18_native_custom_b64_table.py` 与 `challenge_20_dex_uleb128_and_signed_shift.py`，帮我完成魔改体检与最高 ROI 落地决策！

【IDA / Ghidra 伪 C 片段与魔数线索（30~100 行）】
```c
【粘贴含 64 字符表、魔数（如 0x13579bdf）或位移运算的伪 C 代码】
```

【只读 Frida 抓到的固定对拍样本（已脱敏）】
- 输入：`【...】`
- SO 真值输出：`【...】`

【请严格按以下 4 项输出诊断与实现】
1. **魔改点精准圈出**：
   - 核对 64 字符码表（逐位对照标准表，用 Python **`str.maketrans(STD_B64, CUSTOM_B64)`** 1 行无损映射，避开 `AC18` 坑！）；
   - 逐一比对标准 MD5 初值（`0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476`），标出被修改的魔数或轮常量；
   - 检查所有 C/Java 无符号右移 `>>>` 是否在 Python 中写成 **`(x & 0xFFFFFFFF) >> n`**（避开 `AC20` 坑！）；
2. **ROI 混合降维裁决**：
   - 若仅改动 1–3 个魔数 + 自定义码表 → 直接输出 100% 字节级一致的纯 Python 还原版；
   - 若核心是几千行高度魔改白盒加密 → 果断建议保留 SO 通过 **Unidbg 池化微服务（`A6`）或 Frida RPC（`A4`）** 黑盒调用，同时用纯 Python 处理外层自定义 Base64；
3. **固定样本逐字断言**：确保还原结果与 SO 真值 100% 吻合！
4. 给出如何记录 Golden Fixture 以便日后 SO 升级快速回归检测。
````

#### 【实战避坑提醒】
- **自定义 Base64 一秒验证法**：抓到一段“长得像 Base64、长度也是 4 的倍数、末尾甚至还带 `=`，但标准 `base64.b64decode()` 解出来全是乱码”的字符串——第一反应立刻去 IDA `Strings` 窗口按长度搜 **`64` 字符不重复字符串**，十有八九 10 秒就找到自定义码表！

---

### 模板 M6 · iOS Swift `CryptoKit` (`P256 ECDH` + `HKDF` + `SealedBox.combined`) 与 Keychain 动态会话链追踪提示词

#### 【使用时机】
抓 2025–2026 年用 **Swift + Apple `CryptoKit`** 编写的现代 iOS App 时，你会遇到一套非常优雅、但极易让习惯了 Android/Web AES-GCM 的新手踩坑的密码组合（`A26`、`AC19`）：
1. App 先调 `/api/ios/ecdh-init` 用 **`P256.KeyAgreement`** 做椭圆曲线密钥协商，再用 **`HKDF<SHA256>`** 派生 32 字节会话密钥存进 iOS Keychain；
2. 随后的业务请求直接把 `AES.GCM.seal(plaintext, using: key).combined` 转成 Base64 发送——你按 Android 的习惯只切了末尾 16 字节 Tag，结果怎么也解不开，因为 **Apple `SealedBox.combined` 的真实字节布局是 `nonce(12B) || ciphertext || tag(16B)`（前 12 字节就是 Nonce！）**！

#### 【最小原材料】
1. 脱敏后的 `/api/ios/ecdh-init` 密钥协商报文结构（客户端/服务端 P-256 公钥格式 + HKDF `salt`/`info`）与业务密文 Base64 样本；
2. 合法授权环境观测到的 Swift 反编译伪代码或 [`ios_swift_keychain_observer.js`](../05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md) 只读日志（严禁含真实 Keychain 生产私钥！）。

#### 【直接复制给 AI 的提示词】
````text
我正在分析一个现代 iOS Swift App 的合法公开数据协议，它使用了 Apple `CryptoKit`（`P256` ECDH + `HKDF-SHA256` + `AES.GCM.SealedBox.combined`）与 Keychain 动态会话链！
请参考本仓库 `05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/` 与 `challenges/challenge_19_ios_keychain_base64_and_nonce.py`，帮我写出零误差的纯 Python 跨平台客户端！

【脱敏协议流程与观测线索】
- 握手接口：`【例如 POST /api/ios/ecdh-init 交换 P-256 公钥（Raw 65B 04||X||Y 还是 DER SPKI？）】`
- HKDF 参数：`【salt、info 字符串、输出密钥长度 32B】`
- 业务密文样本（Base64，已脱敏测试向量）：`【...】`
- 可选 Swift 代码片段：
```swift
【粘贴脱敏后的 P256 / HKDF / AES.GCM.SealedBox.combined 核心逻辑】
```

【请严格按以下 4 项实现与防坑核验】
1. **P-256 ECDH + HKDF-SHA256 对齐**：使用 `cryptography` (`ec.SECP256R1()` + `HKDF(algorithm=SHA256(), length=32, salt=..., info=...)`)，准确核对公钥序列化格式（`x963Representation` 未压缩 65 字节 `04||X||Y` vs `rawRepresentation` 64 字节 `X||Y` vs DER）；
2. **严格对齐 `SealedBox.combined` 三段切片（避开 `AC19` 经典坑！）**：
   - 解密前强制按 **`nonce = raw[:12]; ct = raw[12:-16]; tag = raw[-16:]`** 切出 3 段（绝对不能漏切前 12 字节 `nonce`！）；
   - 加密后按 **`base64.b64encode(nonce12 + ct + tag16)`** 打包回 `combined` 格式（若带 AAD 一并对齐 `update(aad)`）；
3. **动态会话自建 + 双向断言**：每次启动独立生成临时 P-256 密钥对完成握手（不硬编码私钥），附带错误切片/篡改 Tag 触发拦截的负向断言；
4. 给出无缝接入 `01_crawler_starter` 的会话初始化模板（所有配置走 `.env`）。
````

#### 【实战避坑提醒】
- **一眼看穿 `SealedBox.combined`**：如果一条 iOS AES-GCM Base64 密文解开后，字节长度等于 **`明文 UTF-8 长度 + 28`**（正是 `12B nonce + 16B tag = 28B`！），且请求头和 JSON 里根本没有单独的 `iv`/`nonce` 字段，100% 就是 Apple `CryptoKit` 的 `SealedBox.combined` 布局！

---

## 二、`03_prompts/` 全仓库 19 册 AI 提示词终极地图（`00`–`18`）

至此，本仓库 `03_prompts/` 已经构筑起 **19 册横跨「通用合规接单 (`00`–`01`) + Web JS 逆向 65 关 (`02`–`13`) + Android & iOS 移动端逆向 26 关 (`14`–`18`)」的全栈 AI 逆向与数据工程提示词知识库**！

| 领域 | 编号 | 提示词手册 | 核心武器 |
| :---: | :---: | :--- | :--- |
| **通用接单** | **`00`** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) | 红黄绿灯接单矩阵、30 秒识红灯、防翻车 5 铁律 |
| **通用接单** | **`01`** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) | 脚手架约束头 + 常规静态/API/监听/清洗/安检 |
| **Web JS** | **`02`** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) | 黄金 4 步法 + 11 套核心 JS 积木模板 + `spa2` 演练 |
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
| **Android/iOS** | **`14`** | [14_安卓逆向专项AI提示词库.md](./14_安卓逆向专项AI提示词库.md) | 移动端黄金 4 步法 + 红黄绿灯 + 12 套模板 + `SignUtil` 演练 |
| **Android/iOS** | **`15`** | [15_安卓逆向高频报错AI急救与选型速查卡.md](./15_安卓逆向高频报错AI急救与选型速查卡.md) | 1 分钟路由 + 15 大安卓报错急救包 + 5 分钟 App 报价 |
| **Android/iOS** | **`16`** | [16_安卓逆向分场景AI多轮实战案例集.md](./16_安卓逆向分场景AI多轮实战案例集.md) | 60 秒脱敏 + 6 大移动端多轮剧本 + 8 大纠偏话术 |
| **Android/iOS** | **`17`** | [17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md](./17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md) | U1–U2（Unidbg 池化/LSPosed 动态类）+ Kotlin/Gzip+PB/分布式 + U6 私教 |
| **Android/iOS** | **`18`** | **本文件 (`18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md`)** | M1 6 关离线仿真台教练 + Flutter/gRPC/WS/MultiDex/魔改 SO/Swift CryptoKit |

### Android Wave 4（26 靶场 + 20 闯关 + 6 关仿真台）一键实战入口

```powershell
# 1. 启动 6 关 100% 离线零真机安卓逆向仿真工作台（浏览器打开 http://127.0.0.1:8766）
.\.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py

# 2. 一键回归跑完 A1–A26 全套 26 个免真机安卓/iOS 实战靶场
.\.venv\Scripts\python.exe 05_android_reverse\tools\run_all_android_cases.py

# 3. 挑战全套 20 关安卓/iOS 高频真实 Bug 排错场（--mode=buggy 自测 / --mode=solution 核对）
.\.venv\Scripts\python.exe 05_android_reverse\challenges\grade_android_challenges.py --mode=buggy

# 4. 安卓模块终极健康体检（8 册文档 / 6 关仿真台 / 7 大工具 / 10 Frida 脚本 / 26 靶场 / 20 闯关 / 5 册提示词）
.\.venv\Scripts\python.exe 05_android_reverse\tools\android_doctor.py --full
```

- **6 关离线安卓仿真工作台 & 进阶专题手册**：[`playground/README.md`](../05_android_reverse/playground/README.md) · [`07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md`](../05_android_reverse/docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md) · [`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](../05_android_reverse/docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- **Android Wave 4 进阶 6 大实战靶场 (`A21`–`A26`)**：[A21 Flutter Dio规范JSON](../05_android_reverse/cases/A21_android_flutter_dart_and_native_http_lab/README.md) · [A22 移动端gRPC 5B帧头](../05_android_reverse/cases/A22_android_grpc_and_http2_mobile_api_lab/README.md) · [A23 自定义Base64与魔改MD5 SO](../05_android_reverse/cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md) · [A24 OkHttp WebSocket二进制流](../05_android_reverse/cases/A24_android_websocket_live_danmaku_app_lab/README.md) · [A25 MultiDex与插件DexClassLoader](../05_android_reverse/cases/A25_android_multi_dex_and_plugin_loader_lab/README.md) · [A26 iOS Swift CryptoKit与ECDH](../05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md)
- **20 关交互排错场 (`AC01`–`AC20`) 与模块主页**：[`05_android_reverse/challenges/README.md`](../05_android_reverse/challenges/README.md) · [`05_android_reverse/README.md`](../05_android_reverse/README.md)
