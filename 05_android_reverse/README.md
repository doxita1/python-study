# 安卓 & iOS 逆向学习、脚手架与本地离线演练工具箱（`05_android_reverse`）

> 本模块面向 **零基础小白（第 1 天无需 Root 手机即可在 Windows 本机直接开练！）到商业 App 逆向接单交付**，系统配套 **30 讲安卓逆向 + 6 讲 iOS 逆向** 课程体系，已建成 **9 篇体系化保姆级文档、打卡表与进阶毕业总览（`00`–`08`）+ 1 套 100% 离线 8 关安卓/iOS 逆向仿真演练工作台（`playground/`，零手机零 CDN）+ 1 份 ADB/JADX/Frida 口袋速查手册 + 8 大纯 Python 静态/AXML/DEX-ELF/JNI/排错/RPC/抓包体检核心工具 + 10 份只读观察型 Frida JS 模板 + 5 件工程效率与学习导航 CLI + A1–A30 三十大 100% 本地可运行实战实验室（1:1 呼应 30 讲圆满收官！）+ AC01–AC25 二十五关交互式排错闯关场 + 6 册安卓/iOS 专属 AI 提示词武器库（`03_prompts/14`–`19`）**。
> 成熟还原的移动端签名/加解密与 RPC 管道可直接无缝对接 [`../01_crawler_starter/`](../01_crawler_starter/README.md) 完成清洗、去重与 Excel/CSV/JSON 商业交单！

---

## 一、1 分钟快速上手（零手机也可立即跑通全套！）

> 本模块与仓库根目录共享 `.venv`（Python 3.12），不依赖昂贵云手机，所有离线仿真工作台、实验与闯关在 Windows 本机 1 秒可跑通。

```powershell
# 1. 确认 Python 核心依赖（.venv 往往已预装大部分包，缺失时一键补齐）
uv pip install --python .venv/Scripts/python.exe -r 05_android_reverse/requirements.txt

# 2. 一键安卓逆向模块健康体检 & 资产盘点（快速版 <3s；加 --full 顺带验算全部 AC01–AC25 闯关）
.venv/Scripts/python.exe 05_android_reverse/tools/android_doctor.py
.venv/Scripts/python.exe 05_android_reverse/tools/android_doctor.py --full

# 3. 启动 100% 离线 8 关安卓/iOS 逆向仿真演练工作台（浏览器打开 http://127.0.0.1:8766，零手机零外链！）
.venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py
.venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py --self-test

# 4. 30 秒体验纯 Python 抓包脱敏体检 / APK-AXML-DEX-ELF 深扫 / Java byte[] 排错 / 学习路线秒查助手
.venv/Scripts/python.exe 05_android_reverse/toolkit/mobile_capture_triage.py --self-test
.venv/Scripts/python.exe 05_android_reverse/toolkit/axml_manifest_reader.py --self-test
.venv/Scripts/python.exe 05_android_reverse/toolkit/dex_and_elf_inspector.py --self-test
.venv/Scripts/python.exe 05_android_reverse/toolkit/java_byte_diff.py --self-test
.venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic rn
.venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --day 1

# 5. 一键回归运行全部 A1–A30 本地离线实战实验室
.venv/Scripts/python.exe 05_android_reverse/tools/run_all_android_cases.py --list
.venv/Scripts/python.exe 05_android_reverse/tools/run_all_android_cases.py

# 6. 启动 AC01–AC25 交互式安卓/iOS 排错闯关场（先看真实 Bug，再亲手修通！）
.venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --mode=buggy --show-hint
.venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --mode=solution
```

---

## 二、模块目录导航（全量文件总览）

```text
05_android_reverse/
├── README.md                                  # 本文件：总入口、环境配置、工具箱与外部开源工具指南
├── requirements.txt                           # Python 加密/网络/ADB 依赖清单（含 Frida 版本对齐提醒）
│
├── docs/                                      # 【体系化保姆级文档、打卡表与进阶毕业总览（00–08）】
│   ├── 00_安卓逆向总览与小白学习路线.md        # 先看这份：大白话全景图 + “先不逆向”决策漏斗 + 硬件避坑 + 7 阶段路线
│   ├── 01_30讲安卓与6讲iOS课程全景与资料索引.md # 30 讲安卓 + 6 讲 iOS 逐讲资料清单 + 超大压缩包内部提前拆解
│   ├── 02_小白零基础安卓逆向入门到实战阶梯教程.md # 5 步工作流 + APK/Smali 速成 + 6 大方案选型 + 接入 01_crawler_starter
│   ├── 03_Java与Smali逆向语法精讲与JADX实战手册.md # 10 大 Android Java/Kotlin 特征 + 15 分钟读懂 Smali 逐行对照
│   ├── 04_Frida深度实战_Java与Native_SO与RPC完全指南.md # spawn vs attach + 5 大 Java Hook + Native SO + RPC 工程化
│   ├── 05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md # Unidbg 10 大补环境回调 + 池化部署 + Xposed/LSPosed 常驻 RPC
│   ├── 06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md # Day 01–20 打卡表 + 20 题自测卷 + 全套 30 案例 4 维速查矩阵
│   ├── 07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md # Drills 1–6 手把手教程 + Flutter/gRPC/MultiDex/Swift 专题
│   └── 08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md # App 抓包脱敏体检 + Drills 7–8 + RN/Unity/CookieJar/30关SDK总览
│
├── notes/                                     # 【口袋速查手册】
│   └── 01_抓包ADB与JADX与Frida速查手册.md      # Top-15 ADB 命令 + Charles 抓包 + JADX 5 步 + Smali/JNI + Frida/Objection
│
├── playground/                                # 【100% 离线零真机 8 关安卓/iOS 逆向仿真演练工作台（http://127.0.0.1:8766）】
│   ├── README.md                              # 1 行启动命令 + 8 关交互演练总览（含 Flutter+gRPC 与 Swift CryptoKit）
│   ├── android_sim_server.py                  # 纯 Python 标准库 + PyCryptodome 本地服务端（含 --self-test 全自动校验）
│   └── static/                                # 零外部 CDN 前端界面（index.html 深浅色切换 + sim_app.js 纯 JS MD5/交互）
│
├── toolkit/                                   # 【8 大纯 Python 静态/AXML/DEX-ELF/JNI/排错/RPC/抓包体检工具 + 10 份 Frida 脚本】
│   ├── __init__.py                            # 工具包统一导出（inspect_apk / parse_axml_bytes / analyze_mobile_capture 等）
│   ├── check_android_env.py                   # 一键环境体检（Python 依赖 + Node 校验引擎 + 可选 ADB/Java/JADX/Frida）
│   ├── apk_inspector.py                       # 零依赖纯 Python APK/DEX/AXML/ELF64 30 秒静态体检与壳指纹识别
│   ├── axml_manifest_reader.py                # 纯 Python 二进制 AndroidManifest.xml (AXML) 完整标签与类型属性解析
│   ├── dex_and_elf_inspector.py               # 纯 Python 二进制 DEX (ULEB128/class_defs) & ELF64 (Section/Symbol) 深度解析
│   ├── smali_and_jni_helper.py                # Java <-> JNI/Smali 转换 + Frida overload 生成 + ARM64 x0..x7 寄存器映射
│   ├── java_byte_diff.py                      # Java 有符号 byte[] 互转 & 8 大安卓逆向跨语言差异自动诊断
│   ├── frida_rpc_bridge.py                    # 真机 FridaRpcClient 封装 + 本地零手机 LocalMockRpcBridge HTTP 网关
│   ├── mobile_capture_triage.py               # Charles/Reqable App 抓包一键体检、协议栈识别与设备号 100% 脱敏交接卡
│   └── frida_scripts/                         # 【10 份严格只读观察型 Frida JS 模板（全部通过 node --check）】
│       ├── 01_java_crypto_tracer.js           # 迷你「算法助手」：观测 MessageDigest / Mac / Cipher / SecretKeySpec / IV
│       ├── 02_okhttp_interceptor_logger.js    # 观测 OkHttp3 URL / 脱敏 Header / 发起调用栈
│       ├── 03_java_method_hook_template.js    # 重载安全通用 Java 方法观测模板 + Java.choose + byte[] Hex 工具
│       ├── 04_native_so_tracer.js             # 观测 android_dlopen_ext / JNI_OnLoad / RegisterNatives / hexdump
│       ├── 05_frida_rpc_export_template.js    # Frida rpc.exports 主动调用标准导出模板
│       ├── 06_ios_objc_hook_template.js       # iOS ObjC.classes / CommonCrypto CCCrypt / NSURLRequest 观测模板
│       ├── 07_dynamic_dex_classloader_tracer.js # 观测 DexClassLoader/InMemoryDexClassLoader 与枚举插件类加载器
│       ├── 08_jni_register_natives_observer.js  # 观测 libart.so RegisterNatives 打印 Java 类/签名 -> SO 精确偏移表
│       ├── 09_sharedpreferences_and_sqlite_observer.js # 观测 SharedPreferences getString/putString 与 SQLite 缓存密钥
│       └── 10_webview_and_gson_json_observer.js # 观测 WebView JSBridge 与 JSONObject/Gson 解密明文入口
│
├── tools/                                     # 【工程效率与学习导航命令行（5 件套）】
│   ├── android_doctor.py                      # 一键安卓模块健康体检 & 学习资产面板（支持 --full）
│   ├── android_study_tracker.py               # 安卓/iOS 学习路线关键词检索 + 难度分级 + 20 天每日打卡推荐 CLI
│   ├── run_all_android_cases.py               # 按 A1..A30 顺序自动一键回归运行全部实战案例（支持 --list / --only）
│   ├── new_android_case.py                    # 5 秒新建 cases/<name>/ 标准模板（支持 4 种模式与 --dry-run）
│   └── setup_android_oss_tools.py             # 成熟 GitHub 安卓逆向开源工具检查与外部目录安装器
│
├── challenges/                                # 【AC01–AC25 交互式安卓/iOS 排错闯关场（新手亲手修 Bug）】
│   ├── README.md                              # 闯关说明与 25 大安卓/iOS 特有高频翻车 Bug 导航
│   ├── grade_android_challenges.py            # 自动判分器（--mode=buggy / --mode=solution / --challenge N / --show-hint）
│   └── challenge_01..25_*.py                  # 覆盖有符号 byte[]/NO_WRAP/JNI/ARM64/Flutter/gRPC/Swift/RN/Nonce/AXML/NSData
│
└── cases/                                     # 【由简到难 A1 -> A30 零手机 100% 本地可运行实战实验室（对应 30 讲！）】
    ├── A1_apk_triage_and_jadx_static_lab/     # A1（第1-7讲）：合成 APK 30 秒静态体检 + JADX 静态 MD5 签名还原
    ├── A2_java_hmac_okhttp_interceptor_lab/   # A2（第10-14讲）：OkHttp3 Interceptor 动态 HMAC-SHA256 + Frida 观测脚本
    ├── A3_java_aes_cbc_response_and_algo_helper_lab/  # A3（第15讲）：算法助手 Hook + AES-128-CBC + Base64.NO_WRAP 排坑
    ├── A4_frida_rpc_active_invoke_lab/        # A4（第17讲）：Frida RPC 主动调用 + 本地 HTTP RPC 桥接签名联调
    ├── A5_native_so_jni_register_natives_lab/ # A5（第18-21讲）：ARM64 ELF64 解析 + RegisterNatives + SO 算法还原
    ├── A6_unidbg_emulation_http_service_lab/  # A6（第22-24讲）：Unidbg 64 位模板 + 模拟 SpringBoot 签名微服务联调
    ├── A7_xposed_lsposed_rpc_and_e2e_delivery_lab/    # A7（第25-29讲）：Xposed/LSPosed RPC + 接入 01_crawler_starter 导出 Excel
    ├── A8_app_capture_tls_and_ios_bridge_lab/ # A8（抓包+6讲iOS）：移动 Protobuf + AES-128-CBC + iOS CCCrypt 对照实战
    ├── A9_android_guomi_sm2_sm4_gov_app_lab/  # A9（政务民生 App）：Java 双国密 SM3 + SM2 (04/C1C3C2) + SM4-CBC NO_WRAP
    ├── A10_android_rsa_encrypt_long_and_keystore_lab/ # A10（金融招标 App）：assets/*.der 二进制公钥提取 + RSA encryptLong 分段
    ├── A11_smali_obfuscated_control_flow_lab/ # A11（JADX 失效救命）：纯 Smali 汇编 packed-switch 混淆 + 有符号 byte[] 还原
    ├── A12_native_so_ollvm_fla_and_unidbg_trace_lab/  # A12（SO 进阶）：OLLVM 控制流平坦化认知 + Unidbg Hook/Trace 抓明文
    ├── A13_android_webview_jsbridge_hybrid_lab/       # A13（混合 App）：WebView H5 + @JavascriptInterface JS+Java 双层签名
    ├── A14_ios_frida_objc_rpc_and_swift_sign_lab/     # A14（iOS 进阶）：Objective-C VCSPUtil/CCHmac + iOS Frida RPC 服务实战
    ├── A15_android_sharedprefs_and_device_token_lab/  # A15（动态密钥链）：SharedPreferences + /api/device/register 初始化密钥
    ├── A16_android_okhttp_gzip_and_protobuf_wire_lab/ # A16（省流量二进制）：OkHttp Gzip + Protobuf 双向压缩加签排坑
    ├── A17_android_kotlin_coroutines_and_aes_gcm_lab/ # A17（现代 Kotlin）：协程 invokeSuspend 阅读 + AES/GCM/NoPadding + Gson
    ├── A18_android_jni_dynamic_so_rc4_and_crc32_lab/  # A18（游戏/资讯 SO）：dlopen 延迟加载 + Native RC4 + 小端 CRC32 校验
    ├── A19_android_scrapy_redis_distributed_pipeline_lab/ # A19（第30讲分布式）：类 Scrapy-Redis 去重队列 + 签名微服务高并发
    ├── A20_android_grand_capstone_20th_e2e_lab/       # A20（20关毕业大满贯）：APK体检 + 动态初始化 + RPC + GCM游标 + Excel交单
    ├── A21_android_flutter_dart_and_native_http_lab/  # A21（Flutter 专题）：Flutter 跨平台抓包合规分流 + Dart Dio 签名还原
    ├── A22_android_grpc_and_http2_mobile_api_lab/     # A22（gRPC 专题）：移动端 gRPC 5 字节帧头 + Trailer + Protobuf 解析
    ├── A23_android_jni_whitebox_and_custom_base64_so_lab/ # A23（SO 魔改专题）：Native 魔改字母表 Base64 + 魔改初始值 MD5
    ├── A24_android_websocket_live_danmaku_app_lab/    # A24（长连接专题）：OkHttp WebSocket 鉴权握手 + 二进制弹幕流解析
    ├── A25_android_multi_dex_and_plugin_loader_lab/   # A25（插件化专题）：MultiDex (classes2.dex) + DexClassLoader 动态定位
    ├── A26_ios_swift_crypto_and_ecdh_keychain_lab/    # A26（现代 iOS 专题）：Swift CryptoKit P256 ECDH + HKDF + AES-GCM + Keychain
    ├── A27_android_react_native_hermes_and_jsbundle_lab/ # A27（RN 跨平台）：React Native index.android.bundle + Hermes 魔数 + JS/Native 双签
    ├── A28_android_unity_il2cpp_metadata_study_lab/   # A28（Unity 合规认知）：IL2CPP + global-metadata.dat 结构认知 + 公开排行榜二进制协议
    ├── A29_android_retrofit_okhttp_cookie_and_refresh_lab/ # A29（认证弹回架构）：OkHttp CookieJar + Authenticator JWT 续签 + Nonce + 时钟校准
    └── A30_android_30th_mastery_polyglot_sdk_capstone_lab/ # A30（30关大满贯压轴）：多 App 插件化签名 SDK + 三联体检 + 01_crawler_starter Excel 交付
```

> 配套安卓/iOS 逆向专属 AI 提示词武器库（`03_prompts/`，共 6 册，全仓库共 20 册大满贯 `00`–`19`）：
> - [`../03_prompts/14_安卓逆向专项AI提示词库.md`](../03_prompts/14_安卓逆向专项AI提示词库.md)（12 套即复制即用安卓/iOS 逆向提示词模板 + 黄金 4 步法 + 4 轮端到端实战范例）
> - [`../03_prompts/15_安卓逆向高频报错AI急救与选型速查卡.md`](../03_prompts/15_安卓逆向高频报错AI急救与选型速查卡.md)（1 分钟症状路由表 + 15 大安卓高频报错 AI 急救包 + 接单难度与报价评估模板）
> - [`../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md`](../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)（60 秒脱敏清单 + 6 大商业安卓/iOS 多轮 AI 实战案例 + 8 个神级纠偏追问话术）
> - [`../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md`](../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)（Unidbg/Xposed/Kotlin-GCM/Gzip-PB/分布式交单/苏格拉底私教 6 大模板）
> - [`../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md`](../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)（仿真工作台陪练 + Flutter/gRPC/WebSocket/MultiDex/魔改 SO/Swift CryptoKit 6 套提示词）
> - [`../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md`](../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)（App 抓包脱敏体检 G1 + RN/Unity/CookieJar/多App SDK/30关模拟面试 6 套毕业总典 + 20 册全仓库地图）

---

## 三、推荐学习路径（先在 Windows 本机零手机通关，再上真机！）

1. **建立全局认知与合规止损观**：先读 [`docs/00_安卓逆向总览与小白学习路线.md`](docs/00_安卓逆向总览与小白学习路线.md) 与 [`docs/01_30讲安卓与6讲iOS课程全景与资料索引.md`](docs/01_30讲安卓与6讲iOS课程全景与资料索引.md)，学会“先查 Web/H5/小程序，再决定是否逆向 App”的商业接单漏斗。
2. **先在浏览器可视化仿真工作台零痛上手**：打开 [`playground/README.md`](playground/README.md) 启动本地 8 关离线仿真工作台（`http://127.0.0.1:8766`），配合 [`docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md`](docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md) 与 [`docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md`](docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)，零手机亲手点通 APK 体检、Smali 单步、算法助手、ARM64、Unidbg、双端 RPC、Flutter+gRPC 与 Swift CryptoKit！
3. **手把手吃透基础理论、Smali、Frida、Unidbg 与 20 天打卡总表**：精读 [`docs/02_小白零基础安卓逆向入门到实战阶梯教程.md`](docs/02_小白零基础安卓逆向入门到实战阶梯教程.md)、[`docs/03_Java与Smali逆向语法精讲与JADX实战手册.md`](docs/03_Java与Smali逆向语法精讲与JADX实战手册.md)、[`docs/04_Frida深度实战_Java与Native_SO与RPC完全指南.md`](docs/04_Frida深度实战_Java与Native_SO与RPC完全指南.md)、[`docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md`](docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md)、[`docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md) 并把 [`notes/01_抓包ADB与JADX与Frida速查手册.md`](notes/01_抓包ADB与JADX与Frida速查手册.md) 当桌边字典。
4. **A1–A30 零手机本地渐进通关（1:1 呼应 30 讲课程！）**：
   - **Java 静态与 Frida 入门（A1–A4）**：[`A1_apk_triage_and_jadx_static_lab`](cases/A1_apk_triage_and_jadx_static_lab/README.md) · [`A2_java_hmac_okhttp_interceptor_lab`](cases/A2_java_hmac_okhttp_interceptor_lab/README.md) · [`A3_java_aes_cbc_response_and_algo_helper_lab`](cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md) · [`A4_frida_rpc_active_invoke_lab`](cases/A4_frida_rpc_active_invoke_lab/README.md)
   - **Native SO、Unidbg、Xposed 与 iOS 对照（A5–A8）**：[`A5_native_so_jni_register_natives_lab`](cases/A5_native_so_jni_register_natives_lab/README.md) · [`A6_unidbg_emulation_http_service_lab`](cases/A6_unidbg_emulation_http_service_lab/README.md) · [`A7_xposed_lsposed_rpc_and_e2e_delivery_lab`](cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md) · [`A8_app_capture_tls_and_ios_bridge_lab`](cases/A8_app_capture_tls_and_ios_bridge_lab/README.md)
   - **商业加密、纯 Smali、OLLVM、混合 WebView 与 iOS RPC（A9–A14）**：[`A9_android_guomi_sm2_sm4_gov_app_lab`](cases/A9_android_guomi_sm2_sm4_gov_app_lab/README.md) · [`A10_android_rsa_encrypt_long_and_keystore_lab`](cases/A10_android_rsa_encrypt_long_and_keystore_lab/README.md) · [`A11_smali_obfuscated_control_flow_lab`](cases/A11_smali_obfuscated_control_flow_lab/README.md) · [`A12_native_so_ollvm_fla_and_unidbg_trace_lab`](cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md) · [`A13_android_webview_jsbridge_hybrid_lab`](cases/A13_android_webview_jsbridge_hybrid_lab/README.md) · [`A14_ios_frida_objc_rpc_and_swift_sign_lab`](cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md)
   - **现代状态链、二进制流、Kotlin、分布式与 20 关毕业大满贯（A15–A20）**：[`A15_android_sharedprefs_and_device_token_lab`](cases/A15_android_sharedprefs_and_device_token_lab/README.md) · [`A16_android_okhttp_gzip_and_protobuf_wire_lab`](cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/README.md) · [`A17_android_kotlin_coroutines_and_aes_gcm_lab`](cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md) · [`A18_android_jni_dynamic_so_rc4_and_crc32_lab`](cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/README.md) · [`A19_android_scrapy_redis_distributed_pipeline_lab`](cases/A19_android_scrapy_redis_distributed_pipeline_lab/README.md) · [`A20_android_grand_capstone_20th_e2e_lab`](cases/A20_android_grand_capstone_20th_e2e_lab/README.md)
   - **前沿专题：Flutter、gRPC、魔改 SO、WebSocket、MultiDex 与现代 Swift（A21–A26）**：[`A21_android_flutter_dart_and_native_http_lab`](cases/A21_android_flutter_dart_and_native_http_lab/README.md) · [`A22_android_grpc_and_http2_mobile_api_lab`](cases/A22_android_grpc_and_http2_mobile_api_lab/README.md) · [`A23_android_jni_whitebox_and_custom_base64_so_lab`](cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md) · [`A24_android_websocket_live_danmaku_app_lab`](cases/A24_android_websocket_live_danmaku_app_lab/README.md) · [`A25_android_multi_dex_and_plugin_loader_lab`](cases/A25_android_multi_dex_and_plugin_loader_lab/README.md) · [`A26_ios_swift_crypto_and_ecdh_keychain_lab`](cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md)
   - **30 关圆满收官：React Native、Unity 结构认知、OkHttp 弹性续签与多 App 插件化 SDK（A27–A30）**：[`A27_android_react_native_hermes_and_jsbundle_lab`](cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md) · [`A28_android_unity_il2cpp_metadata_study_lab`](cases/A28_android_unity_il2cpp_metadata_study_lab/README.md) · [`A29_android_retrofit_okhttp_cookie_and_refresh_lab`](cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md) · [`A30_android_30th_mastery_polyglot_sdk_capstone_lab`](cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md)
5. **亲手修复 25 大安卓/iOS 特有经典 Bug**：进入 [`challenges/README.md`](challenges/README.md) 通关 `AC01`–`AC25`（覆盖有符号 `byte[]`、`Base64.NO_WRAP`、JNI/ARM64、国密/GCM/Gzip、Flutter/gRPC/魔改 Base64/Swift CryptoKit/`>>>`、RN `encodeURIComponent`、时钟漂移+`X-Nonce`、AXML UTF-8/UTF-16、Java HMAC Key 字节集与 iOS `NSData` Hex）。
6. **用 AI + 脚手架高效率交付**：先用 `toolkit/mobile_capture_triage.py` 一键体检并脱敏 Charles/Reqable 抓包，再跑 `apk_inspector.py` + `axml_manifest_reader.py` + `dex_and_elf_inspector.py`，联调卡壳用 `java_byte_diff.py` 1 秒排错，配合 `03_prompts/14`–`19` 六册提示词武器库协同分析，最终复用 [`../01_crawler_starter/`](../01_crawler_starter/README.md) 清洗导出交付件。

---

## 四、核心脚手架与命令行工具速查

| 文件 | 用途 | 常用命令示例 |
| :--- | :--- | :--- |
| [`playground/android_sim_server.py`](playground/android_sim_server.py) | 100% 离线零真机 8 关安卓/iOS 逆向仿真工作台（含 `--self-test` 自动验收） | `.venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py` |
| [`toolkit/mobile_capture_triage.py`](toolkit/mobile_capture_triage.py) | Charles/Reqable App 抓包体检、协议栈识别与 IMEI/OAID/IDFA/Cookie 100% 脱敏 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/mobile_capture_triage.py --har app.har` |
| [`toolkit/apk_inspector.py`](toolkit/apk_inspector.py) | 纯 Python 30 秒 APK/DEX/AXML/ELF64 静态体检 + 商业壳/跨平台框架/JNI 符号识别 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/apk_inspector.py --apk target.apk` |
| [`toolkit/axml_manifest_reader.py`](toolkit/axml_manifest_reader.py) | 纯 Python 二进制 `AndroidManifest.xml` (AXML) 完整标签/类型属性/导出组件解析 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/axml_manifest_reader.py --apk target.apk` |
| [`toolkit/dex_and_elf_inspector.py`](toolkit/dex_and_elf_inspector.py) | 纯 Python 二进制 DEX (ULEB128 字符串/类名) & ELF64 (节区/导出符号表) 深度解析 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/dex_and_elf_inspector.py --apk target.apk --json` |
| [`toolkit/java_byte_diff.py`](toolkit/java_byte_diff.py) | Java 有符号 `byte[]` 互转 & 8 大安卓跨语言逆向差异 1 秒自动诊断 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/java_byte_diff.py --java-bytes "-12,45,-99,0"` |
| [`toolkit/smali_and_jni_helper.py`](toolkit/smali_and_jni_helper.py) | Java ↔ JNI/Smali 类型互转 + Frida `.overload(...)` + ARM64 `x0..x7` 寄存器映射 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/smali_and_jni_helper.py --method "(Ljava/lang/String;J[B)Ljava/lang/String;" --arm64` |
| [`toolkit/frida_rpc_bridge.py`](toolkit/frida_rpc_bridge.py) | 真机 `FridaRpcClient` 封装 + 本地零手机 `LocalMockRpcBridge` HTTP RPC 网关 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/frida_rpc_bridge.py --self-test` |
| [`toolkit/check_android_env.py`](toolkit/check_android_env.py) | Python 依赖 + Node 校验引擎 + 可选 ADB/Java/JADX/APKTool/Frida 体检 | `.venv/Scripts/python.exe 05_android_reverse/toolkit/check_android_env.py` |
| [`tools/android_doctor.py`](tools/android_doctor.py) | 模块一键健康体检 + 学习资产盘点 + 仿真台 & 11 份 JS 语法校验（支持 `--full`） | `.venv/Scripts/python.exe 05_android_reverse/tools/android_doctor.py --full` |
| [`tools/android_study_tracker.py`](tools/android_study_tracker.py) | 安卓/iOS 学习路线关键词检索 + 阶段路线 + 20 天每日打卡推荐 CLI | `.venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic rn` |
| [`tools/run_all_android_cases.py`](tools/run_all_android_cases.py) | 按 `A1..A30` 顺序一键回归全部本地离线实战实验室 | `.venv/Scripts/python.exe 05_android_reverse/tools/run_all_android_cases.py` |
| [`tools/new_android_case.py`](tools/new_android_case.py) | 5 秒生成标准安卓逆向新案例骨架（支持 4 种模式与 `--dry-run`） | `.venv/Scripts/python.exe 05_android_reverse/tools/new_android_case.py --name A9_demo --mode java_sign --dry-run` |
| [`tools/setup_android_oss_tools.py`](tools/setup_android_oss_tools.py) | 成熟开源安卓逆向工具清单与仓库外部目录安装器（严禁写入仓库内） | `.venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --list --check` |

### Python 脚手架快速调用示例

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path("05_android_reverse").resolve()))
from toolkit import inspect_apk, format_apk_report, java_to_jni, LocalMockRpcBridge, invoke_http_rpc

# 1. Java 类型 -> JNI/Smali 描述符
assert java_to_jni("byte[]") == "[B"

# 2. 本地模拟 Frida/Xposed RPC 网关（零手机演练）
with LocalMockRpcBridge({"ping": lambda params: {"pong": params.get("id", 1)}}) as bridge:
    resp = invoke_http_rpc(bridge.base_url, "ping", {"id": 42})
    assert resp["ok"] and resp["result"]["pong"] == 42
```

---

## 五、本地已有工具归档与 GitHub 开源工具外部部署

> **重要工程原则**：JADX、APKTool、Unidbg、Android Platform-Tools、模拟器安装包及含 `.git` 的开源仓库体积庞大，**严禁解压或 `git clone` 进本 git 仓库内部**！请统一存放在独立的外部软件目录（通过环境变量 `ANDROID_TOOLS_ROOT` 或 `--dest` 指定，例如 `<外部软件目录>/android_reverse_tools`）。

### 1. 本机课程资料包中已包含的移动抓包与模拟工具（`<本地资料目录>/爬虫基础工具/`）

先检查本地归档，避免重复下载：

| 本地条目 | 类型 | 说明与使用建议 |
| :--- | :--- | :--- |
| `Charles 4.5.6 中文版(便携免安装).rar` | 抓包工具便携版 | 解压到 `<外部软件目录>/Charles` 即可免安装抓包（Windows 便捷上手） |
| `charles-proxy-4.6.3-win64.msi` / `.dmg` | 抓包工具官方安装包 | Windows / macOS 官方安装版 Charles Proxy |
| `nox_setup_v7.0.5.6_full.exe` | 安卓模拟器安装包 | 夜神安卓模拟器（安装时务必把程序与虚拟机镜像目录选在 `<外部软件目录>`，避免占满系统盘） |
| 课程示例 `.apk` 文件 | 教学样本归档 | 仅保留在 `<本地资料目录>` 中，可用 `toolkit/apk_inspector.py --apk "<样本路径>"` 做只读体检，切勿拷贝进本 git 仓库 |

### 2. 一键检查/拉取开源安卓逆向工具（`tools/setup_android_oss_tools.py`）

```powershell
# 查看官方开源工具清单（JADX / APKTool / ADB / frida-server / Unidbg / LSPosed / Reqable）与本机 CLI 状态
.venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --list --check

# 扫描本地已有资料目录避免重复下载
.venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --check --local-dir "<本地资料目录>/爬虫基础工具"

# 预览将轻量只读追踪脚本拉取到仓库外部目录（--dry-run 不会下载任何文件）
$env:ANDROID_TOOLS_ROOT = "<外部软件目录>/android_reverse_tools"
.venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --install-scripts r0tracer --dry-run
```

---

## 六、合规与安全红线声明

> **严格合规红线**：本模块全部文档、离线仿真工作台（`playground/`）、离线实验（`A1`–`A30`）、排错闯关（`AC01`–`AC25`）、纯 Python 体检/解析/脱敏工具及 10 份 Frida 脚本均**仅用于移动应用协议学习、标准密码学分析、只读调试观测与合法授权的数据采集研发**。
> - **严禁**编写、收录或使用任何验证码破解、商业强加固脱壳攻击、付费内容 DRM 破解、游戏外挂、人机风控/WAF/证书校验绕过脚本；
> - **严禁**在仓库中提交任何真实 App 账号 Cookie、Token、密钥、私有 `.apk` / `.so` / 抓包文件或个人敏感信息；
> - 与 [`../02_js_reverse/README.md`](../02_js_reverse/README.md) 保持一致：始终优先评估公开 API 与 Web/H5 合规采集路径！
