# 离线安卓逆向仿真工作台与高阶专题：Flutter、gRPC、MultiDex 与 Swift CryptoKit

> 欢迎来到 **`05_android_reverse/` 26 关实战体系 + 20 道排错挑战 + 6 关零真机离线仿真工作台** 的高阶进阶手册！
> 本文分为两部分：第一部分手把手带你玩转本仓库全新打造的 **零手机离线安卓逆向仿真工作台**（[`../playground/README.md`](../playground/README.md)），无需买手机刷 Root，打开浏览器就能交互式通关 6 大安卓/iOS 逆向核心技能；第二部分精讲商业 App 逆向中 6 个高频高客单硬核专题（Flutter、gRPC + WS Protobuf、SO 自定义码表/魔改 MD5、MultiDex 动态加载、iOS Swift `CryptoKit` 与 Java 无符号右移 `>>>`，对应 [`A21`](../cases/A21_android_flutter_dart_and_native_http_lab/README.md)–[`A26`](../cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md) 与 `AC16`–`AC20`）。

---

## 第一部分：零真机 6 关离线安卓逆向仿真工作台（`playground/`）保姆级指南

很多零基础小白刚开始学安卓逆向，手头还没有 Root 测试机，纯看文字又很难把“APK 体检 → Smali 寄存器 → Frida 日志 → ARM64 寄存器 → Unidbg 补环境 → RPC 调用”串成直觉。

现在只需 **1 条命令**，在本地启动 100% 离线、零外部 CDN 的交互式仿真工作台 [`../playground/android_sim_server.py`](../playground/android_sim_server.py)：

```powershell
# 1. 启动本地离线安卓逆向仿真工作台，然后浏览器打开 http://127.0.0.1:8766
.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py

# 2. 一键运行 6/6 关全自动自检（验证全部 6 关正反例接口与 0 外网依赖）
.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py --self-test
```

### 6 关交互式仿真演练路线（按顺序 20 分钟玩通！）

| 关卡 | 交互面板主题 | 本地仿真接口 | 你在页面里能亲手体验到什么？ | 配套实战案例 |
| :---: | :--- | :--- | :--- | :--- |
| **Drill 1** | **APK / DEX / ELF 静态体检台** | `/api/drill1/apk-triage`<br>`/api/drill1/verify-sign` | 实时调用 `apk_inspector` 扫描合成 APK，直观观察无签名 `403` vs 正确 MD5 签名 `200` | [`A1`](../cases/A1_apk_triage_and_jadx_static_lab/README.md) |
| **Drill 2** | **Smali 寄存器单步模拟器** | `/api/drill2/smali-step` | 逐条单步追踪 `p0`/`v0`/`v1` 寄存器快照，亲眼看到 UTF-8 中文在 Java 有符号 `byte[] (-128..127)` 下的偏差（`403` → `200`） | [`A11`](../cases/A11_smali_obfuscated_control_flow_lab/README.md) · `AC01` |
| **Drill 3** | **Frida 算法助手实时日志台** | `/api/drill3/algo-helper` | 触发模拟 `AES-128-CBC` 请求，实时观察 `[SecretKeySpec]` / `[IvParameterSpec]` / `[Cipher.init]` 与 Java 调用栈，直观体会 `Base64.DEFAULT` (`\n`) `400` vs `Base64.NO_WRAP` `200` | [`A3`](../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md) · `AC02` |
| **Drill 4** | **ARM64 Native SO 寄存器与 Hexdump** | `/api/drill4/native-so` | 查看 `JNI_OnLoad`/`RegisterNatives` 偏移、`x0..x3` 寄存器映射与内存 `hexdump`，对比大端 `>I` (`403`) vs ARM64 小端 `<I` (`200`) | [`A5`](../cases/A5_native_so_jni_register_natives_lab/README.md) · `AC05` |
| **Drill 5** | **Unidbg `AbstractJni` 补环境消错台** | `/api/drill5/unidbg-patch` | 体验真实补环境节奏：不勾回调就弹 `UnsupportedOperationException`（`getPackageName`/`getSignatures`/`currentTimeMillis`），逐个勾齐立刻解锁有效 SO 签名！ | [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md) · `AC08` |
| **Drill 6** | **Android & iOS 双端 Frida RPC 控制台** | `/api/drill6/rpc-console` | 一键发起本地 `/rpc/sign`，同屏对照 Android `OkHttp` 与 iOS `NSURLSession`/`CCHmac` 签名结果 | [`A4`](../cases/A4_frida_rpc_active_invoke_lab/README.md) · [`A14`](../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md) |

> **AI 陪练玩法**：一边在 `http://127.0.0.1:8766` 逐关点击操作，一边把页面上的报错或日志喂给 [`../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md`](../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md) 的 **模板 M1（零真机陪练教练）**，理解速度翻倍！

---

## 第二部分：6 大高阶移动端专项精讲（对照 `A21`–`A26` & `AC16`–`AC20`）

### 专题 1：Flutter (`libflutter.so` / `libapp.so`) 抓包认知与 Dart `Dio` 签名坑（[`A21`](../cases/A21_android_flutter_dart_and_native_http_lab/README.md) & `AC16`）

1. **为什么手机配好了 Wi-Fi 代理，Flutter App 在 Charles 里却一个包都看不到？**
   - 用 [`../toolkit/apk_inspector.py`](../toolkit/apk_inspector.py) 一扫就能发现 `lib/arm64-v8a/libflutter.so` 与 `libapp.so`；
   - Flutter 的底层 Dart `HttpClient` 使用自带的 Socket 与 BoringSSL 栈，**默认完全无视安卓系统的 Wi-Fi HTTP 代理设置**！
   - **合规调试认知**：在自有开发/授权测试环境中，通过测试 App 显式配置 Dart `findProxy` 或在合规的本地 VPN 抓包转发层观察流量；遇到商业级强证书固定与风控保护时严格遵守红灯止损原则，不编写证书绕过利用。
2. **Dart `Dio` `jsonEncode` 跨语言签名头号坑（对应 `AC16`）**：
   - Dart 的 `jsonEncode({"city": "北京", "page": 1})` 默认输出**紧凑无空格 + 原始 UTF-8 中文**：`{"city":"北京","page":1}`；
   - 而 Python 默认 `json.dumps({"city": "北京", "page": 1})` 会输出带空格和 `\uXXXX` 转义的 `{"city": "\u5317\u4eac", "page": 1}`，拿去算 `HMAC-SHA256` 必然吃 `HTTP 403`！
   - **一行保命写法**：`json.dumps(payload, ensure_ascii=False, separators=(",", ":"))`。

---

### 专题 2：移动端 `gRPC` 5 字节帧头与 `OkHttp WebSocket` Protobuf 实时流（[`A22`](../cases/A22_android_grpc_and_http2_mobile_api_lab/README.md) · [`A24`](../cases/A24_android_websocket_live_danmaku_app_lab/README.md) & `AC17`）

1. **移动端 `gRPC` / `gRPC-Web` 必拆的 5 字节帧头（对应 `AC17`）**：
   ```text
   每个 gRPC 帧二进制结构（大端序）：
   ┌───────────────────────────┬──────────────────────────┬────────────────────────────┐
   │  flags (1B)               │  payload_len (4B, >I)    │  body (payload_len 字节)   │
   │  0x00=Data / 0x80=Trailer │  struct.unpack(">BI")    │  Protobuf 或 grpc-status   │
   └───────────────────────────┴──────────────────────────┴────────────────────────────┘
   ```
   - 千万别把抓到的响应字节直接塞给 Protobuf 解析器——**必须先剥掉前 5 字节帧头**，再按 `flags == 0x00` 解业务 Protobuf、按 `flags == 0x80` 读尾部 `grpc-status: 0` 元数据！
2. **`OkHttpClient.newWebSocket` 实时弹幕/行情流（[`A24`](../cases/A24_android_websocket_live_danmaku_app_lab/README.md)）**：
   - 抓包抓到 `Upgrade: websocket` 后，核心分两步：① 搞定握手请求头里的动态 `X-Ws-Sign` 建链签名；② 在 `onMessage(WebSocket, ByteString)` 拿到二进制下推帧，按 Protobuf Wire Format 拆解弹幕/报价字段。

---

### 专题 3：Native SO 自定义 Base64 码表 + 魔改 MD5 魔数的混合降维策略（[`A23`](../cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md) & `AC18`）

在 Native `.so` 中常会碰到“看起来像标准 Base64 或 32 位 MD5，可标准库死活对不上”的魔改算法：
- **识别方法**：标准 MD5 的 4 个初始魔数是 `0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476`；若在逆向分析中看到某个常数被悄悄改掉（例如 `A = 0x13579bdf`），或看到一个乱序的 64 字符字符串常量，即为魔改算法！
- **最高性价比“混合降维”决策**：
  - **自定义 Base64 码表**：极其简单，Python 只需两行 `str.maketrans(CUSTOM_ALPHA, STD_ALPHA)` 纯算秒杀（对应 `AC18`）！
  - **深度魔改/白盒哈希**：若改动超过几个魔数且带复杂查表，**不要硬啃 2 天汇编**，直接改走 **Unidbg（[`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md)）或 Frida RPC（[`A4`](../cases/A4_frida_rpc_active_invoke_lab/README.md)）** 黑盒调用！

---

### 专题 4：MultiDex (`classes2.dex`) 与动态插件 `DexClassLoader` 加密类定位（[`A25`](../cases/A25_android_multi_dex_and_plugin_loader_lab/README.md)）

大型商业 App 的方法数早已超过单个 DEX 65,536 个方法的上限，因此 APK 内常有 `classes.dex`、`classes2.dex`、`classes3.dex`，甚至运行时从插件目录通过 `DexClassLoader` 动态加载加密组件：
- **新手典型踩坑**：只检查了主 `classes.dex`，搜不到任何加密字符串就以为“全在 SO 里了”，其实真正的 `Lcom/plugin/CryptoCore;` 藏在 `classes2.dex` 或插件 DEX 里！
- **标准两步定位**：
  1. 静态阶段：用 [`../toolkit/dex_and_elf_inspector.py`](../toolkit/dex_and_elf_inspector.py) 对 APK 内**全部 `classes*.dex`** 逐个扫描类表与敏感加密字符串；
  2. 动态阶段：用 [`../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js`](../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js) 观察 `DexClassLoader` 与自定义加载器，切换 `Java.classFactory.loader` 后再观察目标类！

---

### 专题 5：iOS 现代 Swift `CryptoKit` (`P256 ECDH` + `SealedBox.combined`) 与 Keychain（[`A26`](../cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md) & `AC19`）

相比旧版 ObjC 的 `CommonCrypto (CCCrypt)`，2025–2026 新版 iOS App 大量改用 Apple 原生 Swift **`CryptoKit`**：
1. **握手建链**：首次启动调用 `/api/ios/ecdh-init` 交换 P-256 椭圆曲线公钥，通过 `ECDH + HKDF-SHA256` 派生出 32 字节会话密钥并存入 iOS **Keychain**；
2. **⚠️ 必考切片坑——Apple `AES.GCM.SealedBox.combined` 字节布局（对应 `AC19`）**：

```text
Android Cipher("AES/GCM/NoPadding")   : IV 单独传，doFinal() 返回 [ Ciphertext || Tag(16B) ]
Apple CryptoKit SealedBox.combined    : 全部打包成一个 Blob ──▶ [ Nonce(12B) || Ciphertext || Tag(16B) ]
```

```python
import base64

def split_apple_sealed_box(combined_b64: str) -> tuple[bytes, bytes, bytes]:
    raw = base64.b64decode(combined_b64)
    if len(raw) < 28:
        raise ValueError("Invalid CryptoKit SealedBox.combined length")
    return raw[:12], raw[12:-16], raw[-16:]  # (nonce_12b, ciphertext, tag_16b)
```

---

### 专题 6：Java / Dalvik 算术右移 `>>` vs 无符号逻辑右移 `>>>`（对应 `AC20`）

翻译 JADX 或 Smali（`ushr-int`）里的位运算加密时，**Python 没有 `>>>` 运算符**！一旦对负 32 位整数（最高位符号位为 `1`）直接套用 Python 的 `>>`，结果立刻全错：

```python
def java_ushr32(x: int, bits: int) -> int:
    """精确复刻 Java / Dalvik 无符号右移 (x >>> bits)"""
    return (x & 0xFFFFFFFF) >> (bits & 0x1F)
```

- 实测对比：对 `-16`（32 位补码 `0xFFFFFFF0`）右移 2 位——算术右移 `-16 >> 2 == -4`，而 Java 无符号右移 **`java_ushr32(-16, 2) == 1073741820` (`0x3FFFFFFC`)**！

---

## 第三部分：26 关安卓 / iOS 体系直达导航

- 启动 6 关零真机离线仿真工作台：[`../playground/README.md`](../playground/README.md) · [`../playground/android_sim_server.py`](../playground/android_sim_server.py)
- Android Wave 4 六大高阶实战靶场：[`A21`](../cases/A21_android_flutter_dart_and_native_http_lab/README.md) · [`A22`](../cases/A22_android_grpc_and_http2_mobile_api_lab/README.md) · [`A23`](../cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md) · [`A24`](../cases/A24_android_websocket_live_danmaku_app_lab/README.md) · [`A25`](../cases/A25_android_multi_dex_and_plugin_loader_lab/README.md) · [`A26`](../cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md)
- 20 关交互式排错挑战场（含 `AC16`–`AC20`）：[`../challenges/README.md`](../challenges/README.md)
- Flutter / MultiDex / Swift 与仿真台陪练 AI 提示词（模板 M1–M6）：[`../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md`](../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
- 回到 20 天打卡表与 **全套 26 案例 + 20 挑战** 终极速查总表：[`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](./06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
