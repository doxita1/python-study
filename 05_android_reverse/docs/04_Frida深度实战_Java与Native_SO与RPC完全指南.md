# Frida 深度实战：Java Hook、Native SO 与 RPC 完全指南

> 如果说 JADX 是“X 光片”（静态看源码），那么 **Frida 就是“动态听诊器”**（对应外部课程第 10–21 讲）——在 App 真实运行的瞬间，无侵入地打印加密函数的**入参明文、Key/IV、返回值与调用栈**，甚至直接把复杂签名函数导出成 **RPC 接口**供 Python 调用！
> 本文严格遵循**只读观察与合规学习原则**，所有脚本模板均用于理解加密机理与自有测试环境联调，绝不涉及验证码破解、商业反爬/WAF/DRM/游戏外挂对抗。

---

## 第一部分：Frida 架构与 `spawn` vs `attach` 时机决策

### 1. Frida 双端通信架构一览

```mermaid
flowchart LR
    PC["电脑端 Python / frida CLI"] <-->|"USB 或 adb forward tcp:27042"| FS["手机端 frida-server (匹配 ABI)"]
    FS <-->|"注入 JS 引擎 (QuickJS/V8)"| APP["目标 App 进程"]
    APP --> JAVA["ART Java 层 (Java.use / Java.choose)"]
    APP --> SO["Native SO 层 (Interceptor.attach / hexdump)"]
```

### 2. 什么时候用 `spawn (-f)`？什么时候用 `attach (-F)`？

新手 50% 的“Hook 不打印任何日志”，不是脚本写错了，而是**注入时机选错了**！

| 连接模式 | 典型命令 | 注入时机 | 最佳适用场景 | 常见注意点 |
| :--- | :--- | :--- | :--- | :--- |
| **`spawn`（冷启动）** | `frida -U -f com.demo.app -l hook.js` | App 进程刚创建、首行代码运行前 | 观察启动初始化密钥、**`JNI_OnLoad`**、**`RegisterNatives`**、早期 `DexClassLoader` 动态加载 | 若目标类在热更新/插件 DEX 中延迟加载，冷启动瞬间直接 `Java.use` 会报 `ClassNotFoundException` |
| **`attach`（热附加）** | `frida -U -F -l hook.js`（或 `-p <PID>`） | App 已打开并停在目标页面 | 观察翻页/搜索/点击触发的接口签名、用 `Java.choose` 扫活体对象、开启 Frida RPC 服务 | 抓不到启动阶段只执行一次的初始化逻辑 |
| **`remote`（端口转发）** | `adb forward tcp:27042 tcp:27042`<br>`frida -H 127.0.0.1:27042 -F -l hook.js` | 同上（走 TCP 通道） | 无线调试、多脚本并发、配合 Python 长连 RPC 提高稳定性 | 需提前确认 `frida-server` 监听端口与转发端口一致 |

### 3. 动态加载 DEX 与自定义 `ClassLoader` 踩坑解法

遇到插件化 App，在 JADX 里明明能搜到类 `com.plugin.SignCore`，可一写 `Java.use("com.plugin.SignCore")` 就报 `ClassNotFoundException`——这是因为该类被 App 通过 `DexClassLoader` / `InMemoryDexClassLoader` 装进了**自定义 `ClassLoader`**，默认主加载器看不见它！

**两步解决**：
1. 直接加载本仓库只读观察脚本 [`../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js`](../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js)，列出已加载的 DEX 路径与自定义 `ClassLoader`；
2. 用 `Java.enumerateClassLoaders` 找到能载入目标类的 `loader`，临时切给 `Java.classFactory.loader` 后再 `Java.use`：

```javascript
Java.perform(function () {
  var targetClass = "com.plugin.SignCore";
  Java.enumerateClassLoaders({
    onMatch: function (loader) {
      try {
        if (loader.findClass(targetClass)) {
          Java.classFactory.loader = loader;
          console.log("[+] Found target in ClassLoader: " + loader);
        }
      } catch (e) { /* 忽略不匹配的加载器 */ }
    },
    onComplete: function () {
      var Cls = Java.use(targetClass);
      console.log("[+] Ready to observe: " + Cls);
    },
  });
});
```

---

## 第二部分：Frida Java Hook 5 大核心写法精讲

### 写法 1 & 2：`Java.use` + 精准处理 `.overload(...)` 重载冲突

Java 允许同一个类里有多个同名方法（例如 `encrypt(String)` 与 `encrypt(byte[], byte[])`）。如果不写 `.overload(...)`，Frida 会直接报错并把所有可用重载签名列给你——**看报错最后几行照抄即可**，或者写一段通用循环把全部重载一起观察（模板见 [`../toolkit/frida_scripts/03_java_method_hook_template.js`](../toolkit/frida_scripts/03_java_method_hook_template.js)）：

```javascript
Java.perform(function () {
  var Cls = Java.use("com.demo.CryptoUtil");
  // 若不确定参数类型，可遍历所有重载做只读日志观察
  Cls.encrypt.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var ret = ov.apply(this, arguments);
      console.log("[encrypt] args=" + JSON.stringify([].slice.call(arguments)) + " => " + ret);
      return ret;
    };
  });
});
```

> **数组重载易错提醒（对应挑战 `AC03`）**：`byte[]` 写 `"[B"`，`String[]` 必须写 `"[Ljava.lang.String;"`（绝不是 `"java.lang.String[]"`！），不确定时跑一行 [`../toolkit/smali_and_jni_helper.py`](../toolkit/smali_and_jni_helper.py) 秒查！

### 写法 3：用 `Java.choose` 扫描内存活体实例

有些签名方法不是 `static`，它依赖成员变量里存好的 `appSecret`、`Context` 或登录态对象，自己 `Cls.$new()` 出来缺字段会空指针。此时在 App 正常运行后用 **`Java.choose` 直接从堆内存借用已经初始化好的活体实例**：

```javascript
Java.perform(function () {
  Java.choose("com.demo.ApiSigner", {
    onMatch: function (instance) {
      console.log("[+] Active instance sign => " + instance.sign("page=1&ts=1700000000"));
    },
    onComplete: function () {
      console.log("[*] Heap scan complete");
    },
  });
});
```

### 写法 4：打印精准 Java 调用栈（顺藤摸瓜找业务入口）

当你 Hook `HashMap.put("sign", ...)`、`Cipher.doFinal` 或 `OkHttp3` 拦截器（对应安卓第 12、19 讲和 [`A2`](../cases/A2_java_hmac_okhttp_interceptor_lab/README.md)）时，只要在 Hook 里加两行：

```javascript
function printJavaStack(tag) {
  var Log = Java.use("android.util.Log");
  var Exc = Java.use("java.lang.Exception");
  console.log("=== Stack [" + tag + "] ===\n" + Log.getStackTraceString(Exc.$new()));
}
```

瞬间就能看到从底层加密一路回溯到业务层的精确类名与方法名！

### 写法 5：自制「通用算法助手」（对应安卓第 15 讲 & [`A3`](../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md)）

把 5 个 JDK 标准加密入口合并进同一个只读观察脚本（现成可用脚本：[`../toolkit/frida_scripts/01_java_crypto_tracer.js`](../toolkit/frida_scripts/01_java_crypto_tracer.js)）：

| 观测目标类与方法 | 你能直接看到的核心信息 |
| :--- | :--- |
| `java.security.MessageDigest` (`update` / `digest`) | 摘要算法名（MD5/SHA-1/SHA-256）、入参明文、最终摘要 |
| `javax.crypto.spec.SecretKeySpec` (`$init`) | 对称加密 / HMAC 的**原始 Key 字节**与算法名 |
| `javax.crypto.spec.IvParameterSpec` (`$init`) | CBC/CFB/OFB/CTR 模式的**原始 IV 字节** |
| `javax.crypto.Mac` (`init` / `doFinal`) | HMAC 算法名、明文与签名输出 |
| `javax.crypto.Cipher` (`getInstance` / `init` / `doFinal`) | 精确工作模式与填充（如 `AES/CBC/PKCS5Padding`）、加解密方向（`1=加密 / 2=解密`）、入参明文与输出密文 |

---

## 第三部分：Native SO 层 (`lib*.so`) Frida Hook 进阶精讲（第 18–21 讲）

当 JADX 里看到 `public static native String getSign(...)` 时，我们就跨进了 C/C++ 编译的 `.so` 世界！

### 1. 静态注册 vs 动态注册（新手 80% 找不到函数的原因）

| 注册方式 | 怎么找函数地址 | 一眼识别特征 |
| :--- | :--- | :--- |
| **静态注册** | `Module.findExportByName("libfoo.so", "Java_com_demo_Sign_getSign")` | 在 [`../toolkit/dex_and_elf_inspector.py`](../toolkit/dex_and_elf_inspector.py) 的 ELF 导出表里能直接看到 `Java_包名_类名_方法名` |
| **动态注册**（主流商业 App！） | 函数表里没有 `Java_*`！App 在 `JNI_OnLoad` 中调用 `env->RegisterNatives(cls, methods, count)` 动态绑定 | **冷启动 (`-f`) 加载 [`../toolkit/frida_scripts/08_jni_register_natives_observer.js`](../toolkit/frida_scripts/08_jni_register_natives_observer.js)**，直接打印出 Java 方法名、JNI 签名、目标 `.so` 及**精确相对偏移 `0x1234`**！ |

### 2. `Interceptor.attach` 与 ARM64 寄存器映射

拿到目标函数内存地址 `funcAddr`（`Module.findExportByName` 或 `base.add(offset)`）后，用 `Interceptor.attach` 做只读观察（完整脚本见 [`../toolkit/frida_scripts/04_native_so_tracer.js`](../toolkit/frida_scripts/04_native_so_tracer.js)）：

- **ARM64 寄存器对应表**：
  - **JNI 函数**：`args[0]` (`x0`) = `JNIEnv*`、`args[1]` (`x1`) = `jobject/jclass`，**真正的第 1 个 Java 实参从 `args[2]` (`x2`) 开始**（`x2`..`x7`）！
  - **普通内部 C 函数**（如 `md5_update(ctx, buf, len)`）：没有 `JNIEnv*`，**`args[0]` (`x0`) 就是第 1 个参数**！
- **跨 `onEnter` / `onLeave` 读取输出缓冲区**：很多 C 加密函数把输出写进参数里的 `outBuf` 指针，必须在 `onEnter` 里用 `this.outBuf = args[2]` 暂存指针，等到 `onLeave` 函数算完后再 `hexdump(this.outBuf)`！

```javascript
function attachNativeObserver(soName, offsetHex) {
  var base = Module.findBaseAddress(soName);
  if (!base) {
    console.log("[-] Module not loaded yet: " + soName);
    return;
  }
  var target = base.add(offsetHex);
  Interceptor.attach(target, {
    onEnter: function (args) {
      // 示例：假设为普通 C 签名函数 sign_buf(in_ptr, in_len, out_ptr)
      this.inLen = args[1].toInt32();
      this.outPtr = args[2];
      console.log("[onEnter] inLen=" + this.inLen);
      console.log(hexdump(args[0], { length: Math.min(this.inLen, 64), ansi: false }));
    },
    onLeave: function (retval) {
      console.log("[onLeave] retval=" + retval);
      console.log(hexdump(this.outPtr, { length: 32, ansi: false }));
    },
  });
}
```

### 3. SO 还没加载怎么办？用 `android_dlopen_ext` 卡准挂载时机

冷启动瞬间直接 `Module.findBaseAddress("libsigncore.so")` 往往返回 `null`（因为 App 还没运行到 `System.loadLibrary("signcore")`）。标准做法是在 `spawn` 模式下观察 `linker64` 的 `android_dlopen_ext`：在 `onEnter` 判断路径 `args[0].readUtf8String()` 是否包含 `"libsigncore.so"`，命中后打标记 `this.hit = true`，在 `onLeave` 加载完成的那一瞬间立即调用 `attachNativeObserver(...)`！

> 遇到 `.so` 内部被 **OLLVM 控制流平坦化**（几百个 `while-switch` 状态块）时，**不要硬啃每一行汇编**！直接参考 [`A5`](../cases/A5_native_so_jni_register_natives_lab/README.md) 与 [`A12_native_so_ollvm_fla_and_unidbg_trace_lab`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)，通过观察边界输入输出或 Unidbg Trace 快速摸清真实算法，或者直接走 Unidbg 黑盒执行（[`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md)）。

---

## 第四部分：Frida RPC 工程化落地与四大路线升级决策

当目标 Java 签名代码长达几百行、状态依赖错综复杂，或商业单子很急、数据量仅几千到几万条时，**直接用 Frida RPC 把 App 里的签名函数“借出来”给 Python 调**是最高性价比解法（对应安卓第 17 讲、iOS 第 06 讲、[`A4`](../cases/A4_frida_rpc_active_invoke_lab/README.md)、[`A14`](../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md) 与 [`../toolkit/frida_scripts/05_frida_rpc_export_template.js`](../toolkit/frida_scripts/05_frida_rpc_export_template.js)）。

### 1. 编写 `rpc.exports` 必守 3 条铁律

1. **导出方法名必须全小写（或下划线小写）**：Frida 在 JS↔Python 桥接层会自动把导出名规范为小写；写 `getSign` 容易导致 Python 侧调 `script.exports_sync.getSign(...)` 报 `AttributeError`，**一律写成 `getsign` 或 `get_sign`**；
2. **入参和返回值尽量只用纯 JSON 字符串**：把 Python 字典 `json.dumps` 传给 JS，JS 算完再返回字符串，避免复杂 Java 对象跨语言序列化报错；
3. **函数体内部务必包在 `Java.perform(...)` 内**：RPC 调用来自 Frida 独立线程，不套 `Java.perform` 会直接崩溃！

```javascript
rpc.exports = {
  ping: function () {
    return "pong";
  },
  getsign: function (payloadJson) {
    var result = "";
    Java.perform(function () {
      var SignUtil = Java.use("com.demo.SignUtil");
      result = String(SignUtil.buildSign(payloadJson));
    });
    return result;
  },
};
```

### 2. Python 侧工程化封装与稳定性避坑

不要在爬虫主循环里到处裸写 `frida.get_usb_device()`——统一收口到本仓库 [`../toolkit/frida_rpc_bridge.py`](../toolkit/frida_rpc_bridge.py) 封装为独立 HTTP/RPC 桥接层：
- **心跳健康检查**：定时调用 `ping` 探测手机端会话是否存活；
- **异常自动重连**：捕获 `frida.InvalidOperationError` / `ServerNotRunningError` 时自动重试附加，防止采到第 800 页直接崩溃；
- **限流与串行锁**：手机端单进程不宜并发打几百 QPS，对 RPC 调用加线程锁或合理限速（通常 5–20 req/s 足够稳定）。

### 3. 四大安卓/iOS 逆向落地路线升级决策表

| 路线 | 代表案例 | 优点 | 什么时候果断升级到下一档？ |
| :--- | :--- | :--- | :--- |
| **① 纯 Python 静态/算法还原** | [`A1`](../cases/A1_apk_triage_and_jadx_static_lab/README.md)–[`A3`](../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md), [`A9`](../cases/A9_android_guomi_sm2_sm4_gov_app_lab/README.md)–[`A11`](../cases/A11_smali_obfuscated_control_flow_lab/README.md), [`A13`](../cases/A13_android_webview_jsbridge_hybrid_lab/README.md) | 零硬件依赖、并发极高、成本最低、最易交付 | 算法超过 300 行高度混淆、或依赖原生 `.so` 复杂状态机超过 2 小时仍无法还原 |
| **② Frida RPC 主动调用** | [`A4`](../cases/A4_frida_rpc_active_invoke_lab/README.md) · iOS [`A14`](../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md) | 10 分钟出活、通杀复杂 Java/ObjC 逻辑 | 需要 7×24 小时无人值守挂机（Frida 长跑易被系统回收或断连），或客户要求纯服务器无手机运行 |
| **③ Unidbg 模拟执行微服务** | [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md) · [`A12`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md) | **彻底脱离手机**、可直接上 Linux 服务器高并发运行 `.so` | 目标加密重度耦合 Java UI/框架层、补 `AbstractJni` 环境成本过高 |
| **④ Xposed / LSPosed + Sekiro RPC** | [`A7`](../cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)（直连 `01_crawler_starter`） | 注入在系统层、手机端长期挂机最稳、免 USB 线直连局域网 HTTP | 遇到商业强加固壳、强风控或人机验证 → **⛔ 红灯止损，立即放弃！** |

---

## 第五部分：延伸实战与 AI 提示词直达

- 动态 DEX ClassLoader 观察脚本：[`../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js`](../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js)
- Native `RegisterNatives` 动态注册观察脚本：[`../toolkit/frida_scripts/08_jni_register_natives_observer.js`](../toolkit/frida_scripts/08_jni_register_natives_observer.js)
- 二进制 DEX/ELF 体检 & 跨语言差异诊断：[`../toolkit/dex_and_elf_inspector.py`](../toolkit/dex_and_elf_inspector.py) · [`../toolkit/java_byte_diff.py`](../toolkit/java_byte_diff.py)
- 进阶实战靶场：[`A5`](../cases/A5_native_so_jni_register_natives_lab/README.md)（Native SO）· [`A6`](../cases/A6_unidbg_emulation_http_service_lab/README.md)（Unidbg）· [`A12`](../cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)（OLLVM Trace）· [`A14`](../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md)（iOS ObjC RPC）
- 安卓分场景 AI 多轮实战剧本（含 Smali / 国密 / Native SO / WebView / iOS RPC）：[`../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md`](../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
- 上一篇（Java 与 Smali 语法精讲）：[`03_Java与Smali逆向语法精讲与JADX实战手册.md`](./03_Java与Smali逆向语法精讲与JADX实战手册.md)
