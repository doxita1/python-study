# A5 · 核心分水岭第 5 关：Native SO 逆向（`ELF64 ARM64` + `JNI_OnLoad` / `RegisterNatives` + 小端序还原）

> **对应课程阶段**：安卓逆向第 18–21 讲（Frida Hook SO / JNI 动态注册 / 伪 C 分析）
> **零真机可运行**：本案例在系统临时目录动态生成合法 64 位 ARM64 ELF `.so` 文件并完成完整端序对照与服务端验证，无需真机也不在仓库留任何二进制文件。

---

## 1. 为什么 Native SO 是安卓逆向的核心分水岭？

当你用 JADX 搜索加密逻辑，却看到一行带 **`native`** 关键字的方法声明时：

```java
public class NativeSigner {
    static {
        System.loadLibrary("native_sign"); // 对应 APK 里的 lib/arm64-v8a/libnative_sign.so
    }
    public static native String nativeSign(String payload, long ts);
}
```

这意味着真正的签名算法**不在 Java/DEX 里**，而是用 C/C++ 编译进了 ARM64 原生二进制库 `libnative_sign.so`！

### 静态注册 vs 动态注册（`RegisterNatives`）

| 注册方式 | SO 导出表特征 | 新手定位办法 |
| :--- | :--- | :--- |
| **静态注册** | 导出函数名长得像 `Java_com_demo_app_NativeSigner_nativeSign` | 直接在 IDA / Ghidra 导出表里搜 `Java_` 即可命中 |
| **动态注册（高频）** | 导出表里找不到 `Java_*`，只在 `JNI_OnLoad` 里调用 `env->RegisterNatives(...)` | 用 [`hook_so_native.js`](./hook_so_native.js) 观察 `libart.so` 的 `RegisterNatives`，直接打印方法名、JNI 签名与 SO 内偏移地址！ |

---

## 2. ARM64 JNI 调用约定速记表（Frida Hook SO 必备）

在 64 位安卓设备（`arm64-v8a`）上，进入一个 JNI Native 函数时，Frida `Interceptor.attach` 中的 `args[0..7]` 依次对应 CPU 寄存器 `x0..x7`：

| Frida `args[i]` | ARM64 寄存器 | 在 `nativeSign(String payload, long ts)` 中的含义 |
| :--- | :--- | :--- |
| `args[0]` | `x0` | `JNIEnv *env`（JNI 环境指针，永远排第 1） |
| `args[1]` | `x1` | `jclass`（静态方法）或 `jobject this`（实例方法，永远排第 2） |
| `args[2]` | `x2` | 第 1 个真正的 Java 参数：`jstring payload` |
| `args[3]` | `x3` | 第 2 个真正的 Java 参数：`jlong ts` |
| `retval` | `x0` | 返回值：`jstring` 签名结果 |

> **第一高频踩坑**：ARM64 是**小端序（Little-Endian）**，且 C 语言 `uint32_t` 自动按 32 位截断；移植到 Python 时务必用 `struct.unpack("<I", ...)` + `& 0xFFFFFFFF`！本案例 [`mock_server_and_client.py`](./mock_server_and_client.py) 专门做了大端序 `>I` 触发 `HTTP 403` 的反例演示（也可以去 [`AC05 闯关题`](../../challenges/challenge_05_native_so_endian_u32_trap.py) 亲手排雷）。

---

## 3. 本案例文件清单

- [`native_sign_pseudo.c`](./native_sign_pseudo.c)：IDA/Ghidra 风格伪 C 代码（展示 `JNI_OnLoad` + `RegisterNatives` + `SHA-256` + ARM64 小端序 `uint32_t` XOR）。
- [`hook_so_native.js`](./hook_so_native.js)：严格只读观察型 Frida Native SO Hook 模板（观察 `android_dlopen_ext`、`RegisterNatives` 与 `Interceptor.attach` 参数/返回值 + `hexdump`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：临时构造合法 64 位 ARM64 ELF `.so` 并完成头部解析、无签名/大端序 `403` 拦截及 2 页正向采回 (`200`)。

---

## 4. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida Native Hook 脚本语法
node --check 05_android_reverse/cases/A5_native_so_jni_register_natives_lab/hook_so_native.js

# 2. 运行 A5 完整本地验证（ELF64 解析 + 端序对照 + 2 页采集）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A5_native_so_jni_register_natives_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A5
```

---

## 5. 延伸阅读与上下游衔接

- 配套工具：[toolkit/smali_and_jni_helper.py](../../toolkit/smali_and_jni_helper.py) | [toolkit/frida_scripts/04_native_so_tracer.js](../../toolkit/frida_scripts/04_native_so_tracer.js)
- 配套速查：[01 · 抓包、ADB、JADX 与 Frida 速查手册](../../notes/01_抓包ADB与JADX与Frida速查手册.md)
- AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 8）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
- 对应闯关：[AC05 · ARM64 小端序与 32 位掩码陷阱](../../challenges/README.md)
- 下一关：[A6 · 工业级黑盒执行：Unidbg 模拟执行与 SpringBoot HTTP 签名微服务](../A6_unidbg_emulation_http_service_lab/README.md)
