# A25 · 大型 App 第 25 关：MultiDex（`classes2.dex`）与动态插件 `DexClassLoader` 加密类定位实战

> **痛点场景**：反编译一个大型商业 APK，只在 `classes.dex` 里搜半天一无所获；好不容易找到类名 `com.plugin.CryptoCore`，一写 `Java.use("com.plugin.CryptoCore")` 又报 `ClassNotFoundException`——这就是典型的 **MultiDex 分包 + `DexClassLoader` 动态插件隔离**！

---

## 1. 为什么在主 DEX 搜不到、Frida 直接 `Java.use` 还会报找不到类？

1. **MultiDex 分包**：Android 单个 DEX 最多容纳 65,536 个方法引用，大型 App 会拆成 `classes.dex`、`classes2.dex`、`classes3.dex`... 业务与签名类往往落在副 DEX 里（直接用 [`toolkit/dex_and_elf_inspector.py`](../../toolkit/dex_and_elf_inspector.py) 可以 1 秒扫全所有 DEX！）；
2. **动态 `ClassLoader` 隔离**：运行时通过 `DexClassLoader` 加载的插件 DEX 由独立 `ClassLoader` 管理，Frida 必须先通过 `Java.enumerateClassLoaders` 找到对应加载器并切换 `Java.classFactory.loader`（详见 [`hook_multidex_loader.js`](./hook_multidex_loader.js)）。

---

## 2. 本案例文件清单

- [`PluginCryptoCore.java`](./PluginCryptoCore.java)：位于副包/动态插件中的 `com.plugin.CryptoCore` 签名类参考代码。
- [`hook_multidex_loader.js`](./hook_multidex_loader.js)：严格只读观察型 Frida `DexClassLoader` 与 `Java.enumerateClassLoaders` 定位脚本（已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：在临时目录构造真实 2-DEX MultiDex APK，调用 `toolkit.dex_and_elf_inspector.inspect_dex_bytes` 证明 `classes.dex` 0 命中而 `classes2.dex` 精准暴露 `Lcom/plugin/CryptoCore;`，并完成无签名 `403` + 2 页 `200` 联调。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida MultiDex 观察脚本语法
node --check 05_android_reverse/cases/A25_android_multi_dex_and_plugin_loader_lab/hook_multidex_loader.js

# 2. 运行 A25 本地 MultiDex 扫描与协议联调闭环
.\.venv\Scripts\python.exe 05_android_reverse/cases/A25_android_multi_dex_and_plugin_loader_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A25
```

---

## 4. 延伸阅读与上下游衔接

- 配套静态工具：[toolkit/dex_and_elf_inspector.py](../../toolkit/dex_and_elf_inspector.py) | [frida_scripts/07_dynamic_dex_classloader_tracer.js](../../toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js)
- 专题精讲：[07 · 离线安卓逆向仿真工作台与 Flutter / gRPC / MultiDex / Swift 专题](../../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- AI 提示词：[18 · 安卓与 iOS 进阶专题提示词（模板 M4）](../../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
- 下一关：[A26 · iOS 现代 Swift 进阶：`CryptoKit` (`P256 ECDH` + `HKDF` + `SealedBox.combined`) 与 Keychain 动态会话链](../A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md)
