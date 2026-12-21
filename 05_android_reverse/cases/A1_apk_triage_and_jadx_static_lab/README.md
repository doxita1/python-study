# A1 · APK 静态体检与 JADX 静态还原签名入门实战（对应课程第 1–7 讲）

> **适合谁**：第一天接触安卓逆向、还没有 Root 手机，想先亲手体验「**APK 体检 -> 读懂 JADX 反编译 Java 代码 -> 用 Python 还原签名拉通接口**」完整闭环的零基础小白！
> **核心技能**：看懂 APK 内部结构（DEX / Manifest / ARM64 SO）、识别 Java `TreeMap` 字典序排序 + 盐值 + `MD5`，以及 Java `(b & 0xFF)` 十六进制转换逻辑。

---

## 1. 本关模拟的真实逆向流程

1. **APK 30 秒体检**：脚本在临时目录生成教学用迷你 APK（含合法 DEX 魔数、Manifest 字符串与 ARM64 ELF64 `.so`，运行完自动清理不留垃圾），优先调用 [apk_inspector.py](../../toolkit/apk_inspector.py) 检查是否加壳、包含几个 DEX 和哪些 `.so`。
2. **JADX 源码定位**：打开 [decompiled_SignUtil.java](decompiled_SignUtil.java)，一眼锁定 3 个关键要素：
   - `TreeMap<String, String>`：把所有非空、非 `sign` 参数按 **Key 字母升序** 拼接成 `k1=v1&k2=v2`。
   - 末尾拼接 `&salt=demo_android_salt_2026`。
   - 对 UTF-8 字节计算标准 **32 位小写 MD5**。
3. **Python 静态还原验证**：直接用标准库 `hashlib.md5` 复现，发往本地随机端口服务端，验证无签名/错盐值返回 `HTTP 403`，正确签名连拉 2 页数据返回 `HTTP 200`！

---

## 2. 本关文件结构

- [decompiled_SignUtil.java](decompiled_SignUtil.java)：模拟 JADX 反编译出的典型安卓 `SignUtil` 工具类（带新手逐行线索注释）
- [mock_server_and_client.py](mock_server_and_client.py)：临时迷你 APK 体检 + 本地 App 后端验签服务端 + Python 静态还原客户端（零额外依赖、零手机可运行）

---

## 3. 一键运行与预期输出

```powershell
# 1. 直接运行本关完整实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A1_apk_triage_and_jadx_static_lab/mock_server_and_client.py

# 2. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A1
```

预期核心输出（摘要）：

```text
[A1 APK Triage & JADX Static Sign Restoration Lab] PASS
  1. Synthetic APK triage (toolkit.apk_inspector): dex=1 | so=1 | packers=none (clean)
  2. Negative checks: unsigned -> HTTP 403 (missing_app_sign); wrong salt -> HTTP 403 (invalid_app_sign)
  3. Page 1 restored sign: HTTP 200 | items=3 | first='安卓逆向入门 JADX 静态分析手册'
  4. Page 2 restored sign: HTTP 200 | items=3 | first='ARM64 ELF64 动态库头解析卡片'
```

---

## 4. 延伸阅读与下一关

- 零基础阶梯教程：[02 · 小白零基础安卓逆向入门到实战阶梯教程](../../docs/02_小白零基础安卓逆向入门到实战阶梯教程.md)
- 下一关：[A2 · OkHttp3 拦截器 HMAC-SHA256 签名与 Frida 观测实战](../A2_java_hmac_okhttp_interceptor_lab/README.md)
- 配套 AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 1 & 模板 2）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
