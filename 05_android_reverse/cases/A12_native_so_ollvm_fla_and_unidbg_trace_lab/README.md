# A12 · SO 进阶第 12 关：OLLVM 控制流平坦化（`while-switch` 状态机）认知 + Unidbg Hook/Trace 缓冲区抓明文

> **对应课程阶段**：安卓逆向第 20–23 讲（SO 混淆识别、OLLVM 控制流平坦化与 Unidbg Trace 定位）
> **核心理念**：看到 IDA 反编译出 500 行 `while (1) { switch (state) { case 0x1A2B3C4D: ... } }` 千万别逐行硬读！抓住**关键数据流边界**做 Hook/Trace，30 秒还原隐藏算法！

---

## 1. 什么是 OLLVM 控制流平坦化（FLA）？

**OLLVM**（Obfuscator-LLVM）在编译 C/C++ 为 `.so` 时开启 `-mllvm -fla` 后，会把原本一目了然的顺序代码：

```text
  [1. 拼接明文] ──▶ [2. MD5(16B)] ──▶ [3. XOR 掩码] ──▶ [4. Base64URL] ──▶ [5. 返回]
```

强行拆散进一个巨大的 `while (1) { switch (state) { ... } }` 主分发器里，并把各个块的源码顺序打乱、塞进虚假的死分支（详见 [`ollvm_pseudo.c`](./ollvm_pseudo.c)）。

### 正确破局姿势：从「硬读控制流」转向「追踪数据流」

无论控制流怎么被平坦化打散，**数据从入口流到出口时，一定会经过若干个边界缓冲区**（比如 `MD5` 输出 16B、`XOR` 后 16B、`Base64URL` 字符串）：

1. 先用 **Unidbg** 加载目标 SO 并跑通调用（见 `A6`）；
2. 用 [`UnidbgTraceRunner.java`](./UnidbgTraceRunner.java) 中的 `HookZz` 或 `emulator.traceCode(start, end)` 打印关键边界缓冲区的入参/出参；
3. 对照 5 步缓冲区变化（`明文 -> 16B MD5 -> 16B XOR -> Base64URL -> fla_前缀`），几行纯 Python 就能 100% 还原！

---

## 2. 本案例文件清单

- [`ollvm_pseudo.c`](./ollvm_pseudo.c)：IDA 风格 OLLVM 控制流平坦化伪代码示例（展示打乱顺序的十六进制状态常量与虚假默认分支）。
- [`UnidbgTraceRunner.java`](./UnidbgTraceRunner.java)：Unidbg `HookZz` 边界观测与 `traceCode` 区间追踪教学模板。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地零依赖模拟 OLLVM 状态机 5 步执行 Trace，验证去平坦化 Python 算法与 OLLVM 状态机 100% 逐字节一致，并完成无签名/篡改 `403` + 2 页 `200` 联调。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 运行 A12 本地验证（5 步 OLLVM Trace 还原 + 本地服务端联调）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A12_native_so_ollvm_fla_and_unidbg_trace_lab/mock_server_and_client.py

# 2. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A12
```

---

## 4. 延伸阅读与上下游衔接

- 深入指南：[04 · Frida 深度实战：Java、Native SO 与 RPC 完全指南](../../docs/04_Frida深度实战_Java与Native_SO与RPC完全指南.md)
- AI 多轮实战：[16 · 安卓逆向分场景 AI 多轮实战案例集（案例 4）](../../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
- 前置基础：[A5 · Native SO 与 RegisterNatives](../A5_native_so_jni_register_natives_lab/README.md) | [A6 · Unidbg HTTP 微服务](../A6_unidbg_emulation_http_service_lab/README.md)
- 下一关：[A13 · 混合开发 App：WebView H5 + `@JavascriptInterface` 跨端双层签名实战](../A13_android_webview_jsbridge_hybrid_lab/README.md)
