# L44 实战案例：WASM 线性内存（`WebAssembly.Memory`）字符串传递与指针/长度胶水实战

> **难度**：★★★★★（对应第 22 讲荔枝网等大型 WASM 胶水代码核心原理）  
> **运行模式**：100% 本地自闭环（纯 JS 手工编码 ~110 字节标准 WASM 1.0 二进制并由 Node V8 原生实例化，零编译器依赖、零 `.wasm` 二进制文件污染仓库）  
> **核心技能**：彻底搞懂为什么 WASM 导出函数参数全是 `(ptr, len)` 整数 -> 掌握 `TextEncoder` 写线性内存 / `Uint8Array(memory.buffer)` 读线性内存胶水套路 -> 学会在 Chrome DevTools 观察 `HEAPU8` / `memory.buffer`  
> **前置阅读**：[L5 `spa14` WASM 整数参数入门](../L5_spa14_wasm_encrypt/README.md) · [浏览器 F12 实操演练指南与进阶协议专题](../../docs/13_浏览器F12实操演练指南与进阶协议专题.md)

---

## 1. 为什么在 F12 里看到 WASM 函数传的不是字符串，而是 `mix_bytes(1024, 29, 90)`？

在入门关 [L5 (`spa14`)](../L5_spa14_wasm_encrypt/README.md) 里，WASM 函数只收数字参数 `(offset, ts)`。但真实大型业务 WASM（例如第 22 讲的 `lizhi.wasm`、C/Rust Emscripten 编译产物）要加密的是**字符串或字节流**！

因为 **WebAssembly 底层只有 `i32 / i64 / f32 / f64` 四种数值类型，压根没有 JS 字符串**，所以前端胶水代码（Glue Code）必须走这套经典 **3 步内存接力**：

```text
JS 侧字符串 "page=2&kw=荔枝WASM"
   │
   ▼ [1] TextEncoder().encode(str) -> UTF-8 字节数组 (注意中文占 3 字节！)
   │     new Uint8Array(memory.buffer).set(encoded, ptr=1024)
   │
   ▼ [2] 调用 WASM: checksum = instance.exports.mix_bytes(1024, byteLen, 0x5a) >>> 0
   │     WASM 直接在 64KB 线性内存 [1024 .. 1024+byteLen] 原地变换每个字节
   │     并累加 32 位无符号 FNV-1a 校验和返回！
   │
   ▼ [3] JS 从 memory.buffer.slice(1024, 1024 + byteLen) 读出变换后的密文字节 -> Hex
```

> **DevTools 调试大招**：在 Chrome Sources 面板遇到 Emscripten/Rust WASM 时，别傻盯着几万行 `.wat` 反汇编！直接在 JS 胶水调用 WASM 的前后一行下断点，在 Console 里敲：
> ```js
> new TextDecoder().decode(new Uint8Array(wasmInstance.exports.memory.buffer, ptr, len))
> ```
> 立刻就能像透视眼一样直接看到送进 WASM 的原始明文和算出来的密文字节！

---

## 2. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node V8 原生 WASM 线性内存字符串胶水自测
node 02_js_reverse/cases/L44_wasm_memory_string_glue_lab/wasm_memory_glue.js

# 2) 运行本地双端验证靶场（纯 Python == V8 原生 WASM 中英文逐字节互验 + 403/200 采回）
.venv\Scripts\python.exe 02_js_reverse/cases/L44_wasm_memory_string_glue_lab/mock_server_and_client.py
```

---

## 3. 本关文件说明与下关直达

- [`wasm_memory_glue.js`](./wasm_memory_glue.js)：按 WASM 1.0 二进制规范构造标准线性内存模块，完整演示 `TextEncoder` 写入 -> `mix_bytes(ptr, len, key)` 原地变换 -> `memory.buffer` 读回。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环靶场，证明纯 Python 还原与 V8 原生 WASM 在中英文 UTF-8 载荷上 100% 一致，双页均 `HTTP 200`。
- **AI 提效联动**：遇到真实 Emscripten/Rust WASM 胶水代码，直接套用 [AI 逆向进阶协议与浏览器联调实战提示词](../../../03_prompts/09_AI逆向进阶协议与浏览器联调实战提示词.md) 中的 **模板 P5（WASM 线性内存逆向）**！
- **下一关**：前往 [L45 私有二进制流协议（自定义封包 `DataView` vs `struct` + `CRC32` 校验）](../L45_crc32_xor_custom_binary_frame_lab/README.md)！
