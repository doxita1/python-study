# A18 · 游戏 / 资讯 App Native SO 第 18 关：`android_dlopen_ext` 延迟加载 + C 层 `RC4` + ARM64 小端序 `CRC32` 封包校验

> **痛点场景**：很多游戏社区、视频与资讯 App 的网络层 `.so`（如 `libgame_net.so`）不会在冷启动第一时间加载，而且传输层不用 JSON 明文，而是采用极轻量的 **`[RC4 密文][4字节小端无符号 CRC32]`** 二进制封包！

---

## 1. 为什么启动时 Hook SO 会报 `null`？（`android_dlopen_ext` 时机解惑）

新手写 Frida Native Hook 最常遇到：`frida -U -f pkg -l hook.js` 一跑，`Module.findBaseAddress("libgame_net.so")` 直接返回 `null`！

- **原因**：`libgame_net.so` 是延迟加载的——只有当 Java 代码走到 `System.loadLibrary("game_net")` 时，Android 底层链接器才会调用 `android_dlopen_ext` 把它映射进内存；
- **正确做法（见 [`hook_dlopen_rc4.js`](./hook_dlopen_rc4.js)）**：先只读 Hook `android_dlopen_ext`，等 `onEnter` 发现路径包含目标 `.so` 文件名，在 `onLeave` 时立刻对刚加载完毕的模块挂上 `Interceptor.attach`！

---

## 2. 二进制封包结构与 2 大踩坑点

```text
  +-----------------------------------------+----------------------+
  |      RC4(key, UTF-8 JSON bytes)         |  CRC32_LE (4 Bytes)  |
  |             N 字节（无填充）             |  struct.pack("<I")   |
  +-----------------------------------------+----------------------+
```

1. **端序坑**：ARM64 为小端序（Little-Endian），尾部 4 字节 CRC32 必须用 `struct.unpack("<I", frame[-4:])[0]`，误用大端序 `>I` 必被服务端拒为 `403 crc32_mismatch`；
2. **有符号整型坑**：部分 JNI/Java `int` 返回的 CRC32 最高位为 `1` 时会显示为负数，移植到 Python 时务必统一 `zlib.crc32(data) & 0xFFFFFFFF`（可到 [`AC15 闯关题`](../../challenges/challenge_15_native_crc32_signed_int_trap.py) 实战排雷）。

---

## 3. 本案例文件清单

- [`native_rc4_pseudo.c`](./native_rc4_pseudo.c)：C 层 RC4 + ARM64 小端 CRC32 封包伪代码。
- [`hook_dlopen_rc4.js`](./hook_dlopen_rc4.js)：严格只读观察型 Frida `android_dlopen_ext` + `native_pack_frame` 观测脚本（已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地二进制帧服务端与客户端，验证 1-bit 翻转 `403`、大端序 `>I` `403` 与 2 页双向解包 `200`（6 条）。

---

## 4. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida 观察脚本语法
node --check 05_android_reverse/cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/hook_dlopen_rc4.js

# 2. 运行 A18 本地二进制帧闭环验证
.\.venv\Scripts\python.exe 05_android_reverse/cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A18
```

---

## 5. 延伸阅读与上下游衔接

- 深入指南：[04 · Frida 深度实战：Java、Native SO 与 RPC 完全指南](../../docs/04_Frida深度实战_Java与Native_SO与RPC完全指南.md)
- 对应闯关：[AC15 · Native CRC32 有符号整型与小端打包陷阱](../../challenges/README.md)
- 下一关：[A19 · 第 30 讲压轴架构：签名微服务 + 类 Scrapy-Redis 分布式去重队列并发实战](../A19_android_scrapy_redis_distributed_pipeline_lab/README.md)
