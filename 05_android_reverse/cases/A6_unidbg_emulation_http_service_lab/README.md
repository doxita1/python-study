# A6 · 工业级黑盒执行第 6 关：Unidbg 模拟执行与 SpringBoot 风格 HTTP 签名微服务

> **对应课程阶段**：安卓逆向第 22–24 讲（Unidbg 基础、补环境与 SpringBoot 打包部署）
> **零真机 / 零 JDK 可运行**：本案例既提供完整注释版 [`SignUnidbgRunner.java`](./SignUnidbgRunner.java) 工程模板，又通过 [`mock_server_and_client.py`](./mock_server_and_client.py) 在本地零依赖跑通「Python 爬虫 ↔ Unidbg HTTP 签名微服务 ↔ 加密 App API」5 页 15 条全链路！

---

## 1. 什么是 Unidbg？什么时候选它而不是手写还原或 Frida RPC？

**Unidbg** 是一个基于 Java + Unicorn CPU 模拟引擎的开源工具：它能在普通 PC 或 Linux 服务器上**直接加载安卓的 `.so` 文件并执行里面的 ARM/ARM64 机器码**，完全不需要插着真机！

```text
  [Python 爬虫 / Scrapy]
          │  1) POST http://127.0.0.1:<port>/unidbg/sign  { path, page, ts, device_id }
          ▼
  [Unidbg HTTP 签名微服务 (SpringBoot + 实例池)]
          │  2) JVM 黑盒调用目标 libsigner.so (ARM64) -> 返回 X-Unidbg-Sign
          ▼
  [Python 爬虫携带 X-Unidbg-Sign 请求 App API]
          │  3) GET /api/v2/feed?page=1..5  -> HTTP 200 + AES-128-CBC 响应
          ▼
  [Python 解密入库 / 清洗导出]
```

### 技术路线选型对照

| 场景特征 | 推荐方案 | 原因 |
| :--- | :--- | :--- |
| SO 算法清晰（标准 MD5/SHA256/AES + 几行位运算） | **纯 Python 还原（A5）** | 性能最高、运维最轻、零外部依赖 |
| SO 含 OLLVM 混淆 / 魔改表 / 上千行加密，且要上 Linux 服务器高并发跑 | **Unidbg 服务化（本关 A6）** | 免拆混淆逻辑，脱离实体手机，单机可横向扩容 |
| 需要临时验证或单机低频采几千条，不想写 Java 补环境 | **Frida RPC（A4）** / **Xposed RPC（A7）** | 复用真实手机上下文，10 分钟即可出活 |

---

## 2. Unidbg 补环境（`AbstractJni`）的核心心法

运行 [`SignUnidbgRunner.java`](./SignUnidbgRunner.java) 时，SO 会回调 Java 层拿包名、应用签名或系统时间。遇到 `UnsupportedOperationException: android/content/Context->getPackageName()Ljava/lang/String;` 不要慌：

1. **看报错签名**：复制箭头后面的完整 JNI 方法签名；
2. **选对重写方法**：返回对象写 `callObjectMethodV`，返回静态 `long` 写 `callStaticLongMethodV`，返回字节数组写 `callObjectMethodV` + `new ByteArray(vm, ...)`；
3. **线程安全切记**：单个 `AndroidEmulator` 实例**不是线程安全的**，SpringBoot 高并发部署时必须配合 `synchronized` 或固定大小的对象池（`BlockingQueue<SignUnidbgRunner>`）。

---

## 3. 本案例文件清单

- [`SignUnidbgRunner.java`](./SignUnidbgRunner.java)：标准 Unidbg 64 位加载器 + `AbstractJni` 补环境示例模板。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：同时拉起本地模拟 Unidbg HTTP 签名微服务 + 加密 App API，验证未签名 `403`、`/health` 探活、5 页签名请求 + AES-128-CBC 解密共 15 条数据 (`HTTP 200`)。

---

## 4. 一键运行验证（Windows PowerShell）

```powershell
# 1. 运行 A6 双微服务 5 页采集闭环
.\.venv\Scripts\python.exe 05_android_reverse/cases/A6_unidbg_emulation_http_service_lab/mock_server_and_client.py

# 2. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A6
```

---

## 5. 延伸阅读与上下游衔接

- 上一关：[A5 · Native SO 逆向（ELF64 ARM64 + RegisterNatives）](../A5_native_so_jni_register_natives_lab/README.md)
- 下一关：[A7 · Xposed / LSPosed 持久化 RPC + 01_crawler_starter 商业交单闭环](../A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)
- AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 9：Unidbg AbstractJni 补环境）](../../../03_prompts/14_安卓逆向专项AI提示词库.md) | [15 · 高频报错急救卡](../../../03_prompts/15_安卓逆向高频报错AI急救与选型速查卡.md)
- 总览教程：[02 · 小白零基础安卓逆向入门到实战阶梯教程](../../docs/02_小白零基础安卓逆向入门到实战阶梯教程.md)
