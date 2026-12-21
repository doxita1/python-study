# A4 · Frida RPC 主动调用与本地 HTTP 桥接实战（对应课程第 17 讲）

> **适合谁**：遇到算法套了 8 层混淆类、甚至依赖 App 内存里动态生成的 Session 对象，手写纯 Python 还原可能要折腾两天，但客户只急着采 5000 条数据——想学会 **「10 分钟用 `rpc.exports` 把手机里的现成签名函数直接借出来用」** 的高效接单大招！
> **核心技能**：掌握 Frida `rpc.exports` 规范（函数名必须全小写）、区分 `Java.use` 静态调用与 `Java.choose` 堆内存实例调用，以及用「本地 HTTP 桥接服务」把 RPC 无缝对接给任意 Python 爬虫！

---

## 1. 架构图：爬虫如何通过本地 HTTP 桥远程调用手机里的签名函数？

```mermaid
sequenceDiagram
    autonumber
    participant Spider as Python 业务爬虫<br/>(无需懂底层复杂签名)
    participant Bridge as 本地 Frida-RPC HTTP 桥<br/>(127.0.0.1 /rpc/getsign)
    participant App as 手机 App 进程<br/>(rpc.exports.getsign)
    participant API as 目标 App 后端 API

    Spider->>Bridge: POST /rpc/getsign {path, body_text}
    Bridge->>App: script.exports_sync.getsign(paramsJson)
    Note over App: 直接运行 App 原本的 ComplexSigner<br/>（天然携带内存 Session 状态！）
    App-->>Bridge: 返回完整 X-Rpc-Sign / X-Rpc-Nonce / X-Rpc-Ts
    Bridge-->>Spider: JSON 返回合法签名请求头
    Spider->>API: POST /api/v4/rpc/catalog（携带 RPC 签名头）
    API-->>Spider: HTTP 200 返回业务数据！
```

### 什么时候选 Frida RPC，什么时候选纯还原 / Unidbg？

- **中小量急单 / 快速出样本**：直接 **Frida RPC（本关）**，10 分钟跑通拿数据！
- **需要脱离手机、万级高并发部署到 Linux 服务器**：若算法在 Java 层就纯 Python 还原（A1–A3）；若算法在复杂 `.so` 里就上 **Unidbg HTTP 微服务（A6）**；若需多台手机脱离电脑常驻就上 **Xposed/LSPosed RPC（A7）**。

---

## 2. 本关文件结构

- [frida_rpc_export.js](frida_rpc_export.js)：标准 Frida `rpc.exports` 主动调用脚本（同时演示 `Java.choose` 实例查找 + `Java.use` 静态调用回退，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：同时拉起「模拟手机 Frida-RPC HTTP 桥」与「App 后端验签服务端」，验证未签名被拒 `HTTP 403`，通过 RPC 桥连签 3 页拉取 9 条数据 `HTTP 200`，退出时双服务优雅关闭

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida RPC 脚本语法
node --check 05_android_reverse/cases/A4_frida_rpc_active_invoke_lab/frida_rpc_export.js

# 2. 运行本关双服务端本地 RPC 桥接实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A4_frida_rpc_active_invoke_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A4
```

预期核心输出（摘要）：

```text
[A4 Frida RPC Active Invoke & Local HTTP Bridge Lab] PASS
  1. Local RPC bridge health: HTTP 200 | exports=ping,getsign
  2. Unsigned App API check: HTTP 403 (missing_or_invalid_rpc_sign)
  3. Signed via RPC bridge (3 pages): P1:200(3) | P2:200(3) | P3:200(3) | total_items=9
  4. Both local servers torn down cleanly (0 leaked sockets/processes)
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A3 · Java AES-CBC 双向加解密与算法助手开发实战](../A3_java_aes_cbc_response_and_algo_helper_lab/README.md)
- 下一关：[A5 · Native SO ELF 解析与 JNI RegisterNatives 实战](../A5_native_so_jni_register_natives_lab/README.md)
- 通用桥接工具源码：[frida_rpc_bridge.py](../../toolkit/frida_rpc_bridge.py)
- 配套 AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 7）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
