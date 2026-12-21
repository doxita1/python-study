# L36 实战案例：隐身主线程 —— `Web Worker` 多线程加密卸载 + `postMessage` Hook

> **难度**：★★★★☆（现代重交互 SPA 进阶反定位架构：主线程里一行加密代码都搜不到！）  
> **运行环境**：100% 本地自闭环（Node 原生 `worker_threads` + Python `pycryptodome`，零残留线程）  
> **核心技能**：在 DevTools `Sources -> Threads` 揪出隐藏 Worker 与 `Blob URL` -> `Worker.prototype.postMessage` 只读观测 Hook -> 纯 Python 还原  
> **配套阅读**：[新手逐行读代码精讲集](../../docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md) ｜ **上一关**：[L35 `localStorage` 动态密钥链实战](../L35_storage_stateful_key_lab/README.md)

---

## 1. 为什么在主线程顺着 XHR 断点往上追，追到 `worker.postMessage` 线索就断了？

有些现代网站把耗时的加密（AES / WASM / 复杂哈希）放进了浏览器后台线程 **`Web Worker`**（甚至把代码拼成 `new Blob([code])` -> `URL.createObjectURL(blob)` 动态启动，在 Network 里连 `.js` 文件名都看不到！）：

```mermaid
flowchart LR
    M["主线程 (UI / Axios)"] -->|"worker.postMessage({payload, ts})"| W["后台 Web Worker 线程<br/>(crypto_worker.js / blob:...)"]
    W -->|"独立计算 AES-CBC + HMAC"| W
    W -->|"parentPort.postMessage({cipher, sign})"| M
    M -->|"发送 XHR"| API["目标接口"]
```

### Chrome DevTools 揪出隐藏 Worker 的 2 步法

1. **看线程面板**：打开 `F12 -> Sources -> 右侧 Threads`（或左侧文件树底部出现的 `blob:https://...` / `worker.js`），切进对应 Worker 线程就能像普通 JS 一样打断点！
2. **用只读 `postMessage` Hook 守大门**（在页面加载前或 Console 贴入）：
   ```js
   (function () {
     const rawPost = Worker.prototype.postMessage;
     Worker.prototype.postMessage = function (data) {
       console.log("[Worker Hook -> 入栈明文]", data);
       return rawPost.apply(this, arguments);
     };
   })();
   ```

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行后台 Worker 加密模块自测
node 02_js_reverse/cases/L36_web_worker_postmessage_lab/crypto_worker.js

# 2) 独立运行主线程调度 + postMessage Hook 观测自测
node 02_js_reverse/cases/L36_web_worker_postmessage_lab/main_thread_sim.js

# 3) 运行本地全链路靶场（跨端校验 + Hook 捕获 + 两页采集 + 0 线程残留！）
.venv\Scripts\python.exe 02_js_reverse/cases/L36_web_worker_postmessage_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L36 Web Worker 多线程加密卸载 + postMessage Hook 靶场] 全链路验证 PASS
  跨端逐字节 : Python == Node worker_threads (AES-CBC + HMAC) PASS | 未签名拦截 HTTP 403
  Hook 拦截  : 捕获 2 条跨线程消息 (明文 page=1 -> 签名 ...)
  双页采集   : 纯Python(p1)->HTTP 200 | Node Worker(p2)->HTTP 200 (共 6 条，0 线程残留)
  代表样本   : [WK-001] 多线程 Worker 加密资讯 #1 | [WK-006] 多线程 Worker 加密资讯 #6
```

---

## 3. 本关文件说明

- [`crypto_worker.js`](./crypto_worker.js)：后台 `worker_threads` 加密线程（AES-128-CBC + HMAC-SHA256）。
- [`main_thread_sim.js`](./main_thread_sim.js)：主线程异步调度与只读 `postMessage` Hook 观测器（`finally` 严格 `terminate()`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地校验靶场 + Python/Node Worker 逐字节对照实测。
- 下一关：前往 [L37 2026 前沿现代密码套件：`ECDH (P-256)` + `HKDF-SHA256` + `ChaCha20-Poly1305`](../L37_ecdh_chacha20_poly1305_lab/README.md)！
