# L18 实战案例：高并发工程化 —— 本地 Node HTTP 签名微服务 + `asyncio` 并发实战

> **难度**：★★★★☆（万级~十万级中大型接单必备架构优化，对应课程第 07 讲）  
> **运行环境**：100% 本地自闭环（Node 原生 `http` 零额外依赖 + Python `aiohttp` + `asyncio.Semaphore`）  
> **核心技能**：理解 `subprocess` 冷启动瓶颈 -> 零依赖搭本地 Node HTTP 签名服务 -> `asyncio` 并发采集 20 页 -> 优雅退出防僵尸进程  
> **配套阅读**：[现代前端加密新趋势：WebCrypto、GraphQL 与高并发工程化](../../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) ｜ [PersistentNodeWorker 持久管道工具](../../toolkit/node_sign_server.py)

---

## 1. 为什么 `NodeRunner` 抓 10 页很快，抓 10,000 页就慢成蜗牛？

当你用 `subprocess.run(["node", "sign.js"])` 时，**每算 1 次签名，操作系统都要重新启动一次 V8 引擎进程、加载一次文件、再销毁进程**（每次约 `40~100ms`）。抓 10,000 页光是重启 Node 就要白白浪费 15 分钟！

### 4 种签名调用架构如何选？（商业接单终极对照表）

| 架构方案 | 单次签名延迟 | 适用数据量 | 维护成本 | 本仓库对应实现 |
| :--- | :---: | :---: | :---: | :--- |
| **1. 纯 Python 还原**（标准 MD5/AES/RSA） | **< 0.1 ms** | 无上限（首选！） | 低 | [L1](../L1_spa2_sha1_token/README.md) / [L3](../L3_aes_request_response_lab/README.md) / [L6](../L6_dynamic_header_hmac_lab/README.md) |
| **2. 单次 `NodeRunner` 子进程** | ~50–100 ms | < 300 页调试/小单 | 极低 | [toolkit/node_runner.py](../../toolkit/node_runner.py) |
| **3. 持久管道 `PersistentNodeWorker`** | **~1–3 ms** | 300 ~ 50,000 页单机 | 低 | [toolkit/node_sign_server.py](../../toolkit/node_sign_server.py) |
| **4. 本地 Node HTTP 签名微服务（本案例）** | **~1–3 ms** | 万级并发 / 多进程共享 | 中 | 本案例 [`sign_http_service.js`](./sign_http_service.js) |

---

## 2. 本地 Node HTTP 签名微服务架构图

```mermaid
flowchart LR
    PY["Python asyncio 爬虫<br/>Semaphore(5) 并发 20 页"] -->|"POST 127.0.0.1:port/sign<br/>(常驻 V8，免冷启动!)"| NS["Node HTTP 签名微服务<br/>sign_http_service.js"]
    NS -->|"1~2ms 返回 X-Sign"| PY
    PY -->|"GET /api/items?page=N<br/>携带 X-Sign"| API["目标加密接口"]
```

> **防残留僵尸进程 3 重保险**（本案例已内置示范）：
> 1. 提供 `POST /shutdown` 优雅退出接口；
> 2. 监听父进程 `stdin` 管道断开（`process.stdin.on("end", ...)`）自动退出；
> 3. Python 端在 `finally:` 里 `wait -> terminate -> kill` 兜底！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行签名核心模块
node 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/sign_logic.js

# 2) 独立运行本地 Node HTTP 签名服务内置自测（自动起停，绝不卡死终端）
node 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/sign_http_service.js

# 3) 运行全链路性能对比（单次 NodeRunner 5 页 vs 常驻 Node 微服务并发采集 20 页！）
.venv\Scripts\python.exe 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L18 高并发本地 Node 签名微服务 + asyncio 实战] 性能对比与采集 PASS
  靶场校验   : 无签名拦截 -> HTTP 403 | 并发 20 页全部 HTTP 200 (共 100 条商品)
  基准A(子进程): NodeRunner 5 页总耗时 340.2ms -> 均摊 68.0ms/页
  基准B(微服务): Node HTTP + asyncio(并发5) 20 页(含HTTP抓取)总耗时 82.4ms -> 均摊 4.1ms/页
  综合提速   : 单页均摊提速约 16.5x（零僵尸进程，优雅退出完成）
  代表样本   : 首条 [SKU-0001] 高并发采集样本商品 P1-1 | 末条 [SKU-0100] 高并发采集样本商品 P20-5
```

---

## 4. 本关文件说明

- [`sign_logic.js`](./sign_logic.js)：双轮复合签名核心逻辑（HMAC-SHA256 + SHA1）。
- [`sign_http_service.js`](./sign_http_service.js)：零依赖原生 Node `http` 签名微服务（默认自测退出，`--serve` 进入常驻模式）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地加密靶场 + 基准 A/B 提速实测 + 并发 20 页采集验证。
- 下一关：前往 [L19 现代 SPA 认证链路：JWT 解析 + Nonce 防重放 (`409`) + 过期自动续签](../L19_jwt_nonce_replay_lab/README.md)！
