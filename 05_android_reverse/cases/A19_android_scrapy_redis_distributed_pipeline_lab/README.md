# A19 · 第 30 讲压轴架构：App 逆向签名微服务 + 类 Scrapy-Redis 分布式去重队列 + 并发限速实战

> **对应课程阶段**：安卓逆向第 30 讲（Scrapy-Redis 分布式采集架构与海量数据并发调度）
> **零外部 Redis 依赖**：用纯 Python 精确还原 Redis `SADD`/`LPUSH`/`RPOP` 去重队列语义 + `aiohttp` 异步签名微服务 + 3 消费者 `asyncio` 限速并发池，在 Windows 单机 1 秒跑通百万级爬虫架构骨架！

---

## 1. 为什么要把「签名服务」与「分布式爬虫节点」彻底解耦？

单机串行脚本跑 100 页很轻松，但遇到十万级商业采集订单，把 Unidbg / Xposed / Frida 签名和抓取逻辑耦合在同一个进程里会瞬间撞墙：

```text
  [任务分发器] ── SADD(dupefilter) 过滤重复页 ──▶ [Redis-Style 任务队列 (LPUSH/RPOP)]
                                                             │
                              ┌──────────────────────────────┼──────────────────────────────┐
                              ▼                              ▼                              ▼
                      [Worker-1 (async)]             [Worker-2 (async)]             [Worker-3 (async)]
                              │                              │                              │
                              └──────────────▶  POST /rpc/sign (签名微服务池) ◀──────────────┘
                                                             │
                                                             ▼
                                               [App 业务 API (遇到 429 自动 requeue)]
                                                             │
                                                             ▼
                                              [36/36 唯一数据安全汇总，零丢页零重复]
```

### 核心工程设计要点

1. **`SADD` 指纹原子去重**：无论上游重复推送多少次相同 `page` / `item_id`，队列层直接拦截，绝不浪费一次签名额度与代理流量；
2. **`requeue` 瞬时限流自愈**：遇到 `HTTP 429` 不崩溃、不丢页，递增 `attempts` 后重新塞回队列头部交由空闲消费者平滑重试；
3. **无状态签名微服务**：爬虫节点只需调 `POST /rpc/sign`，未来底层从 Frida RPC 换成 Unidbg 集群或纯 Python 签名，爬虫代码一行不用改！

---

## 2. 本案例文件清单

- [`distributed_queue_sim.py`](./distributed_queue_sim.py)：内存版类 Scrapy-Redis 队列模型（完整实现 `SADD`/`SISMEMBER`/`LPUSH`/`RPOP`/`requeue`，含独立自测）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：用 `aiohttp` 拉起模拟签名微服务 + 加密 App API，验证未签名 `403`、4 次重复入队被 `SADD` 拦截、Page 4 瞬时 `429` 自动重试，以及 3 并发消费者采回 `36/36` 条唯一数据。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 单独验证类 Scrapy-Redis 去重队列模型
.\.venv\Scripts\python.exe 05_android_reverse/cases/A19_android_scrapy_redis_distributed_pipeline_lab/distributed_queue_sim.py

# 2. 运行 A19 异步分布式签名并发闭环（12 页 36 条 + 429 自动恢复）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A19_android_scrapy_redis_distributed_pipeline_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A19
```

---

## 4. 延伸阅读与上下游衔接

- 深入架构指南：[05 · Unidbg 模拟执行与 Xposed / LSPosed RPC 深度指南](../../docs/05_Unidbg模拟执行与Xposed_LSPosed_RPC深度指南.md)
- AI 提示词模板：[17 · 安卓逆向 Unidbg、Xposed 与毕业交付提示词指南（模板 U5）](../../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)
- 20 天总控表：[06 · 安卓与 iOS 逆向 20 天打卡表与全套 20 案例速查总表](../../docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- 终极毕业关：[A20 · 第 20 关安卓逆向毕业大满贯全栈压轴实战](../A20_android_grand_capstone_20th_e2e_lab/README.md)
