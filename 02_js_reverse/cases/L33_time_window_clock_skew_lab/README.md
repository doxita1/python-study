# L33 实战案例：严格时间窗（`±5s`）+ 30 秒时间片签名 + 本地时钟漂移自校准

> **难度**：★★★☆☆（生产部署/云服务器高频“隐形杀手”排坑关）  
> **运行模式**：100% 本地自闭环（Node.js + Python，模拟远程服务端快 `+45s`，零外部网络）  
> **核心技能**：理解“本地能跑通、上云服务器就 401”的时钟漂移真相 -> 用 RTT 中点法自动计算 `clock_offset_ms` -> 掌握 30 秒时间片（`floor(ts / 30000)`）签名校验  
> **前置阅读**：[现代 Web 前端进阶指南（Vite / SSE / MessagePack / 时钟与存储）](../../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) · [互动闯关 `challenge_11_clock_skew_and_window.py`](../../challenges/README.md)

---

## 1. 为什么“算法 100% 还原正确，代码放云服务器却报 `HTTP 401`”？

金融行情、秒杀与高防 API 为了防重放，常常把时间戳允许窗口卡得极严（例如 **`±5 秒`**），甚至还会把时间戳按 30 秒切分出时间片 `slot = Math.floor(ts / 30000)` 一起参与签名！

一旦你的宿主机、Docker 容器或海外 VPS 的系统时间与目标服务器相差 10~60 秒：
- 你和浏览器在相同入参下算出的 `sign` 100% 相同；
- 但发到线上却永远吃 `HTTP 401 clock_skew_exceeded` 或 `time_slot_mismatch`！

---

## 2. 工业级 5 行 RTT 补偿时钟自校准公式

不要硬改系统时间！只需在爬虫启动（或遇到 `401`）时请求一次服务端时间接口（或读取任意响应头里的标准 `Date` / `X-Server-Time`）：

```python
t0 = int(time.time() * 1000)
resp = session.get("/api/server-time")
t1 = int(time.time() * 1000)
local_mid = (t0 + t1) // 2              # 用请求往返中点抵消一半网络延迟 (RTT / 2)
clock_offset_ms = resp.json()["serverTime"] - local_mid

# 之后每次加签都用校准后的毫秒时间戳：
calibrated_ts = int(time.time() * 1000) + clock_offset_ms
```

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node 版 30 秒时间片签名自测
node 02_js_reverse/cases/L33_time_window_clock_skew_lab/time_slice_sign.js

# 2) 运行本地 +45s 时钟漂移模拟靶场（未校准吃 401 -> RTT 自校准 -> 3 标的 HTTP 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L33_time_window_clock_skew_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与下关直达

- [`time_slice_sign.js`](./time_slice_sign.js)：前端 30 秒时间片 + HMAC-SHA256 签名模块。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：模拟 `+45s` 时钟偏差靶场，完整演示 `401 失败 -> RTT 校准 -> 3/3 标的 HTTP 200`。
- **下一关**：前往 [L34 MessagePack 轻量二进制协议编解码与原始二进制体签名实战](../L34_msgpack_binary_api_lab/README.md)！
