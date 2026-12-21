# L11 实战案例：本地 WebSocket RPC 远程调用（逆向“逃课大招”）

> **难度**：★★★☆☆（工程降维打击关）  
> **运行模式**：100% 本地自闭环（Python `aiohttp` + Node v24 内置 `WebSocket`，零额外依赖、零外部网络）  
> **核心技能**：理解浏览器 <-> 本地 RPC 桥接 <-> Python 爬虫的双向通信 -> 不还原一行业务算法直接拿合法签名 -> 掌握真实 Chrome Console / 油猴注入写法与适用边界  
> **前置阅读**：[L10 补环境与原型链检测（何时放弃补环境切 RPC）](../L10_proxy_env_patch_lab/README.md) · [加密算法识别与参数定位实战手册](../../docs/04_加密算法识别与参数定位实战手册.md)

---

## 1. 什么是 RPC 逆向？为什么被称为“逃课大招”？

遇到下面这些让人头秃的场景时：
- 目标网站的签名函数藏在 **3 万行 Webpack + 重度混淆 + 动态指纹闭包** 里；
- 抠出来放到 Node 里跑，一补环境就触发几十个 Canvas / WebGL / 原型链暗坑（详见 [L10](../L10_proxy_env_patch_lab/README.md)）；
- 可你只需要采几百页或几千条数据，**并不想花 3 天死磕算法还原**！

**RPC（Remote Procedure Call，远程过程调用）的思路极其优雅**：
既然加密函数**已经在浏览器里跑得好好的**，干嘛非要把它搬进 Python 或 Node？直接在浏览器里连一条 **WebSocket** 到我们本地的 Python 桥接服务，Python 爬虫需要签名时喊一声 `GET /call?action=sign&page=2`，让浏览器原地算完传回来就行！

---

## 2. 架构图解（Mermaid 时序图 + ASCII 数据流）

```mermaid
sequenceDiagram
    participant PY as Python 爬虫脚本
    participant HUB as 本地 RPC 桥接服务<br/>(rpc_bridge_server.py)
    participant TAB as 浏览器标签页 JS 闭包<br/>(simulated_browser_client.js)
    participant API as 目标加密接口

    TAB->>HUB: 1. WebSocket 连接 /ws 并注册 action="sign"
    HUB-->>TAB: 2. 确认注册 (registered)
    PY->>HUB: 3. HTTP GET /call?action=sign&page=1&ts=...
    HUB->>TAB: 4. WS 下发任务 {type:"request", req_id, params}
    Note over TAB: 在真实浏览器上下文里<br/>原地执行页面内部加签闭包
    TAB-->>HUB: 5. WS 返回结果 {type:"response", req_id, result}
    HUB-->>PY: 6. HTTP 200 返回签名 JSON
    PY->>API: 7. 携带真签名请求业务接口
    API-->>PY: 8. 返回 HTTP 200 业务数据
```

```text
+------------------+   HTTP GET /call    +-----------------------+   WebSocket /ws    +------------------------+
|  Python 爬虫脚本  | ------------------> |  rpc_bridge_server.py | <================> | 浏览器标签页 (真实环境) |
|  (只管业务与落盘) | <------------------ |  (aiohttp HTTP + WS)  |   收任务 / 回签名   | 内部复杂闭包原样运行！  |
+------------------+    返回签名 JSON     +-----------------------+                    +------------------------+
         |
         | 携带合法签名直接请求目标接口（HTTP 200）
         v
+------------------+
|  目标加密 API     |
+------------------+
```

---

## 3. 决策对照表：什么时候用 RPC，什么时候还原算法 / 补环境？

| 方案 | 开发速度 | 并发能力 | 稳定性 | 什么时候首选？ |
| --- | --- | --- | --- | --- |
| **纯 Python 协议还原**（L1/L3/L6/L7/L8） | ★★☆☆☆ | ★★★★★（千级并发） | ★★★★★ | 标准 MD5/HMAC/AES/RSA/国密，长期跑大规模定时采集 |
| **Node 抠代码 + 补环境**（L4/L10） | ★★★☆☆ | ★★★★☆（百级并发） | ★★★★☆ | 魔改算法或 Webpack 打包，但浏览器环境依赖在 15 个属性以内 |
| **本地 WebSocket RPC**（本关 L11） | ★★★★★（5 分钟跑通） | ★★☆☆☆（单标签页每秒数次~数十次） | ★★★☆☆（依赖浏览器开着） | **极度复杂的闭包/重度环境检测/临时一次性接单**，迅速止损交付！ |

---

## 4. 一键运行与双终端独立运行方式

### 方式 A：一键运行全闭环编排（推荐新手先跑这个！）

在仓库根目录执行：

```powershell
.venv\Scripts\python.exe 02_js_reverse/cases/L11_local_rpc_ws_lab/demo.py
```

`demo.py` 会自动绑定随机空闲端口，依次启动模拟加密接口、RPC 桥接服务和模拟浏览器客户端，完成 `假签名 403 -> RPC 连续签 3 页 -> 全部 HTTP 200` 后优雅退出并清理所有子进程。

### 方式 B：双终端手动体验（真实实战手感）

```powershell
# 终端 1：启动本地 RPC 桥接服务端（监听 8765 端口）
.venv\Scripts\python.exe 02_js_reverse/cases/L11_local_rpc_ws_lab/rpc_bridge_server.py --port 8765

# 终端 2：启动模拟浏览器客户端连上 /ws
node 02_js_reverse/cases/L11_local_rpc_ws_lab/simulated_browser_client.js --url ws://127.0.0.1:8765/ws

# 终端 3（或直接用浏览器访问）：发起一次 HTTP 调用测试
# http://127.0.0.1:8765/call?action=sign&page=1&keyword=hello
```

---

## 5. 实战迁移：如何在真实 Chrome 浏览器里 3 步接入本 RPC 服务？

当你面对一个真实的公开网页时，只需 3 步就能把 [`rpc_bridge_server.py`](./rpc_bridge_server.py) 接到真浏览器上：

1. **在加密函数处下断点，把局部闭包函数挂到全局 `window`**：
   当 F12 断在加密函数内部（比如局部函数 `enc(params)` 可见）时，在 Console 里敲一行：
   ```js
   window.__rpcSign = enc;
   ```
   （也可以用 Tampermonkey 油猴脚本或 DevTools Local Overrides 持久化注入。）
2. **在浏览器 Console 粘贴下方 20 行极简客户端**（直接连上本关启动的 `rpc_bridge_server.py`）：
   ```js
   (function connectLocalRpc() {
     const ws = new WebSocket("ws://127.0.0.1:8765/ws");
     ws.onopen = () => {
       ws.send(JSON.stringify({
         type: "register",
         group: "sign_lab",
         client_id: "chrome-live-tab",
         actions: ["sign"]
       }));
     };
     ws.onmessage = async (evt) => {
       const msg = JSON.parse(evt.data);
       if (msg.type !== "request") return;
       try {
         const res = await window.__rpcSign(msg.params);
         ws.send(JSON.stringify({ type: "response", req_id: msg.req_id, ok: true, result: res }));
       } catch (err) {
         ws.send(JSON.stringify({ type: "response", req_id: msg.req_id, ok: false, error: String(err) }));
       }
     };
   })();
   ```
3. **Python 爬虫用 `requests.get("http://127.0.0.1:8765/call", params={"action": "sign", "page": 1})` 拿签名**，即可直接无缝对接业务采集与 Excel 导出！

> **合规与工程边界提醒**：
> - 仅限用于本地靶场学习或**公开、合法授权的数据接口**，严禁用于绕过登录鉴权、付费墙、人机验证码或 WAF 风控；
> - 真实 HTTPS 页面若受浏览器混合内容（Mixed Content）策略限制 `ws://127.0.0.1`，可在 Chrome 中仅针对本地回环地址允许本地开发连接，或使用浏览器扩展/油猴桥接；
> - 保持合理的采集频率，不要让单个浏览器标签页长时间超负荷并发，并加上断线自动重连逻辑。

---

## 6. 本关文件说明与 AI 提效联动

- [`rpc_bridge_server.py`](./rpc_bridge_server.py)：基于 `aiohttp` 的轻量本地 HTTP + WebSocket RPC 桥接服务端（支持独立运行与 `--self-test`）。
- [`simulated_browser_client.js`](./simulated_browser_client.js)：基于 Node v24 内置 `WebSocket` 的模拟浏览器页面闭包客户端（支持 `--self-test`）。
- [`demo.py`](./demo.py)：全自动本地端到端演示脚本（拉起目标接口 + RPC 服务 + 浏览器客户端 -> 验证 403 负向与 3 页 200 正向 -> 干净退出）。
- **AI 提效联动**：如何指挥 AI 快速搭好本地 RPC 并接入 Excel 交付模板，详见 [JS 逆向分场景 AI 实战案例集](../../../03_prompts/03_JS逆向分场景AI实战案例集.md)！
