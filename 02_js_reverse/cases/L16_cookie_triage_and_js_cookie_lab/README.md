# L16 实战案例：Cookie 反爬 30 秒分诊 + 前端 JS `document.cookie` 加密还原

> **难度**：★★★☆☆（第 35 讲 Cookie 反爬基本功，100% 合规教学靶场）  
> **运行模式**：100% 本地自闭环（Node.js + `requests.Session()` + 本地双通道靶场，零外部网络）  
> **核心技能**：30 秒看懂 `Application -> Cookies` 分诊规则 -> 分清“服务端 `HttpOnly` 免逆向”与“前端 JS 写 `document.cookie`” -> 用 `Object.defineProperty` Hook 秒定位 Cookie 生成点 -> 遵守商业 WAF 红灯止损原则  
> **前置阅读**：[微信小程序、WebSocket 与商业接单避坑指南](../../docs/06_微信小程序WebSocket与商业接单避坑指南.md) · [L15 商业接单端到端闭环](../L15_commercial_order_e2e_lab/README.md)

---

## 1. 遇到“不带 Cookie 就 401/403”，千万别急着逆向！先花 30 秒做分诊

新手一看到接口依赖 Cookie，往往盲目全局搜索 `cookie` 折腾两小时，结果发现那个 Cookie 压根**不是 JS 算出来的**！

打开 Chrome DevTools -> **Application（应用） -> Cookies**，同时看 **Network -> 响应头 `Set-Cookie`**，30 秒立判三类情况：

| 分诊类别 | 一眼辨认特征 | 正确应对方式 | 是否需要 JS 逆向？ |
| --- | --- | --- | --- |
| **绿灯 A：服务端 `HttpOnly` Cookie** | Cookies 面板 `HttpOnly` 列打勾 `✓`；Network 某个前置响应头有 `Set-Cookie: sid=...; HttpOnly` | 前端 JS 根本无权读写它！Python 里直接用 **`requests.Session()`** 先访问前置接口再请求数据页即可自动携带 | **完全不需要！**（对应本关通道 A） |
| **黄灯 B：前端 JS 计算的普通 Cookie** | `HttpOnly` 列为空，Network 所有响应头都没下发该键名，但下一个请求头突然多出 `_v_token=...` | 用 `Object.defineProperty(document, "cookie", ...)` Hook 拦住写入瞬间，看 Call Stack 找到加密函数，还原后 `session.cookies.set(...)` | **轻度逆向 10 分钟解决**（对应本关通道 B） |
| **红灯 C：商业动态 WAF / 强风控 Cookie** | 返回 412/202 含超长动态自吐脚本（如典型企业级 WAF 动态 Cookie）或强人机挑战 | **合规止损！** 不对抗破解商业风控，评估是否有公开官方 API、开放数据集或合规授权渠道 | **立即红灯止损** |

---

## 2. 10 行万能 `document.cookie` Hook 代码（秒抓谁在写 Cookie）

在真实调试公开页面定位“黄灯 B”时，只需在 DevTools Console（或油猴 `document-start` 脚本）里注入下面这段标准属性拦截器：

```js
(function hookDocumentCookie() {
  const desc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
  Object.defineProperty(document, "cookie", {
    get() {
      return desc.get.call(this);
    },
    set(val) {
      if (String(val).includes("_v_token=")) {
        console.log("[Cookie Hook 捕获]", val);
        debugger; // 停在这里，右侧 Call Stack 往上翻 1 格就是加密函数！
      }
      return desc.set.call(this, val);
    },
    configurable: true,
  });
})();
```

本关 [`js_cookie_gen.js`](./js_cookie_gen.js) 中的 `demoCookieSetterHook` 完整演示了这一 Hook 机制如何拦截 `_v_token=...` 的写入！

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行前端 Cookie 算子 + document.cookie Hook 教学演示
node 02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/js_cookie_gen.js

# 2) 运行本地双通道分诊实战靶场（通道 A 免逆向 200 + 通道 B 403 -> 还原注入 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与下关直达

- [`js_cookie_gen.js`](./js_cookie_gen.js)：前端 JS 计算 `_v_token` 校验 Cookie（基于服务端 `_seed` + 时间戳 + `UA` 摘要）与 `Object.defineProperty` Hook 演示。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地双通道靶场，同步验证 `HttpOnly` 免逆向流与前端 JS Cookie 还原流（Python == Node 逐字节一致）。
- **下一关**：前往 [L17 魔改算法实战（自定义 Base64 码表 + 魔改初始向量 MD5）](../L17_custom_base64_and_mod_hash_lab/README.md)，破解“明明长得像标准算法，Python 怎么算都和浏览器不一样”的终极谜题！
