# L43 实战案例：跨域组件逆向 —— `iframe` 嵌套 + `window.postMessage` 跨窗口通信

> **难度**：★★★★☆（第三方嵌入行情 / 报表组件 / 支付与聚合门户高频架构！）  
> **运行环境**：100% 本地自闭环（Node 双 `vm` 隔离窗口模拟 + 只读 `message` Hook，零外部依赖）  
> **核心技能**：Chrome DevTools 切换 `top` vs `iframe` 执行上下文 -> `window.addEventListener("message")` 跨帧观测 Hook -> 识别 `event.origin` 校验与双域签名  
> **配套阅读**：[浏览器 F12 实操演练指南与进阶协议专题](../../docs/13_浏览器F12实操演练指南与进阶协议专题.md) ｜ **上一关**：[L42 客户端 ECDSA-P256 (DER vs P1363) 实战](../L42_ecdsa_p256_client_sign_lab/README.md)

---

## 1. 为什么在 Console 里死活搜不到页面上嵌入表格的 JS 变量？

因为那块表格藏在一个**跨域 `<iframe src="https://widget.example.test/...">`** 里，拥有自己完全独立的 `window` 与 `Sources` 作用域！

```mermaid
flowchart LR
    P["父窗口 top<br/>https://portal.example.test"] -->|"postMessage({type:'WIDGET_AUTH_INIT', nonce, page, ts})"| C["子窗口 iframe<br/>https://widget.example.test"]
    C -->|"严格校验 event.origin === portal<br/>计算 X-Frame-Sign"| C
    C -->|"event.source.postMessage({type:'WIDGET_AUTH_ACK', sign})"| P
    P -->|"POST /api/widget/data"| API["组件后端接口"]
```

### Chrome DevTools 调试跨域 `iframe` 的 3 个必会操作

1. **切换 Console 执行上下文**：在 Console 工具栏左上角，把默认的 **`top`** 下拉框切换成目标子域名（如 `widget.example.test`），此时你在 Console 输入 `window.location.origin` 和贴 Hook 才会生效在子 `iframe` 里！
2. **定位子帧源码**：在 `Sources -> Page` 左侧文件树底部，展开 `iframe` 节点即可看到子域名加载的独立 JS 文件。
3. **跨帧 `postMessage` 只读观测 Hook**：
   ```js
   window.addEventListener("message", (ev) => {
     console.log("[postMessage Hook]", "from=", ev.origin, "| data=", ev.data);
   });
   ```

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行双 vm 隔离 iframe 跨帧通信模拟器
node 02_js_reverse/cases/L43_nested_iframe_postmessage_lab/iframe_bridge_sim.js

# 2) 运行本地跨域组件靶场（恶意 Origin 拦截 + Hook 捕获 + 双页 200！）
.venv\Scripts\python.exe 02_js_reverse/cases/L43_nested_iframe_postmessage_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L43 跨域 iframe postMessage + origin 校验靶场] 全链路验证 PASS
  跨端与Hook : Python == Node iframe 签名一致 | Hook 捕获 3 条跨帧消息 (拦截恶意域=True)
  Origin风控 : 伪造子域 Origin -> HTTP 403 (untrusted_widget_origin)
  双页采集   : 纯Python(p1)->HTTP 200 | Node iframe桥接(p2)->HTTP 200 (共 6 条组件数据)
  代表样本   : [WDG-001] 跨域嵌入行情组件数据 #1 | [WDG-006] 跨域嵌入行情组件数据 #6
```

---

## 3. 本关文件说明

- [`iframe_bridge_sim.js`](./iframe_bridge_sim.js)：双 `vm` 隔离父/子窗口模拟器 + 恶意域拦截 + 只读 `message` Hook。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地跨域组件服务端 + `Origin` 风控校验 + 双端采集实测。
- 下一关：前往 [L44 WASM 进阶：`WebAssembly.Memory` 线性内存字符串胶水实战](../L44_wasm_memory_string_glue_lab/README.md)！
