# L35 实战案例：`localStorage / sessionStorage` 动态初始化密钥链 + `Storage.prototype` Hook

> **难度**：★★★★☆（破解“全局搜源码找不到 AES 密钥”的终极套路）  
> **运行模式**：100% 本地自闭环（Node.js + Python `pycryptodome`，零外部网络）  
> **核心技能**：理解现代 SPA 的 `/init -> 派生动态密钥 -> localStorage -> 后续业务加密` 链路 -> 掌握 `Storage.prototype.setItem/getItem` 10 行定位 Hook -> 在爬虫里完整复刻有状态初始化流程  
> **前置阅读**：[现代 Web 前端进阶指南（Vite / SSE / MessagePack / 时钟与存储）](../../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) · [L34 MessagePack 二进制协议实战](../L34_msgpack_binary_api_lab/README.md)

---

## 1. 为什么翻遍了整个 JS 文件，却死活找不到 AES 密钥常量？

遇到这种情况，90% 是因为目标网站把密钥做成了**“会话级动态派生 + 浏览器本地存储”**：

```text
1. 页面首屏加载 -> POST /api/session/init -> 返回一次性 sessionId + bootstrapSeed
2. 前端 JS 用 KDF（如 SHA256）把种子派生为 16B AES 密钥 -> localStorage.setItem("_sec_ctx", ...)
3. 用户翻页查列表 -> localStorage.getItem("_sec_ctx") 读出密钥 -> 加密请求体 + 计算 X-Req-Sign
```

所以：**如果你直接抄抓包里的旧密文或写死上一次的密钥，一刷新会话就会全部吃 `HTTP 403`！**

---

## 2. 10 行 `Storage.prototype` Hook（3 秒抓出动态密钥是从哪个接口写进去的）

当你怀疑密钥藏在 `Application -> Local Storage / Session Storage` 里时，在页面加载前（或 DevTools Console）注入下面这段观测 Hook：

```js
(function hookWebStorage() {
  const origSet = Storage.prototype.setItem;
  Storage.prototype.setItem = function (key, value) {
    if (String(key).includes("sec") || String(key).includes("key") || String(key).includes("token")) {
      console.log("[Storage.setItem 捕获]", key, String(value).slice(0, 80));
      debugger; // 停在写入瞬间，看 Call Stack 立刻找到上游 /init 或 /config 接口！
    }
    return origSet.call(this, key, value);
  };
})();
```

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node 版 localStorage 动态密钥流 + Storage.prototype Hook 演示
node 02_js_reverse/cases/L35_storage_stateful_key_lab/storage_key_flow.js

# 2) 运行本地有状态初始化靶场（跳过 init 吃 403 -> Hook 抓 _sec_ctx -> 3 页 HTTP 200 采回 9 条）
.venv\Scripts\python.exe 02_js_reverse/cases/L35_storage_stateful_key_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与全套 35 关全景地图

- [`storage_key_flow.js`](./storage_key_flow.js)：模拟浏览器 `localStorage` 动态派生密钥存取流程与 `Storage.prototype` 只读观测 Hook。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：双接口有状态靶场（`/api/session/init` + `/api/orders/query`），验证未初始化 403、Hook 捕获、Py/Node 一致性与 3 页 9 条完整采回。
- **全套 35 关总控台与 AI 架构指南**：
  - 查看 [全套实战案例索引与按需求速查矩阵（已覆盖 L1–L35）](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md)
  - 配合 [AI 逆向架构师指南：复杂前端排障与团队 SOP](../../../03_prompts/07_AI逆向架构师指南_复杂前端排障与团队SOP.md) 中的 **模板 A6（localStorage 密钥链追踪）** 解决真实商业 SPA 站点！
