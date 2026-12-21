# L13 实战案例：多 Chunk 异步 Webpack + 自动模块收集器 (`c={}` + Hook)

> **难度**：★★★★☆（大型政企 Vue/React 站核心提速技：国家医保局 / 山西政采同款，对应课程第 18 讲）  
> **运行环境**：100% 本地自闭环（Node.js 零第三方依赖 + 纯内存 `vm` 沙箱，零仓库脏文件）  
> **核心技能**：看懂 `webpackChunk*.push` 异步分包 -> 清空缓存 `c = {}` -> 一行条件断点自动收集最小依赖链（24 模块瞬间瘦身成 4 模块！）  
> **前置案例**：[L4 单文件 Webpack 基础抠取](../L4_webpack_bundle_lab/README.md) ｜ **上一关**：[L12 WebSocket + Protobuf 实战](../L12_websocket_protobuf_lab/README.md)

---

## 1. 真实大站为什么不能像 L4 那样纯手动慢慢补模块？

在 [L4](../L4_webpack_bundle_lab/README.md) 里只有 8 个模块，缺一个补一个很快。  
但在真实的政企/电商单里，Webpack 会把 **几百上千个模块** 拆进十几个异步加载的 `chunk-*.js` 文件，通过：

```js
(self.webpackChunkApp = self.webpackChunkApp || []).push([
  ["chunk_crypto"],
  {
    "a1b2": function (m, e, r) { ... },
    "c3d4": function (m, e, r) { ... }
  }
]);
```

如果你一个个靠报错去翻 15 个 JS 文件找缺的模块，半天就搭进去了。**高手永远用「自动模块收集器」！**

---

## 2. 第 18 讲绝招：DevTools 1 行条件断点自动收割全部依赖模块

```mermaid
flowchart LR
    A["1. 找到 __webpack_require__(id)"] --> B["2. 确认已清空缓存 c = {}<br/>(或页面触发签名之前先下断)"]
    B --> C["3. 下条件断点（返回值恒为 false 不暂停！）<br/>window._mods[id] = e[id], false"]
    C --> D["4. 在页面点一下翻页/搜索"]
    D --> E["5. Console 导出 Object.keys(window._mods)<br/>只拿到真正用到的 4 个模块！"]
```

### 为什么必须清缓存 `c = {}`？（90% 新手漏掉这一步！）

Webpack 加载器开头永远有这两行：

```js
if (installedModules[moduleId]) {
  return installedModules[moduleId].exports; // <-- 已加载过的模块会直接在这里 return！
}
```

如果网页刚打开时 `m_utf8_codec` 已经被加载进缓存 `c` 了，你后来再下断点，加载器会**直接命中缓存提前返回**，你的收集器就会漏掉这个模块！  
**解法**：把条件断点打在 `if (c[id])` 的**最上面第一行**，或在触发签名之前先把目标模块的缓存删掉（`c = {}`），就能 100% 抓全整个依赖链！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 24 模块多 Chunk 完整应用
node 02_js_reverse/cases/L13_async_webpack_chunk_lab/runtime_and_chunks.js

# 2) 运行自动模块收集器（24 -> 4 个模块自动裁剪 + vm 沙箱验算一致！）
node 02_js_reverse/cases/L13_async_webpack_chunk_lab/auto_extract_demo.js

# 3) Python 端跨 3 组载荷端到端对比验证
.venv\Scripts\python.exe 02_js_reverse/cases/L13_async_webpack_chunk_lab/demo.py
```

**预期输出示例**：

```text
[L13 多Chunk异步Webpack + 自动模块收集器 | Python -> Node] 全流程验算 PASS
  自动裁剪成效 : 24 -> 4 个模块 (剔除 20 个噪音模块，瘦身 83.3%)
  最小依赖链   : m_api_signer -> m_nonce_salt -> m_mix_hmac -> m_utf8_codec
  沙箱校验结果 : 3/3 组跨接口载荷 100% 逐字节一致 (极简包 4173 bytes):
    1. /api/notice/list | kw=政采公告 | p=1 -> mc5....
    2. /api/medicare/drug | kw=医保目录 | p=2 -> mc5....
    3. /api/subsidy/open | kw=农机补贴 | p=5 -> mc5....
```

---

## 4. 本关文件说明

- [`runtime_and_chunks.js`](./runtime_and_chunks.js)：模拟 3 个异步 Chunk 共 24 个模块的完整 Webpack 5 运行时（含 20 个干扰模块 + 4 个真实加密依赖）。
- [`auto_extract_demo.js`](./auto_extract_demo.js)：清缓存 + 加载器 Hook 自动收集器，动态生成极简独立加载器并在纯内存 `vm` 沙箱中验证。
- [`demo.py`](./demo.py)：Python `NodeRunner` 端到端 3 组载荷一致性验算脚本。
- 下一关：前往 [L14 JSVMP 虚拟机保护零恐惧入门与插桩日志还原实战](../L14_mini_jsvmp_anatomy_lab/README.md)！
