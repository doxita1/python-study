# L28 毕业综合靶场 A：政企招投标（Webpack `portal-sign` + AES-CBC + `PersistentNodeWorker` 5 页高速采集）

> **难度**：★★★★★（毕业综合靶场 A，直接对照《年假作业合集》福建公共资源 + 山西政采）  
> **运行模式**：100% 本地自闭环（Webpack 模块包 + `PersistentNodeWorker` 常驻管道 + 25 条招投标模拟靶场，零网络依赖、零进程残留）  
> **核心技能**：Webpack 最小依赖包抠取 -> 大写 MD5 `portal-sign` 请求头 -> AES-128-CBC `Data` 响应解密 -> 用 `PersistentNodeWorker` 一进程高速采集 5 页零重启开销  
> **前置阅读**：[L4 Webpack 加载器抠取](../L4_webpack_bundle_lab/README.md) · [L13 多 Chunk 自动模块收集](../L13_async_webpack_chunk_lab/README.md) · [高性能常驻管道 `node_sign_server.py`](../../toolkit/node_sign_server.py)

---

## 1. 为什么这是商业接单最赚钱的经典题型之一？

省级公共资源交易中心与政府采购网（如福建公共资源、山西政采等）是爬虫接单里长期复购率最高的品类，它们的架构惊人相似：

```text
1. 请求头校验 : portal-sign = MD5(按key排序的参数 + "&ts=" + ts + "&salt=" + 盐值).toUpperCase()
2. 响应体加密 : HTTP 200 返回 {"Code": 200, "Data": "<Base64 AES-128-CBC 密文>"}
3. 工程化痛点 : 如果每页都用普通 subprocess 重启一次 Node，采集 500 页会白白浪费十几秒进程冷启动时间！
```

本关完整串联了**“Webpack 精简模块包 + `PersistentNodeWorker` 常驻单进程 + 5 页 25 条公告全量解密去重”**！

---

## 2. 面对真实省级招投标站的 4 步秒杀 SOP

1. **抓包看请求头与响应体**：看到自定义请求头 `portal-sign`（32 位大写 Hex）和响应字段 `Data`（16 字节对齐的 Base64），立刻用 [`toolkit/crypto_identifier.py`](../../toolkit/crypto_identifier.py) 一键体检；
2. **定位加密模块**：对 `portal-sign` 全局搜索或给 `setRequestHeader` 下 Hook，顺着 Call Stack 抠出包含 `m_cfg` / `m_canon` / `m_md5` / `m_aes` 的最小 Webpack 模块集合（参考 [L13](../L13_async_webpack_chunk_lab/README.md) 自动收集器）；
3. **接入 `PersistentNodeWorker` 替代单次子进程**：用 `with PersistentNodeWorker("webpack_portal_signer.js") as worker:` 一次加载 Webpack 包，循环翻页调用 `worker.call("signPortalRequest", ...)` 与 `worker.call("decryptPortalData", ...)`，单次调用耗时从 ~35ms 骤降到 <1ms；
4. **验证并入库交付**：结合 [L15 商业接单闭环](../L15_commercial_order_e2e_lab/README.md) 接入 `01_crawler_starter` 清洗去重导出美化 Excel！

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立自测 Webpack 模块包（portal-sign + AES-128-CBC）
node 02_js_reverse/cases/L28_gov_bidding_capstone_lab/webpack_portal_signer.js

# 2) 运行 5 页 25 条招投标高速采集靶场（单常驻 Node Worker，退出零残留）
.venv\Scripts\python.exe 02_js_reverse/cases/L28_gov_bidding_capstone_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与压轴终章

- [`webpack_portal_signer.js`](./webpack_portal_signer.js)：5 模块精简 Webpack 打包靶标，暴露 `signPortalRequest` 与 `decryptPortalData`。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：5 页 25 条招标公告本地靶场 + `PersistentNodeWorker` 高速采集与进程回收验收。
- **压轴终章**：前往 [L29 毕业压轴靶场 B（4 字段联动国密 SM2+SM3+SM4 双模式采集）](../L29_multi_field_guomi_capstone_lab/README.md)，挑战整套课程最高密度的政企全链路国密架构！
