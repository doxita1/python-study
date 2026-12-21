# L29 毕业压轴靶场 B：4 字段联动国密全链路（Header `X-Uuid` + Query SM3 + Body SM2/SM4 + 响应解密双模式）

> **难度**：★★★★★（全系列 L1–L29 终极压轴毕业大关，对照《年假作业合集》艾曼指数 + 四川农机补贴）  
> **运行模式**：100% 本地自闭环（纯 Python `gmssl` + `PersistentNodeWorker` `sm-crypto` 双模式验证，零外部网络、零残留进程）  
> **核心技能**：拆解“请求头 + URL 参数 + 请求体 + 响应体”四处同时加密的复合政企架构 -> 逐层分治验证 -> 灵活切换纯 Python 与常驻 Node 混合架构  
> **前置阅读**：[L8 国密 SM2/SM3/SM4 入门实战](../L8_guomi_sm2_sm4_gov_lab/README.md) · [L28 政企招投标综合靶场 A](../L28_gov_bidding_capstone_lab/README.md) · [全套 29 个实战案例索引与速查矩阵](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md)

---

## 1. 面对“全身都在加密”的政企接口，怎么做到 15 分钟不慌不乱拆解？

新手看到抓包同时出现 `X-Uuid`、`?sign=64位Hex`、`{"encKey": "04...", "parameter": "Hex..."}` 以及密文响应 `{"data": "Hex..."}` 时，最容易一上来就被吓退。

**记住高手的“洋葱剥皮 4 步分治法”**——把 4 个看似缠在一起的字段拆成 **4 个独立小验收点**：

```text
第 1 层 [Body.parameter]  : SM4-CBC(筛选条件 JSON, 随机16B key, 随机16B iv) -> Hex
第 2 层 [Body.encKey]     : SM2_C1C3C2(04前缀, 公钥, {"iv": iv, "key": key}) -> 04 + C1C3C2 Hex
第 3 层 [Header + Query]  : 生成唯一 X-Uuid + X-Ts -> Query sign = SM3(uuid | ts | page | SM3(parameter) | salt)
第 4 层 [Response.data]   : 用第 1 层自己生成的同一套 SM4 (key, iv) 解密服务端返回的密文列表！
```

只要按 `1 -> 2 -> 3 -> 4` 顺序，每层先固定死同一组 `(uuid, key, iv, ts)` 与浏览器逐字节核对（配合 [`toolkit/diff_debugger.py`](../../toolkit/diff_debugger.py)），就能像拼乐高一样稳稳拿下！

---

## 2. 双模式工程架构：什么时候纯 Python，什么时候挂 `PersistentNodeWorker`？

本关 [`mock_server_and_client.py`](./mock_server_and_client.py) 故意让同一份爬虫同时跑通两种生产架构：
- **模式 A（第 1–2 页，纯 Python `gmssl`）**：零 Node 进程依赖，部署极轻，适合已确认标准国密且无魔改的场景；
- **模式 B（第 3–4 页，Python HTTP + [`PersistentNodeWorker`](../../toolkit/node_sign_server.py) 调用 `sm-crypto`）**：一旦目标站魔改了国密填充/拼接细节，或 `gmssl` 遇到冷门边界问题，直接常驻挂一个 Node Worker 调用原版 JS，同样零重启开销、退栈自动回收进程！

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立自测 Node sm-crypto 版 4 字段联动国密模块
node 02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/guomi_capstone.js

# 2) 独立自测 Python gmssl 版 4 字段联动国密模块
.venv\Scripts\python.exe 02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/guomi_capstone.py

# 3) 运行双模式 4 页 20 条记录毕业压轴靶场（纯Python P1-P2 + 常驻Node P3-P4）
.venv\Scripts\python.exe 02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与全套 29 关圆满通关

- [`guomi_capstone.js`](./guomi_capstone.js)：Node.js `sm-crypto` 实现的 4 字段联动国密请求构造与响应解密模块。
- [`guomi_capstone.py`](./guomi_capstone.py)：Python `gmssl` 精确对等实现（严格遵循 `04` 前缀与 `mode=1` 国标 `C1C3C2`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环压轴靶场，验证跨语言 SM3/SM4 逐字节一致、篡改 Query `sign` 403 拦截、双模式 4 页 20 条完整采回与零残留进程回收。
- **全仓库一键体检与实战起飞**：
  - 运行 `.venv\Scripts\python.exe 02_js_reverse/tools/reverse_doctor.py` 一键体检全仓库学习环境；
  - 查阅 [全套 29 个实战案例索引与按需求速查矩阵](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md) 与 [从 Copy as cURL 到交单的 AI 实战脚本库](../../../03_prompts/06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md)，开启你的高效逆向开发与接单之旅！
