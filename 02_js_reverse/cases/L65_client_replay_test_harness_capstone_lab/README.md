# L65 · 工程交付质检压轴：自动化「`ast_workbench` 反混淆 + `cipher_trial` 验证 + Golden Fixture 双语回归测试框架」全链路实战

> **适合人群**：已经能跑通单个加密接口，希望把逆向脚本升级为**「零返工、可复验、自带交付质检证书」**的商业外包开发者与数据采集工程师。

---

## 1. 为什么商业交付前必须跑一遍「四道质检门禁」？

新手做 JS 逆向交单时，最常遇到 4 种上线即翻车的事故：

1. **反混淆改坏了逻辑**：手动删代码或跑 AST 脚本时误删关键分支，纯 ASCII 参数刚好蒙对，遇到中文或空字段就签名报错；
2. **Python 翻译漏了边界**：`sort` 规则、字符串强转或截取长度在某一组冷门参数下和原 JS 差 1 个字符；
3. **响应加密配方靠猜**：手写 AES 解密碰巧跑通一条样本，没验证模式/填充是否唯一标准；
4. **只测正向不测反例**：服务端其实根本没校验你传的字段，或者时间窗/密文异常处理缺失，一换页就崩溃。

本案例把整套工具链串联成一个 **4-Gate 自动化交付质检框架（QA Harness）**：

```text
  [多层混淆目标 obf_client_target.js]
            │
            ▼  Gate 1 · toolkit/ast_workbench.js (--passes all --json)
  [系统临时目录 clean_client_target.js]  ──▶ 验证 AST 节点数有效收敛，且仓库零残留
            │
            ▼  Gate 2 · 5 组确定性 Golden Fixtures 三引擎比对
  [原混淆 JS] == [反混淆 JS] == [纯 Python 签名器]  ──▶ 5/5 逐字节一致才放行
            │
            ▼  Gate 3 · toolkit/cipher_trial.py 响应密文自动验真
  [Top-1 配方确认: AES-128-CBC + PKCS7 + JSON]     ──▶ 自动核验密文与明文结构
            │
            ▼  Gate 4 · 本地临时服务端 3 反例 + 2 正例联机回归
  [篡改签名->403 | 过期时间窗->401 | 损坏密文->400 | 2页正常采回->200]
            │
            ▼
  ========== [QA HARNESS CERTIFICATE] PASS ==========
```

---

## 2. 本案例四道门禁详解

| 质检门禁 | 调用工具 / 模块 | 验收标准（任一失败直接报错阻断交付） |
| :--- | :--- | :--- |
| **Gate 1 · 多 Pass AST 反混淆** | [`toolkit/ast_workbench.js`](../../toolkit/ast_workbench.js) | 对 7 层混淆目标自动执行全部 Pass，输出 JSON 指标且 `nodes_after < nodes_before`；产物落在 `tempfile.TemporaryDirectory()`，退出即销毁 |
| **Gate 2 · Golden Fixture 三引擎回归** | [`toolkit/node_runner.py`](../../toolkit/node_runner.py) + 纯 Python | 覆盖中文 UTF-8、键名乱序、空字符串、特殊符号、单字段 5 组固定样本，要求 `原混淆 JS == 反混淆 JS == 纯 Python` 100% 逐字节一致 |
| **Gate 3 · 响应密文自动验真** | [`toolkit/cipher_trial.py`](../../toolkit/cipher_trial.py) | 直接对服务端真实返回的 `enc_data` 跑盲测解密，验证 Top-1 自动锁定 `AES-128-CBC + PKCS7` 且解码出合法 JSON |
| **Gate 4 · 联机正反例回归矩阵** | 本地临时端口 `ThreadingHTTPServer` | 证明服务端安全校验是真生效的（篡改签名 `403`、过期时间窗 `401`、损坏密文 `400`），再用纯 Python 与反混淆后的 `clean_client_target.js` 各采 1 页共 6 条数据 (`200`) |

---

## 3. 本案例文件清单

- [`obf_client_target.js`](./obf_client_target.js)：含字符串数组、十六进制/Unicode 字面量、常量折叠惯用法、方括号属性调用、逗号表达式、死分支与 `while-switch` 控制流平坦化的 7 层混淆签名目标。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：完整的四道门禁自动化质检与联机回归主脚本（运行结束后输出交付质检证书，不留任何临时文件）。

---

## 4. 一键运行验证（Windows PowerShell）

```powershell
# 1. 单独验证 7 层混淆目标 JS 可直接执行
node 02_js_reverse/cases/L65_client_replay_test_harness_capstone_lab/obf_client_target.js

# 2. 运行四道门禁全链路质检（AST反混淆 + 5组Golden Fixture + cipher_trial + 3反例2正例联机）
.\.venv\Scripts\python.exe 02_js_reverse/cases/L65_client_replay_test_harness_capstone_lab/mock_server_and_client.py

# 3. 通过统一回归运行器验证
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L65
```

---

## 5. 如何复用到你自己的外包交付项目？

1. **保留 3–5 组 Golden Fixture**：每次抓包成功后，把包含中文、空值、翻页参数的真实请求与正确签名写死进测试数组，以后目标站小改版或重构代码，1 秒就能知道有没有改坏；
2. **永远先测 1 次反例**：故意把签名改错 1 位、把时间戳往回拨 10 分钟，确认服务端确实报 `401/403`，避免「其实没验签、上线换账号才挂」的假象；
3. **把 AST 中间产物隔离到临时目录**：避免把几万行中间反混淆 JS 提交进 Git 仓库污染交付包。

---

## 6. 延伸阅读与全套工具衔接

- 核心工具 1：[toolkit/ast_workbench.js（7-Pass 模块化 Babel AST 反混淆工作台）](../../toolkit/ast_workbench.js)
- 核心工具 2：[toolkit/cipher_trial.py（1 秒盲测解密神器）](../../toolkit/cipher_trial.py)
- 核心工具 3：[toolkit/node_runner.py（Node 跨语言调用器）](../../toolkit/node_runner.py)
- 配套专题文档：[17 · 进阶密码与 AST 工作台（SHA3 / EtM / Raw Deflate / Digest 认证）](../../docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)
- AI 提示词模板：[13 · AI 逆向 AST 多 Pass 流水线与冷门认证提示词指南（模板 W1 & W6）](../../../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)
- 上一关：[L64 · HTTP 401 WWW-Authenticate: Digest (RFC 7616) 质询-应答认证实战](../L64_http_digest_and_hawk_auth_lab/README.md)
- 全部 65 关速查：[10 · 全套实战案例索引与按需求速查矩阵](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md)
