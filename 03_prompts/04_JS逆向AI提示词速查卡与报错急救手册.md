# JS 逆向 AI 提示词速查卡与 15 大报错急救手册（口袋版）

> **定位**：写给零基础小白的 **“翻开 10 秒就能用”应急口袋手册**。
> - 不知道该用哪套提示词？看 **第一部分【1 分钟场景选卡表】**；
> - 终端突然爆红报错、算不对签名、Node 崩溃？按 **第二部分【15 大高频报错 AI 急救包】** 直接复制急救词丢给 AI；
> - 刚收到一个 JS 逆向接单询盘、拿不准该不该接、怎么报价？直接套用 **第三部分【5 分钟接单可行性与报价评估提示词】**！

---

## 一、1 分钟场景选卡表（Pocket Prompt Router）

遇到问题先别慌，按你眼前看到的**真实症状**，1 秒查出该套哪套提示词、看哪个案例、跑哪条体检命令：

| 你眼前的真实症状 | 首选提示词（`02_*`） | 实战示范（`03_*`） | 对应本仓库案例 & 手册 | 建议先跑的自检 / 诊断命令 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 抓包看不懂**：接口太多、分不清哪个在加密、不知道哪里下断点 | [模板 1：抓包分析与定位](./02_JS逆向专项AI提示词库.md#模板-1抓包分析与加密参数定位让-ai-指导你在哪下断点) | [案例 1](./03_JS逆向分场景AI实战案例集.md#案例-1动态-header-键名--canonical-string-双重-hmac-签名) · [案例 2](./03_JS逆向分场景AI实战案例集.md#案例-2两步拉动态公钥--md5-签名--rsa-encryptlong-分段加密) | [L1](../02_js_reverse/cases/L1_spa2_sha1_token/README.md) · [L2](../02_js_reverse/cases/L2_spa6_obfuscated_token/README.md) · [前端发包与异步调试](../02_js_reverse/docs/03_前端发包与异步调试保姆级详解.md) | F12 Network 过滤 `Fetch/XHR`，先核对 Initiator 前 3 行 |
| **2. 断点断不住 / 动态 Header 搜不到 / 响应是密文** | [模板 2：最小观察 Hook](./02_JS逆向专项AI提示词库.md#模板-2hook-代码一键生成cookie--header--json--xhr--eval-定位) | [案例 1](./03_JS逆向分场景AI实战案例集.md#案例-1动态-header-键名--canonical-string-双重-hmac-签名) · [案例 3](./03_JS逆向分场景AI实战案例集.md#案例-3政企国密-sm2sm3sm4--webpack-混合架构) | [L3](../02_js_reverse/cases/L3_aes_request_response_lab/README.md) · [L6](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · [Hook 手册](../02_js_reverse/notes/01_DevTools调试与Hook速查手册.md) | 直接复用 [`hook_snippets.js`](../02_js_reverse/toolkit/hook_snippets.js) 挂 `setRequestHeader` / `JSON.parse` |
| **3. 算法猜不出**：拿到一串 Base64 / Hex / 疑似国密或 RSA 密文 | [模板 3：算法识别与魔数诊断](./02_JS逆向专项AI提示词库.md#模板-3加密算法识别与魔数诊断标准算法-vs-魔改算法) | [案例 2](./03_JS逆向分场景AI实战案例集.md#案例-2两步拉动态公钥--md5-签名--rsa-encryptlong-分段加密) · [案例 3](./03_JS逆向分场景AI实战案例集.md#案例-3政企国密-sm2sm3sm4--webpack-混合架构) | [L3](../02_js_reverse/cases/L3_aes_request_response_lab/README.md) · [L7](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md) · [L8](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [30秒算法识别](../02_js_reverse/docs/04_加密算法识别与参数定位实战手册.md) | `python 02_js_reverse/toolkit/crypto_identifier.py --sample "<样本>"` |
| **4. Python 和 JS 算得不一样**：不报错但验签失败 | [模板 10：3 分钟联调 Diff](./02_JS逆向专项AI提示词库.md#模板-10联调排错-diff-提示词浏览器与本地结果不一致3-分钟定位差异) | [案例 1](./03_JS逆向分场景AI实战案例集.md#案例-1动态-header-键名--canonical-string-双重-hmac-签名) · [案例 3](./03_JS逆向分场景AI实战案例集.md#案例-3政企国密-sm2sm3sm4--webpack-混合架构) | [L6](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · [交互排错闯关](../02_js_reverse/challenges/README.md) | `python 02_js_reverse/toolkit/diff_debugger.py --expected "<真值>" --actual "<本地>"` |
| **5. Node 报 `window/document is not defined` 或吐出假签名** | [模板 8：Proxy 日志最小补环境](./02_JS逆向专项AI提示词库.md#模板-8proxy-补环境日志解读与最小补环境提示词) | [案例 5](./03_JS逆向分场景AI实战案例集.md#案例-5node-补环境--原型链检测指挥-ai-读-proxy-日志迭代修复) | [L10](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · [混淆与补环境深度指南](../02_js_reverse/docs/05_混淆反混淆与补环境深度指南.md) | 挂 [`env_proxy_template.js`](../02_js_reverse/toolkit/env_proxy_template.js) 跑去重缺失日志 |
| **6. 代码全是 `_0x`、大字符串数组、`while-switch` 平坦化** | [模板 7：多 Pass AST 还原](./02_JS逆向专项AI提示词库.md#模板-7混淆-jsob--控制流平坦化--字符串数组可读性还原与-ast-脚本生成提示词) | [案例 4](./03_JS逆向分场景AI实战案例集.md#案例-4ob-混淆--控制流平坦化指挥-ai-写多-pass-babel-ast-还原) | [L9](../02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md) · [混淆与补环境深度指南](../02_js_reverse/docs/05_混淆反混淆与补环境深度指南.md) | `node 02_js_reverse/toolkit/ast_deobf_starter.js` 测试 Babel 链路 |
| **7. 看到 `.wasm` 文件或 `WebAssembly.instantiate`** | [模板 9A：WASM 调用](./02_JS逆向专项AI提示词库.md#9a-webassemblywasm参数加密调用模板) | — | [L5](../02_js_reverse/cases/L5_spa14_wasm_encrypt/README.md) | `python 02_js_reverse/tools/run_all_cases.py --only L5` 看标准范例 |
| **8. 看到 `!function(e){...}` 或 `webpackChunk*.push`** | [模板 6：Webpack 模块抽取](./02_JS逆向专项AI提示词库.md#模板-6webpack-模块定位与加载器抽取提示词) | [案例 3](./03_JS逆向分场景AI实战案例集.md#案例-3政企国密-sm2sm3sm4--webpack-混合架构) | [L4](../02_js_reverse/cases/L4_webpack_bundle_lab/README.md) · [L13](../02_js_reverse/cases/L13_async_webpack_chunk_lab/README.md) | 复用 [`webpack_loader_template.js`](../02_js_reverse/toolkit/webpack_loader_template.js) 或 L13 自动收集器 |
| **9. WebSocket 面板一堆二进制乱码 / 握手 403** | [模板 9B：WebSocket 协议](./02_JS逆向专项AI提示词库.md#9b-websocketws--wss实时协议分析模板) | — | [L12](../02_js_reverse/cases/L12_websocket_protobuf_lab/README.md) · [WS与接单避坑指南](../02_js_reverse/docs/06_微信小程序WebSocket与商业接单避坑指南.md) | `python 02_js_reverse/tools/run_all_cases.py --only L12` |
| **10. 疑似魔改算法**（长得像 Base64 / MD5 但标准库永远不对） | [模板 3](./02_JS逆向专项AI提示词库.md#模板-3加密算法识别与魔数诊断标准算法-vs-魔改算法) + [模板 5：Node 封装](./02_JS逆向专项AI提示词库.md#模板-5非标准魔改-js-扣代码--node-子进程封装对接-node_runnerpy) | — | [L17](../02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/README.md) · [30秒算法识别](../02_js_reverse/docs/04_加密算法识别与参数定位实战手册.md) | `python 02_js_reverse/tools/run_all_cases.py --only L17` |
| **11. 遇到字节码大 `switch`（JSVMP）或深闭包不想死磕** | [模板 5](./02_JS逆向专项AI提示词库.md#模板-5非标准魔改-js-扣代码--node-子进程封装对接-node_runnerpy) + [模板 11](./02_JS逆向专项AI提示词库.md#模板-11把还原好的签名函数直接接入-01_crawler_starter-脚手架交单提示词) | [案例 6：本地 WS RPC](./03_JS逆向分场景AI实战案例集.md#案例-6复杂前端逻辑不死磕指挥-ai-搭本地-websocket-rpc-并接入-01_crawler_starter-交付-excel) | [L14](../02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/README.md) · [L11](../02_js_reverse/cases/L11_local_rpc_ws_lab/README.md) · [L15](../02_js_reverse/cases/L15_commercial_order_e2e_lab/README.md) | 先看 L14 指令插桩思路；工期紧张且合规直接转 L11 本地 RPC |
| **12. Cookie 反爬分不清服务端还是前端 JS 写的** | [模板 2](./02_JS逆向专项AI提示词库.md#模板-2hook-代码一键生成cookie--header--json--xhr--eval-定位) | — | [L16](../02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/README.md) · [WS与接单避坑指南](../02_js_reverse/docs/06_微信小程序WebSocket与商业接单避坑指南.md) | 先看 DevTools `Application -> Cookies -> HttpOnly` 是否打勾！ |
| **13. ⛔ 遇到滑块/人机验证、瑞数/Akamai 强盾拦截** | **立刻停损！看下方【急救 15】** | [追问话术 #8](./03_JS逆向分场景AI实战案例集.md#三给-ai-提问的8-个神级追问话术直接复制救急) | [红黄绿灯速查表](./02_JS逆向专项AI提示词库.md#二ai-辅助-js-逆向红黄绿灯速查表接单先看表) | **绝不编写绕过脚本**，如实报告阻断与合规边界 |

---

## 二、新手 15 大高频报错 AI 急救包（复制即用！）

> **用法**：遇到下面哪条报错，直接把对应第 **③** 项里的提示词复制给 AI，填好 `【】` 里的真实日志，1 轮就能定位根因！

---

### 急救 1：`ReferenceError: window / document / navigator is not defined`

- **① 典型报错/现象原文**：
  `ReferenceError: window is not defined`（或 `document` / `navigator` / `location` / `localStorage` `is not defined`）
- **② 1 句话大白话病因**：
  你把原本跑在浏览器里的 JS 搬进了 Node.js，而 Node.js 没有浏览器自带的 BOM/DOM 全局对象。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我在 Node.js 里运行扣出的签名 JS，报了 `ReferenceError: 【window/document/navigator】 is not defined`。
  请不要直接改原文件！请帮我拆成 `env_patch.js` + 只读 `target.js` + `entry.js` 三个文件，并参考本仓库 `02_js_reverse/toolkit/env_proxy_template.js` 挂上最小 Proxy 探针，只补当前真正报错缺失的对象，先帮我跑出第一份去重缺失属性日志。
  【粘贴报错栈前 10 行】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L10_proxy_env_patch_lab`](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · 运行 `python 02_js_reverse/tools/run_all_cases.py --only L10`

---

### 急救 2：`TypeError: Illegal invocation`（Hook 或提取函数丢失 `this` 绑定）

- **① 典型报错/现象原文**：
  `TypeError: Illegal invocation` 或 `Cannot read properties of undefined (reading '...')`
- **② 1 句话大白话病因**：
  把浏览器原生方法（如 `document.createElement`、`XMLHttpRequest.prototype.open`）或 Webpack 对象方法单独拎出来调用时，弄丢了原来的 `this` 上下文。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我在【编写浏览器 Hook / 抽取 Webpack 模块函数】时触发了 `TypeError: Illegal invocation`（或 `this` 为 undefined）。
  请帮我检查下面这段代码中原函数引用与 `this` 绑定问题，改用 `.apply(this, arguments)` / `.call(ctx, ...)` 或 `.bind(document)` 做最小修复，确保不会丢失上下文也不触发递归死循环：
  ```javascript
  【粘贴触发报错的 10~30 行 JS 代码】
  ```
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`03_前端发包与异步调试保姆级详解.md`](../02_js_reverse/docs/03_前端发包与异步调试保姆级详解.md) · [`L10`](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · 闯关练手：`python 02_js_reverse/challenges/grade_challenges.py --challenge 5 --show-hint`

---

### 急救 3：`CryptoJS` 与 `pycryptodome` AES 结果不一致 / `Padding is incorrect`

- **① 典型报错/现象原文**：
  AES 加密结果和浏览器不同，或解密时报错 `ValueError: Padding is incorrect.` / `ValueError: Incorrect AES key length`
- **② 1 句话大白话病因**：
  十有八九是 **Key/IV 解析方式**（UTF-8 字符串 vs `bytes.fromhex()` 十六进制）、**工作模式**（ECB vs CBC）或 **填充方式**（PKCS7 vs ZeroPadding）两端没对齐！
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我把前端的 `CryptoJS.AES` 翻译成 Python `pycryptodome`，遇到了【密文对不上 / `ValueError: Padding is incorrect`】。
  请逐项核对以下 4 点，指出第一个不匹配之处并给出最小修复代码（参考 `02_js_reverse/algorithms/03_symmetric_aes_des.py`）：
  1. Key 与 IV 的解析方式（`Utf8.parse` vs `Hex.parse` vs `Base64.parse`）；
  2. 模式（ECB 无需 IV vs CBC 必须 16 字节 IV）与填充（PKCS7 vs ZeroPadding）；
  3. 密文输入格式（OpenSSL `U2FsdGVkX1...` 带盐格式 vs 裸 Base64 vs Hex）。
  【前端核心 15 行 JS】：
  【...】
  【我的 Python 代码 + 1 组固定明文/密文样本】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L3_aes_request_response_lab`](../02_js_reverse/cases/L3_aes_request_response_lab/README.md) · 闯关练手：`python 02_js_reverse/challenges/grade_challenges.py --challenge 2 --show-hint`

---

### 急救 4：`ValueError: Plaintext is too long`（RSA 超长 / 中文 UTF-8 字节膨胀）

- **① 典型报错/现象原文**：
  `ValueError: Plaintext is too long.`（尤其传入长表单 JSON 或中文关键词时立刻炸！）
- **② 1 句话大白话病因**：
  RSA-PKCS1_v1_5 单块明文上限是 `密钥字节数 - 11`（1024-bit 最多 **117 字节**），且 1 个中文占 3 个 UTF-8 字节，不能直接整段硬加密或按字符数乱切！
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我用 Python `pycryptodome` 还原前端 RSA 加密时报错 `ValueError: Plaintext is too long`（或英文成功、传中文就报 403）。
  请参考 `02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/rsa_long.py`，帮我：
  1. 确认当前公钥模长（1024-bit 上限 117B / 2048-bit 上限 245B）；
  2. 对照下面前端 `encryptLong` 代码，改成按 UTF-8 字节（或安全字符块）分块加密，并对齐每块密文拼接方式（拼原始字节再 Base64，还是拼 Hex 再 Base64）；
  3. 确保 `json.dumps` 带上 `ensure_ascii=False, separators=(",", ":")`。
  【前端 `encryptLong` 核心代码】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L7_rsa_long_and_hybrid_lab`](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md) · 闯关练手：`python 02_js_reverse/challenges/grade_challenges.py --challenge 3 --show-hint`

---

### 急救 5：国密 SM2 解密返回空或报错（`04` 前缀与 `C1C3C2` 顺序坑）

- **① 典型报错/现象原文**：
  Python `gmssl` 加密的 SM2 密文服务端解不开，或解密前端 SM2 密文返回 `None` / 空字节 / 长度错乱
- **② 1 句话大白话病因**：
  政企国密 99% 栽在两点：**`04` 非压缩公钥/密文前缀要不要剥离或补齐**，以及 `gmssl` 默认 `mode=0`（旧标准 `C1C2C3`）而前端 `sm-crypto` 默认 `cipherMode=1`（新标准 `C1C3C2`）！
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我在对接政企国密 SM2 接口时，Python `gmssl` 与前端 `sm-crypto` 无法互通（解密为空或服务端验签失败）。
  请参考 `02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py` 和 `02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/`，帮我逐项排查：
  1. 公钥和密文头部是否需要剥离或补齐 `04` 前缀；
  2. `CryptSM2(..., mode=1)` 是否已对齐前端的 `C1C3C2`（`cipherMode=1`）；
  3. 如果存在特殊魔改难以用 `gmssl` 对齐，请同时给出用 `NodeRunner` 调 `sm-crypto` 的混合保底方案。
  【前端 SM2 调用代码 + 样本长度与前 6 位字符（已脱敏）】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L8_guomi_sm2_sm4_gov_lab`](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) · 闯关练手：`python 02_js_reverse/challenges/grade_challenges.py --challenge 4 --show-hint`

---

### 急救 6：签名长度一样但内容全错（时间戳精度 / `JSON.stringify` 空格 / 键序）

- **① 典型报错/现象原文**：
  代码 0 报错，算出来的 MD5/SHA/HMAC 长度也是 32/40/64 位，但和浏览器断点算出来的完全不是同一个字符串！
- **② 1 句话大白话病因**：
  通常是 **10 位秒 vs 13 位毫秒时间戳**、Python `json.dumps` 默认多了空格（`": "` / `", "`）、Query 参数没排序、或中文被转义成了 `\uXXXX`。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我用固定入参对比浏览器和本地签名，长度相同但内容完全不同。我已先跑了 `diff_debugger.py`，请只定位【最早分叉点（First Divergence）】，不要一次乱改多处！
  【`diff_debugger.py` 输出结果】：
  【粘贴 `python 02_js_reverse/toolkit/diff_debugger.py --expected "..." --actual "..."` 的输出】
  【浏览器加密前拼接明文 vs 我本地打印的拼接明文】：
  【...】
  【原版 20 行 JS + 我的 Python 函数】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L6_dynamic_header_hmac_lab`](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · `python 02_js_reverse/toolkit/diff_debugger.py --self-test` · 闯关：`python 02_js_reverse/challenges/grade_challenges.py --challenge 1 --show-hint`

---

### 急救 7：本地签名和浏览器一模一样，发请求却死活返回 `HTTP 401 / 403`

- **① 典型报错/现象原文**：
  固定时间戳下本地算出的 `sign` 和浏览器逐字 100% 一致，但用 `requests` 发出去依然 `HTTP 401` / `HTTP 403` / 返回“非法请求”
- **② 1 句话大白话病因**：
  算法没问题，问题出在**发包协议层**：漏带了伴生动态头（如 `X-Timestamp` / `X-Nonce` / `X-Content-MD5`）、漏了前端 JS 写的 Cookie 或服务端 `HttpOnly` 会话 Cookie、缺 `Referer/Origin`、用了二次序列化改变 Body 字节、或者目标站校验了 TLS 指纹。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我的签名函数已经和浏览器断点样本逐字 100% 对平，但真实发包仍然返回 `HTTP 【401/403】`！
  请帮我按【协议层 6 项清单】做逐项排查，不要怀疑我已经验算通过的加密函数：
  1. 是否漏了和签名联动的 Header（时间戳、Nonce、Content-MD5、动态键名）或 `Referer/Origin`；
  2. 发 POST 时是否错传 `json=dict` 导致二次序列化，与算签名时的 `body_str` 字节不一致；
  3. 是否漏了前置接口下发的 `HttpOnly` Cookie 或前端 JS 生成的 Cookie；
  4. 是否需要从普通 `requests` 切换为 `01_crawler_starter` 的 `HttpClient`（`curl_cffi` Chrome TLS 伪装）。
  【脱敏后的浏览器 cURL vs 我的 Python 请求代码 + 响应状态码与前 300 字响应体】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L6`](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · [`L16_cookie_triage_and_js_cookie_lab`](../02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/README.md)

---

### 急救 8：Webpack 扣出函数报 `TypeError: e[t] is not a function` 或缺模块

- **① 典型报错/现象原文**：
  `TypeError: e[t] is not a function` / `Cannot read properties of undefined (reading 'call')`
- **② 1 句话大白话病因**：
  目标加密模块内部通过加载器 `n("xxxx")` 调用了另一个子模块，而你扣出来的模块字典里缺了这个模块 ID（或者它藏在另一个异步 `chunk` 文件里）。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我从 Webpack 站点扣出了加载器和目标模块，在 Node 运行报 `TypeError: e[t] is not a function`（缺失模块 ID：`【填入报错时的模块 ID，如 "a417" 或 8902】`）。
  请参考 `02_js_reverse/toolkit/webpack_loader_template.js` 和 `02_js_reverse/cases/L13_async_webpack_chunk_lab/`：
  1. 在我的加载器里加上清晰打印缺失模块 ID 的拦截提示；
  2. 判断这个缺失模块是不是标准 npm 库（如 `crypto-js`/`sm-crypto`/`jsencrypt`），如果是，直接教我用 `require(...)` 替换省得手扣；
  3. 如果缺的模块太多，给我一条 DevTools 加载器条件断点（`window._mods[t] = e[t], 0`）一键自动收齐依赖模块。
  【我当前的加载器与报错堆栈】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L4_webpack_bundle_lab`](../02_js_reverse/cases/L4_webpack_bundle_lab/README.md) · [`L13_async_webpack_chunk_lab`](../02_js_reverse/cases/L13_async_webpack_chunk_lab/README.md)

---

### 急救 9：Babel AST 解析报 `SyntaxError` 或反混淆后代码跑崩

- **① 典型报错/现象原文**：
  `SyntaxError: Unexpected token` / 解混淆后运行报 `ReferenceError: _0x... is not defined` 或签名变了
- **② 1 句话大白话病因**：
  要么是源文件含特殊字符/BOM/新版语法没配 parser 插件，要么是在同一棵 AST 上连跑多轮修改没做 `generate -> reparse`，导致 `scope` 过期误删了仍在使用的变量。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我用 Babel AST 还原混淆 JS 时遇到【解析报错 SyntaxError / 还原后运行结果和原混淆文件不一致】。
  请参考 `02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/deobf_pipeline.js`：
  1. 如果报 `SyntaxError`，检查文件头 BOM/零宽字符，并在 `@babel/parser` 中开启合适的 `sourceType: "unambiguous"` 与容错选项；
  2. 如果是还原后跑崩或签名变了，把我的 Pass 拆成逐轮输出 `step1.js`、`step2.js`... 且每轮执行 `generate -> reparse` + `path.scope.crawl()`，帮我二分定位是哪一个 Pass 破坏了原语义！
  【报错信息 + 出错的 Visitor 代码（30 行内）】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L9_ob_ast_deobfuscation_lab`](../02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md) · `node 02_js_reverse/toolkit/ast_deobf_starter.js`

---

### 急救 10：Python 调 `NodeRunner` 报编码错、`JSONDecodeError` 或被 `console.log` 污染

- **① 典型报错/现象原文**：
  `UnicodeDecodeError: 'gbk' codec can't decode...` / `json.decoder.JSONDecodeError` / `NodeRunnerError`
- **② 1 句话大白话病因**：
  Windows 默认 GBK 编码坑，或原 JS 里的 `console.log("debug")` 混进了 `stdout` 把返回 JSON 冲坏了，又或 `NODE_PATH` 没找到 `02_js_reverse/node_modules`。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我在 Python 调用 Node.js 脚本时遇到了【编码错误 / JSONDecodeError / Cannot find module 'crypto-js'】。
  请先阅读本仓库 `02_js_reverse/toolkit/node_runner.py`，把我的调用统一改造成 `NodeRunner(js_file).call("funcName", *args)`（自动 UTF-8、隔离普通 `console.log` 并注入 `02_js_reverse/node_modules`），严禁使用 `PyExecJS` 或手写不带 `encoding="utf-8"` 的 `subprocess`！
  【我的 JS 导出片段 + Python 调用代码 + 完整报错】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`node_runner.py`](../02_js_reverse/toolkit/node_runner.py) · 一键环境体检：`python 02_js_reverse/toolkit/check_js_env.py`

---

### 急救 11：JS 异步 `Promise` 函数直接返回 `[object Promise]` / `undefined`

- **① 典型报错/现象原文**：
  Python/Node 打印结果是 `Promise { <pending> }`、`[object Promise]`、`{}`，或者补环境后函数直接返回 `undefined`
- **② 1 句话大白话病因**：
  目标函数是 `async` 异步函数（如 `crypto.subtle` / `WebAssembly.instantiate` / 异步拉配置），调用时漏了 `await`；或者它属于“副作用写入型”（结果写进了 `document.cookie`，函数本身不 `return`）！
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我调用扣出来的 JS 签名函数，结果返回了 `【Promise { <pending> } / {} / undefined】` 而不是预期的签名字符串。
  请帮我快速排查这两种情况并给出修复代码：
  1. 如果函数返回了 Promise，帮我改成 `async function` + `await` 并确保在 `NodeRunner` / 命令行模式里等待 Promise resolve 后再输出 JSON；
  2. 如果函数是同步执行却返回 `undefined`，帮我检查函数内部是不是通过副作用把结果写进了 `document.cookie` / `localStorage` / 回调参数（参考第 31 讲排坑经验）！
  【目标函数入口 30 行 JS】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`03_前端发包与异步调试保姆级详解.md`](../02_js_reverse/docs/03_前端发包与异步调试保姆级详解.md) · [`L7`](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md) · [`L10`](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md)

---

### 急救 12：浏览器能算对，Node 0 报错却返回假签名 `fake_...`（原型链静默投毒）

- **① 典型报错/现象原文**：
  Node 运行完全不抛错，也返回了看似正常的字符串（如 `fake_...` 或降级短签名），但服务端一律拒绝 `HTTP 403`
- **② 1 句话大白话病因**：
  目标脚本内置了反 Node 环境检测（检测 `Object.prototype.toString.call(navigator)`、`instanceof Document`、`Function.prototype.toString` 是否含 `[native code]` 或 `typeof process`），普通 `{}` 对象触发了暗桩，静默吐出毒化假签名！
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我的目标 JS 在 Node 里已经 0 报错跑完，但生成的签名发给服务端全部 403（怀疑触发了原型链或反 Node 暗桩，返回了降级/假签名）。
  请参考 `02_js_reverse/cases/L10_proxy_env_patch_lab/` 和 `02_js_reverse/docs/05_混淆反混淆与补环境深度指南.md`：
  1. 帮我给 Proxy 补上 `getPrototypeOf` 和 `Symbol.toStringTag` 监测，查出脚本在测哪些原型链特征；
  2. 检查 `env_patch.js` 中的 `Navigator`/`Document`/`Location` 原型链、`navigator.webdriver === false`、`Function.prototype.toString` 的 `[native code]` 伪装以及 `vm.createContext()` 隔离 Node `process`/`Buffer` 全局变量；
  3. 如果连续 2 轮仍不收敛，请直接提示我评估切换本地 RPC（`L11`）或止损！
  【我当前的 Proxy 日志 + 假签名 vs 浏览器真签名特征】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L10_proxy_env_patch_lab`](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · [`05_混淆反混淆与补环境深度指南.md`](../02_js_reverse/docs/05_混淆反混淆与补环境深度指南.md)

---

### 急救 13：长得像 Base64 或 MD5，但标准库怎么算都不对（自定义码表 / 魔改魔数）

- **① 典型报错/现象原文**：
  密文明显是 32 位 Hex 或 `=` 结尾的 Base64，但 Python `base64.b64decode` 解出乱码 / 报 `binascii.Error`，或 `hashlib.md5` 结果完全对不上！
- **② 1 句话大白话病因**：
  前端用了**自定义换表 Base64**（把标准 64 字符表打乱了顺序），或对 MD5/SHA/AES 的**初始魔数常量 / 轮运算**动了手脚（例如把 MD5 的 `0x67452301` 改成了别的数）。
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我用 `crypto_identifier.py` 测出目标像【Base64 / MD5】，但用 Python 标准库怎么算都对不上，怀疑是魔改算法！
  请参考 `02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/`，对照下面扣出的核心 JS 帮我判断：
  1. 如果是**自定义 Base64 码表**：请找出前端 64 字符码表，直接用 Python 3 行 `str.maketrans(CUSTOM_TABLE, STD_TABLE)` 纯 Python 还原；
  2. 如果是**魔改 MD5/SHA/对称加密底层**（改了初始常量 `0x67452301` 或位移）：**严禁浪费时间硬翻 Python！** 直接帮我整理成独立 JS 模块，用 `NodeRunner` 调用原 JS 并对拍固定样本！
  【扣出的核心 40~100 行 JS + 1 组浏览器输入输出样本】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L17_custom_base64_and_mod_hash_lab`](../02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/README.md) · `python 02_js_reverse/tools/run_all_cases.py --only L17`

---

### 急救 14：WebSocket 握手 `403` 或收到的二进制帧 UTF-8 解码报错（Protobuf）

- **① 典型报错/现象原文**：
  `WSServerHandshakeError: 403` 或 `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x08 / 0x12...`
- **② 1 句话大白话病因**：
  握手 `403` 通常是 WS URL 里的建链签名（如 `?ts=...&sign=...`）或 `Origin` 头漏带；二进制帧不能直接 `.decode('utf-8')`，是因为推送帧用了 **Protobuf Wire Format**（或 Gzip/Zlib 压缩）！
- **③ 直接复制给 AI 的急救提示词**：
  ````text
  我在抓取一个合规公开 WebSocket 数据流，遇到了【握手 403 / 收到二进制帧 UTF-8 解码报错】。
  请参考 `02_js_reverse/cases/L12_websocket_protobuf_lab/` 帮我排查：
  1. 若为握手 403：检查 WS 建链 URL 的动态签名参数、必带 `Origin` 头和 Cookie（已脱敏）；
  2. 若为二进制帧解码报错：请解析我贴出的这 2 帧前 48 字节十六进制（Hex），判断是 Gzip/Zlib 压缩（`1f 8b` / `78 9c`）还是 Protobuf Wire Format（`Tag = field_num << 3 | wire_type` + Varint），并帮我写出字段映射与纯 Python 解码脚本！
  【脱敏 WS URL + 2 条二进制帧 Hex 样本】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [`L12_websocket_protobuf_lab`](../02_js_reverse/cases/L12_websocket_protobuf_lab/README.md) · [`06_微信小程序WebSocket与商业接单避坑指南.md`](../02_js_reverse/docs/06_微信小程序WebSocket与商业接单避坑指南.md)

---

### 急救 15：⛔ 遇到滑块验证码 / 瑞数 / 强人机拦截时的【合规止损提示词】

- **① 典型报错/现象原文**：
  首次请求返回 `HTTP 412` / `202` / `403`、源码出现 `$_ts` 或成对动态 Cookie、页面弹出“Verify you are human” / 滑块拼图 / 点选人机验证 / Cloudflare Turnstile / 阿里 `x5sec`
- **② 1 句话大白话病因**：
  已触及**人机校验或企业级商业 WAF 防护边界（绝对红灯）**！此时绝不能强行破解或绕过，必须立刻止损并转向合规评估。
- **③ 直接复制给 AI 的合规止损提示词（严禁索要任何破解/绕过脚本！）**：
  ````text
  目标站点在测试阶段出现了【滑块验证码 / 人机校验页 / HTTP 412 商业 WAF 盾特征】，我决定立即遵守合规红线，停止所有自动化绕过尝试！
  **严格约束：不要输出任何验证码识别破解、轨迹伪造、或 WAF 绕过方案！**
  请帮我做以下 3 项合规止损与替代评估：
  1. 帮我确认是否存在合法替代数据源（如该平台官方开放 API、公开数据下载入口、或无拦截的公开政务/统计接口）；
  2. 如果属于小批量授权核查场景，客观评估是否只能通过“用户本人在真实浏览器完成人工登录/交互后手动导出”替代全自动抓取；
  3. 帮我草拟一段专业、礼貌、有理有据的《技术与合规阻断回复话术》，方便我直接回复甲方说明无法承接或需要甲方提供官方授权接口的原因。
  【当前观察到的拦截现象（仅状态码与页面提示词，已脱敏）】：
  【...】
  ````
- **④ 本仓库对照案例 / 自检命令**：
  [红黄绿灯速查表](./02_JS逆向专项AI提示词库.md#二ai-辅助-js-逆向红黄绿灯速查表接单先看表) · [`00_AI辅助做单总指南与适用边界.md`](./00_AI辅助做单总指南与适用边界.md)

---

## 三、商业接单前 5 分钟：JS 逆向单「可行性评估与报价估算」专属提示词

> **使用时机**：客户发来一个带前端加密的网站让你报价。花 **5 分钟** 在 F12 里看一眼，把观察结果填进下面模板发给 AI，**立刻得出“该不该接、用什么技术最省时、报多少钱不亏本、怎么跟客户确认边界”**！（进阶接单避坑细节同步见 [`06_微信小程序WebSocket与商业接单避坑指南.md`](../02_js_reverse/docs/06_微信小程序WebSocket与商业接单避坑指南.md) 与端到端交付范例 [`L15_commercial_order_e2e_lab`](../02_js_reverse/cases/L15_commercial_order_e2e_lab/README.md)）

### 3.1 JS 逆向商业单难度—工时—报价快速参考表（心中有数再报价！）

| 难度档位 | 典型技术特征（对应本仓库案例） | 推荐落地路线 | 预计实操工时（含 AI 辅助 + 清洗交付） | 合理接单建议 |
| :---: | :--- | :--- | :---: | :--- |
| **L1 轻度** | 标准 MD5/SHA/Base64 查询参数或明文 JSON + `HttpOnly` Cookie（`L1`、`L2`、`L16`） | 纯 Python + `BaseOrderSpider` / `BaseAsyncOrderSpider` | 1–3 小时 | 🟢 性价比极高，首选主打 |
| **L2 中度** | 动态 Header HMAC、AES 请求/响应加解密、两步 RSA 分段、常规 Webpack/国密/WASM（`L3`–`L8`、`L12`、`L13`） | 纯 Python 或 `NodeRunner` 混合封装 + `01_crawler_starter` | 0.5–1.5 天 | 🟢 中高单主力，按数据量/交付形态阶梯报价 |
| **L3 较高** | OB 混淆 + 控制流平坦化、轻中度补环境/原型链、魔改算法、深闭包急单（`L9`–`L11`、`L14`、`L17`） | AST 解混淆 / 最小补环境 / 仅交数据时评估 `BaseBrowserOrderSpider` 或本地 RPC | 1.5–3 天 | 🟡 **先跑通 1 页样本再收定金！** 明确维护边界 |
| **L4 红灯** | 图形/滑块人机校验、瑞数/Akamai/Cloudflare 强盾、隐私个人信息、付费墙越权 | **不接！** | — | 🔴 30 秒果断拒单，绝不踩坑 |

### 3.2 直接复制给 AI 的 5 分钟接单评估提示词

````text
我刚收到一个疑似需要 JS 逆向的商业爬虫询盘，请你以资深合规爬虫接单顾问视角，帮我做一次【5 分钟合规审查 + JS 逆向可行性评估 + ROI 路线选择 + 工时报价建议】。

【客户原话与交付要求】
- 客户原始需求：【粘贴客户原话】
- 预估总数据量：【例如 3,000 条 / 50,000 条】
- 客户期望交付形态：【仅 Excel/CSV 数据成品 / 源码交客户本地跑 / 需部署到无界面 Linux 服务器长期定时跑】
- 客户期望工期与预算（如有）：【例如 2 天内，预算 1000 元 / 未说】

【我的 5 分钟 F12 初测体检结果（已脱敏）】
- 目标数据类型：【公开企业/招投标/学术/商品公开信息 —— 若含公民隐私先直接标红灯！】
- 首次访问与登录态：【公开免登 / 需账号登录】；是否出现验证码、人机校验或 HTTP 412/202 拦截：【无 / 有】
- Cookie 情况（F12 Application -> Cookies）：【无特殊动态 Cookie / 仅 HttpOnly 服务端 Cookie / 有前端 JS 写入的动态 Cookie】
- 密文与前端特征（可附 `crypto_identifier.py` 诊断结果）：
  - 疑似加密位置：【Query / Header（是否含动态键名）/ POST Body / 响应体密文 / WebSocket】
  - 密文特征与前端打包形态：【例如 64 位 Hex / `04` 开头疑似国密 / 前置有公钥接口 / Webpack / 满屏 `_0x` / `.wasm`】

【请你严格按以下 6 项输出决策卡】
1. **合规红绿灯裁决**：🟢 可接 / 🟡 需补前置条件 / 🔴 必须拒单（明确写出判断依据）；
2. **最高 ROI 技术路线对比**（严禁为了炫技硬逆向！对比以下 4 条路线的工时与稳定性，选出最优解）：
   - 路线 A：纯 Python 还原标准算法 + `01_crawler_starter`（`BaseOrderSpider` / `BaseAsyncOrderSpider`）
   - 路线 B：扣核心 JS + `NodeRunner` 子进程封装 + `01_crawler_starter`
   - 路线 C：数据量 < 2 万且只交 Excel 时，用 `BaseBrowserOrderSpider`（DrissionPage 接口监听）或本地 WebSocket RPC（`L11`）降维打击
   - 路线 D：不推荐承接（说明止损原因）
3. **本仓库可直接套用的参考案例与工具**：点名列出可直接复用的 `L1`–`L17` 案例、`toolkit/` 工具与 `03_prompts/` 模板号；
4. **工时拆分与合理报价区间**：分拆“逆向定位 / 脚本联调 / 清洗导出与测试”工时，提示是否需单独声明代理 IP 成本及“网站改版维护周期”边界；
5. **Top 3 隐藏翻车雷区**（如翻页深度上限、动态公钥过期、中文编码坑、无界面服务器不能交 RPC）；
6. **一段可直接复制发给客户的《专业回复与需求确认话术》**（自然、专业、帮我把模糊点和交付口径一次性锁死）。
````

---

## 四、全仓库 AI 提示词与学习资源总导航

| 序号 | 你想做什么 | 入口文件 |
| :---: | :--- | :--- |
| **1** | **看接单大局观、合规红线与防翻车铁律** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) |
| **2** | **写常规静态页 / JSON API / 监听 / 清洗 / 交付前安检** | [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) |
| **3** | **复制 11 套 JS 逆向专项标准化提示词模板** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) |
| **4** | **照抄 6 大高频商业场景多轮 AI 对话剧本** | [03_JS逆向分场景AI实战案例集.md](./03_JS逆向分场景AI实战案例集.md) |
| **5** | **零基础系统学 JS 逆向（00–06 全套深度手册）** | [总览路线](../02_js_reverse/docs/00_JS逆向总览与小白学习路线.md) · [40讲索引](../02_js_reverse/docs/01_40讲课程全景与资料索引.md) · [入门阶梯](../02_js_reverse/docs/02_小白零基础入门到实战阶梯教程.md) · [发包调试](../02_js_reverse/docs/03_前端发包与异步调试保姆级详解.md) · [算法识别](../02_js_reverse/docs/04_加密算法识别与参数定位实战手册.md) · [混淆补环境](../02_js_reverse/docs/05_混淆反混淆与补环境深度指南.md) · [WS与接单避坑](../02_js_reverse/docs/06_微信小程序WebSocket与商业接单避坑指南.md) |
| **6** | **动手闯关排错（5 道真实高频 Bug 交互式验题场）** | [`02_js_reverse/challenges/README.md`](../02_js_reverse/challenges/README.md) · [`grade_challenges.py`](../02_js_reverse/challenges/grade_challenges.py) |
| **7** | **一键回归跑完 L1–L17 全部实战靶场** | [`02_js_reverse/README.md`](../02_js_reverse/README.md) · [`run_all_cases.py`](../02_js_reverse/tools/run_all_cases.py) |
