# JS 逆向分场景 AI 实战案例集（6 大高频商业场景多轮对话剧本）

> **本文与 [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) 的分工**：
> - `02` 是按技术步骤拆开的 **11 套标准“积木提示词”**（定位 / Hook / 识算法 / 纯 Python / Node 封装 / Webpack / AST / Proxy / WASM·WS / Diff / 接脚手架）；
> - 本手册把这些积木串成 **6 个最贴近真实商业接单的端到端多轮对话剧本**，手把手演示**小白怎么准备材料 → 第 1 轮怎么问 → AI 卡壳怎么追问 → 第 3 轮怎么 3 分钟排错 → 最终如何落地交付**；
> - 每一个案例都直接对应本仓库 [`02_js_reverse/cases/`](../02_js_reverse/README.md) 中 **100% 本地可运行** 的 `L6`–`L11` 实战靶场，边看剧本边跑代码效果翻倍！

---

## 一、发给 AI 之前的「60 秒脱敏与最小材料打包清单」

很多新手一遇到加密就把整段抓包原封不动复制进 AI 对话框——既**暴露了自己的真实登录 Cookie**，又把 AI 的注意力淹没在几万字噪音里。发消息前，花 **60 秒** 按下面 3 步打包材料，AI 准确率直接从 40% 拉到 90%+：

### 第 1 步（20 秒）：先用 `crypto_identifier.py` 做密文体检

不要空口问 AI“这串乱码是什么加密”，先跑仓库自带的一键指纹识别工具 [`crypto_identifier.py`](../02_js_reverse/toolkit/crypto_identifier.py)：

```bash
# 在仓库根目录执行，把目标密文/签名塞进 --sample
python 02_js_reverse/toolkit/crypto_identifier.py --sample "<粘贴1个疑似密文或签名样本>"
```

把输出里的 **编码类型、字节长度、Top-3 候选算法** 一并贴给 AI，AI 立马少走 2 轮弯路！

### 第 2 步（20 秒）：联调对不上时，先用 `diff_debugger.py` 出首分歧报告

不要只对 AI 说“你写的代码算出来的 sign 不对”，先用 [`diff_debugger.py`](../02_js_reverse/toolkit/diff_debugger.py) 比对浏览器真值和本地输出，找出大小写、空白符、URL 编码、Base64 `=` 填充、时间戳秒/毫秒、`JSON.stringify` 空格或 SM2 `04` 前缀等常见差异：

```python
from toolkit.diff_debugger import diagnose_diff, compare_inputs

# 一行打印结构化差异诊断（直接复制结果贴给 AI！）
print(diagnose_diff(expected="<浏览器真值>", actual="<本地输出>", label="x-sign"))
print(compare_inputs(browser_params={"page": 1}, local_params={"page": "1"}))
```

### 第 3 步（20 秒）：红线脱敏安检表（逐项打勾后再发送！）

| 准备粘贴的内容 | ❌ 危险原样粘贴 | ✅ 安全脱敏替换写法 | 为什么必须这样做 |
| :--- | :--- | :--- | :--- |
| **登录态 Cookie / Token** | `Cookie: sessionid=real_8a9f...; token=eyJhbG...` | `Cookie: sessionid=<YOUR_COOKIE>; token=<YOUR_TOKEN>` | 防止个人/甲方账号凭证泄露 |
| **Authorization / API Key** | `Authorization: Bearer sk-live-9981...` | `Authorization: Bearer <YOUR_BEARER>` | 同上，所有凭证只放本地 `.env` |
| **本机路径与用户名** | 把含盘符和系统用户名的报错路径原样贴出 | 替换为 `<项目根目录>/spiders/order_xxx.py` | 保护个人环境隐私，代码也严禁硬编码路径 |
| **超长混淆 JS 文件** | 把 3MB 压缩文件全选粘贴 | **先 `{}` 格式化**，只截核心函数前后 **50–150 行** | 防上下文爆炸与 AI 幻觉胡编 |
| **合规红线检查** | 遇到滑块/人机验证/瑞数·Akamai 盾，问 AI 怎么绕过 | **直接停止逆向！** 对照 [红黄绿灯速查表](./02_JS逆向专项AI提示词库.md#二ai-辅助-js-逆向红黄绿灯速查表接单先看表) 评估合规并向甲方如实说明 | 严禁破解人机验证、绕过商业 WAF 或触碰隐私红线 |

---

## 二、6 大高频商业场景多轮 AI 实战剧本

---

### 案例 1：动态 Header 键名 + Canonical String 双重 HMAC 签名

> **典型商业原型**：企业信息检索、大宗商品资讯、行情数据站（类似宝钢 `Content-Md5` + 规范串签名、企查查动态 Header Key + Value 双重 HMAC）。
> **对应仓库可运行靶场**：[`L6_dynamic_header_hmac_lab`](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · **联动模板**：`02` 模板 1、模板 2、模板 4、模板 10。

#### ① 实战背景与抓包现象
- F12 Network 抓到一个 `POST /api/v1/enterprise/search?keyword=科技&page=1` 接口，返回 HTTP 200 明文 JSON；
- 看 Request Headers 时发现诡异现象：除了常规的 `X-Timestamp`、`X-Content-MD5`，还多了一行**连 Header 名字都在变的请求头**，例如第 1 页叫 `9f3a2c8d1e04b7a2c619: a84c...（128 位小写 Hex）`，翻到第 2 页键名突然变成了 `4d8e10ab7c29f1a0e35b: 71b9...`！
- 用全局搜索 `Ctrl+Shift+F` 直接搜这个键名，**搜索结果是 0**（因为键名本身是动态算出来的，源码里根本没有这个字面量！）。

#### ② 新手应该准备哪几项最小材料（含脱敏示范）
1. `crypto_identifier.py` 对 `X-Content-MD5`（24 位 `==` 结尾 Base64）和 128 位 Hex 值的诊断输出（命中 `MD5-Base64` 与 `SHA-512 / HMAC-SHA512`）；
2. 脱敏后的 1 条请求摘要（Method + Path + Query + 脱敏 Body + 可疑 Header 形态，真实 `Cookie` 已换为 `<YOUR_COOKIE>`）；
3. 确认是否使用了 Axios / XHR / Fetch 发包（看 Initiator 调用栈最上面 3 行）。

#### ③ 多轮对话实战脚本

**▶ 第 1 轮（定位）：动态键名搜不到，让 AI 出最小观察 Hook**

> **小白发给 AI**：
> 我在分析一个企业查询接口 `POST /api/v1/enterprise/search?keyword=科技&page=1`，请求头里出现了 `X-Content-MD5` 和一个**连 Header 键名都在动态变化的 20 位 Hex 头**（对应的值是 128 位小写 Hex，`crypto_identifier.py` 提示疑似 `HMAC-SHA512`）。
> 源码里搜不到动态键名，请按【模板 2】给我一段最小观察型浏览器 Hook，盯住动态请求头写入点，并告诉我断住后怎么跳过框架帧找到加签拦截器。

> **AI 回复（精准定位策略）**：
> 动态 Header 键名在源码里搜不到是 100% 正常的！最快的定位点不是搜键名，而是 Hook `XMLHttpRequest.prototype.setRequestHeader(key, value)`（若站点走 `fetch` 则同时观察 `Headers.prototype.set`）：
> ```javascript
> (function () {
>   const rawSet = XMLHttpRequest.prototype.setRequestHeader;
>   XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
>     if (/^[0-9a-f]{20}$/i.test(String(k)) || String(k).toLowerCase() === 'x-content-md5') {
>       console.log('[HeaderHook]', k, '=>', v);
>       debugger; // 命中动态 20 位 Hex 键名瞬间断住！
>     }
>     return rawSet.apply(this, arguments);
>   };
>   window.__unhookHeader = () => { XMLHttpRequest.prototype.setRequestHeader = rawSet; };
> })();
> ```
> **你的下一步操作**：在 DevTools Console 粘贴后点击“下一页”，`debugger` 断住后在右侧 `Call Stack` 跳过 `axios/dispatchRequest`，点击业务里的 `interceptors.request` 帧，格式化 `{}` 后把那 50 行代码和当时同一瞬间的 `timestamp`、计算出的 Header 真值抄给我！

**▶ 第 2 轮（还原）：喂 50 行拦截器核心 JS + 固定样本，AI 还原纯 Python**

> **小白发给 AI**：
> 10 秒就断住了！在 `interceptors.request` 里扣出了核心 45 行 JS：
> - 它先对请求体 `bodyStr` 做 MD5 并输出 Base64 写入 `X-Content-MD5`；
> - 再用 `HMAC-SHA512(path + seed, derivedKey)` 截 `slice(8, 28)` 当作动态 Header 键名；
> - 再把排序后的 Query + Path + `X-Timestamp` + `X-Content-MD5` 拼成规范串（Canonical String），做第二次 `HMAC-SHA512` 当作 Header 值。
> （此处贴出扣出的 45 行 JS + 固定时间戳 `1710000000` 下的浏览器真值键名与键值）
> 请按【模板 4】用纯 Python（`hashlib` + `hmac` + `base64`）还原，并附带固定样本 `assert`！

> **AI 回复**：
> 给出干净的纯 Python `build_signed_headers(path, query, body_obj, timestamp)`，显式使用 `json.dumps(body_obj, separators=(",", ":"), ensure_ascii=False)`、`sorted(query.items())` 和 `hmac.new(..., hashlib.sha512).hexdigest()`，并附带固定样本断言。

**▶ 第 3 轮（排错联调）：`X-Content-MD5` 与键值不匹配，用 `diff_debugger.py` 3 分钟定乾坤**

> **小白发给 AI**：
> 跑 `assert` 时动态 Header 键名 100% 对上了，但 `X-Content-MD5` 和动态 Header 值对不上！我跑了 `diff_debugger.py`，结果如下：
> - 浏览器 `X-Content-MD5`：`1B2M2Y8AsgTpgAmY7PhCfg==`（24 位 Base64）
> - 我本地输出：`d41d8cd98f00b204e9800998ecf8427e`（32 位 Hex）
> - `diff_debugger.py` 提示：`【发现根因】两串底层原始字节完全相同，只是编码格式不同（Base64 vs Hex）！`
> 另外 `compare_inputs` 提示浏览器里的 `keyword` 做了 `encodeURIComponent` 而我本地直接拼了中文原字。请帮我做最小修复！

> **AI 回复**：
> **最早分叉点（First Divergence）已 100% 锁定**：
> 1. `X-Content-MD5` 要用 `base64.b64encode(hashlib.md5(body_bytes).digest()).decode()`（用 `.digest()` 原始 16 字节转 Base64，不是 `.hexdigest()`！）；
> 2. 规范串里的 Query 值要用 `urllib.parse.quote(str(v), safe="")` 对齐 JS 的 `encodeURIComponent`（空格编 `%20` 而不是 `+`）。
> 改完这两行，重跑 `assert` 100% 通过，发真实请求直接返回 HTTP 200！

#### ④ 最终落地代码架构
```text
01_crawler_starter/
├── utils/crypto_enterprise_hmac.py   # 纯 Python：build_signed_headers() + 固定样本自测
└── spiders/order_enterprise.py       # 继承 BaseAsyncOrderSpider，每页动态现算 Header
```

#### ⑤ 常见翻车点与对应本仓库案例
- **翻车点 1**：`Content-MD5` 误把 Hex 字符串再做 Base64（产出 44 位错串），正确做法是对 MD5 **16 字节二进制 `.digest()`** 做 Base64（24 位）。
- **翻车点 2**：发请求时的 `body` 文本必须和算 MD5 时的 `bodyStr` **逐字节一致**（改用 `data=body_str.encode("utf-8")` + `Content-Type: application/json`，别再传 `json=dict` 让请求库二次序列化！）。
- **立刻动手跑同款靶场**：[`02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md`](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md)。

---

### 案例 2：两步拉动态公钥 + MD5 签名 + RSA `encryptLong` 分段加密

> **典型商业原型**：央国企电子采购、招投标公告、政务数据平台（类似五矿集团、观鸟记录、吉林产权）。
> **对应仓库可运行靶场**：[`L7_rsa_long_and_hybrid_lab`](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md) · **联动模板**：`02` 模板 1、模板 3、模板 4、模板 10。

#### ① 实战背景与抓包现象
- 点击招投标列表下一页时，Network 里**总是成对出现两个请求**：
  1. 先请求 `POST /api/public-key`，响应返回一串以 `MIGfMA0GCSqGSIb3...` 或 `-----BEGIN PUBLIC KEY-----` 开头的文本；
  2. 紧接着请求 `POST /api/tender/list`，请求体只有极其简洁的一个字段：`{"param": "<344 位超长 Base64 密文>"}`！
- 把上一次抓包得到的 `param` 直接重放有时能过、隔几分钟或换一页就报 `403`；自己拿 `pycryptodome` 直接对整段业务 JSON 做 RSA 加密，立刻炸出 `ValueError: Plaintext is too long`！

#### ② 新手应该准备哪几项最小材料（含脱敏示范）
1. 两个前置+业务请求的脱敏链路顺序（明确标出哪一步返回了公钥）；
2. `crypto_identifier.py` 对公钥和 `param` 的体检结果（确认 `RSA-1024` 公钥 + `256 字节 = 2 × 128 字节` 分块密文！）；
3. F12 定位到的 `setPublicKey`、`encryptLong` 以及拼接 `sign` / `timeStamp` 的核心 60–100 行 JS（注意勾选 DevTools `Async` 异步堆栈跟踪！）。

#### ③ 多轮对话实战脚本

**▶ 第 1 轮（定位）：异步链断栈了，指挥 AI 追两步接口与 `encryptLong`**

> **小白发给 AI**：
> 目标招投标站先发 `POST /api/public-key` 拿回一个以 `MIGfMA0...` 开头的字符串，再发 `POST /api/tender/list`，载荷只有 `{"param": "<Base64, 解码后 256 字节>"}`。
> 我下 XHR 断点停在了 `/api/tender/list`，但 `Call Stack` 里全是 `Promise.then` 和 `_invoke` 状态机，找不到明文 JSON 是在哪一步拼装和加密的。请指导我怎么顺着异步链找到加密入口！

> **AI 回复（异步跟栈最短路径）**：
> 遇到“先拉公钥再发加密体”的两步站，千万别在 `send()` 里一层层往回按单步！走这两条捷径 1 分钟定位：
> 1. **直接全局搜 `public-key`（或 `/api/public-key`）**：99% 紧挨着 `.then(res => ...)` 下面就是 `setPublicKey(res)` 和组装 `sign` / `timeStamp` / `encryptLong` 的全部代码！
> 2. 如果源码被 Babel 编译成了 `switch (_context.next)` 状态机，在 `case` 里拿到公钥的那一行下断点，看下一跳 `case` 传给 `encryptLong(...)` 的明文对象。
> 定位后把 `encryptLong` 的实现和组装明文 JSON 的那 50 行代码贴给我！

**▶ 第 2 轮（还原）：贴出 `encryptLong` 源码，AI 拆解分段加密并写纯 Python**

> **小白发给 AI**：
> 搜 `/api/public-key` 一把命中！核心逻辑如下（粘贴 65 行 JS）：
> 1. 原始业务参数做 key 排序后计算 `sign = md5(JSON.stringify(sortedParams))`；
> 2. 追加 `sign` 和 `timeStamp`（毫秒时间戳），得到超过 200 字节的完整明文 JSON；
> 3. 调用 `encryptLong` 把明文按块切分，逐块用 RSA-PKCS1_v1_5 加密后拼成完整字节流再 Base64 输出。
> 请按【模板 4】帮我用 `pycryptodome` 写纯 Python 实现，并且**每次任务启动先动态调 `/api/public-key` 获取最新公钥**，绝不把公钥写死！

> **AI 回复**：
> 讲清为什么 1024-bit RSA（密钥长度 128 字节）使用 `PKCS1_v1_5` 填充时单块明文严格不能超过 `128 - 11 = 117` 字节，并产出：
> - `fetch_public_key(session)`：自动把无头尾的裸 Base64 公钥补齐 `-----BEGIN PUBLIC KEY-----` / `-----END PUBLIC KEY-----` 导入 `RSA.import_key()`；
> - `encrypt_long_rsa(plaintext, pub_key, max_block_bytes=117)`：按 **UTF-8 字节** 切块、逐块加密并拼接原始密文字节后统一 Base64（同时提醒核对前端究竟是“先拼十六进制再转 Base64”还是“直接拼原始字节再转 Base64”）。

**▶ 第 3 轮（排错联调）：英文关键词成功，换成中文关键词“工程建设”立刻报错或 403！**

> **小白发给 AI**：
> 筛选条件为空时已经 100% 返回 HTTP 200 了！但我一传入中文关键词 `"工程建设"`，Python 就报 `ValueError: Plaintext is too long`，就算把切块改成 50 个字符，服务端又返回 `403 验签失败`！以下是前端 `encryptLong` 切块那 8 行原代码：
> ```javascript
> const bytes = Buffer.from(str, 'utf8'); // 或前端按 maxLength = 50 字符切片
> ```
> 请帮我定位差异！

> **AI 回复**：
> **抓到两个经典中文暗坑**：
> 1. **UTF-8 字节膨胀坑**：1 个中文在 JS 字符串 `.length` 里算 `1`，但转成 UTF-8 字节是 **3 个字节**！如果你在 Python 里按 `str[i:i+117]` 切 117 个中文字符，转字节后高达 351 字节，直接爆 117 字节上限；正确做法是**先 `.encode("utf-8")` 再按 `<= 117` 字节切片**（若后端按块拼解码 UTF-8 需避免把多字节汉字从中间劈断，按每块最多 35–50 个字符切片最稳！）；
> 2. **`json.dumps` 转义坑**：Python 默认 `ensure_ascii=True` 会把 `"工程建设"` 变成 `"\u5de5\u7a0b..."`，导致里面的 `sign = MD5(...)` 和前端明文中文算出的 MD5 对不上！加上 `ensure_ascii=False, separators=(",", ":")` 立刻解决！

#### ④ 最终落地代码架构
```text
01_crawler_starter/
├── utils/crypto_tender_rsa.py        # fetch_public_key() + build_signed_param()（纯 Python）
└── spiders/order_tender.py           # 启动时拉一次动态公钥（过期自动重拉），翻页循环实时签名
```

#### ⑤ 常见翻车点与对应本仓库案例
- **翻车点 1**：RSA 密文带随机填充（每次加密结果都不同），**不能直接拿密文跟浏览器做字符串全等比对**！正确验算方法是在本地生成临时测试公私钥对，验证 **“Node 加密 → Python 私钥解密” 与 “Python 加密 → Node 私钥解密” 双向还原明文 100% 一致**，再打真实接口验收！
- **翻车点 2**：把动态公钥写死在代码里，隔天目标站轮换密钥直接全线 403。
- **立刻动手跑同款靶场**：[`02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md`](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md)。

---

### 案例 3：政企国密 SM2/SM3/SM4 + Webpack 混合架构

> **典型商业原型**：医保/医疗机构公示、省市公共资源交易、政务补贴查询（类似国家医保局、邯郸公示、四川农机补贴）。
> **对应仓库可运行靶场**：[`L8_guomi_sm2_sm4_gov_lab`](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) & [`L4_webpack_bundle_lab`](../02_js_reverse/cases/L4_webpack_bundle_lab/README.md) · **联动模板**：`02` 模板 2、模板 3、模板 4、模板 5、模板 6。

#### ① 实战背景与抓包现象
- 政务公开查询接口出现典型“三重加密全家桶”：
  - 请求头带 `X-Sm3-Sign`（64 位小写 Hex）；
  - 请求体带 `encKey`（以 `04` 开头的超长 Hex 字符串）与 `encData`（Base64/Hex 密文）；
  - 响应体返回 `{"code": 0, "encResp": "<密文字符串>"}`，网页上却明明白白展示着表格数据！
- 整个前端是 Webpack 打包的 2MB `app.xxxx.js` + `chunk-vendors.xxxx.js`，加密逻辑分散在 3–4 个不同模块 ID 里。

#### ② 新手应该准备哪几项最小材料（含脱敏示范）
1. `crypto_identifier.py` 对 `X-Sm3-Sign`（64 位 Hex）、`encKey`（`04` 开头 → 强烈命中 **国密 SM2 非压缩密文**）和 `encResp`（16 字节块对齐 → 命中 **AES / SM4**）的体检结果；
2. 挂 [`hook_snippets.js`](../02_js_reverse/toolkit/hook_snippets.js) 里的 `JSON.parse` Hook 断住响应解密处，抄下解密函数所在 Webpack 模块 ID 与前后 60 行代码；
3. 检查模块代码里有没有 SM3 魔数 `0x7380166f` 或 `sm2.doEncrypt` / `sm4.decrypt` 调用与 `cipherMode` 参数（`1` = `C1C3C2`，`0` = `C1C2C3`）。

#### ③ 多轮对话实战脚本

**▶ 第 1 轮（定位）：Webpack 模块太碎 + 响应也是密文，让 AI 指导精准抓模块**

> **小白发给 AI**：
> 我在分析一个政企公示查询站，`crypto_identifier.py` 识别出请求里疑似有 **SM3（64 位 Hex）+ SM2（`04` 开头 Hex）+ SM4 响应密文**，整个站点是 Webpack 打包的。
> 请告诉我：① 怎么最快同时找到请求加密模块和响应解密模块？② 发现模块依赖十几个子模块时，怎么判断哪些可以直接替换成 npm `sm-crypto` 而不是全扣？

> **AI 回复**：
> 1. **响应解密一秒定位**：直接挂 `JSON.parse` 条件 Hook（过滤返回明文里肯定有的中文/字段名如 `"total"`），断住后 `Call Stack` 上翻 1 帧就是 `SM4` 解密函数；
> 2. **Webpack 依赖免手扣神技**：在 Webpack 加载器 `r(t)` 内部下**条件断点** `window.__collected = window.__collected || {}; window.__collected[t] = e[t]; false`（最后返回 `false` 不真停住），翻一页后控制台直接看用了哪几个模块 ID！
> 3. 拿到模块代码后发给我，只要确认核心是标准 `sm2`/`sm3`/`sm4`，**完全不需要扣几千行 Webpack 加密库**，直接用纯 Python `gmssl` 或 Node `sm-crypto` 替代！

**▶ 第 2 轮（还原与架构选型）：贴出 3 个关键模块，指挥 AI 对比纯 Python vs Python+Node 混合架构**

> **小白发给 AI**：
> 定位到了 3 个核心业务模块（共 90 行，已粘贴）：
> - 模块 A：随机生成 16 字节 SM4 会话密钥 `sessionKey`，用写死在配置里的服务端 SM2 公钥加密成 `encKey`；
> - 模块 B：用 `sessionKey` + 固定 IV 做 SM4-CBC 加密业务 JSON 成 `encData`，并用 SM3 对 `canonical + ts + salt` 算 `X-Sm3-Sign`；
> - 模块 C：收到响应后，用同一个 `sessionKey` 做 SM4-CBC 解密 `encResp` 并 `JSON.parse`。
> 请参考仓库 `02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py` 和 `.js`，先帮我写纯 Python（`gmssl`）实现，同时给出一套用 `NodeRunner` 调 `sm-crypto` 的备选混合方案，便于两边交叉验算！

> **AI 回复**：
> 输出干净的 `guomi_crypto.py`（`gmssl.sm2` / `sm3` / `sm4`）+ `guomi_crypto.js`（`sm-crypto`），并在交叉测试里显式校验：
> - Python SM3 == Node SM3（字节级一致）；
> - Python SM4-CBC 加密/解密 == Node SM4-CBC 加密/解密（字节级一致）；
> - Python SM2 加密 ↔ Node SM2 解密双向互通！

**▶ 第 3 轮（排错联调）：SM3 与 SM4 全通过，但服务端死活解不开 Python 算的 SM2 `encKey`！**

> **小白发给 AI**：
> 交叉验算时发现 SM3 和 SM4 100% 一致，但 Python `gmssl` 加密出来的 `encKey` 发给服务端（以及给 Node `sm-crypto` 解密）都报错！我用 `diff_debugger.py` 对比了浏览器发出的 `encKey` 和我 Python 产出的 `encKey`：
> - 浏览器 `encKey` 以 `04` 开头，长度 226 位 Hex；
> - 我 Python `gmssl` 产出不带 `04` 开头，长度 224 位 Hex！
> 请帮我排查根因！

> **AI 回复**：
> **国密 SM2 头号高频坑命中！记住这两条铁律就能通杀 99% 政企国密站**：
> 1. **`04` 非压缩前缀坑**：JS 的 `sm-crypto` 加密结果默认**不带**（或前端手动拼了）`04`，而部分服务端/Java BouncyCastle 强制要求 `04` 开头，反之 `gmssl` 的 `CryptSM2.encrypt()` 输出裸 `C1||C3||C2` **也不带 `04`**——必须对齐前端是否拼了 `"04" + cipherHex`；
> 2. **`C1C3C2` vs `C1C2C3` 模式坑**：`sm-crypto` 默认 `cipherMode = 1`（国密新标准 `C1C3C2`），而 `gmssl.sm2.CryptSM2(..., mode=1)` 必须显式传 `mode=1`（默认老版是 `0` 即 `C1C2C3`）！
> 补上 `mode=1` 和 `"04"` 前缀对齐后，服务端立刻解密成功返回 HTTP 200 明文列表！

#### ④ 最终落地代码架构
```text
方式 A（纯 Python 高并发）：01_crawler_starter/utils/crypto_gov_sm.py（gmssl）-> BaseAsyncOrderSpider
方式 B（政企兼容稳妥版）：Python 发包 + NodeRunner 调用 sm-crypto（适合遇到魔改国密变体时）
```

#### ⑤ 常见翻车点与对应本仓库案例
- **翻车点 1**：`gmssl` 的 `SM2` 默认 `mode=0`（旧标准 `C1C2C3`），忘记传 `mode=1`（新标准 `C1C3C2`）导致服务端解不开。
- **翻车点 2**：SM4-CBC 的 Key 和 IV 在 `sm-crypto` 里要求传 **32 位 Hex 字符串**（16 字节的十六进制表示），而不是 16 字符明文字符串！
- **立刻动手跑同款靶场**：[`02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md`](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [`05_guomi_sm2_sm3_sm4.py`](../02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py)。

---

### 案例 4：OB 混淆 + 控制流平坦化指挥 AI 写多 Pass Babel AST 还原

> **典型商业原型**：中度前端混淆商业站点（Obfuscator.io / SOJSON 风格 `_0x` 变量名 + 旋转字符串数组 + 代理花指令函数 + `while(true){switch(order[idx++])}` 控制流平坦化）。
> **对应仓库可运行靶场**：[`L9_ob_ast_deobfuscation_lab`](../02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md) · **联动模板**：`02` 模板 7、模板 5。

#### ① 实战背景与抓包现象
- 你通过 XHR 断点定位到了核心签名文件 `sign_obf.js`（约 600 行），打开一看头皮发麻：
  - 顶部是一个几十项的编码字符串数组 `var _0x1a2b = ['\x73\x70\x6c\x69\x74', ...]` + 自执行数组旋转函数 + 解密器 `_0x4f(idx)`；
  - 业务代码里到处是 `_0x3c['abCde'](_0x4f('0x3'), _0x4f('0x7'))` 这种代理壳函数和 `obj[_0x4f('0x2')]` 中括号属性调用；
  - 核心签名函数被拍扁成了一个 `var _0xorder = '3|1|4|0|2'['split']('|'), _0xidx = 0; while (true) { switch (_0xorder[_0xidx++]) { case '0': ... } break; }`。
- **千万别把 600 行混淆代码直接让 AI “人肉翻译”**——AI 手动翻 100 行以上大概率算错字符串数组下标！**正确打法是指挥 AI 写分轮 Babel AST 脚本在本地自动精确还原！**

#### ② 新手应该准备哪几项最小材料（含脱敏示范）
1. 混淆文件头部 **60–80 行**（完整包含字符串数组定义、旋转 IIFE、字符串解密函数）；
2. 核心签名函数区域的 **60–100 行**（能看到代理对象、花指令调用和 `while-switch` 骨架）；
3. **1 组“黄金基线输入输出”**（在未解混淆的原文件里先用 Node 跑通 2 组输入输出，用来验收 AST 还原后逻辑没有被改坏！）。

#### ③ 多轮对话实战脚本

**▶ 第 1 轮（诊断与分轮规划）：先识混淆家族，禁止写 500 行大杂烩 Visitor**

> **小白发给 AI**：
> 我定位到目标加密脚本 `obfuscated_target.js`（本地用 Node 跑通了输入 `{"page":1,"ts":1710000000}` -> 输出 `<基线签名>`）。
> 下面粘贴它的头部 70 行和核心签名函数 80 行。请按【模板 7】先做 **Step 0 混淆家族诊断**，并基于仓库 `02_js_reverse/toolkit/ast_deobf_starter.js`（已装 `@babel/*`）帮我设计分轮 AST Pass 方案，不要急着把所有变换揉进一个 traverse 里！

> **AI 回复（清晰 5-Pass 流水线设计）**：
> 确诊为典型 **Obfuscator（OB）五件套混淆**，推荐拆为 **5 个独立小 Pass（每轮结束后 `generate -> reparse`，输出中间文件便于回退定位）**：
> - **Pass 1**：沙箱安全执行顶部数组与解密函数，把所有 `_0x4f('0x..')` 字面量调用替换为真实明文字符串；
> - **Pass 2**：常量折叠（十六进制/Unicode `extra` 清理、字符串拼接、数值常量运算）+ 内联纯包装代理函数（如 `helper['xyZ'](a, b)` → `a + b`）；
> - **Pass 3**：计算属性规范化（`obj["split"]` → `obj.split`）；
> - **Pass 4**：识别 `while(true){switch(order[idx++])}`，按 `order` 数组顺序把各个 `case` 语句体重新拼回正常顺序流；
> - **Pass 5**：清理未被引用的死字符串数组、解码器壳和空语句。

**▶ 第 2 轮（落地脚本）：指挥 AI 生成可运行多 Pass AST 流水线**

> **小白发给 AI**：
> 方案很清晰！请按这 5 个 Pass 写出完整的 `deobf_pipeline.js`（优先输出**阅读+可执行兼顾版**），每轮打印命中替换次数，并在最后自动校验输出 JS 语法合法。

> **AI 回复**：
> 生成模块化 `deobf_pipeline.js`（每个 Pass 独立函数，通过 `reparse` 串联，避免作用域缓存过期），运行后几百行 OB 天书瞬间缩水成 30 行一目了然的明文签名代码！

**▶ 第 3 轮（等价性验算与防误删）：原版 vs AST 还原版对拍，揪出过激优化**

> **小白发给 AI**：
> 我用 `NodeRunner` 同时跑了 `obfuscated_target.js` 和 AST 还原后的 `deobf_out.js`：
> - Pass 1–3 输出的结果和原版 100% 一致；
> - 加上 Pass 4/5 后，还原版运行时报 `ReferenceError: _0xhelper is not defined`！
> 我把 Pass 3 和 Pass 5 的中间产物片段贴在下面，请定位是哪一轮误删了仍在使用的绑定！

> **AI 回复**：
> **最早分叉点出在 Pass 5 的死代码删除**：某个代理对象里的动态属性被间接引用，但 `scope.crawl()` 在 Pass 2 内联后没有重新刷新，导致 Pass 5 误以为引用计数为 0 而误删！
> 修复方案：每轮删除前强制 `path.scope.crawl()` + 只删除 `binding.referenced === false` 的顶层只读壳变量。重跑对拍：多组输入下**原版混淆 JS 与 AST 还原版 100% 字节级一致**！

#### ④ 最终落地代码架构
```text
分析阶段：obfuscated_target.js -> deobf_pipeline.js (5-Pass Babel AST) -> 清晰可读算法
生产阶段：看懂后若为标准算法 -> 直接纯 Python 还原（极速零 Node）；若为复杂魔改 -> NodeRunner 调精简版 JS
```

#### ⑤ 常见翻车点与对应本仓库案例
- **翻车点 1**：跳过 `generate -> reparse`，在同一个 AST 上连跑 5 轮修改，导致 Babel `path.scope` 绑定信息过期、随机误删业务变量。
- **翻车点 2**：忘了做 **原版 vs 还原版等价性断言**，以为代码“看着干净了”结果逻辑被误改，后面全白干！
- **立刻动手跑同款靶场**：[`02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md`](../02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md) · [`ast_deobf_starter.js`](../02_js_reverse/toolkit/ast_deobf_starter.js)。

---

### 案例 5：Node 补环境 + 原型链检测指挥 AI 读 `Proxy` 日志迭代修复

> **典型商业原型**：带反 Node 检测与原型链校验的前端签名脚本（参考传统 40 讲第 29–31 讲同花顺 AI 补环境真实排坑经验）。
> **对应仓库可运行靶场**：[`L10_proxy_env_patch_lab`](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · **联动模板**：`02` 模板 8、模板 5。

#### ① 实战背景与抓包现象
- 你已经定位并扣出了核心签名 JS，放进 Node.js 一运行：
  - 第 1 关：直接报 `ReferenceError: window is not defined`；
  - 第 2 关：你随手写了 `global.window = global; global.navigator = { userAgent: "..." }; global.document = { cookie: "" };`——**这下不报错了**！但发请求给服务端却返回 `HTTP 403`，仔细一看本地算出的 token 前缀居然是 `fake_...`（或者长度明显短一截、或者函数直接返回了 `undefined`）！
- **核心原因**：现代前端脚本不仅看属性有没有，还会检测 **原型链（`Object.prototype.toString.call(navigator)`、`instanceof Document`、`Function.prototype.toString` 是否含 `[native code]`）**，以及把结果通过副作用写进 `document.cookie` 而不是直接 `return`！

#### ② 新手应该准备哪几项最小材料（含脱敏示范）
1. **文件物理拆分（吸取第 31 讲真实教训！）**：严禁把 65KB 原脚本和你的补环境代码混在一个文件里让 AI 反复 `StrReplace` 失败！拆成 3 个文件：
   - `target.js`（只读原脚本，不随便改）
   - `env_patch.js`（几十行干净补环境，AI 专改这里！）
   - `entry.js`（加载顺序：`env_patch.js` → `target.js` → 调用与打印结果）
2. 挂载 [`env_proxy_template.js`](../02_js_reverse/toolkit/env_proxy_template.js) 跑出的 **去重后 Proxy 日志**（前 50 行关键 `GET`/`SET`/`undefined` 记录）；
3. 浏览器里正常生成的签名长度、前缀特征（如正常以 `v2_` 开头，本地却是 `fake_` 或 `undefined`）。

#### ③ 多轮对话实战脚本

**▶ 第 1 轮（Proxy 探针定位）：用日志代替盲猜**

> **小白发给 AI**：
> 我把目标签名脚本拆成了 `env_patch.js` + 只读 `target.js` + `entry.js`。随手补了普通 `{}` 对象后虽然不报错，但本地算出的签名是 `fake_9a2c...`，服务端 403 拒绝！
> 下面贴出我挂上 `02_js_reverse/toolkit/env_proxy_template.js` 跑出来的去重日志：
> ```text
> [Proxy GET] window.self => [Circular]
> [Proxy GET] navigator.webdriver => undefined
> [Proxy GET] navigator[Symbol(Symbol.toStringTag)] => undefined
> [Proxy GET] document.getElementById => undefined
> [Proxy GET] location.hostname => undefined
> ```
> 请按【模板 8】帮我三级分诊，只补最关键的最小集合！

> **AI 回复（三级分诊 + 原型链精准修补）**：
> 你已经一眼抓到它为什么输出 `fake_` 毒化签名了！**致命级缺项有 4 个**：
> 1. `navigator.webdriver` 必须显式为 `false`（而不是 `undefined`）；
> 2. 脚本读取了 `Symbol.toStringTag`，说明它在做 `Object.prototype.toString.call(navigator) === '[object Navigator]'` 检测，普通 `{}` 会返回 `[object Object]` 直接露馅！
> 3. 必须构建 `function Navigator(){}` / `function Document(){}` / `function Location(){}` 构造函数与原型链，满足 `document instanceof Document`；
> 4. `Document.prototype.getElementById` 被检测到时，还需要让 `Function.prototype.toString.call(fn)` 返回 `function getElementById() { [native code] }`！
> 下面只修改几十行的 `env_patch.js`，不动 `target.js`。

**▶ 第 2 轮（迭代修复与避开“副作用返回 `undefined`”暗坑）**：

> **小白发给 AI**：
> 按你给的 `env_patch.js` 改完，原型链全过了，Proxy 日志里也再没有关键 `undefined`！但调用 `window.genToken()` 居然返回了 `undefined`！是不是环境还没补够？

> **AI 回复（复刻第 31 讲经典排坑）**：
> 先别急着继续乱补环境！遇到 **“0 报错、0 关键缺失、但函数返回 `undefined`”**，立刻排查两个高频语义坑（而不是环境坑）：
> 1. **副作用写入型（经典同花顺坑）**：很多前端脚本不是把结果 `return` 出来，而是悄悄写进了 `document.cookie` 或 `localStorage`！请你立刻在 `entry.js` 末尾加一行 `console.log('COOKIE:', document.cookie)` 检查！
> 2. **SDK 静默跳过坑**：检查目标是不是独立安全 SDK，漏掉了浏览器里的 `SDK.init({ paths: [...] })` 初始化参数。

**▶ 第 3 轮（验收与合法止损线）**：

> **小白发给 AI**：
> 破案了！`document.cookie` 里真的已经生成了有效值（且不带 `fake_` 前缀），发请求给本地验证接口直接返回 `HTTP 200`！请帮我在 `entry.js` 里把读取逻辑包成干净导出函数，再关掉 Proxy 日志避免生产性能损耗，并对接 `NodeRunner`！

> **AI 回复**：
> - 封装 `generateValidToken(page, ts)`，默认关闭 verbose Proxy 日志（通过环境变量开关按需开启调试）；
> - 附带一条**商业接单止损铁律**：如果将来遇到某站点**连续 2 轮补丁后缺失路径完全不变**，或属于**瑞数/Akamai/Baxia 等商业 WAF 盾与深度 JSVMP opcode 检测**，立刻停损（绝不硬刚 WAF，普通合法公开站可评估转下一节的 **本地 RPC** 或 **DrissionPage 接口监听**）！

#### ④ 最终落地代码架构
```text
cases/order_env_sign/
├── target.js          # 只读：从浏览器原样保存的核心脚本
├── env_patch.js       # 几十行干净原型链补环境（可独立维护、AI 零失误编辑）
├── entry.js           # 严格加载顺序 + 导出纯函数供 NodeRunner.call() 调用
└── verify.py          # NodeRunner 调用 + 本地/真实接口 HTTP 200 验算
```

#### ⑤ 常见翻车点与对应本仓库案例
- **翻车点 1**：普通对象字面量 `{}` 过不了 `Object.prototype.toString.call(...)`、`instanceof` 和 `Function.prototype.toString` 三连检测，且很多脚本**不会崩溃，而是静默产出假签名**！
- **翻车点 2**：把 50KB 混淆脚本和补丁写进同一个文件，导致 AI 编辑频繁找不到锚点甚至改坏原代码。
- **翻车点 3**：生产运行忘了关掉高频 Proxy `console.log`，既拖慢速度又污染 stdout。
- **立刻动手跑同款靶场**：[`02_js_reverse/cases/L10_proxy_env_patch_lab/README.md`](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · [`env_proxy_template.js`](../02_js_reverse/toolkit/env_proxy_template.js)。

---

### 案例 6：复杂前端逻辑不死磕——指挥 AI 搭本地 WebSocket RPC 并接入 `01_crawler_starter` 交付 Excel

> **典型商业原型**：急单/低预算公开数据单（数据量几千～两万条），前端加密包在多层闭包与浏览器状态里，手扣代码+补环境预计要啃 2 天，远远超过订单报价！此时用 **本地 WebSocket RPC（“逃课大招”）**，直接让浏览器自己算签名，Python 走 HTTP 远程调用，**30 分钟优雅交付**！
> **对应仓库可运行靶场**：[`L11_local_rpc_ws_lab`](../02_js_reverse/cases/L11_local_rpc_ws_lab/README.md) · **联动模板**：`02` 模板 9B、模板 11。

#### ① 实战背景与抓包现象
- 甲方要某公开行业名录网站共 **2,500 条** 公开产品参数（125 页，预算合理但要求今晚交 Excel）；
- 你用 F12 10 分钟定位到了签名函数 `window.__signFn`（挂在复杂闭包与多模块状态里，导出后发现有几十处浏览器 DOM/状态依赖，纯扣补环境至少 1–2 天）；
- 合规审查确认：**无验证码/人机校验拦截、公开可访问数据、非商业 WAF 红灯站**——完全适合 **本地 WebSocket RPC 桥接**！

#### ② 新手应该准备哪几项最小材料（含脱敏示范）
1. 在浏览器断点里测试过：把目标内部函数挂到全局（例如断点处执行一次 `window.__rpcSign = internalSign`），在 Console 里手工调用 `window.__rpcSign({page: 2})` 能直接吐出合法签名；
2. 明确 RPC 调用协议：Python 传什么参数（如 `page`、`keyword`），期望返回什么 JSON（如 `{"sign": "...", "ts": 1710000000}`）；
3. 明确交付要求：接入 `01_crawler_starter` 的 `BaseOrderSpider`，导出带中文表头的精美 Excel。

#### ③ 多轮对话实战脚本

**▶ 第 1 轮（架构设计与桥接服务端）：零额外依赖，用现成 `aiohttp` 搭本地 WS 桥**

> **小白发给 AI**：
> 我在接一个 2,500 条公开行业名录单，已经在浏览器断点处把页面内部的签名函数导出到了 `window.__rpcSign(payload)`，但函数内部强依赖复杂页面闭包，不值得花 2 天手扣补环境。
> 请参考本仓库 `02_js_reverse/cases/L11_local_rpc_ws_lab/`，用我们 `.venv` 里已安装的 `aiohttp` 帮我写一个极简本地 WebSocket RPC 桥接服务端 `rpc_bridge_server.py`（仅监听 `127.0.0.1`），实现：
> 1. `/ws` 接收浏览器客户端注册 `action="sign"`；
> 2. `/call` 接收 Python 爬虫的 HTTP GET/POST 请求，转发给浏览器算出签名后同步返回 JSON；
> 3. 带请求 ID 匹配、超时保护（10 秒）和客户端离线清晰报错，不要让我装 Java/Sekiro！

> **AI 回复**：
> 给出不到 120 行的 `aiohttp.web` 轻量桥接服务（用 `request_id` + `asyncio.Future` 精确关联并发请求，自带健康检查 `/health` 与 10 秒超时回收），并说明仅绑定 `127.0.0.1` 保障本地安全。

**▶ 第 2 轮（浏览器注入片段）：生成防断线、可贴进 Console / Tampermonkey 的 WS 客户端**

> **小白发给 AI**：
> 桥接服务起起来了！请帮我写一段可以贴进 Chrome Console（或 Tampermonkey）的浏览器端 WebSocket 注入脚本：
> - 自动连上 `ws://127.0.0.1:<port>/ws`；
> - 收到 `{request_id, action: "sign", payload}` 后，兼容同步函数和 `async/Promise` 异步签名函数，把结果原路发回；
> - 如果页面网络抖动断开，每 3 秒自动重连；并在 `try/catch` 里捕获异常返回错误信息，绝不把浏览器标签页搞崩！

> **AI 回复**：
> 给出干净的浏览器注入 JS（用 `await Promise.resolve(window.__rpcSign(msg.payload))` 同时兼容同步与异步函数，带断线重连和 `window.__stopRpc()` 卸载开关）。

**▶ 第 3 轮（排错联调 + 接入 `01_crawler_starter` 交单）**：

> **小白发给 AI**：
> 调通 1 页直接 HTTP 200！但我想加快速度时遇到两个问题：① 并发拉太高时浏览器标签页来不及响应报超时；② 现在要按【模板 11】正式接入 `01_crawler_starter` 脚手架（`order_industry_rpc`），采集 125 页并导出中文表头 Excel 交单！请帮我修复并生成规范接入代码。

> **AI 回复**：
> 1. **RPC 限流黄金法则**：单浏览器标签页 JS 是单线程事件循环，别开高并发！选用同步基类 `BaseOrderSpider`（配合 `HttpClient` 随机延时 0.8–1.8 秒），125 页 3 分钟稳稳跑完、0 超时、0 封 IP；
> 2. 生成规范的 `01_crawler_starter/spiders/order_industry_rpc.py`：
>    - 在 `fetch_list_page(self, client, page)` 里先请求本地 `http://127.0.0.1:<port>/call` 拿实时签名，再带签名请求目标公开接口；
>    - 若 RPC 服务未启动，立刻打印清晰排查提示并记录失败队列（断点续爬不丢进度！）；
>    - 给出交付两连命令：`python main.py --spider industry_rpc --pages 1` 验数 + `python tools/package_delivery.py --mode source --task order_industry_rpc` 脱敏打包！

#### ④ 最终落地代码架构
```text
[目标网页标签页 (注入 WS 客户端)]  <── WebSocket (127.0.0.1) ──>  [rpc_bridge_server.py (aiohttp)]
                                                                         ▲
                                                                   HTTP /call
                                                                         │
                                                      [01_crawler_starter/spiders/order_xxx.py]
                                                                         │
                                                                 JSONL 断点 + Excel 交付
```

#### ⑤ 常见翻车点与对应本仓库案例
- **翻车点 1**：浏览器标签页切到后台久了被 Chrome 休眠限频（定时器变慢），建议保持窗口可见或直接前台跑完这几分钟采集；
- **翻车点 2**：客户明确要求 **“部署在无界面的 Linux 服务器 7×24 小时无人值守跑”** 时，**不能用依赖手工开浏览器标签页的 RPC 交差**！必须提前沟通交付形态（数据交付极适合 RPC；长期 Linux 源码部署则优先走案例 1–5 的纯协议/Node 方案）；
- **立刻动手跑同款靶场**：[`02_js_reverse/cases/L11_local_rpc_ws_lab/README.md`](../02_js_reverse/cases/L11_local_rpc_ws_lab/README.md)。

---

## 三、给 AI 提问的「8 个神级追问话术」（直接复制救急）

AI 再强也难免走神、犯懒、或者顺着惯性胡编。遇到下面 8 种经典翻车瞬间，**不用重写长篇大论，直接复制对应一句话把 AI 瞬间拉回正轨**：

| 序号 | AI 正在犯的典型毛病 | 直接复制发给 AI 的「一句话神级追问」 |
| :---: | :--- | :--- |
| **1** | **盲猜密钥、选择器或缺失字段** | `停止猜测！请把你刚才假设但我在样本里没给你的所有变量/密钥/字段列成清单，我回浏览器 F12 断点处抄真值给你。` |
| **2** | **跳过 Node 验算直接写 200 行跑不通的 Python** | `先停一下，不要直接翻译 Python！先基于我扣出的原 JS 写一个最小 Node 脚本，用我提供的固定时间戳样本跑平 100% 一致，再进入 Python 封装。` |
| **3** | **联调不一致时，AI 一次乱改 5 个地方越改越乱** | `不要同时改多处！严格按 First Divergence（最早分叉点）排查：告诉我应该在浏览器 Console 和本地各打印哪 1 个中间变量，我们先对齐第一个不同的值。` |
| **4** | **在大混淆文件里反复替换失败 / 改坏原代码** | `不要再直接编辑这个大原文件了！请把原脚本设为只读 target.js，单独拆出几十行的 env_patch.js 和 entry.js，以后你只修改 env_patch.js。` |
| **5** | **漏掉异步 Promise / 前置接口状态** | `你漏掉了前置异步链路！这个接口不是单步静态签名，请重新核对 Network 时序：先拉取前置接口的动态公钥/nonce，再在每次翻页循环内部实时重算签名。` |
| **6** | **另起炉灶瞎写代码，不复用仓库脚手架** | `请先阅读本仓库的 01_crawler_starter/spiders/base_template.py 和 02_js_reverse/toolkit/node_runner.py！严禁自己重写请求/导出框架，也禁止使用已淘汰的 PyExecJS。` |
| **7** | **补环境连续 2 轮缺失列表不变、陷入死循环** | `我们已经连续 2 轮没有新进展了，立刻停止盲补！请诚实评估：① 是否有未触发的 SDK init 参数或副作用写入（如 document.cookie）？② 还是已触发高难度检测应当停损，改换 RPC 或 DrissionPage 监听？` |
| **8** | **遇到人机校验/商业 WAF，AI 试图“硬猜绕过办法”** | `立即停止！遇到验证码/人机校验或商业 WAF 盾属于合规红线，严禁编写任何破解、轨迹伪造或绕过脚本。请帮我整理一份简洁客观的《技术与合规阻断说明》，方便我直接回复客户停损。` |

---

## 四、配套导航与一键实战入口

| 阶段 / 需求 | 对应文档或工具 |
| :--- | :--- |
| **11 套按步骤拆分的标准提示词模板** | [02_JS逆向专项AI提示词库.md](./02_JS逆向专项AI提示词库.md) |
| **普通静态/API/监听单提示词与接单边界** | [00_AI辅助做单总指南与适用边界.md](./00_AI辅助做单总指南与适用边界.md) · [01_全场景接单提示词模板库.md](./01_全场景接单提示词模板库.md) |
| **前端发包/异步调试 & 算法识别保姆级详解** | [03_前端发包与异步调试保姆级详解.md](../02_js_reverse/docs/03_前端发包与异步调试保姆级详解.md) · [04_加密算法识别与参数定位实战手册.md](../02_js_reverse/docs/04_加密算法识别与参数定位实战手册.md) |
| **发给 AI 前的 3 个必备命令行体检神器** | [crypto_identifier.py](../02_js_reverse/toolkit/crypto_identifier.py) · [diff_debugger.py](../02_js_reverse/toolkit/diff_debugger.py) · [run_all_cases.py](../02_js_reverse/tools/run_all_cases.py) |
| **6 大案例配套可运行靶场（L6–L11）** | [L6 动态Header HMAC](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · [L7 动态公钥+RSA分段](../02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/README.md) · [L8 国密SM2/3/4](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [L9 OB+AST还原](../02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/README.md) · [L10 Proxy补环境](../02_js_reverse/cases/L10_proxy_env_patch_lab/README.md) · [L11 本地WS RPC](../02_js_reverse/cases/L11_local_rpc_ws_lab/README.md) |
| **入门基础 5 案例（L1–L5）与工具总入口** | [02_js_reverse/README.md](../02_js_reverse/README.md) · [02_小白零基础入门到实战阶梯教程.md](../02_js_reverse/docs/02_小白零基础入门到实战阶梯教程.md) |
