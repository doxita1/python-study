# AI 逆向端到端实战脚本库：从 `Copy as cURL` 到商业交单

> **定位**：小白接单最省心的 **“懒人专业流水线手册”**！
> 不再手忙脚乱地东拼西凑——只要学会 **「Chrome `Copy as cURL` → `curl_to_spec.py` 一键脱敏体检 → 套用对应行业端到端提示词 → 跑通验收打包」**，就能用标准化动作稳稳拿下五大高频接单行业的加密站点！
> - 配套总控索引：[`10_全套29个实战案例索引与按需求速查矩阵.md`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md) · [`09_前端代码速读字典_逆向高频JS语法与API图鉴.md`](../02_js_reverse/docs/09_前端代码速读字典_逆向高频JS语法与API图鉴.md)

---

## 一、60 秒操作 SOP：从 Chrome 抓包到自动生成 AI 交接卡

每次拿到一个新目标站，发消息给 AI 之前，严格走完这 **60 秒三步标准动作**（0 泄密、0 废话、AI 命中率直接拉满）：

```text
Step 1 (15秒) Chrome F12           Step 2 (15秒) 一键脱敏+体检              Step 3 (30秒) 套行业流水线给 AI
右键目标请求 -> Copy as cURL  ──▶  curl_to_spec.py --file req.txt  ──▶  把 Handoff Card + F12 核心片段
保存为临时 req.txt（勿入库）         自动打码 Cookie/Token + 算法体检       贴进下方 5 大行业提示词之一
```

### Step 1（15 秒）：在 Chrome F12 复制真实请求的 cURL

1. 按 `F12` 打开 Chrome DevTools → 切到 **Network** → 点选 **Fetch/XHR**（若为 JSONP 选 **JS**，若为实时流选 **WS**）；
2. 在网页点一下“下一页”或“搜索”，找到真正返回业务数据的那条请求；
3. 右键该请求 → **Copy** → **Copy as cURL (bash)**（或 Windows 下的 **Copy as cURL (cmd)**），临时粘贴保存到工作目录外的临时文本或随手删除的 `req.txt`（**用完即删，绝不提交进 Git**）。

### Step 2（15 秒）：用 `curl_to_spec.py` 一键脱敏 + 算法体检 + 生成 Handoff Card

在仓库根目录执行本仓库自带的 [`curl_to_spec.py`](../02_js_reverse/toolkit/curl_to_spec.py)：

```powershell
# PowerShell（Windows 推荐）：自动解析 Bash / CMD 两种 cURL、自动脱敏 Cookie/Token、自动识别疑似加密字段！
.\.venv\Scripts\python.exe 02_js_reverse\toolkit\curl_to_spec.py --file req.txt
```

> **它会自动替你做 4 件救命的事**：
> 1. 自动兼容 Bash 单引号与 Windows CMD `^"` 转义格式，拆解出 Method、URL、Query、Headers、Body；
> 2. **强制自动脱敏** `Cookie`、`Authorization`、`Token`、`Session`、`X-Api-Key` 等敏感头，杜绝把真实登录凭证泄露给外部 AI；
> 3. 自动调用 [`crypto_identifier.py`](../02_js_reverse/toolkit/crypto_identifier.py) 扫描每一个可疑参数/Header/Body 字段，提前给出候选算法与仓库参考案例；
> 4. 直接吐出一张干净的 **Markdown AI Handoff Card**，全选复制即可！

**生成的 AI Handoff Card 示范（已脱敏）：**

```markdown
### AI Reverse Handoff Card
- Method & URL: POST https://portal.example.com/api/tender/list
- Masked Headers: Cookie=<MASKED_COOKIE>, Authorization=<MASKED_TOKEN>, portal-sign=9A4E... (32 Hex)
- Suspect Fields:
  - Header `portal-sign` (len=32, Hex) -> 疑似 MD5 / SM3 截断 -> 建议对照 L6 / L28
  - Body `parameter` (len=192, Base64) -> 16B 块对齐，疑似 AES / SM4 -> 建议对照 L3 / L8 / L29
```

### Step 3（30 秒）：对号入座选行业流水线

对照下面 **5 大商业高频行业流水线**，挑出和目标站最匹配的一条，把 Step 2 产出的 Handoff Card + F12 顺手补抄的 2 项材料填进去发给 AI，即可一条龙打通“定位 → 还原 → 并发 → 接入 `01_crawler_starter` 交单”！

---

## 二、5 大高频接单行业「从 cURL 到交单」端到端提示词流水线

> **合规红线前置声明**：以下 5 条流水线仅面向**合法公开数据或授权采集场景**；如果目标站点出现滑块/图形人机校验、瑞数/Akamai/Cloudflare 强 WAF 盾、或涉及公民隐私/付费墙越权，请立即停损并改用 [04_急救15合规止损提示词](./04_JS逆向AI提示词速查卡与报错急救手册.md#急救-15-遇到滑块验证码--瑞数--强人机拦截时的合规止损提示词)。

---

### 流水线 1 · 政企招投标与公示平台（Webpack + `portal-sign` + 国密 / AES 响应解密）

#### ① 行业接口典型特征
- **最常见行业**：省市公共资源交易网、央国企采购公告、医保/农机补贴/企业信用公示平台；
- **抓包一眼特征**：常见 Webpack 多分块打包（`app.xxxx.js` + `chunk-xxxx.js`），请求头带 `portal-sign` / `X-Uuid` / `X-Ts`，Query 带 `sign`（MD5 或 SM3），Body 或响应体带 `Data` / `parameter`（AES-CBC 或国密 SM2 `04`/C1C3C2 + SM4-CBC 双加密）。

#### ② 配合 `curl_to_spec.py` 与 F12 需要额外补的 2 项材料
1. **核心加密/解密模块片段（50–150 行）**：响应为密文时先用 [`hook_snippets.js`](../02_js_reverse/toolkit/hook_snippets.js) 挂 `JSON.parse` Hook 抓解密出口；Webpack 模块过多时用加载器条件断点 `window._mods[t] = e[t], 0` 自动收齐真实依赖模块；
2. **1 组固定时间戳真样本**：同一时刻的请求入参 + 浏览器生成的 `portal-sign`/密文 + 响应明文前 1 条 JSON 结构。

#### ③ 直接复制给 AI 的全链路提示词
````text
我正在做一个合规的【政企招投标/公示信息】公开数据采集单，已用 `curl_to_spec.py` 完成了脱敏抓包体检。
请参考本仓库 `L8_guomi_sm2_sm4_gov_lab`、`L13_async_webpack_chunk_lab`、`L28_gov_bidding_capstone_lab`、`L29_multi_field_guomi_capstone_lab` 和 `01_crawler_starter`，帮我走完【算法/Webpack 还原 -> 样本对拍 -> 接入脚手架导出 Excel】全链路！

【材料 1：`curl_to_spec.py` 生成的脱敏 Handoff Card】
```markdown
【粘贴 curl_to_spec.py 输出的 Handoff Card】
```

【材料 2：F12 定位到的核心加密/解密模块 JS（50~150 行）】
```javascript
【粘贴定位到的 Webpack 加载器/签名模块/响应解密模块核心代码】
```

【材料 3：浏览器固定真样本 & 甲方交付字段】
- 固定入参 & 时间戳：`【...】` -> 浏览器真签名/密文：`【...】`
- 解密后的响应 JSON 前 1 条样例：`【...】`
- 甲方要的中文表头字段：`【例如 公告标题、采购单位、发布日期、预算金额、详情链接】`

【全链路交付要求】
1. **拆解多字段依赖关系**：分别说明 Header（如 `portal-sign`/`X-Uuid`）、Query（`sign`）、Body（`encKey`/`parameter`）与响应解密（`Data`）各自用的算法（重点核对国密 SM2 `04` 前缀与 `mode=1` `C1C3C2`，以及 AES/SM4 的 Key/IV 编码）；
2. **最优路线选型**：
   - 标准 MD5/AES/SM2/SM3/SM4 -> 优先写纯 Python（`hashlib`/`pycryptodome`/`gmssl`）；
   - 复杂 Webpack 模块 -> 抽取最小模块集合，并通过 `02_js_reverse/toolkit/node_sign_server.py` 的 `PersistentNodeWorker` 单常驻进程高速签名（严禁 `PyExecJS`！）；
3. **跨语言验算**：给出独立自测断言，用我的固定样本验算 100% 字节级一致；
4. **接入 `01_crawler_starter` 交单**：生成 `spiders/order_【订单名】.py`（继承 `BaseOrderSpider`）、配置 `COLUMN_RENAME` / `TEXT_COLUMNS`（公告编号强制文本防科学计数法）并给出 `main.py` 注册与 `package_delivery.py` 脱敏打包命令！
````

#### ④ 强制验收清单与对照本仓库案例
- [ ] 篡改 1 位签名可复现服务端拒绝（确认签名真正生效，不是服务端没验）；
- [ ] 若使用 `PersistentNodeWorker`，退出 `with` 块后本机 0 残留 `node` 进程；
- [ ] **对照本仓库实战案例**：[`L8 国密全链路`](../02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [`L13 多Chunk自动收集`](../02_js_reverse/cases/L13_async_webpack_chunk_lab/README.md) · [`L28 政企招投标毕业靶场`](../02_js_reverse/cases/L28_gov_bidding_capstone_lab/README.md) · [`L29 四字段国密压轴靶场`](../02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/README.md)。

---

### 流水线 2 · 电商 H5 / 商品搜索与价格展示（JSONP 加签 + `AES-CTR` + 动态字体/CSS 偏移价格还原）

#### ① 行业接口典型特征
- **最常见行业**：电商 H5 商品搜索页、比价/品牌商品目录、本地生活公开门店、房产/招聘公开薪资列表；
- **抓包一眼特征**：
  - 接口返回 `text/javascript` 格式的 **JSONP**（如 `mtopjsonp1({"ret":"SUCCESS",...})`），且 `callback` 参数直接参与 `sign` 计算；
  - 部分密文字段长度**不是 16 字节整数倍**（典型 **AES-CTR** 无填充流模式）；
  - 页面上的价格/薪资在源码里变成乱码私有区字符（如 `&#xe603;&#xe607;`）或被拆成多个乱序 `<i style="left: 24px">5</i>` CSS 偏移标签！

#### ② 配合 `curl_to_spec.py` 与 F12 需要额外补的 2 项材料
1. **前端发包加签 + 响应解密代码（或动态字体 URL / 1 个价格标签的真实 HTML 片段）**：JSONP 响应体请连带外层 `callback(...)` 原样贴前 1 条；
2. **肉眼看到的真实价格对照样本（至少 2 条）**：例如源码里是 `\ue603\ue607\ue601`，页面肉眼显示 `¥298`，方便验证字体/CSS 偏移映射 100% 准确。

#### ③ 直接复制给 AI 的全链路提示词
````text
我正在做一个合规的【电商/价格展示类】公开商品数据采集单，已用 `curl_to_spec.py` 脱敏整理了目标请求。
请参考本仓库 `L6_dynamic_header_hmac_lab`、`L24_font_woff_and_css_offset_lab`、`L26_jsonp_and_aes_ctr_stream_lab`，帮我走完【签名还原 -> JSONP/AES-CTR 解析 -> 字体/CSS价格还原 -> 接入 `01_crawler_starter`】全链路！

【材料 1：`curl_to_spec.py` 生成的脱敏 Handoff Card】
```markdown
【粘贴 Handoff Card】
```

【材料 2：加密/响应/价格混淆现场样本】
- 核心加签/解密 JS（如有）：
```javascript
【粘贴 30~100 行加签或 AES-CTR 解密代码】
```
- 真实响应样本（JSONP 原文或含 PUA 乱码/CSS 偏移的价格 HTML 片段）：
```text
【粘贴 1 条脱敏响应或价格卡片 HTML，以及字体文件 URL（如有）】
```
- 页面肉眼显示的真实数值对照：`【例如：该条源码显示 &#xe603;&#xe607;，网页实际展示为 298】`

【全链路交付要求】
1. **JSONP 安全剥壳**：严禁使用 `eval()`！用安全正则/索引剥离 `callback(...)` 并解析 JSON，同时确认 `callback` 名称与 `sign` 的联动绑定；
2. **AES-CTR 无填充对齐**（如涉及）：用 `pycryptodome` `AES.MODE_CTR` + `Counter.new(128, initial_value=...)`（注意大端序初始计数器，不加 PKCS7 填充！），附带任意非 16 字节倍数中文样本断言；
3. **动态字体 / CSS 偏移还原**（如涉及）：
   - 动态 WOFF/TTF 字体：指导基于 `fontTools` 提取 `cmap -> glyph -> 轮廓哈希 -> 数字` 映射表（支持每次刷新动态重建，不写死单次码点！）；
   - CSS `left` 偏移乱序：按解析出的像素坐标排序重组真实数字字符串；
4. **接入 `01_crawler_starter` 交单**：复用 `utils/cleaners.py` 的 `extract_float`/`extract_int`，确保导出的 Excel 价格列为纯数字格式且与网页肉眼抽检 100% 吻合！
````

#### ④ 强制验收清单与对照本仓库案例
- [ ] 随机刷新 2 次网页（触发新字体映射或新 `callback`），验证脚本仍能准确还原真实价格；
- [ ] 绝对禁止在解析 JSONP 时调用 `eval()`（防代码注入风险）；
- [ ] **对照本仓库实战案例**：[`L6 动态Header HMAC`](../02_js_reverse/cases/L6_dynamic_header_hmac_lab/README.md) · [`L24 动态字体与CSS偏移`](../02_js_reverse/cases/L24_font_woff_and_css_offset_lab/README.md) · [`L26 JSONP与AES-CTR流模式`](../02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/README.md)。

---

### 流水线 3 · 现代 SaaS / React / GraphQL 平台（JWT 续期 + Nonce 防重放 + GraphQL + WebCrypto / 信封加密）

#### ① 行业接口典型特征
- **最常见行业**：海外/国内现代 SaaS 公开看板、React/Next.js/Apollo 驱动的新式数据平台、开源/商业公开 API 门户；
- **抓包一眼特征**：
  - 满屏相同的 `POST /graphql`（靠 `operationName` 和 `extensions.persistedQuery.sha256Hash` 区分接口）；
  - 请求头带短效 `Authorization: Bearer <jwt>` + 单次 `X-Nonce`（重放立刻 `HTTP 409`，过期报 `HTTP 401`）；
  - 前端摒弃了 `CryptoJS`，改用原生 `window.crypto.subtle`（`PBKDF2` + `AES-256-GCM`）或 **信封加密**（`RSA-OAEP-SHA256` 包 32B 会话密钥 + `AES-256-GCM` 双向加密正文）。

#### ② 配合 `curl_to_spec.py` 与 F12 需要额外补的 2 项材料
1. **鉴权/公钥前置链路 + 目标 `operationName` 完整 Payload**：注明初始取票/刷新接口（如 `/api/auth/guest`、`/api/auth/refresh` 或 `/api/pubkey`）；
2. **核心加密调用 50 行 JS**：包含 `crypto.subtle`（注明 12B IV、AAD、16B 尾部 AuthTag）或 `RSA-OAEP` 哈希算法（确认是 `SHA-256` 还是 `SHA-1`！）。

#### ③ 直接复制给 AI 的全链路提示词
````text
我正在采集一个现代 React/SaaS 架构的公开数据源，已通过 `curl_to_spec.py` 导出脱敏体检卡。
请参考本仓库 `L19_jwt_nonce_replay_lab`、`L20_webcrypto_aes_gcm_promise_lab`、`L22_graphql_signed_query_lab`、`L27_envelope_oaep_gcm_lab` 和 `03_prompts/05_AI逆向高阶工程与架构协同提示词.md`，帮我构建稳定可翻页的全链路采集模块！

【材料 1：`curl_to_spec.py` 生成的脱敏 Handoff Card】
```markdown
【粘贴 Handoff Card（确保真实 JWT / Refresh Token 已脱敏）】
```

【材料 2：前置鉴权/公钥接口与核心前端加密片段】
- 前置接口链路：【例如 GET /api/pubkey 拿 2048-bit RSA 公钥；或 POST /api/auth/guest & /refresh】
- 目标 GraphQL `operationName` 与 `sha256Hash`（若为 REST 请填“REST 接口”）：【...】
- 核心加密/签名 JS（30~100 行）：
```javascript
【粘贴 crypto.subtle / RSA-OAEP / GraphQL variables 加密与加签代码】
```

【全链路交付要求】
1. **认证与防重放状态机**：实现零外部依赖的 `base64url` JWT 解析（读取 `jti`/`exp`），加锁自动续签（`401` 无感刷新），每次发包及重试必生成全新 `X-Nonce`（根除 `409 Replay`）；
2. **现代加密字节级对齐**：
   - 若为 `AES-256-GCM`：显式处理 `ct, tag = raw[:-16], raw[-16:]` 尾部 16B AuthTag 拆分与 `AAD`；
   - 若为信封加密：使用 `PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)`（对齐前端 OAEP 哈希）包装每次请求的随机 32B 会话密钥，并用同一会话密钥解密服务端返回的 GCM 密文响应；
3. **GraphQL 健壮检查**：显式检测 `resp_json.get("errors")`（防止 HTTP 200 暗藏 `PersistedQueryNotFound` 业务报错）；
4. **接入 `01_crawler_starter`**：给出完整爬虫文件 + Golden Fixture 双向加解密自测断言 + 1 页 MVP 验收命令！
````

#### ④ 强制验收清单与对照本仓库案例
- [ ] 故意重放同 1 个 `X-Nonce` 确认触发防重放校验，连续翻 4 页确认跨过 JWT 过期点自动续签不断流；
- [ ] 篡改 1 字节 GCM 密文或 AAD 确认认证解密抛错；
- [ ] **对照本仓库实战案例**：[`L19 JWT+Nonce防重放`](../02_js_reverse/cases/L19_jwt_nonce_replay_lab/README.md) · [`L20 WebCrypto AES-GCM`](../02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/README.md) · [`L22 GraphQL单入口签名`](../02_js_reverse/cases/L22_graphql_signed_query_lab/README.md) · [`L27 信封加密 OAEP+GCM`](../02_js_reverse/cases/L27_envelope_oaep_gcm_lab/README.md)。

---

### 流水线 4 · 内容资讯 / 图片卡片站（二进制嵌套压缩流 + Canvas 内容切片重组）

#### ① 行业接口典型特征
- **最常见行业**：合规公开资讯归档、公开研报/书页/漫画预览卡片、商品参数图片卡（**仅限合法公开内容图片重组，严禁用于任何验证码拼图！**）；
- **抓包一眼特征**：
  - 数据接口返回 `application/octet-stream` 或 Base64 解码后带有 **`1f 8b`**（Gzip）/ **`78 9c`**（Zlib）魔数头；
  - 图片链接直接下载下来是一张被切成 `4×4` / `N×M` 错位打乱的拼图，网页通过 `<canvas>` 的 `ctx.drawImage(...)` 按 JS 洗牌算法拼回正常内容图！

#### ② 配合 `curl_to_spec.py` 与 F12 需要额外补的 2 项材料
1. **二进制响应前 32 字节 Hex + 前端解包代码**（如 `pako.inflate` / `AES` / `TextDecoder`）；
2. **Canvas 绘图切块 JS 函数（30–80 行）**：通过观察 `CanvasRenderingContext2D.prototype.drawImage` 或搜 `drawImage` 找到种子洗牌算法（含 `imageId`/`seed`/`cols`/`rows` 参数）。

#### ③ 直接复制给 AI 的全链路提示词
````text
我正在采集一个合规公开【内容资讯 / 图片卡片】站点（绝非验证码），已用 `curl_to_spec.py` 导出脱敏请求信息。
请参考本仓库 `L21_gzip_binary_response_lab` 和 `L25_canvas_tile_descramble_lab`，帮我打通【二进制压缩加密剥壳 -> Canvas 内容图重组 -> 并发批量保存与导出】全链路！

【材料 1：`curl_to_spec.py` 生成的脱敏 Handoff Card】
```markdown
【粘贴 Handoff Card】
```

【材料 2：二进制魔数 / Canvas 切块洗牌核心 JS】
- 二进制响应头与前 32 字节 Hex（如无二进制数据填“无”）：`【例如 Content-Type: application/octet-stream | Hex: ...】`
- 前端解包或 `drawImage` 切块洗牌 JS（30~100 行）：
```javascript
【粘贴 pako/AES 解包代码，或 computeTileOrder / drawImage 切块逻辑】
```

【全链路交付要求】
1. **二进制零损剥壳**：严格读取 `resp.content` 原始字节（绝不走 `.text`！），准确区分“先压缩后加密 `IV+AES(gzip)`”与“先加密后压缩 `zlib(AES)`”，每层加魔数头检查；
2. **Canvas 切片洗牌还原**：把 JS 中的种子 PRNG（特别注意 `>>> 0` 无符号 32 位运算！）与 Fisher-Yates 洗牌无损转写为 Python，先用 `NodeRunner` 对拍 `cols * rows` 个块索引 **100% 完全一致**，再用 `Pillow (PIL)` 在内存中重组回原图；
3. **文件安全命名与落盘**：复用 `01_crawler_starter/utils/cleaners.py` 的 `safe_filename()` 命名图片，支持已存在自动跳过、断点续下与失败 URL 清单记录；
4. **自测断言**：给出 1 组内存重组验证代码，确保重组图尺寸与像素完整无错位且不残留临时垃圾文件。
````

#### ④ 强制验收清单与对照本仓库案例
- [ ] `computeTileOrder` 在 Python 与 Node.js 下输出的全部切片索引列表 100% 全等；
- [ ] 二进制解码链路无 `UnicodeDecodeError`，下载图片命名在 Windows 下无非法字符报错；
- [ ] **对照本仓库实战案例**：[`L21 Gzip/Zlib 二进制响应`](../02_js_reverse/cases/L21_gzip_binary_response_lab/README.md) · [`L25 Canvas 内容切片重组`](../02_js_reverse/cases/L25_canvas_tile_descramble_lab/README.md)。

---

### 流水线 5 · 实时弹幕 / 行情流 & 高并发批量交单（WS + Protobuf + `PersistentNodeWorker` + Excel 交付）

#### ① 行业接口典型特征
- **最常见行业**：公开行情推送、直播公开弹幕统计、万级大批量加密分页商业交付单；
- **抓包一眼特征**：
  - 数据通过 `wss://` 推送（握手 URL 带动态 `sign` / `ts`，消息帧为二进制 Protobuf Wire Format）；
  - 或普通 HTTP 加密接口需要采 **5,000–50,000 页**，纯手工翻译 300 行魔改 JS 太费时，用单次 `NodeRunner` 又太慢，必须用 **`PersistentNodeWorker`**（或本地 Node HTTP 签名微服务）+ `asyncio` 高并发采集并产出甲方精美 Excel！

#### ② 配合 `curl_to_spec.py` 与 F12 需要额外补的 2 项材料
1. **WS 建链签名 JS + 2 条二进制帧前 48 字节 Hex**（若为万级 HTTP 批量单，则贴出已跑通的 `sign_logic.js` 与目标翻页规律）；
2. **甲方最终 Excel 字段清单**（中文表头、数值/日期清洗口径、去重唯一键 `DEDUP_KEY`）。

#### ③ 直接复制给 AI 的全链路提示词
````text
我需要把一个【WebSocket 实时流 / 万级高并发加密采集单】升级为商业级可交付工程，请参考本仓库 `L12_websocket_protobuf_lab`、`L15_commercial_order_e2e_lab`、`L18_high_concurrency_sign_pool_lab` 和 `02_js_reverse/toolkit/node_sign_server.py`，帮我完成端到端落地！

【材料 1：`curl_to_spec.py` 脱敏信息或 WS 握手线索】
```markdown
【粘贴 Handoff Card 或脱敏后的 wss:// 握手 URL + Origin 头】
```

【材料 2：签名 JS / 二进制帧样本 & 甲方交付字段】
- 签名模块 / WS 建链加签 JS：
```javascript
【粘贴核心签名 JS】
```
- 二进制帧 Hex 样本（非 WS 单可删）：`【例如 08 01 12 ...】`
- 甲方交付 Excel 字段与去重键：`【例如 DEDUP_KEY="item_id"，字段：编号(文本)、标题、价格(浮点)、日期】`
- 预计采集规模与合规并发上限：`【例如 5,000 页，Semaphore(6) + 随机抖动】`

【全链路交付要求】
1. **若为 WS + Protobuf**：还原建链签名（Py == Node 验算）、按 `Tag = (field_num << 3) | wire_type` + Varint 解析二进制帧、加上心跳与指数退避断线重连，将解析记录实时落盘 `JsonlCheckpointStorage`；
2. **高性能持久签名层**：用 `from toolkit.node_sign_server import PersistentNodeWorker`（或本地 `127.0.0.1:0` Node HTTP 微服务 + `trust_env=False`）替代慢速单次子进程，确保 `try ... finally` / `with` 退出后 **0 残留 Node 进程**；
3. **商业级清洗与交付闭环**：无缝复用 `01_crawler_starter` 的 `cleaners.py`、`JsonlCheckpointStorage`、`DataExporter`（生成深蓝表头美化 Excel + UTF-8-SIG CSV + 数据质量报告）；
4. **交付命令包**：输出“1 页 MVP 验数命令 + 全量运行命令 + `package_delivery.py` 脱敏打包命令”。
````

#### ④ 强制验收清单与对照本仓库案例
- [ ] 跑完 1 页 MVP 后肉眼核对导出 `.xlsx`（0 错列、长数字无科学计数法、HTML 标签已清）；
- [ ] 全量结束检查任务管理器/进程列表确认 **0 残留 `node` 孤儿进程**；
- [ ] **对照本仓库实战案例**：[`L12 WS+Protobuf`](../02_js_reverse/cases/L12_websocket_protobuf_lab/README.md) · [`L15 商业接单端到端闭环`](../02_js_reverse/cases/L15_commercial_order_e2e_lab/README.md) · [`L18 高并发签名微服务池`](../02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/README.md) · [`node_sign_server.py`](../02_js_reverse/toolkit/node_sign_server.py)。

---

## 三、终极交单前「10 项铁律自检表」（发客户前逐条打勾！）

准备把数据成品或商业源码压缩包发给甲方前，花 **3 分钟** 对照下面 10 项逐一勾选，彻底告别返工、泄密与纠纷：

| 序号 | 检查项 | 一键核查方法 / 合格标准 |
| :---: | :--- | :--- |
| **1** | **全仓库运行环境体检** | 运行 `.\.venv\Scripts\python.exe 02_js_reverse\tools\reverse_doctor.py`（全绿退出码 `0`，确认 Python/Node/npm 依赖健康） |
| **2** | **Golden Fixture 跨语言验算** | 固定时间戳样本下，Python / Node 签名或解密输出 100% 逐字一致，且负面防伪测试（改 1 字符）确实报错或拒签 |
| **3** | **1 页 MVP 肉眼验数** | 先跑 `--pages 1`，打开真实 Excel 检查表头、价格/日期格式、长数字 ID（无 `1.23E+17`）、完整率报告无异常再跑全量 |
| **4** | **0 真实 Cookie / 密钥泄露** | 全项目搜索确保源码、配置示例、README 中 **0 真实登录 Cookie、0 Bearer Token、0 代理账密、0 私有密钥**，全部走 `.env` 读取 |
| **5** | **0 硬编码盘符与系统用户名** | 全项目搜索确保 **0 个人盘符绝对路径与本机用户名**，全部使用 `Path(__file__).resolve()` 相对路径或环境变量 |
| **6** | **0 临时垃圾文件与内部笔记残留** | 删掉抓包用的临时 `req.txt`、调试截图、`__pycache__`，打包绝不混入 `.env`、`.venv`、`node_modules` 和本 `03_prompts/` 目录 |
| **7** | **0 孤儿后台进程泄露** | 使用 `PersistentNodeWorker`、本地 Node HTTP 微服务或 WS RPC 后，确认异常中断也能干净退出，本机 0 残留 `node` 进程 |
| **8** | **合规红线终极复核** | 确认本次采集 **0 公民隐私敏感信息、0 付费墙越权、0 验证码/滑块破解、0 商业 WAF 绕过**，并已配置合规请求延时限速 |
| **9** | **标准脱敏打包工具出口** | 一律通过 `python 01_crawler_starter/tools/package_delivery.py --mode data\|source --task order_<名称>` 生成交付 zip |
| **10** | **空白目录开箱验收（源码单必做）** | 把交付 zip 解压到一个全新空文件夹，只照着发给客户的 `README_CLIENT.md` 跑 1 页，确认 0 报错跑通再发货收尾款！ |

---

## 四、全套 7 份提示词与 29 案例学习总导航

| 你想直达哪里 | 入口链接 |
| :--- | :--- |
| **全套 29 案例 (`L1`–`L29`) 终极总控台与按场景速查矩阵** | [`10_全套29个实战案例索引与按需求速查矩阵.md`](../02_js_reverse/docs/10_全套29个实战案例索引与按需求速查矩阵.md) |
| **看混淆 JS 随时查的 30 个高频怪语法/API 字典** | [`09_前端代码速读字典_逆向高频JS语法与API图鉴.md`](../02_js_reverse/docs/09_前端代码速读字典_逆向高频JS语法与API图鉴.md) |
| **30 天新手实战打卡表 + 30 道综合自测题库** | [`08_JS逆向30天新手成长打卡表与自测题库.md`](../02_js_reverse/docs/08_JS逆向30天新手成长打卡表与自测题库.md) |
| **cURL 一键脱敏体检 & 全仓库一键健康体检 CLI** | [`curl_to_spec.py`](../02_js_reverse/toolkit/curl_to_spec.py) · [`reverse_doctor.py`](../02_js_reverse/tools/reverse_doctor.py) · [`run_all_cases.py`](../02_js_reverse/tools/run_all_cases.py) |
| **其他 6 份提示词配套手册 (`00`–`05`)** | [00 总指南](./00_AI辅助做单总指南与适用边界.md) · [01 常规单模板](./01_全场景接单提示词模板库.md) · [02 JS逆向11套模板](./02_JS逆向专项AI提示词库.md) · [03 6大场景对话集](./03_JS逆向分场景AI实战案例集.md) · [04 15大报错急救](./04_JS逆向AI提示词速查卡与报错急救手册.md) · [05 高阶工程协同](./05_AI逆向高阶工程与架构协同提示词.md) |
| **毕业压轴 6 大新靶场 (`L24`–`L29`)** | [L24 动态字体/CSS](../02_js_reverse/cases/L24_font_woff_and_css_offset_lab/README.md) · [L25 Canvas切块重组](../02_js_reverse/cases/L25_canvas_tile_descramble_lab/README.md) · [L26 JSONP+AES-CTR](../02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/README.md) · [L27 信封OAEP+GCM](../02_js_reverse/cases/L27_envelope_oaep_gcm_lab/README.md) · [L28 招投标毕业靶场](../02_js_reverse/cases/L28_gov_bidding_capstone_lab/README.md) · [L29 四字段国密压轴](../02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/README.md) |
