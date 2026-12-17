# 会话交接与项目总览（新会话可直接导入）

> **给新会话 AI 的快速导入说明**：
> 如果用户新开会话并让你读取本文件，请直接继承以下**项目路径、环境真值、已完成资产、已踩坑记录与用户偏好**，无需重复摸底。

---

## 一、核心项目与本机环境真值

| 项目项 | 实际路径 / 状态 |
| :--- | :--- |
| **主工作项目（纯英文路径）** | `F:\study-python\crawler-order-starter`（所有新单与代码一律写在这里） |
| **旧备份目录（勿继续写入）** | `F:\study-python\爬虫\01_order_starter`（仅保留作历史备份） |
| **课程资料与 4 篇指南文档** | `F:\study-python\爬虫\` 及 `F:\study-python\爬虫\00_课程总结与接单实战指南\` |
| **Python 虚拟环境** | `F:\study-python\crawler-order-starter\.venv\Scripts\python.exe`（`Python 3.12.12`，核心 21/21 库全通过 + `pillow==13.0.0`） |
| **已验证本机运行时** | Chrome 浏览器、Node.js（`v22.21.1`）、Docker 引擎、uv、PyCharm 2025.2 |
| **操作系统与 Shell** | Windows / PowerShell 5.1（**禁止使用 `&&` 和 `||`**，需用 `;` 分隔命令） |

### 已修复的本机工具问题（无需重复排查）
1. **PyCharm 2025.2 启动卡死问题已根治**：清理了 9.4 GB 损坏/膨胀的 VFS 与索引缓存，调大 `-Xmx6144m`，禁用报错刷屏的 `com.intellij.ml.llm`，关闭 `reopenLastProject`，已在纯英文目录 `F:\study-python\crawler-order-starter` 下验证运行流畅。
2. **`curl_cffi` 中文路径 SSL `curl: (77)` 报错已根治**：一方面已将项目迁至纯英文目录，另一方面在 `utils/http_client.py` 内置 `_resolve_ascii_ca_bundle()` 兜底。

---

## 二、用户工作模式与必须遵守的硬约束

1. **工作定位**：用户以 **“借助 AI 完成爬虫商业接单”** 为主，重点关注接单可行性评估、稳定交付（源码 + 清洗后的美化 Excel/CSV + 数据质量报告 + 必要图片附件）。
2. **控制台输出铁律（用户明确要求）**：**严禁把原始 HTTP 响应头、`set-cookie`、`x-tt-trace-*`、整段 JSON 或大段 HTML 直接打印到控制台！** 调试原始包一律写入临时/scratch 文件，控制台只输出 3~6 行精简摘要。
3. **合规与反爬边界**：绝不尝试绕过、破解或代劳验证码（滑块/点选/图形/Turnstile/reCAPTCHA）、强 WAF 人机验证（如字节 `waf_js_verify_v2`）或鉴权访问控制。遇到此类拦截直接如实告知并判定为红灯/受阻，不死磕违规绕过。
4. **安全打包铁律**：对外交付源码时必须使用 `python tools/package_delivery.py --mode source --task <任务名>`，自动剔除 `.env`、`.venv`、`logs/`、`prompts/`、`scrape_center_benchmark/` 与本文件 `SESSION_HANDOFF.md`。

---

## 三、本次会话已完成的 6 大成果

### 1. 25 讲爬虫课程全量审计与 4 篇实战指南
位于 `F:\study-python\爬虫\00_课程总结与接单实战指南\`：
- `00_总览与快速导航.md`
- `01_课程体系全景总结.md`（覆盖 01–25 讲全部知识点、站点与接单差距）
- `02_接单开发环境准备清单.md`
- `03_爬虫接单与交付全流程SOP.md`

### 2. 商业爬虫接单脚手架 v2.0（`F:\study-python\crawler-order-starter`）
- **三引擎基类**（`spiders/base_template.py`）：
  - `BaseOrderSpider`：同步引擎（`curl_cffi` TLS 指纹伪装 + `tenacity` 重试 + 随机限速 + 代理池）
  - `BaseAsyncOrderSpider`：高并发异步引擎（`aiohttp` + `Semaphore` + `aiofiles` 批量下媒体）
  - `BaseBrowserOrderSpider`：浏览器监听引擎（`DrissionPage` `listen` 拦截接口）
- **工程化底座**（`utils/`）：`http_client.py`、`async_client.py`、`browser_client.py`、`proxy_pool.py`、`cleaners.py`、`logger.py`、`storage.py`（JSONL 断点续爬 + `utf-8-sig` CSV + 美化 Excel + `_数据质量报告.txt` + 可选 MySQL/Mongo 入库）。
- **效率工具**（`tools/`）：`new_order.py`（一键生成新单模板）、`package_delivery.py`（一键安全打包数据/纯净源码）。
- **统一入口**（`main.py`）：已注册 `ssr1`、`spa1`、`bili_miku`，支持 `--pages`、`--concurrency`、`--export-only`、`--no-export`。

### 3. AI 辅助接单提示词与绿/黄/红灯判定库（`prompts/`）
- `prompts/00_AI辅助做单总指南与适用边界.md`（含真实红灯案例清单）
- `prompts/01_全场景接单提示词模板库.md`（按评估、写码、排错、清洗交付分场景封装）

### 4. `scrape.center` 全站 54 案例基准测试（`scrape_center_benchmark/`）
- 全量实测结果：**34/34 个含数据 Web 案例全部成功采集**（含 SSR/SPA/JS 混淆/AES/WASM/字体反爬/CSS 偏移/WebDriver 检测等）；1 个纯前端登录演示（`login1`）；8 个验证码案例按规范跳过；11 个 Android APK 已记录下载信息。
- 汇总表：`scrape_center_benchmark/output/scrape_center_54案例全测_交付数据.xlsx`。

### 5. 真实红灯评估实战：懂车帝二手车（`dongchedi.com`）
- 实测结果：直接请求与接口触发字节跳动 WAF 人机校验（`waf-reject-reason: waf_js_verify_v2`），属于典型红灯场景，已依规停止并记录为接单评估反面教材。

### 6. 真实完整接单演练：B站会员购《初音未来》手办全量采集（`bili_miku`）
- **目标页**：`https://mall.bilibili.com/act/aicms/hzyqwaYvv.html`
- **源码**：`spiders/order_bili_miku.py`（`python main.py --spider bili_miku` 一键复跑）
- **实现机制**：动态提取 `window.__initialState` 中 11 个商品模块 `taskId`，调用公开接口 `show.bilibili.com/api/selection-c/v2/items/cardList` 分页扫描 273 款去重商品，精准筛选 **76 款初音未来手办**（比例/景品/Q版/可动），并异步下载 76/76 张高清原图（63.3 MB，0 损坏）且自动在 Excel 左侧嵌入 76 张缩略图。
- **交付物**：
  - `output/order_bili_miku_交付数据.xlsx`（218.8 KB，含 76 张预览图）
  - `output/order_bili_miku_交付数据.csv`
  - `output/order_bili_miku_数据质量报告.txt`（核心字段 100.0% 完整）
  - `output/order_bili_miku_images/`（76 张高清原图）

---

## 四、已踩过的关键技术坑（新会话直接复用经验）

1. **`DrissionPage 4.x` 的 `page.run_js()`**：传箭头函数必须写成 `"return (() => { ... })();"`，否则返回 `None`。
2. **`DrissionPage` 开启 `no_imgs=True` 时**：卡片高度可能为 `0px`，等待元素要用 `page.wait.eles_loaded(...)`，不要用 `ele_displayed(...)`。
3. **Windows Excel 打开 CSV 乱码**：一律使用 `encoding="utf-8-sig"`（`DataExporter` 已默认处理）。
4. **openpyxl 插入图片内存缓冲**：使用 `BytesIO` 传给 `XLImage(buf)` 时，必须把 `buf` 保持打开直到 `wb.save()` 执行完毕后再统一关闭。
5. **B站会员购 AICMS 活动页通用套路**：页面 HTML 含 `window.__initialState`，商品数据由 `modules` 中的 `h5-goods-card` / `h5-feeds-goods-card` 的 `taskId` 驱动，接口为 `GET https://show.bilibili.com/api/selection-c/v2/items/cardList`，价格单位直接为“元”，图片 CDN 需补 `https:` 且建议带 `Referer: https://mall.bilibili.com/`。

---

## 五、25 讲课程：值得再人工观看的视频清单（按 AI 辅助接单 ROI 排序）

> **筛选原则**：你以**借助 AI 写代码接单**为主，纯语法和样板代码（XPath/BS4/正则/基础 requests/基础建表/Scrapy 模板）AI 写得又快又准且脚手架已封装；真正值得花时间亲眼看的视频，是 **AI 替代不了的“抓包定位直觉、架构选型、付费资源配置、加密排查流程和线上部署排坑”**。

### 【P0 强烈推荐亲眼看 — 5 讲核心，直接决定接单成功率】

| 优先级 | 对应课次 | 重点看什么（不用死背代码） | 为什么 AI 替代不了 |
| :---: | :--- | :--- | :--- |
| **1** | **第 16 讲《自动化测试框架 - 3（DrissionPage）》** | `ChromiumPage` 接口监听（`page.listen.start()`/`wait()`/`steps()`）、等待策略、多标签/iframe 切换 | **接单性价比第一！** 遇到带前端签名、但量级几百~几万条的急单，用浏览器直接拦明文 JSON 响应是降维打击；你必须懂原理才能指挥 AI 选型并在需要人工登录时接管。 |
| **2** | **第 03 讲《requests模块 - 2》**（可顺带扫一眼第 02 讲 F12 抓包段） | 浏览器 F12 看懂 `Headers`、`Cookie`/`Session` 会话保持、重定向 `history`、POST 表单 `data` vs `json` 载荷区别 | AI 看不到你浏览器里真实的 Network 面板；你能否准确从 F12 找到真正吐数据的接口并喂给 AI，直接决定 80% 单子的成败。 |
| **3** | **第 17 讲《IP代理池》** | 免费 vs 付费短效/独享隧道代理差异、代理 API 提取、账密认证、验活逻辑 | 接单真金白银花在代理上；你得自己知道什么时候该买代理、买哪种套餐、怎么配到 `.env` 以及如何把代理成本算进客户报价。 |
| **4** | **第 21 讲《scrapy框架 - 基础操作-4》** | **重点看前半段**：如何发现响应是加密的、如何定位 AES-ECB 解密点并在中间件调用 JS 透明解密；再看 `Redis` 去重与 `JOBDIR` 断点续爬 | 亲眼走通一遍“抓包见密文 → 找解密 JS → 喂给 AI 还原”的完整链路，以后遇到加密单才敢报价、知道给 AI 截哪段代码。 |
| **5** | **第 24 讲《scrapy项目部署》** | Ubuntu 服务器初始化、数据库远程访问、`scrapyd` / `gerapy` 部署与定时调度 | 如果你要接**长期监控/定时更新类高客单价单**，Linux 权限、安全组、后台常驻和定时任务必须亲眼看过一遍排坑过程。 |

### 【P1 按需倍速跳看 — 接到对应类型单子时再看】

| 课次 | 只看哪一段 | 适用接单场景 |
| :--- | :--- | :--- |
| **第 09 讲《数据存储 - 3》** | 只看后半段 **MongoDB + Redis MD5 去重思路**（约 20 分钟） | 客户明确要求入库且支持每天增量去重时 |
| **第 13 讲《并发爬虫 - 4》** | 1.5x 速览三种并发架构选型 + **务必精读压缩包内的《逆向反爬技术汇总.md》** | 批量下载几百上千张图/PDF，以及快速识别瑞数/Akamai/极验等高危反爬 |
| **第 20 讲《scrapy框架 - 基础操作-3》** | 只看 **下载中间件 `DownloaderMiddleware` 拦截请求/响应的流程位置** | 审核 AI 生成的 Scrapy 中间件代码时能一眼看出对错 |
| **第 25 讲《feapder框架》** | 只看后半段 **`render=True` + `browser.xhr_json()` 混合采集演示** | 既要高速发包又要局部渲染拦接口的中型单 |
| **第 22–23 讲《scrapy-redis 分布式》** | 先不看；真正接到**十万~百万级多机并发大单**再补看 | 超大规模分布式采集单 |

### 【P2 可以直接跳过 — 交给 AI 与脚手架】
- **第 01、02 讲（基础语法部分）**：`requests.get`、状态码、基础编码，脚手架已封装。
- **第 04、05、06 讲（XPath / BS4 / jsonpath / 正则语法）**：直接把 HTML/JSON 样本给 AI 生成解析代码即可。
- **第 07、08 讲（CSV/JSON/MySQL 基础读写 SQL）**：脚手架 `DataExporter` + `MySQLSink` 已标准化封装。
- **第 10、11、12 讲（协程底层原理与语法推导）**：直接复用 `BaseAsyncOrderSpider` 即可，无需手写底层事件循环。
- **第 14、15 讲（Selenium 基础操作）**：接单场景几乎已被 `DrissionPage`（第 16 讲）全面替代。
- **第 18、19 讲（Scrapy 基础建项目/Item/Pipeline 样板）**：AI 生成样板极快，遇到再查即可。

### 【课外建议额外补齐的 2 项高价值能力（本套基础课未深入讲）】
1. **Chrome DevTools 抓包与 JS 断点搜索基本功**（`Ctrl+Shift+F` 搜加密参数名、XHR/fetch 断点、看 Initiator 调用栈）——你会把目标 JS 函数找出来发给 AI，AI 就能帮你翻译成 Python。
2. **接单前 3 分钟“红黄绿灯”快速试探习惯**（详见 `prompts/00_AI辅助做单总指南与适用边界.md`）——先用脚手架测一页，确认无强 WAF/验证码后再正式报价开工。

---

## 六、新会话推荐开场提示词（直接复制使用）

```text
请先读取 F:\study-python\crawler-order-starter\SESSION_HANDOFF.md 恢复全部上下文与规范约束（特别注意：不在控制台打印原始请求头/Cookie/大段 HTML，所有新脚本写在 F:\study-python\crawler-order-starter 下）。

接下来我要做的新任务是：
【把你的新目标网址、需要字段、数量要求和交付格式写在这里】
```
