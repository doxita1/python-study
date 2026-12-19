# 会话交接与项目总览（新电脑 / 新会话可直接导入）

> **给新会话 AI 的快速导入说明**：
> 当用户在新电脑通过 `git clone https://github.com/doxita1/python-study.git` 拉取本仓库并让你读取本文件时，请直接继承以下**多模块目录结构、开发约束、已验证资产与避坑经验**；本文件全部采用**相对当前仓库根目录的路径**，不绑定任何本机盘符。

---

## 一、仓库四大模块布局与新电脑 1 分钟初始化

本仓库采用**多模块编号分层结构**，便于持续沉淀爬虫接单脚手架、JS 逆向实战、AI 提示词与系统教程：

| 模块目录 | 职责 |
| :--- | :--- |
| `01_crawler_starter/` | **商业爬虫接单脚手架 v2.0**（三引擎基类、断点续爬、Excel/CSV/质量报告、建单与安全打包、实战案例） |
| `02_js_reverse/` | **JS 逆向实战模块**（`notes/` 笔记、`algorithms/` 算法对照库、`cases/` 网站逆向案例，后续持续补充） |
| `03_prompts/` | **AI 辅助接单提示词武器库**（绿/黄/红灯边界指南 + 全场景提示词模板） |
| `04_docs/` | **25 讲课程总结与商业接单 SOP 教程**（4 篇完整体系文档） |

### 新电脑克隆后快速初始化
```powershell
# 1. 在仓库根目录创建共享 Python 3.12 虚拟环境并安装核心依赖
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -r 01_crawler_starter/requirements.txt
# （macOS / Linux 解释器路径为 .venv/bin/python）

# 2. 复制脚手架环境变量模板（真实 .env 被 .gitignore 忽略，绝不提交）
copy 01_crawler_starter\.env.example 01_crawler_starter\.env

# 3. 环境自检（核对 21 个核心爬虫库 + Chrome/Node/Docker）
.venv/Scripts/python.exe 01_crawler_starter/check_env.py
```

> **路径建议**：在 Windows 上将本仓库克隆到**纯英文路径**下（避免 `curl_cffi`、Scrapy、PyInstaller、Docker 受中文路径影响）。

---

## 二、用户工作模式与必须遵守的硬约束

1. **工作定位**：用户以 **“借助 AI 完成爬虫商业接单 + 沉淀 JS 逆向与工具教程”** 为主，重点关注接单可行性评估、稳定交付（纯净源码 + 清洗后的美化 Excel/CSV + 数据质量报告 + 必要图片附件）。
2. **控制台输出铁律（用户明确要求）**：**严禁把原始 HTTP 响应头、`set-cookie`、`x-tt-trace-*`、整段 JSON 或大段 HTML 直接打印到控制台！** 调试原始包一律写入临时文件，控制台只输出 3~6 行精简摘要。
3. **合规与反爬边界**：绝不尝试绕过、破解或代劳验证码（滑块/点选/图形/Turnstile/reCAPTCHA）、强 WAF 人机验证（如字节 `waf_js_verify_v2`）或鉴权访问控制。遇到此类拦截直接如实告知并判定为红灯/受阻，不死磕违规绕过。
4. **安全打包铁律**：对外交付爬虫源码时，在 `01_crawler_starter/` 下运行 `python tools/package_delivery.py --mode source --task <任务名>`，自动剔除 `.env`、`.venv`、`logs/`、`output/`、`scrape_center_benchmark/` 等非交付文件。
5. **跨机可移植铁律**：写入仓库的任何文档、提示词或脚本均**禁止硬编码本机盘符、用户名或绝对路径**。
6. **跨平台 Shell 注意**：若在 Windows PowerShell 5.1 下执行命令，不要使用 `&&` 或 `||`，使用 `;` 分隔并检查状态码。
7. **浏览器持久化铁律**：所有浏览器引擎爬虫（`BaseBrowserOrderSpider` 及 `taobao/`、`douyin/` 等独立站点模板）默认开启登录态持久化，统一调用 `01_crawler_starter/config.py` 的 `get_browser_profile_dir("<site>_profile")`（通过 `.env` 的 `BROWSER_PROFILE_ROOT` 隔离到 `output/` 之外），并提供 `--login` 扫码持久化入口。

---

## 三、仓库内已沉淀的 6 大核心资产

### 1. 商业爬虫接单脚手架 v2.0（`01_crawler_starter/`）
- **三引擎基类**（`01_crawler_starter/spiders/base_template.py`）：
  - `BaseOrderSpider`：同步引擎（`curl_cffi` TLS 指纹伪装 + `tenacity` 重试 + 随机限速 + 代理池）
  - `BaseAsyncOrderSpider`：高并发异步引擎（`aiohttp` + `Semaphore` + `aiofiles` 批量下媒体）
  - `BaseBrowserOrderSpider`：浏览器监听引擎（`DrissionPage` `listen` 拦截接口）
- **工程化底座**（`01_crawler_starter/utils/`）：`http_client.py`、`async_client.py`、`browser_client.py`、`proxy_pool.py`、`cleaners.py`、`logger.py`、`storage.py`（JSONL 断点续爬 + `utf-8-sig` CSV + 美化 Excel + `_数据质量报告.txt` + 可选 MySQL/Mongo 入库）。
- **效率工具**（`01_crawler_starter/tools/`）：`new_order.py`（一键生成新单模板）、`package_delivery.py`（一键安全打包数据/纯净源码）。
- **统一入口**（`01_crawler_starter/main.py`）：已注册 `ssr1`、`spa1`、`bili_miku`，支持 `--pages`、`--concurrency`、`--export-only`、`--no-export`。

### 2. JS 逆向模块骨架（`02_js_reverse/`）
- 已预置 `README.md` 与 `notes/`、`algorithms/`、`cases/` 三大子目录，根目录 `.gitignore` 已自动排除 `node_modules/`，后续可直接按案例归档 JS 逆向分析、算法对照模板与 Node/Python 还原脚本。

### 3. AI 辅助接单提示词武器库（`03_prompts/`）
- `03_prompts/00_AI辅助做单总指南与适用边界.md`（含绿/黄/红灯边界与真实红灯案例）
- `03_prompts/01_全场景接单提示词模板库.md`（按评估、写码、JS 逆向还原、排错、清洗交付分场景封装）

### 4. 25 讲课程体系与接单实战教程（`04_docs/`）
- `04_docs/00_总览与快速导航.md`
- `04_docs/01_课程体系全景总结.md`
- `04_docs/02_接单开发环境准备清单.md`
- `04_docs/03_爬虫接单与交付全流程SOP.md`

### 5. `scrape.center` 全站 54 案例基准测试（`01_crawler_starter/scrape_center_benchmark/run_all_cases.py`）
- 历史实测结论：**34/34 个含数据 Web 案例全部成功采集**（含 SSR/SPA/JS 混淆/AES/WASM/字体反爬/CSS 偏移/WebDriver 检测等）；1 个纯前端登录演示（`login1`）；8 个验证码案例按规范跳过；11 个 Android APK 已记录下载信息。

### 6. 真实实战案例（一红一绿）
- **红灯止损案例（懂车帝二手车 `dongchedi.com`）**：直接请求与接口触发字节跳动 WAF 人机校验（`waf-reject-reason: waf_js_verify_v2`），属典型红灯场景，依规止损不硬接。
- **绿灯全量交付案例（B站会员购初音未来手办）**：`01_crawler_starter/spiders/order_bili_miku.py`（在 `01_crawler_starter/` 下执行 `python main.py --spider bili_miku`），动态解析活动页 `window.__initialState` 中 11 个模块 `taskId`，调用公开接口扫描 273 款去重商品并精准筛选 **76 款初音未来手办**，异步下载 76 张高清原图并在 Excel 左侧嵌入 76 张预览缩略图。

---

## 四、已踩过的关键技术坑（新会话直接复用经验）

1. **`curl_cffi` Windows 中文路径 SSL `curl: (77)` 报错**：推荐将项目放纯英文路径；同时 `01_crawler_starter/utils/http_client.py` 已内置 `_resolve_ascii_ca_bundle()` 自动兜底。
2. **`DrissionPage 4.x` 的 `page.run_js()`**：传箭头函数必须写成 `"return (() => { ... })();"`，否则返回 `None`。
3. **`DrissionPage` 开启 `no_imgs=True` 时**：卡片高度可能为 `0px`，等待元素要用 `page.wait.eles_loaded(...)`，不要用 `ele_displayed(...)`。
4. **Windows Excel 打开 CSV 乱码**：一律使用 `encoding="utf-8-sig"`（`DataExporter` 已默认处理）。
5. **openpyxl 插入图片内存缓冲**：使用 `BytesIO` 传给 `XLImage(buf)` 时，必须把 `buf` 保持打开直到 `wb.save()` 执行完毕后再统一关闭。
6. **B站会员购 AICMS 活动页通用套路**：页面 HTML 含 `window.__initialState`，商品数据由 `modules` 中的 `h5-goods-card` / `h5-feeds-goods-card` 的 `taskId` 驱动，接口为 `GET https://show.bilibili.com/api/selection-c/v2/items/cardList`，价格单位直接为“元”，图片 CDN 需补 `https:` 且建议带 `Referer: https://mall.bilibili.com/`。
7. **PyCharm 卡顿排查备忘**：若遇到 PyCharm 启动卡死/高内存，优先排查 VFS/索引缓存膨胀、`vmoptions` 的 `-Xmx` 上限以及异常刷屏的 AI 插件。

---

## 五、25 讲课程：值得再人工观看的视频清单（按 AI 辅助接单 ROI 排序）

> **筛选原则**：以**借助 AI 写代码接单**为主，纯语法和样板代码（XPath/BS4/正则/基础 requests/基础建表/Scrapy 模板）交给 AI 与脚手架；真正值得亲眼看的视频，是 **AI 替代不了的“抓包定位直觉、架构选型、付费资源配置、加密排查流程和线上部署排坑”**。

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
| **第 13 讲《并发爬虫 - 4》** | 1.5x 速览三种并发架构选型 + **务必精读配套的《逆向反爬技术汇总.md》** | 批量下载几百上千张图/PDF，以及快速识别瑞数/Akamai/极验等高危反爬 |
| **第 20 讲《scrapy框架 - 基础操作-3》** | 只看 **下载中间件 `DownloaderMiddleware` 拦截请求/响应的流程位置** | 审核 AI 生成的 Scrapy 中间件代码时能一眼看出对错 |
| **第 25 讲《feapder框架》** | 只看后半段 **`render=True` + `browser.xhr_json()` 混合采集演示** | 既要高速发包又要局部渲染拦接口的中型单 |
| **第 22–23 讲《scrapy-redis 分布式》** | 先不看；真正接到**十万~百万级多机并发大单**再补看 | 超大规模分布式采集单 |

### 【P2 可以直接跳过 — 交给 AI 与脚手架】
- **第 01–02（基础语法）、04–06（XPath/BS4/jsonpath/正则）、07–08（CSV/JSON/MySQL 基础读写）、10–12（协程底层语法推导）、14–15（旧版 Selenium）、18–19（Scrapy 基础样板）**。

### 【课外建议额外补齐的 2 项高价值能力（本套基础课未深入讲）】
1. **Chrome DevTools 抓包与 JS 断点搜索基本功**（`Ctrl+Shift+F` 搜加密参数名、XHR/fetch 断点、看 Initiator 调用栈）——沉淀到 `02_js_reverse/notes/`；
2. **接单前 3 分钟“红黄绿灯”快速试探习惯**（详见 `03_prompts/00_AI辅助做单总指南与适用边界.md`）——先用脚手架测一页，确认无强 WAF/验证码后再正式报价开工。

---

## 六、新电脑 / 新会话推荐开场提示词（直接复制使用）

```text
请先读取当前仓库根目录的 SESSION_HANDOFF.md 恢复全部上下文与规范约束（特别注意：不在控制台打印原始请求头/Cookie/大段 HTML，新增爬虫写在 01_crawler_starter/spiders/ 并注册到 main.py，JS 逆向内容归档到 02_js_reverse/）。

接下来我要做的新任务是：
【把你的新目标网址/JS逆向目标、需要字段或沉淀需求写在这里】
```
