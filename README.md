# Python 商业爬虫接单工具箱与实战教程（`python-study`）

> 本仓库系统沉淀了 **Python 爬虫接单脚手架 v2.0**、**25 讲课程体系与商业接单 SOP 教程**、**AI 辅助做单提示词武器库** 以及 **真实案例基准脚本**，开箱即可用于日常学习复盘与商业外包交付。

---

## 一、快速上手（首次克隆运行）

```powershell
# 1. 创建虚拟环境并安装依赖（推荐 Python 3.12 + uv）
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -r requirements.txt

# 2. 复制环境变量模板（真实 .env 已被 .gitignore 忽略，绝不上传）
copy .env.example .env

# 3. 环境一键体检（检查 21 个核心爬虫库与系统运行时）
.venv\Scripts\python.exe check_env.py

# 4. 运行内置演示或实战爬虫
.venv\Scripts\python.exe main.py --spider ssr1 --pages 2
.venv\Scripts\python.exe main.py --spider spa1 --pages 3 --concurrency 8
.venv\Scripts\python.exe main.py --spider bili_miku
```

> **PyCharm 绑定提示**：在 PyCharm 中直接打开 `git clone` 后的仓库根目录（建议放在纯英文路径下），将 Python Interpreter 指向项目根目录下的 `.venv/Scripts/python.exe`（macOS/Linux 为 `.venv/bin/python`）即可右键运行 `check_env.py` 或 `main.py`（纯英文路径原生兼容 `curl_cffi` SSL 证书、`Scrapy`、`PyInstaller` 与 `Docker`）。

---

## 二、仓库目录结构一览

```text
python-study/
├── docs/                                   # 【课程总结与商业接单全流程教程】
│   ├── 00_总览与快速导航.md
│   ├── 01_课程体系全景总结.md              # 25 讲知识图谱 + 6 大核心套路 + 商业差距
│   ├── 02_接单开发环境准备清单.md          # 工具栈、代理、Docker 数据库与安全边界
│   └── 03_爬虫接单与交付全流程SOP.md       # 报价评估、开发规范、清洗验收与交付话术
├── prompts/                                # 【AI 辅助做单提示词武器库】
│   ├── 00_AI辅助做单总指南与适用边界.md    # 绿/黄/红灯判定矩阵 + 真实红灯案例
│   └── 01_全场景接单提示词模板库.md        # 覆盖评估、写码、排错、清洗交付的模板
├── SESSION_HANDOFF.md                      # 阶段复盘、避坑记录与高 ROI 人工看课清单
├── spiders/                                # 【爬虫业务实现与三引擎基类】
│   ├── base_template.py                    # BaseOrderSpider / BaseAsyncOrderSpider / BaseBrowserOrderSpider
│   ├── demo_ssr1_movies.py                 # [范例1] L1 同步分页 + 详情页采集
│   ├── demo_spa1_async.py                  # [范例2] L2 异步高并发 JSON API 采集
│   └── order_bili_miku.py                  # [实战] B站会员购活动页初音手办全量采集 + 异步下高清原图 + Excel 缩略图
├── utils/                                  # 【工程化底层模块】
│   ├── http_client.py                      # curl_cffi TLS 伪装 + tenacity 重试 + 随机限速
│   ├── async_client.py                     # aiohttp + Semaphore 限流 + aiofiles 并发下媒体
│   ├── browser_client.py                   # DrissionPage 浏览器控制 + listen_once 接口监听
│   ├── proxy_pool.py                       # 隧道代理 + 短效 API 代理池（TTL 轮换 + 失效淘汰）
│   ├── cleaners.py                         # 商业数据清洗库（价格/整数/日期/星级/安全文件名）
│   ├── storage.py                          # JSONL 断点续爬 + utf-8-sig CSV + 美化 Excel + 质量报告 + MySQL/Mongo
│   └── logger.py                           # Loguru 彩色控制台 + 自动轮转文件日志
├── tools/                                  # 【提效与安全交付工具】
│   ├── new_order.py                        # 5 秒生成新订单爬虫（--engine sync|async|browser）
│   └── package_delivery.py                 # 一键打包客户数据/纯净源码（自动剔除 .env/.venv/docs/prompts）
├── scrape_center_benchmark/
│   └── run_all_cases.py                    # scrape.center 54 案例全量自动化测试脚本
├── main.py                                 # 统一 CLI 启动入口
├── config.py                               # .env 配置加载
├── check_env.py                            # 21 个核心库与运行时体检脚本
├── docker-compose.yml                      # 一键起 MySQL 8 + Redis 7 + MongoDB 7
├── .env.example                            # 敏感配置模板
└── requirements.txt                        # 完整依赖清单
```

### 日常接新单 4 步极速开工流（80% 复用，只需写 20% 业务逻辑）
1. **5 秒生成订单爬虫**（按站点难度选 `sync` / `async` / `browser` 引擎）：
   ```powershell
   python tools/new_order.py books --engine sync
   ```
2. **只填 20% 特异性代码**：打开生成的 `spiders/order_books.py`，填入该网站的 URL、选择器/JSON 路径和字段清洗规则，注册到 `main.py`。
3. **运行采集 + 自动验收**：
   ```powershell
   python main.py --spider books --pages 5          # 采集 + 自动出 Excel/CSV/数据质量报告
   python main.py --spider books --export-only      # 甲方改表头/清洗口径时，无需重爬秒重导！
   ```
4. **一键生成专业交付包**：
   ```powershell
   python tools/package_delivery.py --mode data --task order_books     # 纯数据单交付 zip
   python tools/package_delivery.py --mode source --task order_books   # 纯净源码交付 zip（自动剔除 .env/.venv）
   ```

---

## 三、给你的专属“模拟商业接单”练手靶场（100% 合法合规）

不要一上来就去爬真实商业大站练手（容易踩封号或合规坑）。强烈建议拿下面这两个**全球公认专门为爬虫教学与实战打造的合法开源靶场**，按真实接单 SOP 从 L1 练到 L3！

### 主推第一练手任务（模拟 400 元真实外包单：跨境电商商品采集）

- **目标靶场**：**`https://books.toscrape.com/`**（开源模拟书店电商站，50 页共 1000 本书，支持分类、列表+详情、价格货币、星级、库存、封面图）
- **模拟甲方需求说明书**：
  1. **采集范围**：全站前 5 页（100 本书）或指定分类（如 `Travel`、`Mystery`）全部图书，**进入每本书详情页**补齐完整字段。
  2. **要求字段（共 9 列，中文表头）**：
     - `图书UPC编码`（详情页表格里的 UPC，**必须按文本格式存 Excel**）
     - `书名`（完整书名，不要列表页截断带 `...` 的短标题！）
     - `分类`（从详情页顶部面包屑提取）
     - `星级评分`（把英文 `One`/`Two`/`Three`/`Four`/`Five` 清洗为纯数字 `1`–`5`）
     - `价格(英镑)`（去掉 `£` 符号转浮点数，方便甲方做均值/透视表）
     - `库存数量`（从 `In stock (22 available)` 用正则提取纯整数 `22`）
     - `商品简介`（清洗多余换行，部分书无简介需容错留空不报错）
     - `封面图链接`（拼接成完整 `https://...` 绝对路径）
     - `详情页链接`
  3. **附加要求**：
     - 支持断点续爬（跑一半手动点停止，再点运行不会重复抓已爬书籍）；
     - 交付一份美观的 `.xlsx` + 一份 `utf-8-sig` `.csv` + 一个 `README.md`；
     - **进阶加分项**：把前 20 本书的封面图用 `aiohttp` + `aiofiles` 异步并发下载到 `output/book_covers/`，按 `{UPC}_{安全文件名}.jpg` 命名！

> **怎么动手？** 直接在 PyCharm 里复制 `spiders/base_template.py` 为 `spiders/practice_books.py`，对照 `spiders/demo_ssr1_movies.py` 写完并注册到 `main.py` 运行。写完后随时可以把代码发给我帮你做 **商业级 Code Review 和数据验收**！

---

### 进阶打怪升级靶场清单（L2 → L3 → 反爬专项）

练熟上面第一单后，按难度顺序挑战 **崔庆才开源中文靶场 `https://scrape.center/`**，每个子站都完美对应一类高单价商业单：

| 关卡 | 靶场地址 | 对应真实接单难度 | 推荐解法（结合你学过的 25 讲） |
| :---: | :--- | :---: | :--- |
| **第 1 关（已内置演示）** | `https://ssr1.scrape.center/` | L1 静态分页 + 详情页 | `curl_cffi` + `parsel`（参考 `demo_ssr1_movies.py`） |
| **第 2 关（Ajax 接口单）** | `https://spa1.scrape.center/` | L2 前后端分离 JSON API | F12 找 `/api/movie/?limit=10&offset=0` 直接用 `aiohttp` 协程秒采 100 条 |
| **第 3 关（JS 加密单）** | `https://spa2.scrape.center/` | L3 带动态 `token` 加密接口 | **双方案各写一遍**：① 用第 16 讲 `DrissionPage` `page.listen` 5 分钟搞定；② F12 扣出 JS 生成 `token` 逻辑用 Python/Node 还原！ |
| **第 4 关（登录与滚动单）** | `https://quotes.toscrape.com/login` & `/scroll` | L2 模拟登录 + 无限滚动 | 练 `Session` 提交 CSRF 表单保持 Cookie + 无限流分页 |
| **第 5 关（反爬专项）** | `https://antispider1.scrape.center/` ~ `antispider8` | L3 综合反爬 | 依次攻克 WebDriver 检测、UA 检测、CSS 位置偏移、字体反爬、验证码识别 |
