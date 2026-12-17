# 商业爬虫接单脚手架 v2.0（`01_crawler_starter`）

> 本目录是独立可运行的 **Python 商业爬虫接单工程脚手架**，内置同步/异步/浏览器三大采集引擎、断点续爬、商业级 Excel/CSV/质量报告导出、一键建单与安全脱敏打包工具。

---

## 一、环境准备与快速运行

在仓库根目录已建好 `.venv` 的前提下，进入本目录执行：

```powershell
# 1. 复制配置模板（真实 .env 绝不提交或发给客户）
copy .env.example .env

# 2. 环境一键体检（检查 21 个核心爬虫库与 Chrome/Node/Docker）
python check_env.py

# 3. 运行内置案例
python main.py --spider ssr1 --pages 2                  # L1 同步 HTML 分页 + 详情页
python main.py --spider spa1 --pages 3 --concurrency 8  # L2 异步高并发 JSON API
python main.py --spider bili_miku                       # 实战：B站会员购初音未来手办 + 高清图 + Excel 缩略图
```

> **PyCharm 运行提示**：打开仓库根目录（或本目录），将 Python Interpreter 指向 `.venv`，并将 `01_crawler_starter` 标记为 Sources Root（右键目录 → `Mark Directory as` → `Sources Root`），即可直接右键运行 `check_env.py` 或 `main.py`。

---

## 二、目录结构说明

```text
01_crawler_starter/
├── .env.example                # 敏感配置模板（发给客户；真实 .env 仅留本地）
├── docker-compose.yml          # 一键起 MySQL 8 + Redis 7 + MongoDB 7
├── requirements.txt            # 完整依赖清单
├── config.py                   # 统一加载 .env 环境变量
├── check_env.py                # 21 核心库与运行时体检脚本
├── main.py                     # 统一启动入口（--spider / --pages / --concurrency / --export-only）
├── spiders/
│   ├── base_template.py        # 三引擎基类（BaseOrderSpider / BaseAsyncOrderSpider / BaseBrowserOrderSpider）
│   ├── demo_ssr1_movies.py     # [范例1] L1 同步分页 + 详情页
│   ├── demo_spa1_async.py      # [范例2] L2 异步高并发 JSON API
│   └── order_bili_miku.py      # [实战] B站会员购活动页初音手办全量采集 + 异步下原图 + Excel 缩略图
├── utils/
│   ├── http_client.py          # [引擎1] 同步 curl_cffi TLS 伪装 + tenacity 重试 + 随机限速
│   ├── async_client.py         # [引擎2] 异步 aiohttp + Semaphore 限流 + aiofiles 并发下媒体
│   ├── browser_client.py       # [引擎3] DrissionPage 浏览器控制 + listen_once 接口监听
│   ├── proxy_pool.py           # 隧道代理 + 短效 API 代理池（TTL 轮换 + 失效自动淘汰）
│   ├── cleaners.py             # 商业清洗函数库（价格/整数/日期/星级/安全文件名）
│   ├── storage.py              # JSONL 断点落盘 + 质量验收报告 + utf-8-sig CSV + 美化 Excel + MySQL/Mongo
│   └── logger.py               # Loguru 彩色控制台 + 自动轮转文件日志
├── tools/
│   ├── new_order.py            # [5秒建新单] 一键生成 sync / async / browser 订单爬虫文件
│   └── package_delivery.py     # [安全交付] 一键打包数据 zip / 纯净源码 zip（自动剔除 .env/.venv/logs/output）
└── scrape_center_benchmark/
    └── run_all_cases.py        # scrape.center 全站 54 案例实测验证脚本
```

---

## 三、日常接新单 4 步极速开工流（80% 复用，只需写 20% 业务逻辑）

1. **5 秒生成订单爬虫**（按站点难度选 `sync` / `async` / `browser` 引擎）：
   ```powershell
   python tools/new_order.py books --engine sync
   ```
2. **只填 20% 特异性代码**：打开生成的 `spiders/order_books.py`，填入该网站的 URL、选择器/JSON 路径和字段清洗规则，注册到 `main.py`。
3. **运行采集 + 自动验收**：
   ```powershell
   python main.py --spider books --pages 5          # 采集 + 自动出 Excel/CSV/数据质量报告
   python main.py --spider books --export-only      # 甲方改表头/清洗口径时，无需重爬秒重导
   ```
4. **一键生成专业交付包**：
   ```powershell
   python tools/package_delivery.py --mode data --task order_books     # 纯数据单交付 zip
   python tools/package_delivery.py --mode source --task order_books   # 纯净源码交付 zip（自动脱敏）
   ```

---

## 四、合法开源练手靶场路线（L1 → L3）

1. **跨境电商模拟单（推荐第一单）**：`https://books.toscrape.com/`（50 页 1000 本书，练详情页补全、UPC 文本格式、价格/库存清洗与 `aiohttp` 并发下封面图）。
2. **分层闯关靶场**：`https://scrape.center/`
   - L1 静态分页：`https://ssr1.scrape.center/`（内置 `demo_ssr1_movies.py`）
   - L2 Ajax 接口：`https://spa1.scrape.center/`（内置 `demo_spa1_async.py`）
   - L3 JS 加密接口：`https://spa2.scrape.center/`（对比 `DrissionPage` 监听 vs 还原签名算法，算法部分可沉淀到 `../02_js_reverse/`）
   - L3 综合反爬：`https://antispider1.scrape.center/` ~ `antispider8`（参考 `scrape_center_benchmark/run_all_cases.py`）
