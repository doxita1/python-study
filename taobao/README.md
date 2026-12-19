# 淘宝通用商品采集模板（`taobao/`）

> 本目录是独立可复用的 **淘宝商品通用采集工具模板**，底层直接复用 `../01_crawler_starter` 脚手架的浏览器协议监听、异步媒体下载、JSONL 断点续爬与 Excel 缩略图导出引擎。

---

## 一、工作原理说明（为什么弹出 Chrome 但不是“暴力扫页面”）

- **不是 DOM 暴力扒网页**：脚本直接从网络层拦截淘宝官方 **MTOP 商品 JSONP 接口**（`wirelessrecommend.recommend`，`appId=34385`），拿到完整结构化 JSON 数据后再做字段裁剪、商家/价格/销量筛选与导出。
- **为什么会启动 Chrome**：淘宝 MTOP 接口强校验前端动态签名（`_m_h5_tk` + `sign` + 霸下风控参数），纯 `requests` 会立刻报 `RGV587`。用 `DrissionPage` 复用统一持久化目录 `BROWSER_PROFILE_ROOT/tb_profile`（与 `output/` 交付目录彻底分离）保存的合法登录态，既不需要手扣几十万行混淆 JS，也能在遇到登录/验证提示时安全暂停交给你本人处理（绝不自动绕过验证码）。
- **首次登录 / 登录失效一键持久化**：运行 `..\.venv\Scripts\python.exe run.py --login`，在弹出窗口扫码登录一次按回车即可长期复用。

---

## 二、目录结构

```text
taobao/
├── README.md                     # 本使用指南
├── run.py                        # 统一 CLI 启动入口
├── taobao_spider.py              # 通用淘宝采集核心引擎
├── config_template.json          # 空白配置模板（复制改参数即可复用）
├── presets/
│   ├── white_stockings.json      # 预设：白色丝袜（销量从高到低、199 条）
│   └── ysl_lipstick.json         # 预设：YSL 口红（品牌二次过滤示例）
└── output/                       # 自动生成（已被 .gitignore 忽略）
    └── <task_name>/
        ├── <task_name>_raw.jsonl          # 原始全字段断点数据
        ├── <task_name>_交付数据.xlsx      # 美化 Excel（左侧可嵌缩略图）
        ├── <task_name>_交付数据.csv       # utf-8-sig CSV
        ├── <task_name>_数据质量报告.txt   # 各列完整率验收报告
        └── <task_name>_images/            # 异步下载的高清主页展示图
```

---

## 三、常用命令速查（在 `taobao/` 目录下执行）

### 1. 查看全部 14 个可选导出字段
```powershell
..\.venv\Scripts\python.exe run.py --list-fields
```

### 2. 使用 JSON 配置文件开抓（最推荐，方便长期留档）
```powershell
..\.venv\Scripts\python.exe run.py --config presets/white_stockings.json
```

### 3. 一句话命令行自定义任意关键词、排序、商家、字段与数据条件
```powershell
# 例 1：抓 199 条白色丝袜，按销量从高到低，去掉推广广告
..\.venv\Scripts\python.exe run.py --keyword "白色丝袜" --sort sale-desc --limit 199 --no-ads

# 例 2：只抓特定商家 + 只要价格、付款人数、店铺名、主页展示图
..\.venv\Scripts\python.exe run.py --keyword "YSL口红" --sort sale-desc --limit 50 --shops "官方旗舰店,天猫国际" --fields title,price,sales_raw,sales_num,shop_name,image_url

# 例 3：价格区间 + 最低销量 + 排除词 + 只看天猫店
..\.venv\Scripts\python.exe run.py --keyword "白色丝袜" --sort sale-desc --limit 100 --tmall-only --min-price 15 --max-price 80 --min-sales 500 --exclude-keywords "儿童,童装"
```

### 4. 不重爬，1 秒重新筛选/增减字段导出（`--export-only`）
因为 `raw.jsonl` 始终保存完整 14 个字段，采完后你想换导出列、只留某些商家或改价格区间，直接加 `--export-only` 即可 1 秒重导，零网络请求：
```powershell
..\.venv\Scripts\python.exe run.py --config presets/white_stockings.json --fields title,price,sales_raw,shop_name,image_url --tmall-only --export-only
```

---

## 四、全部可配置项一览

| 参数 / JSON 键 | 说明 | 示例 |
| :--- | :--- | :--- |
| `keyword` / `--keyword` | 搜索关键词（必填） | `"白色丝袜"` |
| `sort` / `--sort` | 排序方式：`default` / `sale-desc` / `price-asc` / `price-desc` / `credit-desc` | `"sale-desc"` |
| `limit` / `--limit` | 采集条数上限（`0` 不限） | `199` |
| `max_pages` / `--max-pages` | 最大翻页数（`0` 自动按 `limit` 估算） | `10` |
| `fields` / `--fields` | 自由勾选导出的列及顺序（共 14 列可选） | `["title","price","sales_raw","image_url"]` |
| `shops` / `--shops` | 商家白名单（模糊包含任一词） | `["官方旗舰店","浪莎"]` |
| `exclude_shops` / `--exclude-shops` | 商家黑名单 | `["某某店"]` |
| `tmall_only` / `--tmall-only` | 是否只保留天猫店 | `true` / `false` |
| `include_keywords` / `--include-keywords` | 标题或店铺必含关键词（任一命中） | `["ysl","圣罗兰"]` |
| `exclude_keywords` / `--exclude-keywords` | 标题排除词（命中即剔除） | `["儿童","二手"]` |
| `min_price` / `max_price` | 价格上下限（元） | `10` / `200` |
| `min_sales` | 最低付款人数（数值） | `1000` |
| `no_ads` / `--no-ads` | 是否剔除直通车推广广告（`isP4p`） | `true` |
| `sort_output` / `--sort-output` | 导出表二次排序：`auto` / `none` / `sales_desc` / `price_asc` / `price_desc` | `"sales_desc"` |
| `download_images` / `--no-images` | 是否异步下载商品主页展示原图 | `true` |
| `embed_thumbnails` / `--no-thumbnails` | 是否在 Excel 左侧插入商品缩略图列 | `true` |
| `export_json` / `--export-json` | 是否额外导出 JSON 文件 | `false` |
| `headless` / `--headless` | 无头模式（需已提前登录保存过 `tb_profile`） | `false` |
| `fresh` / `--fresh` | 清空该任务历史断点重头采集 | `false` |
