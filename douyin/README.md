# 抖音博主作品通用采集模板（`douyin/`）

> 本目录是独立可复用的 **抖音博主作品通用采集模板**，与 `taobao/` 保持统一设计风格，底层复用 `../01_crawler_starter` 脚手架的协议监听、断点续爬、异步媒体下载与 Excel 缩略图导出引擎。

---

## 一、工作原理与合规说明

- **为什么不能纯 `requests` 直连**：抖音网页版首次请求会返回字节跳动 JSVMP 环境校验脚本（`window._$jsvmprt`），且作品列表接口 `/aweme/v1/web/aweme/post/` 强校验 `a_bogus` 动态签名。
- **本模板的商业接单高性价比方案**：用 `DrissionPage` 驱动 Chrome 在网络层直接截获官方结构化 JSON 接口（`/aweme/v1/web/aweme/detail/`、`/aweme/v1/web/user/profile/other/`、`/aweme/v1/web/aweme/post/`），拿到完整互动数据（点赞、评论、收藏、分享、推荐数、发布时间、作品永久链接与带时效播放直链）后自动清洗导出。
- **合规边界**：绝不绕过或破解任何滑块/旋转验证码；遇到可见验证或强登录提示会立刻暂停交由人工处理或安全导出已采数据。
- **浏览器缓存目录隔离**：在 `01_crawler_starter/.env` 中配置 `BROWSER_PROFILE_ROOT` 即可把 Chrome Profile 与 `douyin/output/` 交付数据彻底分开，`output/` 目录干干净净只放表格和封面图。
- **抓几百条大博主前的持久化登录**：运行 `..\.venv\Scripts\python.exe run.py --login`，在弹出的 Chrome 窗口扫码登录抖音后按回车，登录态会自动持久化保存，后续无限次复用免扫码。

---

## 二、目录结构

```text
douyin/
├── README.md                           # 本使用手册
├── run.py                              # 统一 CLI 启动入口
├── douyin_spider.py                    # 通用抖音博主采集核心引擎
├── config_template.json                # 空白配置模板（复制改参数即可抓任意博主）
├── presets/
│   └── creator_danrenjuan.json         # 预设：博主「单人卷」全部作品
└── output/                             # 自动生成（已被 .gitignore 忽略）
    └── <task_name>/
        ├── <task_name>_博主信息.json       # 博主昵称/抖音号/粉丝数/总获赞/简介
        ├── <task_name>_raw.jsonl           # 全字段断点数据
        ├── <task_name>_交付数据.xlsx       # 美化 Excel（左侧可嵌封面缩略图）
        ├── <task_name>_交付数据.csv        # utf-8-sig CSV
        ├── <task_name>_数据质量报告.txt    # 各列完整率验收报告
        └── <task_name>_covers/             # 异步下载的作品封面图
```

---

## 三、常用命令速查（在 `douyin/` 目录下执行）

### 1. 查看全部 20 个可选导出字段
```powershell
..\.venv\Scripts\python.exe run.py --list-fields
```

### 2. 直接粘贴任意链接开抓（自动识别精选 `modal_id` / 视频链接 / 博主主页 / `sec_uid`）
```powershell
# 例 1：直接贴抖音精选链接，抓该博主全部作品（默认按发布时间倒序）
..\.venv\Scripts\python.exe run.py --target "https://www.douyin.com/jingxuan?modal_id=7710476202879847707"

# 例 2：按预设文件运行
..\.venv\Scripts\python.exe run.py --config presets/creator_danrenjuan.json

# 例 3：只抓点赞 >= 1000 的视频，按点赞量从高到低排，只导出想要的 6 列
..\.venv\Scripts\python.exe run.py --target "https://www.douyin.com/user/MS4wLjABAAAA..." --min-likes 1000 --sort-output likes_desc --fields title,publish_time,digg_count,comment_count,share_count,video_page_url
```

### 3. 不重爬，1 秒换排序/改字段/加筛选条件重导（`--export-only`）
```powershell
..\.venv\Scripts\python.exe run.py --config presets/creator_danrenjuan.json --sort-output likes_desc --fields title,publish_time,digg_count,collect_count,share_count,video_page_url,video_play_url --export-only
```

---

## 四、全部可配置项一览

| 参数 / JSON 键 | 说明 | 示例 |
| :--- | :--- | :--- |
| `target` / `--target` | 目标链接或 `sec_uid`（精选/视频/主页均可自动识别） | `"https://www.douyin.com/jingxuan?modal_id=..."` |
| `limit` / `--limit` | 最多采集条数（`0` 表示采完该博主全部作品） | `0` / `100` |
| `fields` / `--fields` | 自由勾选导出的列及顺序（共 20 列可选） | `["title","digg_count","share_count","video_page_url"]` |
| `media_type` / `--media-type` | 作品类型过滤：`all` / `video` / `note` | `"video"` |
| `include_keywords` / `exclude_keywords` | 文案或话题标签必含/排除关键词 | `["豺狼的日子"]` |
| `min_likes` / `min_shares` / `min_comments` / `min_collects` | 点赞/分享/评论/收藏最低门槛 | `1000` |
| `date_from` / `date_to` | 发布日期区间（`YYYY-MM-DD`） | `"2026-10-01"` |
| `sort_output` / `--sort-output` | 导出排序：`time_desc` / `time_asc` / `likes_desc` / `shares_desc` / `comments_desc` / `collects_desc` / `none` | `"likes_desc"` |
| `download_covers` / `--no-covers` | 是否下载作品封面图 | `true` |
| `embed_thumbnails` / `--no-thumbnails` | 是否在 Excel 左侧嵌入封面缩略图 | `true` |
| `export_json` / `--export-json` | 是否额外导出 JSON 文件 | `false` |
| `fresh` / `--fresh` | 清空断点重新采集 | `false` |
