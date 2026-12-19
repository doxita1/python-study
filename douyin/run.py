"""
抖音博主作品通用采集模板 — 统一 CLI 启动入口

快速用法示例（在 douyin/ 目录下执行）：
  # 1. 查看全部 20 个可选导出字段
  python run.py --list-fields

  # 2. 按 JSON 配置文件运行（推荐，最适合长期复用）
  python run.py --config presets/creator_danrenjuan.json

  # 3. 命令行直接贴任意视频链接/精选链接/博主主页链接开抓
  python run.py --target "https://www.douyin.com/jingxuan?modal_id=7710476202879847707" --sort-output likes_desc

  # 4. 不重爬，1 秒换字段/改点赞门槛/换排序重新导出 Excel
  python run.py --config presets/creator_danrenjuan.json --fields title,publish_time,digg_count,share_count,video_page_url --min-likes 1000 --sort-output likes_desc --export-only
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

DOUYIN_DIR = Path(__file__).resolve().parent
STARTER_DIR = DOUYIN_DIR.parent / "01_crawler_starter"
if str(STARTER_DIR) not in sys.path:
    sys.path.insert(0, str(STARTER_DIR))

from utils.logger import setup_logger  # noqa: E402

from douyin_spider import (  # noqa: E402
    AVAILABLE_FIELDS,
    SORT_OUTPUT_CHOICES,
    DouyinTaskConfig,
    UniversalDouyinSpider,
    login_and_persist,
)


def _split_csv(val: str | None) -> list[str]:
    if not val:
        return []
    return [x.strip() for x in val.replace("，", ",").split(",") if x.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="抖音博主作品通用采集模板（支持视频/精选/主页链接、自定义字段、互动量/日期筛选与排序导出）"
    )
    p.add_argument("--list-fields", action="store_true", help="打印全部 20 个可选字段名及中文含义后退出")
    p.add_argument("--login", action="store_true", help="打开持久化 Chrome 窗口扫码登录抖音并保存登录态（抓大博主必备）")
    p.add_argument("--config", type=str, default="", help="JSON 任务配置文件路径（如 presets/creator_danrenjuan.json）")

    # 核心采集参数
    p.add_argument(
        "--target",
        type=str,
        default=None,
        help="抖音目标：精选链接(?modal_id=...) / 视频链接(/video/...) / 主页链接(/user/...) / sec_uid",
    )
    p.add_argument("--task-name", type=str, default=None, help="自定义输出任务目录与文件名前缀")
    p.add_argument("--limit", type=int, default=None, help="最多采集条数（0 表示采完该博主全部作品）")
    p.add_argument("--max-scrolls", type=int, default=None, help="最大滚动加载次数上限（默认 80）")
    p.add_argument("--fields", type=str, default=None, help="要导出的字段列表（逗号分隔），运行 --list-fields 查看")

    # 内容与互动量筛选
    p.add_argument("--media-type", choices=["all", "video", "note"], default=None, help="筛选作品类型：all / video / note")
    p.add_argument("--include-keywords", type=str, default=None, help="文案/标签必须包含的关键词（逗号分隔，任一命中）")
    p.add_argument("--exclude-keywords", type=str, default=None, help="文案排除词（逗号分隔）")
    p.add_argument("--min-likes", type=int, default=None, help="最低点赞量")
    p.add_argument("--min-shares", type=int, default=None, help="最低分享量")
    p.add_argument("--min-comments", type=int, default=None, help="最低评论量")
    p.add_argument("--min-collects", type=int, default=None, help="最低收藏量")
    p.add_argument("--date-from", type=str, default=None, help="起始发布日期（YYYY-MM-DD）")
    p.add_argument("--date-to", type=str, default=None, help="截止发布日期（YYYY-MM-DD）")

    # 导出与运行模式
    p.add_argument(
        "--sort-output",
        choices=list(SORT_OUTPUT_CHOICES),
        default=None,
        help="导出排序：time_desc / time_asc / likes_desc / shares_desc / comments_desc / collects_desc / none",
    )
    p.add_argument("--no-covers", action="store_true", help="不下载作品封面图（仅保留封面链接）")
    p.add_argument("--no-thumbnails", action="store_true", help="不在 Excel 左侧嵌入作品封面缩略图")
    p.add_argument("--export-json", action="store_true", help="除 Excel/CSV 外额外导出一份 JSON 文件")
    p.add_argument("--headless", action="store_true", help="无头静默模式运行")
    p.add_argument("--fresh", action="store_true", help="清空当前任务历史断点重新采集")
    p.add_argument("--export-only", action="store_true", help="不采集网页，仅按最新字段/筛选/排序 1 秒重导")
    p.add_argument("--no-export", action="store_true", help="仅采集写入 raw.jsonl，暂不生成 Excel/CSV")
    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_fields:
        print("全部可选导出字段（用 --fields a,b,c 或在 JSON 的 fields 数组中填写英文键）：")
        for key, label in AVAILABLE_FIELDS.items():
            print(f"  {key:<18} -> {label}")
        return

    if args.login:
        setup_logger(task_name="douyin_login")
        login_and_persist()
        return

    if args.config:
        cfg_path = Path(args.config)
        if not cfg_path.is_absolute():
            cfg_path = DOUYIN_DIR / cfg_path if (DOUYIN_DIR / cfg_path).exists() else cfg_path
        cfg = DouyinTaskConfig.from_json(cfg_path)
    else:
        if not args.target:
            parser.error("请提供 --target <抖音链接或sec_uid> 或 --config <配置文件路径>")
        cfg = DouyinTaskConfig(target=args.target)

    if args.target is not None:
        cfg.target = args.target
    if args.task_name is not None:
        cfg.task_name = args.task_name
    if args.limit is not None:
        cfg.limit = args.limit
    if args.max_scrolls is not None:
        cfg.max_scrolls = args.max_scrolls
    if args.fields is not None:
        cfg.fields = _split_csv(args.fields)
    if args.media_type is not None:
        cfg.media_type = args.media_type
    if args.include_keywords is not None:
        cfg.include_keywords = _split_csv(args.include_keywords)
    if args.exclude_keywords is not None:
        cfg.exclude_keywords = _split_csv(args.exclude_keywords)
    if args.min_likes is not None:
        cfg.min_likes = args.min_likes
    if args.min_shares is not None:
        cfg.min_shares = args.min_shares
    if args.min_comments is not None:
        cfg.min_comments = args.min_comments
    if args.min_collects is not None:
        cfg.min_collects = args.min_collects
    if args.date_from is not None:
        cfg.date_from = args.date_from
    if args.date_to is not None:
        cfg.date_to = args.date_to
    if args.sort_output is not None:
        cfg.sort_output = args.sort_output
    if args.no_covers:
        cfg.download_covers = False
    if args.no_thumbnails:
        cfg.embed_thumbnails = False
    if args.export_json:
        cfg.export_json = True
    if args.headless:
        cfg.headless = True
    if args.fresh:
        cfg.fresh = True

    cfg.finalize()
    setup_logger(task_name=cfg.task_name)
    spider = UniversalDouyinSpider(cfg)
    spider.run(export=not args.no_export, export_only=args.export_only)


if __name__ == "__main__":
    main()
