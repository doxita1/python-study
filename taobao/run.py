"""
淘宝通用商品采集模板 — 统一 CLI 启动入口

快速用法示例（在 taobao/ 目录下执行）：
  # 1. 查看所有可选导出字段
  python run.py --list-fields

  # 2. 按 JSON 配置文件运行（推荐，最适合长期复用）
  python run.py --config presets/white_stockings.json

  # 3. 纯命令行一句话开抓（支持关键词/排序/条数/商家/字段/价格/销量筛选）
  python run.py --keyword "白色丝袜" --sort sale-desc --limit 199 --fields title,price,sales_raw,sales_num,shop_name,image_url,detail_url

  # 4. 改字段或加商家/价格条件，不重爬 1 秒重导 Excel
  python run.py --config presets/white_stockings.json --tmall-only --min-price 15 --export-only
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

TAOBAO_DIR = Path(__file__).resolve().parent
STARTER_DIR = TAOBAO_DIR.parent / "01_crawler_starter"
if str(STARTER_DIR) not in sys.path:
    sys.path.insert(0, str(STARTER_DIR))

from utils.logger import setup_logger  # noqa: E402

from taobao_spider import (  # noqa: E402
    AVAILABLE_FIELDS,
    SORT_OPTIONS,
    TaobaoTaskConfig,
    UniversalTaobaoSpider,
    login_and_persist,
)


def _split_csv(val: str | None) -> list[str]:
    if not val:
        return []
    return [x.strip() for x in val.replace("，", ",").split(",") if x.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="淘宝通用商品采集模板（支持自定义关键词、排序、商家、价格/销量筛选与自由选字段导出）"
    )
    p.add_argument("--list-fields", action="store_true", help="打印全部可选字段名及中文含义后退出")
    p.add_argument("--login", action="store_true", help="打开持久化 Chrome 窗口扫码登录淘宝并保存登录态")
    p.add_argument("--config", type=str, default="", help="JSON 任务配置文件路径（如 presets/white_stockings.json）")

    # 核心采集参数（命令行传入会覆盖 JSON 中的同名项）
    p.add_argument("--keyword", type=str, default=None, help="搜索关键词，例如：白色丝袜 / YSL口红")
    p.add_argument("--task-name", type=str, default=None, help="自定义输出任务目录与文件名前缀")
    p.add_argument(
        "--sort",
        choices=list(SORT_OPTIONS.keys()),
        default=None,
        help="排序方式: default(综合) | sale-desc(销量从高到低) | price-asc | price-desc | credit-desc",
    )
    p.add_argument("--limit", type=int, default=None, help="目标采集条数上限（例如 199；0 表示不限）")
    p.add_argument("--max-pages", type=int, default=None, help="最大翻页数（0 表示按 limit 自动估算）")
    p.add_argument(
        "--fields",
        type=str,
        default=None,
        help="要导出的字段列表（逗号分隔），运行 --list-fields 查看全部可选字段",
    )

    # 商家与数据筛选
    p.add_argument("--shops", type=str, default=None, help="商家白名单（逗号分隔，店铺名模糊包含任一词）")
    p.add_argument("--exclude-shops", type=str, default=None, help="商家黑名单（逗号分隔）")
    p.add_argument("--tmall-only", action="store_true", default=None, help="只保留天猫/官方旗舰店商品")
    p.add_argument("--include-keywords", type=str, default=None, help="标题/店铺必须包含的关键词（逗号分隔，任一命中）")
    p.add_argument("--exclude-keywords", type=str, default=None, help="标题排除词（逗号分隔，命中即剔除）")
    p.add_argument("--min-price", type=float, default=None, help="最低价格（元）")
    p.add_argument("--max-price", type=float, default=None, help="最高价格（元）")
    p.add_argument("--min-sales", type=int, default=None, help="最低付款人数（数值）")
    p.add_argument("--no-ads", action="store_true", default=None, help="剔除直通车推广广告(isP4p)")

    # 导出与运行模式
    p.add_argument(
        "--sort-output",
        choices=["auto", "none", "sales_desc", "price_asc", "price_desc"],
        default=None,
        help="导出表格二次排序（默认 auto：跟 --sort 保持一致）",
    )
    p.add_argument("--no-images", action="store_true", help="不下载商品主页原图（仅保留图片链接）")
    p.add_argument("--no-thumbnails", action="store_true", help="不在 Excel 左侧嵌入商品缩略图")
    p.add_argument("--export-json", action="store_true", help="除 Excel/CSV 外额外导出一份 JSON 文件")
    p.add_argument("--headless", action="store_true", help="无头静默运行（需已提前在有头模式登录过）")
    p.add_argument("--fresh", action="store_true", help="清空当前任务历史断点，重新从第 1 页采集")
    p.add_argument("--export-only", action="store_true", help="不采集网页，仅按最新字段/筛选条件秒级重导")
    p.add_argument("--no-export", action="store_true", help="仅增量采集写入 raw.jsonl，暂不生成 Excel/CSV")
    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_fields:
        print("全部可选导出字段（用 --fields a,b,c 或在 JSON 的 fields 数组中填写英文键）：")
        for key, label in AVAILABLE_FIELDS.items():
            print(f"  {key:<16} -> {label}")
        return

    if args.login:
        setup_logger(task_name="taobao_login")
        login_and_persist()
        return

    if args.config:
        cfg_path = Path(args.config)
        if not cfg_path.is_absolute():
            cfg_path = TAOBAO_DIR / cfg_path if (TAOBAO_DIR / cfg_path).exists() else cfg_path
        cfg = TaobaoTaskConfig.from_json(cfg_path)
    else:
        if not args.keyword:
            parser.error("请提供 --keyword <关键词> 或 --config <配置文件路径>")
        cfg = TaobaoTaskConfig(keyword=args.keyword)

    # 命令行参数覆盖 JSON 配置
    if args.keyword is not None:
        cfg.keyword = args.keyword
    if args.task_name is not None:
        cfg.task_name = args.task_name
    if args.sort is not None:
        cfg.sort = args.sort
    if args.limit is not None:
        cfg.limit = args.limit
    if args.max_pages is not None:
        cfg.max_pages = args.max_pages
    if args.fields is not None:
        cfg.fields = _split_csv(args.fields)
    if args.shops is not None:
        cfg.shops = _split_csv(args.shops)
    if args.exclude_shops is not None:
        cfg.exclude_shops = _split_csv(args.exclude_shops)
    if args.tmall_only:
        cfg.tmall_only = True
    if args.include_keywords is not None:
        cfg.include_keywords = _split_csv(args.include_keywords)
    if args.exclude_keywords is not None:
        cfg.exclude_keywords = _split_csv(args.exclude_keywords)
    if args.min_price is not None:
        cfg.min_price = args.min_price
    if args.max_price is not None:
        cfg.max_price = args.max_price
    if args.min_sales is not None:
        cfg.min_sales = args.min_sales
    if args.no_ads:
        cfg.no_ads = True
    if args.sort_output is not None:
        cfg.sort_output = args.sort_output
    if args.no_images:
        cfg.download_images = False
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
    spider = UniversalTaobaoSpider(cfg)
    spider.run(export=not args.no_export, export_only=args.export_only)


if __name__ == "__main__":
    main()
