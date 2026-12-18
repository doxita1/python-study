"""
商业爬虫脚手架 v2.0 统一启动入口（PyCharm 中可直接右键本文件 -> Run！）

常用命令：
  python main.py                                           # 默认运行 ssr1 同步演示（2页）
  python main.py --spider spa1 --pages 3 --concurrency 8   # 运行 spa1 异步高并发演示（30条）
  python main.py --spider spa1 --export-only               # 不重爬，直接基于 raw.jsonl 重跑清洗导出
"""

from __future__ import annotations

import argparse

import config
from spiders.base_template import BaseAsyncOrderSpider
from spiders.demo_spa1_async import Spa1MoviesAsyncSpider
from spiders.demo_ssr1_movies import Ssr1MoviesSpider
from spiders.order_bili_miku import OrderBiliMikuSpider
from spiders.order_taobao_ysl import OrderTaobaoYslSpider
from utils.logger import setup_logger

SPIDER_REGISTRY = {
    "ssr1": Ssr1MoviesSpider,           # L1 同步 HTML 列表+详情范例
    "spa1": Spa1MoviesAsyncSpider,      # L2 异步高并发 JSON API 范例
    "bili_miku": OrderBiliMikuSpider,   # B站会员购 初音未来活动页手办采集
    "taobao_ysl": OrderTaobaoYslSpider, # 淘宝 YSL 口红采集（黄灯有头人工登录监听）
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="商业爬虫接单脚手架 v2.0 统一启动入口")
    parser.add_argument(
        "--spider",
        choices=list(SPIDER_REGISTRY.keys()),
        default="ssr1",
        help="要运行的爬虫名称（默认: ssr1）",
    )
    parser.add_argument(
        "--pages",
        type=int,
        default=2,
        help="采集页数（默认: 2）",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="目标采集条数上限（0 表示不限，按页数采完；部分爬虫支持）",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=config.CONCURRENCY,
        help="异步引擎并发数（仅对 BaseAsyncOrderSpider 生效）",
    )
    parser.add_argument(
        "--export-only",
        action="store_true",
        help="不发起网络请求，仅重新清洗并导出已有 raw.jsonl 数据",
    )
    parser.add_argument(
        "--no-export",
        action="store_true",
        help="仅增量采集写入 raw.jsonl，暂不生成最终 Excel/CSV",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    spider_cls = SPIDER_REGISTRY[args.spider]
    setup_logger(task_name=spider_cls.TASK_NAME)

    if issubclass(spider_cls, BaseAsyncOrderSpider):
        spider = spider_cls(max_pages=args.pages, concurrency=args.concurrency)
    elif spider_cls is OrderTaobaoYslSpider:
        spider = spider_cls(max_pages=args.pages, target_count=args.limit)
    else:
        spider = spider_cls(max_pages=args.pages)

    spider.run(export=not args.no_export, export_only=args.export_only)


if __name__ == "__main__":
    main()
