"""
一键生成新接单爬虫脚手架工具（5 秒新建一单，只需填 20% 的站点特异性解析代码）

用法示例：
  python tools/new_order.py books --engine sync
  python tools/new_order.py jd_items --engine async
  python tools/new_order.py xhs_notes --engine browser
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SPIDERS_DIR = PROJECT_ROOT / "spiders"

SYNC_TEMPLATE = '''"""商业订单爬虫：{task_name}（同步防封引擎：curl_cffi）"""

from __future__ import annotations

from typing import Any
from parsel import Selector

from spiders.base_template import BaseOrderSpider
from utils.cleaners import clean_text, extract_float, extract_int, extract_date
from utils.http_client import HttpClient


class {class_name}(BaseOrderSpider):
    TASK_NAME = "{task_name}"
    DEDUP_KEY = "url"
    BASE_URL = "https://example.com"  # TODO: 替换为目标站域名

    COLUMN_RENAME = {{
        "item_id": "唯一编号",
        "title": "标题",
        "price": "价格",
        "url": "详情页链接",
    }}
    TEXT_COLUMNS = ["唯一编号"]

    def fetch_list_page(self, client: HttpClient, page: int) -> list[dict[str, Any]]:
        """TODO: 填写本单列表页请求与解析逻辑"""
        url = f"{{self.BASE_URL}}/list?page={{page}}"
        resp = client.get(url)
        sel = Selector(text=resp.text)

        items: list[dict[str, Any]] = []
        for node in sel.css(".item"):  # TODO: 替换为实际选择器
            items.append({{
                "item_id": clean_text(node.css("::attr(data-id)").get()),
                "title": clean_text(node.css("h2::text").get()),
                "price": extract_float(node.css(".price::text").get()),
                "url": clean_text(node.css("a::attr(href)").get()),
            }})
        return items

    def enrich_detail(self, client: HttpClient, item: dict[str, Any]) -> dict[str, Any]:
        """TODO: 如需进详情页补全字段，在这里实现；不需要则直接 return item"""
        return item
'''

ASYNC_TEMPLATE = '''"""商业订单爬虫：{task_name}（异步高并发引擎：aiohttp + Semaphore）"""

from __future__ import annotations

from typing import Any

from spiders.base_template import BaseAsyncOrderSpider
from utils.async_client import AsyncHttpClient
from utils.cleaners import clean_text, extract_float, extract_date


class {class_name}(BaseAsyncOrderSpider):
    TASK_NAME = "{task_name}"
    DEDUP_KEY = "url"
    API_URL = "https://example.com/api/list"  # TODO: 替换为目标 JSON 接口

    COLUMN_RENAME = {{
        "item_id": "唯一编号",
        "title": "标题",
        "publish_date": "发布日期",
        "url": "详情页链接",
    }}
    TEXT_COLUMNS = ["唯一编号"]

    async def fetch_list_page(self, client: AsyncHttpClient, page: int) -> list[dict[str, Any]]:
        """TODO: 填写本单异步 API 请求与 JSON 解析逻辑"""
        data = await client.get_json(self.API_URL, params={{"page": page, "size": 20}})
        items: list[dict[str, Any]] = []
        for row in data.get("results", []):  # TODO: 替换为实际 JSON 路径
            items.append({{
                "item_id": str(row.get("id", "")),
                "title": clean_text(row.get("title")),
                "publish_date": extract_date(row.get("published_at")),
                "url": f"https://example.com/detail/{{row.get('id', '')}}",
            }})
        return items

    async def enrich_detail(self, client: AsyncHttpClient, item: dict[str, Any]) -> dict[str, Any]:
        """TODO: 如需异步请求详情接口补全字段，在这里实现"""
        return item
'''

BROWSER_TEMPLATE = '''"""商业订单爬虫：{task_name}（浏览器接口监听引擎：DrissionPage）"""

from __future__ import annotations

from loguru import logger

from spiders.base_template import BaseBrowserOrderSpider
from utils.browser_client import BrowserClient
from utils.cleaners import clean_text


class {class_name}(BaseBrowserOrderSpider):
    TASK_NAME = "{task_name}"
    DEDUP_KEY = "url"
    HEADLESS = False
    NO_IMGS = False
    PROFILE_NAME = "{task_name}_profile"  # 默认持久化登录态到 BROWSER_PROFILE_ROOT 下
    LOCAL_PORT = 9525

    COLUMN_RENAME = {{
        "item_id": "唯一编号",
        "title": "标题",
        "url": "详情页链接",
    }}
    TEXT_COLUMNS = ["唯一编号"]

    def crawl(self, browser: BrowserClient) -> None:
        """TODO: 填写目标页访问与接口监听特征"""
        target_api_keyword = "api/list"  # TODO: 替换为 F12 看到的加密接口 URL 片段

        for page_num in range(1, self.max_pages + 1):
            url = f"https://example.com/page/{{page_num}}"  # TODO: 替换为实际地址
            body = browser.listen_once(target_api_keyword, lambda p: p.get(url))
            if not isinstance(body, dict):
                logger.warning(f"第 {{page_num}} 页未截获到有效 JSON 数据")
                continue

            for row in body.get("results", []):  # TODO: 替换为实际 JSON 字段路径
                item = {{
                    "item_id": str(row.get("id", "")),
                    "title": clean_text(row.get("name")),
                    "url": f"https://example.com/detail/{{row.get('id', '')}}",
                }}
                self.storage.save_item(item, unique_key=item["url"])
'''


def to_pascal_case(snake_name: str) -> str:
    parts = re.split(r"[^a-zA-Z0-9]+", snake_name)
    return "".join(p.capitalize() for p in parts if p) + "Spider"


def main() -> None:
    parser = argparse.ArgumentParser(description="5 秒新建商业接单爬虫文件")
    parser.add_argument("name", help="订单短名称（纯英文数字下划线，如 books 或 jd_shoes）")
    parser.add_argument(
        "--engine",
        choices=["sync", "async", "browser"],
        default="sync",
        help="选择采集引擎: sync(curl_cffi) | async(aiohttp) | browser(DrissionPage)",
    )
    args = parser.parse_args()

    safe_slug = re.sub(r"[^a-zA-Z0-9_]", "_", args.name).strip("_").lower()
    if not safe_slug:
        raise SystemExit("订单名不能为空，请使用英文字母/数字/下划线。")

    task_name = f"order_{safe_slug}"
    file_path = SPIDERS_DIR / f"{task_name}.py"
    if file_path.exists():
        raise SystemExit(f"目标文件已存在，为防覆盖已中止: {file_path}")

    class_name = to_pascal_case(task_name)
    tpl = {"sync": SYNC_TEMPLATE, "async": ASYNC_TEMPLATE, "browser": BROWSER_TEMPLATE}[args.engine]
    file_path.write_text(tpl.format(task_name=task_name, class_name=class_name), encoding="utf-8")

    print(f"[OK] 已生成新订单爬虫: {file_path}")
    print(f"     引擎类型: {args.engine} | 类名: {class_name}")
    print("下一步只需 2 步：")
    print(f"  1. 打开 {file_path.name}，填写标注 TODO 的站点解析逻辑；")
    print(f"  2. 在 main.py 的 SPIDER_REGISTRY 注册 \"{safe_slug}\": {class_name}，然后运行:")
    print(f"     python main.py --spider {safe_slug} --pages 2")


if __name__ == "__main__":
    main()
