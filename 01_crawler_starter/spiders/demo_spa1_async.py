"""
高并发异步接口接单范例（靶场：https://spa1.scrape.center/）

重点体会“80% 脚手架复用 + 20% 特异性业务”：
你只需写约 50 行接口解析代码，其余（Semaphore 并发限流、自动重试、代理切换、
JSONL 防崩落盘、MD5 断点续爬、去重清洗、美化 Excel、数据质量自检报告）全由脚手架自动接管！
"""

from __future__ import annotations

from typing import Any

from spiders.base_template import BaseAsyncOrderSpider
from utils.async_client import AsyncHttpClient
from utils.cleaners import clean_text, extract_date, extract_float, extract_int


class Spa1MoviesAsyncSpider(BaseAsyncOrderSpider):
    TASK_NAME = "demo_spa1_movies_async"
    DEDUP_KEY = "url"
    PAGE_SIZE = 10
    LIST_API = "https://spa1.scrape.center/api/movie/"
    DETAIL_API = "https://spa1.scrape.center/api/movie/{movie_id}"

    COLUMN_RENAME = {
        "movie_id": "影片ID",
        "name": "中文片名",
        "alias": "外文片名",
        "categories": "类型",
        "regions": "国家/地区",
        "minute": "时长(分钟)",
        "published_at": "上映日期",
        "score": "评分",
        "drama": "剧情简介",
        "cover": "封面图链接",
        "url": "详情接口链接",
    }
    TEXT_COLUMNS = ["影片ID"]

    async def fetch_list_page(
        self, client: AsyncHttpClient, page: int
    ) -> list[dict[str, Any]]:
        offset = (page - 1) * self.PAGE_SIZE
        data = await client.get_json(
            self.LIST_API, params={"limit": self.PAGE_SIZE, "offset": offset}
        )

        items: list[dict[str, Any]] = []
        for row in data.get("results", []):
            mid = str(row.get("id", ""))
            if not mid:
                continue
            items.append(
                {
                    "movie_id": mid,
                    "name": clean_text(row.get("name")),
                    "alias": clean_text(row.get("alias")),
                    "categories": row.get("categories") or [],
                    "regions": row.get("regions") or [],
                    "minute": extract_int(row.get("minute")),
                    "published_at": extract_date(row.get("published_at")),
                    "score": extract_float(row.get("score")),
                    "drama": "",
                    "cover": clean_text(row.get("cover")),
                    "url": self.DETAIL_API.format(movie_id=mid),
                }
            )
        return items

    async def enrich_detail(
        self, client: AsyncHttpClient, item: dict[str, Any]
    ) -> dict[str, Any]:
        detail = await client.get_json(item["url"])
        item["drama"] = clean_text(detail.get("drama"))
        return item
