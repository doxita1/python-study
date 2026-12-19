"""
商业接单全流程演示爬虫（靶场：https://ssr1.scrape.center/，开源合法爬虫练习站）

演示能力（可直接对照商业 L1–L2 级订单套用）：
1. curl_cffi TLS 伪装 + tenacity 自动重试 + 随机延时；
2. 列表页分页 + 详情页二级补全（抓剧情简介）；
3. 商业级数据清洗（拆分中英文片名、提取纯数字时长、规范上映日期、数值化评分）；
4. JSONL 实时追加防崩 + MD5 断点续爬（重复运行自动秒跳过已抓数据）；
5. 一键导出美化版 .xlsx（冻结首行、筛选、自适应列宽）+ utf-8-sig .csv。
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from loguru import logger
from parsel import Selector

from spiders.base_template import BaseOrderSpider
from utils.http_client import HttpClient


class Ssr1MoviesSpider(BaseOrderSpider):
    TASK_NAME = "demo_ssr1_movies"
    BASE_URL = "https://ssr1.scrape.center"

    COLUMN_RENAME = {
        "movie_id": "影片ID",
        "title_cn": "中文片名",
        "title_en": "外文片名",
        "categories": "类型",
        "regions": "国家/地区",
        "duration_min": "时长(分钟)",
        "release_date": "上映日期",
        "score": "评分",
        "drama": "剧情简介",
        "cover_url": "封面图链接",
        "url": "详情页链接",
    }

    TEXT_COLUMNS = ["影片ID"]

    @staticmethod
    def _split_title(raw_title: str) -> tuple[str, str]:
        """拆分 '霸王别姬 - Farewell My Concubine' 为中文名 + 外文名"""
        parts = [p.strip() for p in raw_title.split(" - ", 1)]
        if len(parts) == 2:
            return parts[0], parts[1]
        return raw_title.strip(), ""

    @staticmethod
    def _extract_minutes(info_spans: list[str]) -> int | None:
        for text in info_spans:
            m = re.search(r"(\d+)\s*分钟", text)
            if m:
                return int(m.group(1))
        return None

    @staticmethod
    def _extract_release_date(info_spans: list[str]) -> str:
        for text in info_spans:
            m = re.search(r"(\d{4}-\d{2}-\d{2}|\d{4}-\d{2}|\d{4})", text)
            if m and "上映" in text:
                return m.group(1)
        return ""

    def fetch_list_page(self, client: HttpClient, page: int) -> list[dict[str, Any]]:
        list_url = f"{self.BASE_URL}/page/{page}"
        resp = client.get(list_url)
        sel = Selector(text=resp.text)

        items: list[dict[str, Any]] = []
        for card in sel.css(".el-card.item"):
            raw_title = (card.css("a.name h2::text").get() or "").strip()
            href = (card.css("a.name::attr(href)").get() or "").strip()
            if not raw_title or not href:
                continue

            detail_url = urljoin(self.BASE_URL, href)
            id_match = re.search(r"/detail/(\d+)", href)
            movie_id = id_match.group(1) if id_match else ""

            title_cn, title_en = self._split_title(raw_title)
            categories = [
                c.strip()
                for c in card.css(".categories button span::text").getall()
                if c.strip()
            ]
            info_spans = [
                s.strip()
                for s in card.css(".info span::text").getall()
                if s.strip() and s.strip() != "/"
            ]

            regions = info_spans[0] if info_spans else ""
            duration_min = self._extract_minutes(info_spans)
            release_date = self._extract_release_date(info_spans)

            score_raw = (card.css(".score::text").get() or "").strip()
            try:
                score = float(score_raw)
            except ValueError:
                score = None

            cover_url = (card.css("img.cover::attr(src)").get() or "").strip()

            items.append(
                {
                    "movie_id": movie_id,
                    "title_cn": title_cn,
                    "title_en": title_en,
                    "categories": categories,
                    "regions": regions,
                    "duration_min": duration_min,
                    "release_date": release_date,
                    "score": score,
                    "drama": "",
                    "cover_url": cover_url,
                    "url": detail_url,
                }
            )

        logger.debug(f"第 {page} 页解析出 {len(items)} 条影片基础数据")
        return items

    def enrich_detail(self, client: HttpClient, item: dict[str, Any]) -> dict[str, Any]:
        """进入详情页抓取完整剧情简介"""
        resp = client.get(item["url"])
        sel = Selector(text=resp.text)
        drama = (sel.css(".drama p::text").get() or "").strip()
        item["drama"] = drama
        return item
