"""
商业接单三引擎通用基类：
1. BaseOrderSpider        -> 同步引擎（curl_cffi TLS 伪装，适合 L1/L2 小中量单）
2. BaseAsyncOrderSpider   -> 异步高并发引擎（aiohttp + Semaphore，适合 L2/L3 万级高速接口单）
3. BaseBrowserOrderSpider -> 浏览器监听引擎（DrissionPage，适合 L3 前端加密/动态渲染单）

日常接新单：建议用 `python tools/new_order.py <订单名> --engine sync|async|browser` 自动生成！
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Optional

from loguru import logger
from tqdm import tqdm

import config
from utils.async_client import AsyncHttpClient
from utils.browser_client import BrowserClient
from utils.http_client import HttpClient
from utils.proxy_pool import ProxyPool
from utils.storage import DataExporter, JsonlCheckpointStorage


class _ExportMixin:
    TASK_NAME: str = "order_template"
    DEDUP_KEY: str = "url"
    COLUMN_RENAME: dict[str, str] = {}
    TEXT_COLUMNS: list[str] = []
    storage: JsonlCheckpointStorage

    def export_deliverables(self) -> None:
        all_items = self.storage.load_all_items()
        if not all_items:
            logger.warning("暂无数据可导出")
            return
        DataExporter.export(
            items=all_items,
            task_name=self.TASK_NAME,
            dedup_subset=[self.DEDUP_KEY],
            column_rename=self.COLUMN_RENAME or None,
            text_columns=self.TEXT_COLUMNS,
            failed_count=self.storage.count_failures(),
        )


class BaseOrderSpider(_ExportMixin):
    """【引擎1】同步防封接单基类（curl_cffi + 自动重试 + 断点续爬）"""

    def __init__(self, max_pages: int = 3) -> None:
        self.max_pages = max_pages
        self.storage = JsonlCheckpointStorage(self.TASK_NAME)
        self.proxy_pool = ProxyPool(
            tunnel_url=config.PROXY_URL,
            api_url=config.PROXY_API_URL,
            username=config.PROXY_USER,
            password=config.PROXY_PASS,
        )

    def fetch_list_page(self, client: HttpClient, page: int) -> list[dict[str, Any]]:
        raise NotImplementedError("请在子类中实现 fetch_list_page")

    def enrich_detail(self, client: HttpClient, item: dict[str, Any]) -> dict[str, Any]:
        return item

    def run(self, export: bool = True, export_only: bool = False) -> None:
        if export_only:
            logger.info(f"[{self.TASK_NAME}] 仅重新清洗导出已有数据...")
            self.export_deliverables()
            return

        logger.info(f"启动同步采集 [{self.TASK_NAME}] | 目标页数: {self.max_pages}")
        new_count = 0

        with HttpClient(proxy_provider=self.proxy_pool.get_proxy) as client:
            for page in tqdm(
                range(1, self.max_pages + 1), desc=f"{self.TASK_NAME} 进度"
            ):
                try:
                    raw_items = self.fetch_list_page(client, page)
                except Exception as exc:
                    logger.error(f"第 {page} 页列表获取失败: {exc}")
                    self.storage.record_failure(f"list_page_{page}", str(exc))
                    continue

                if not raw_items:
                    logger.info(f"第 {page} 页无更多数据，提前结束翻页")
                    break

                for item in raw_items:
                    unique_key = str(
                        item.get(self.DEDUP_KEY) or item.get("item_id") or ""
                    )
                    if unique_key and self.storage.is_seen(unique_key):
                        continue
                    try:
                        full_item = self.enrich_detail(client, item)
                        if self.storage.save_item(
                            full_item, unique_key=unique_key or None
                        ):
                            new_count += 1
                    except Exception as exc:
                        logger.warning(f"单条处理失败 [{unique_key}]: {exc}")
                        self.storage.record_failure(unique_key, str(exc))

        logger.info(
            f"同步采集完成 | 本次新增: {new_count} 条 | 累计失败记录: {self.storage.count_failures()} 条"
        )
        if export:
            self.export_deliverables()


class BaseAsyncOrderSpider(_ExportMixin):
    """【引擎2】异步高并发接单基类（aiohttp + Semaphore + 断点续爬）"""

    def __init__(
        self, max_pages: int = 3, concurrency: int = config.CONCURRENCY
    ) -> None:
        self.max_pages = max_pages
        self.concurrency = concurrency
        self.storage = JsonlCheckpointStorage(self.TASK_NAME)
        self.proxy_pool = ProxyPool(
            tunnel_url=config.PROXY_URL,
            api_url=config.PROXY_API_URL,
            username=config.PROXY_USER,
            password=config.PROXY_PASS,
        )

    async def fetch_list_page(
        self, client: AsyncHttpClient, page: int
    ) -> list[dict[str, Any]]:
        raise NotImplementedError("请在子类中实现 async def fetch_list_page")

    async def enrich_detail(
        self, client: AsyncHttpClient, item: dict[str, Any]
    ) -> dict[str, Any]:
        return item

    async def _run_async(self) -> int:
        new_count = 0
        async with AsyncHttpClient(
            concurrency=self.concurrency, proxy_pool=self.proxy_pool
        ) as client:
            # 1. 并发拉取所有列表页
            page_tasks = [
                self.fetch_list_page(client, p) for p in range(1, self.max_pages + 1)
            ]
            page_results = await asyncio.gather(*page_tasks, return_exceptions=True)

            pending_items: list[dict[str, Any]] = []
            for idx, res in enumerate(page_results, start=1):
                if isinstance(res, Exception):
                    logger.error(f"第 {idx} 页列表失败: {res}")
                    self.storage.record_failure(f"list_page_{idx}", str(res))
                    continue
                for item in res:
                    unique_key = str(
                        item.get(self.DEDUP_KEY) or item.get("item_id") or ""
                    )
                    if unique_key and self.storage.is_seen(unique_key):
                        continue
                    pending_items.append(item)

            if not pending_items:
                return 0

            # 2. 并发补全详情并实时落盘
            async def _handle_one(item: dict[str, Any]) -> bool:
                unique_key = str(item.get(self.DEDUP_KEY) or item.get("item_id") or "")
                try:
                    full_item = await self.enrich_detail(client, item)
                    return self.storage.save_item(
                        full_item, unique_key=unique_key or None
                    )
                except Exception as exc:
                    logger.warning(f"详情处理失败 [{unique_key}]: {exc}")
                    self.storage.record_failure(unique_key, str(exc))
                    return False

            detail_tasks = [
                asyncio.create_task(_handle_one(it)) for it in pending_items
            ]
            for coro in tqdm(
                asyncio.as_completed(detail_tasks),
                total=len(detail_tasks),
                desc=f"{self.TASK_NAME} 异步采集",
            ):
                if await coro:
                    new_count += 1
        return new_count

    def run(self, export: bool = True, export_only: bool = False) -> None:
        if export_only:
            logger.info(f"[{self.TASK_NAME}] 仅重新清洗导出已有数据...")
            self.export_deliverables()
            return

        logger.info(
            f"启动异步采集 [{self.TASK_NAME}] | 目标页数: {self.max_pages} | 并发数: {self.concurrency}"
        )
        new_count = asyncio.run(self._run_async())
        logger.info(
            f"异步采集完成 | 本次新增: {new_count} 条 | 累计失败记录: {self.storage.count_failures()} 条"
        )
        if export:
            self.export_deliverables()


class BaseBrowserOrderSpider(_ExportMixin):
    """【引擎3】DrissionPage 浏览器接口监听接单基类（默认开启持久化登录态，绕过 JS 加密参数/强动态渲染）"""

    HEADLESS: bool = False
    NO_IMGS: bool = True
    PROFILE_NAME: str = ""
    USER_DATA_DIR: Optional[Path] = None
    LOCAL_PORT: Optional[int] = None

    def __init__(self, max_pages: int = 3) -> None:
        self.max_pages = max_pages
        self.storage = JsonlCheckpointStorage(self.TASK_NAME)

    def resolve_user_data_dir(self) -> Path:
        """优先使用显式 USER_DATA_DIR，否则按 PROFILE_NAME/TASK_NAME 落到统一的持久化根目录"""
        if self.USER_DATA_DIR is not None:
            return self.USER_DATA_DIR
        return config.get_browser_profile_dir(self.PROFILE_NAME or self.TASK_NAME)

    def crawl(self, browser: BrowserClient) -> None:
        """
        【按实际订单重写】在子类中操作 browser.page 与 browser.listen_once(...) / listen_until(...)，
        提取每条记录后调用 self.storage.save_item(item, unique_key=...) 即可。
        """
        raise NotImplementedError("请在子类中实现 crawl(self, browser)")

    def run(self, export: bool = True, export_only: bool = False) -> None:
        if export_only:
            logger.info(f"[{self.TASK_NAME}] 仅重新清洗导出已有数据...")
            self.export_deliverables()
            return

        profile_dir = self.resolve_user_data_dir()
        logger.info(
            f"启动浏览器监听采集 [{self.TASK_NAME}] | 目标页数: {self.max_pages} | 持久化目录: {profile_dir}"
        )
        with BrowserClient(
            headless=self.HEADLESS,
            no_imgs=self.NO_IMGS,
            user_data_dir=profile_dir,
            local_port=self.LOCAL_PORT,
        ) as browser:
            self.crawl(browser)

        if export:
            self.export_deliverables()
