"""高并发异步采集引擎（aiohttp + Semaphore 限流 + 自动重试 + aiofiles 并发下载媒体）"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional

import aiofiles
import aiohttp
import config
from loguru import logger
from yarl import URL

from utils.proxy_pool import ProxyPool


class AsyncHttpClient:
    """
    万级～十万级接口单提速主力：
    - Semaphore 精确控制并发数，防打爆目标站或被瞬间封 IP；
    - 内置可重试状态码检测 + 指数退避 + 失效代理自动淘汰；
    - 内置 download_files_batch()，一键全异步并发下载百张/千张商品图或 PDF。
    """

    RETRY_STATUS_CODES = {429, 500, 502, 503, 504}  # noqa: RUF012

    def __init__(
        self,
        concurrency: int = config.CONCURRENCY,
        headers: Optional[dict[str, str]] = None,
        cookie: Optional[str] = None,
        proxy_pool: Optional[ProxyPool] = None,
        timeout: float = config.REQUEST_TIMEOUT,
        delay_range: tuple[float, float] = (0.05, 0.25),
        max_retries: int = config.MAX_RETRIES,
    ) -> None:
        self.concurrency = max(1, concurrency)
        self.semaphore = asyncio.Semaphore(self.concurrency)
        self.proxy_pool = proxy_pool or ProxyPool()
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.delay_range = delay_range
        self.max_retries = max_retries

        self.headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept": "application/json, text/html, */*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }
        if headers:
            self.headers.update(headers)

        effective_cookie = cookie if cookie is not None else config.TARGET_COOKIE
        if effective_cookie:
            self.headers["Cookie"] = effective_cookie

        self._session: Optional[aiohttp.ClientSession] = None

    async def __aenter__(self) -> "AsyncHttpClient":
        connector = aiohttp.TCPConnector(limit=self.concurrency * 2, ssl=True)
        self._session = aiohttp.ClientSession(
            headers=self.headers,
            timeout=self.timeout,
            connector=connector,
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    async def _sleep_jitter(self) -> None:
        low, high = self.delay_range
        if high > 0:
            await asyncio.sleep(random.uniform(max(0.0, low), max(low, high)))

    async def fetch(
        self,
        method: str,
        url: str,
        return_type: str = "text",
        **kwargs: Any,
    ) -> Any:
        """发送异步请求，return_type 支持 'text' / 'json' / 'bytes'"""
        if self._session is None:
            raise RuntimeError(
                "请使用 `async with AsyncHttpClient() as client:` 上下文管理器"
            )

        last_exc: Optional[Exception] = None
        for attempt in range(1, self.max_retries + 1):
            proxy = self.proxy_pool.get_proxy() or None
            async with self.semaphore:
                await self._sleep_jitter()
                try:
                    req_url: Any = URL(url, encoded=True) if ("%" in url and " " not in url) else url
                    async with self._session.request(
                        method, req_url, proxy=proxy, **kwargs
                    ) as resp:
                        if resp.status in self.RETRY_STATUS_CODES:
                            if proxy:
                                self.proxy_pool.drop_proxy(proxy)
                            raise aiohttp.ClientResponseError(
                                resp.request_info,
                                resp.history,
                                status=resp.status,
                                message=f"Retryable status {resp.status}",
                            )
                        resp.raise_for_status()
                        if return_type == "json":
                            return await resp.json(content_type=None)
                        if return_type == "bytes":
                            return await resp.read()
                        return await resp.text()
                except Exception as exc:
                    last_exc = exc
                    if proxy:
                        self.proxy_pool.drop_proxy(proxy)
                    if attempt < self.max_retries:
                        backoff = min(2**attempt, 12) + random.uniform(0, 0.5)
                        logger.warning(
                            f"异步请求重试 {attempt}/{self.max_retries} -> {url} ({exc})"
                        )
                        await asyncio.sleep(backoff)

        logger.error(f"异步请求最终失败 [{method}] {url} | 原因: {last_exc}")
        raise last_exc  # type: ignore[misc]

    async def get_text(self, url: str, **kwargs: Any) -> str:
        return await self.fetch("GET", url, return_type="text", **kwargs)

    async def get_json(self, url: str, **kwargs: Any) -> Any:
        return await self.fetch("GET", url, return_type="json", **kwargs)

    async def post_json(self, url: str, **kwargs: Any) -> Any:
        return await self.fetch("POST", url, return_type="json", **kwargs)

    async def download_file(
        self, url: str, save_path: Path, skip_existing: bool = True
    ) -> bool:
        """异步下载单个图片/PDF/附件"""
        if skip_existing and save_path.exists() and save_path.stat().st_size > 0:
            return True
        save_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            content: bytes = await self.fetch("GET", url, return_type="bytes")
            async with aiofiles.open(save_path, "wb") as f:
                await f.write(content)
            return True
        except Exception as exc:
            logger.warning(f"附件下载失败 {url} -> {save_path.name}: {exc}")
            return False

    async def download_files_batch(
        self,
        url_path_pairs: Iterable[tuple[str, Path]],
        skip_existing: bool = True,
    ) -> tuple[int, int]:
        """并发批量下载媒体资源，返回 (成功数, 失败数)"""
        tasks = [
            asyncio.create_task(
                self.download_file(url, path, skip_existing=skip_existing)
            )
            for url, path in url_path_pairs
        ]
        if not tasks:
            return 0, 0
        results = await asyncio.gather(*tasks)
        ok = sum(1 for r in results if r)
        fail = len(results) - ok
        logger.info(f"批量媒体下载结束 | 成功: {ok}, 失败: {fail}")
        return ok, fail
