"""商业级 HTTP 客户端封装（curl_cffi TLS 指纹伪装 + 指数退避重试 + 随机限速 + 代理）"""

from __future__ import annotations

import random
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional

import certifi
from curl_cffi import requests as curl_requests
from loguru import logger
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

import config


def _resolve_ascii_ca_bundle() -> str | bool:
    """
    解决 Windows 下 libcurl(curl_cffi) 的经典路径坑：
    当 .venv 位于含中文字符的目录（例如 F:\\study-python\\爬虫\\...）时，
    libcurl 无法直接读取含中文路径的 certifi/cacert.pem（报 curl: (77)）。
    此处自动把证书同步到纯英文的临时目录以保持完整 SSL 校验。
    """
    ca_src = Path(certifi.where())
    if str(ca_src).isascii():
        return str(ca_src)

    ca_dst = Path(tempfile.gettempdir()) / "curl_cffi_cacert.pem"
    if str(ca_dst).isascii():
        if not ca_dst.exists() or ca_dst.stat().st_size != ca_src.stat().st_size:
            shutil.copy2(ca_src, ca_dst)
        return str(ca_dst)
    return True


class RetryableStatusError(Exception):
    """触发自动重试的状态码异常（429 / 5xx）"""


class HttpClient:
    """
    接单通用同步 HTTP 客户端：
    1. 默认使用 curl_cffi 伪装 Chrome TLS/HTTP2 指纹，显著降低 403 拦截率；
    2. 内置随机延时抖动，避免高频率打爆目标站或触发限流；
    3. 内置 tenacity 指数退避重试；
    4. 支持固定隧道代理（PROXY_URL）或自定义动态代理函数（proxy_provider）。
    """

    RETRY_STATUS_CODES = {429, 500, 502, 503, 504}

    def __init__(
        self,
        impersonate: str = "chrome",
        headers: Optional[dict[str, str]] = None,
        cookie: Optional[str] = None,
        proxy_url: Optional[str] = None,
        proxy_provider: Optional[Callable[[], str]] = None,
        timeout: float = config.REQUEST_TIMEOUT,
        delay_range: tuple[float, float] = (config.DELAY_MIN, config.DELAY_MAX),
        max_retries: int = config.MAX_RETRIES,
    ) -> None:
        self.impersonate = impersonate
        self.timeout = timeout
        self.delay_range = delay_range
        self.max_retries = max_retries
        self.proxy_url = proxy_url if proxy_url is not None else config.PROXY_URL
        self.proxy_provider = proxy_provider

        self.session = curl_requests.Session(impersonate=impersonate)
        self.verify = _resolve_ascii_ca_bundle()
        default_headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }
        if headers:
            default_headers.update(headers)

        effective_cookie = cookie if cookie is not None else config.TARGET_COOKIE
        if effective_cookie:
            default_headers["Cookie"] = effective_cookie

        self.session.headers.update(default_headers)

    def _get_proxies(self) -> Optional[dict[str, str]]:
        proxy = self.proxy_provider() if self.proxy_provider else self.proxy_url
        if proxy:
            return {"http": proxy, "https": proxy}
        return None

    def _sleep_jitter(self) -> None:
        low, high = self.delay_range
        if high > 0:
            time.sleep(random.uniform(max(0.0, low), max(low, high)))

    def request(self, method: str, url: str, **kwargs: Any):
        """发送带自动重试与随机延时的 HTTP 请求"""

        @retry(
            stop=stop_after_attempt(self.max_retries),
            wait=wait_exponential(multiplier=1, min=1, max=15),
            retry=retry_if_exception_type((Exception, RetryableStatusError)),
            reraise=True,
        )
        def _do_request():
            self._sleep_jitter()
            req_kwargs = dict(kwargs)
            req_kwargs.setdefault("timeout", self.timeout)
            req_kwargs.setdefault("verify", self.verify)
            proxies = self._get_proxies()
            if proxies and "proxies" not in req_kwargs:
                req_kwargs["proxies"] = proxies

            resp = self.session.request(method, url, **req_kwargs)
            if resp.status_code in self.RETRY_STATUS_CODES:
                logger.warning(f"命中可重试状态码 {resp.status_code} -> {url}")
                raise RetryableStatusError(f"HTTP {resp.status_code}: {url}")
            resp.raise_for_status()
            return resp

        try:
            return _do_request()
        except Exception as exc:
            logger.error(f"请求最终失败 [{method}] {url} | 原因: {exc}")
            raise

    def get(self, url: str, **kwargs: Any):
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any):
        return self.request("POST", url, **kwargs)

    def download_file(self, url: str, save_path: Path) -> Path:
        """流式下载图片/PDF/附件到本地"""
        save_path.parent.mkdir(parents=True, exist_ok=True)
        resp = self.get(url)
        save_path.write_bytes(resp.content)
        return save_path

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
