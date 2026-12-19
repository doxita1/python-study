"""商业付费代理池适配器：统一支持【隧道代理】与【短效 API 提取代理】"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Optional

import config
import requests
from loguru import logger


class ProxyPool:
    """
    支持两种商业接单最常用代理模式：
    1. 隧道代理：配置 PROXY_URL（如 http://user:pass@tunnel.xxx.com:16816），每次直接返回；
    2. 短效 API 提取代理：配置 PROXY_API_URL（+ 可选 PROXY_USER / PROXY_PASS），
       自动按批次提取 IP 缓存到队列，到期或被目标站封禁时自动淘汰并补拉。
    """

    def __init__(
        self,
        tunnel_url: Optional[str] = None,
        api_url: Optional[str] = None,
        username: str = "",
        password: str = "",
        ttl_seconds: int = 50,
    ) -> None:
        self.tunnel_url = (
            tunnel_url if tunnel_url is not None else config.PROXY_URL
        ).strip()
        self.api_url = (api_url or "").strip()
        self.username = username.strip()
        self.password = password.strip()
        self.ttl_seconds = ttl_seconds

        self._lock = threading.Lock()
        # 元素格式: (proxy_url, expire_timestamp)
        self._pool: deque[tuple[str, float]] = deque()

    def _format_proxy(self, raw_host_port: str) -> str:
        ip = raw_host_port.strip()
        if ip.startswith(("http://", "https://", "socks5://")):
            return ip
        if self.username and self.password:
            return f"http://{self.username}:{self.password}@{ip}"
        return f"http://{ip}"

    def _refill_from_api(self) -> None:
        if not self.api_url:
            return
        try:
            resp = requests.get(self.api_url, timeout=8)
            resp.raise_for_status()
            lines = [
                ln.strip() for ln in resp.text.splitlines() if ln.strip() and ":" in ln
            ]
            expire_at = time.time() + self.ttl_seconds
            for ln in lines:
                self._pool.append((self._format_proxy(ln), expire_at))
            logger.info(f"代理池补拉成功 | 新增 {len(lines)} 个短效 IP")
        except Exception as exc:
            logger.warning(f"代理 API 拉取失败: {exc}")

    def get_proxy(self) -> str:
        """获取一个可用代理 URL（无配置时返回空字符串，代表直连）"""
        if self.tunnel_url:
            return self.tunnel_url
        if not self.api_url:
            return ""

        with self._lock:
            now = time.time()
            while self._pool and self._pool[0][1] <= now:
                self._pool.popleft()
            if not self._pool:
                self._refill_from_api()
            if not self._pool:
                return ""
            # 轮转复用未过期 IP
            item = self._pool[0]
            self._pool.rotate(-1)
            return item[0]

    def drop_proxy(self, bad_proxy: str) -> None:
        """当某个短效 IP 遇到 403/429/超时时，立刻从池中剔除"""
        if not bad_proxy or self.tunnel_url:
            return
        with self._lock:
            self._pool = deque(item for item in self._pool if item[0] != bad_proxy)
            logger.debug(f"已淘汰失效代理 IP: {bad_proxy}")
