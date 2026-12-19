"""浏览器自动化与接口监听引擎（基于 DrissionPage，专克前端加密与动态渲染）"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Optional

import config
from DrissionPage import ChromiumOptions, ChromiumPage
from loguru import logger

JSONP_RE = re.compile(r"^[^(]+\((.*)\)\s*;?\s*$", re.DOTALL)


class BrowserClient:
    """
    接单 L3 降维打击利器（课程第 16 讲工程化封装）：
    - 自动连接本机 Chrome，支持无头模式、禁图提速、代理配置、独立调试端口与持久化用户目录保留登录态；
    - 内置 listen_once() 与 listen_until()，在页面加载/翻页/滚动时直接拦下明文 JSON/JSONP 接口响应，
      无需手扣前端 JS 签名算法。
    """

    def __init__(
        self,
        headless: bool = False,
        no_imgs: bool = True,
        proxy_url: Optional[str] = None,
        user_data_dir: Optional[Path] = None,
        local_port: Optional[int] = None,
    ) -> None:
        co = ChromiumOptions()
        if local_port is not None:
            co.set_local_port(local_port)
        if headless:
            co.headless(True)
        if no_imgs:
            co.no_imgs(True)
        effective_proxy = (
            proxy_url if proxy_url is not None else config.PROXY_URL
        ).strip()
        if effective_proxy:
            co.set_proxy(effective_proxy)
        if user_data_dir:
            user_data_dir.mkdir(parents=True, exist_ok=True)
            co.set_user_data_path(str(user_data_dir))

        # 常见防检测参数
        co.set_argument("--disable-blink-features=AutomationControlled")
        self.page = ChromiumPage(addr_or_opts=co)
        logger.info(
            f"DrissionPage 浏览器已启动 | headless={headless}, no_imgs={no_imgs}, port={local_port or 'default'}"
        )

    @staticmethod
    def parse_jsonp(raw: Any) -> Any:
        """兼容解析 JSON 对象、JSON 字符串以及 JSONP 回调字符串（如 mtopjsonp8({...})）"""
        if isinstance(raw, (dict, list)) or raw is None:
            return raw
        text = str(raw).strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        match = JSONP_RE.match(text)
        if match:
            try:
                return json.loads(match.group(1))
            except json.JSONDecodeError:
                return text
        return text

    def listen_once(
        self,
        api_keyword: str,
        action: Callable[[ChromiumPage], None],
        timeout: float = 15.0,
        unwrap_jsonp: bool = False,
    ) -> Any:
        """先开启接口监听，再执行页面动作（打开/点击下一页/滚动），返回截获的首个响应 body"""
        self.page.listen.start(api_keyword)
        try:
            action(self.page)
            packet = self.page.listen.wait(timeout=timeout)
            if not packet:
                logger.warning(f"接口监听超时未捕获数据包: {api_keyword}")
                return None
            body = packet.response.body
            return self.parse_jsonp(body) if unwrap_jsonp else body
        finally:
            self.page.listen.stop()

    def listen_until(
        self,
        api_keyword: str,
        action: Callable[[ChromiumPage], None],
        predicate: Optional[Callable[[Any], bool]] = None,
        timeout: float = 15.0,
        max_packets: int = 5,
        unwrap_jsonp: bool = True,
    ) -> Any:
        """
        多包过滤监听：适用于 MTOP 等会先发空令牌握手包、再发真实业务包的接口。
        返回第一个满足 predicate(body) 的响应；若都未命中则返回最后一个非空响应。
        内置总时长 deadline，防止慢速心跳包导致无限等待。
        """
        self.page.listen.start(api_keyword)
        last_body: Any = None
        try:
            action(self.page)
            deadline = time.monotonic() + timeout
            count = 0
            while count < max_packets:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                packet = self.page.listen.wait(timeout=min(remaining, 5.0))
                if not packet:
                    continue
                count += 1
                body = packet.response.body
                parsed = self.parse_jsonp(body) if unwrap_jsonp else body
                last_body = parsed
                if predicate is None or predicate(parsed):
                    return parsed
            if last_body is None:
                logger.warning(f"多包监听超时未捕获数据包: {api_keyword}")
            return last_body
        finally:
            self.page.listen.stop()

    def scroll_to_bottom(self) -> None:
        self.page.run_js("window.scrollTo(0, document.documentElement.scrollHeight);")

    def close(self) -> None:
        try:
            self.page.quit()
        except Exception:
            pass

    def __enter__(self) -> "BrowserClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
