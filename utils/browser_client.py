"""浏览器自动化与接口监听引擎（基于 DrissionPage，专克前端加密与动态渲染）"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from DrissionPage import ChromiumOptions, ChromiumPage
from loguru import logger

import config


class BrowserClient:
    """
    接单 L3 降维打击利器（课程第 16 讲工程化封装）：
    - 自动连接本机 Chrome，支持无头模式、禁图提速、代理配置、持久化用户目录保留登录态；
    - 内置 listen_and_collect() 帮你在页面加载/翻页/滚动时直接拦下明文 JSON 接口响应，
      无需手扣前端 JS 签名算法。
    """

    def __init__(
        self,
        headless: bool = False,
        no_imgs: bool = True,
        proxy_url: Optional[str] = None,
        user_data_dir: Optional[Path] = None,
    ) -> None:
        co = ChromiumOptions()
        if headless:
            co.headless(True)
        if no_imgs:
            co.no_imgs(True)
        effective_proxy = (proxy_url if proxy_url is not None else config.PROXY_URL).strip()
        if effective_proxy:
            co.set_proxy(effective_proxy)
        if user_data_dir:
            user_data_dir.mkdir(parents=True, exist_ok=True)
            co.set_user_data_path(str(user_data_dir))

        # 常见防检测参数
        co.set_argument("--disable-blink-features=AutomationControlled")
        self.page = ChromiumPage(addr_or_opts=co)
        logger.info(f"DrissionPage 浏览器已启动 | headless={headless}, no_imgs={no_imgs}")

    def listen_once(
        self,
        api_keyword: str,
        action: Callable[[ChromiumPage], None],
        timeout: float = 15.0,
    ) -> Any:
        """先开启接口监听，再执行页面动作（打开/点击下一页/滚动），返回截获的响应 body"""
        self.page.listen.start(api_keyword)
        try:
            action(self.page)
            packet = self.page.listen.wait(timeout=timeout)
            if not packet:
                logger.warning(f"接口监听超时未捕获数据包: {api_keyword}")
                return None
            return packet.response.body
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
