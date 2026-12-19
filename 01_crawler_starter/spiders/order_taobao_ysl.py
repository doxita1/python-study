"""
订单脚本（黄灯人工协同范例）：淘宝搜索「YSL口红」商品价格、付款人数与主页展示图采集

运行方式（在 01_crawler_starter/ 目录下执行）：
  python main.py --spider taobao_ysl --pages 1          # 推荐先跑 1 页验收
  python main.py --spider taobao_ysl --pages 3          # 确认字段无误后再采多页
  python main.py --spider taobao_ysl --export-only      # 不重爬，直接重导 Excel/缩略图

核心原理（新手对照学习）：
  1. 淘宝搜索页是前端动态渲染 + MTOP 签名接口（mtop.relationrecommend.wirelessrecommend.recommend）；
  2. 直接发 HTTP 请求或无头未登录采集会触发阿里 RGV587/滑块风控，本脚本采用【黄灯人工协同方案】：
     - 使用 BaseBrowserOrderSpider 打开可见 Chrome（HEADLESS=False），并把登录态持久化到 output/tb_profile；
     - 首次运行时由你本人在浏览器窗口中扫码登录淘宝，后续复跑无需重复登录；
     - 通过 BrowserClient.listen_until() 被动拦截明文 JSONP 商品包（自动跳过首个 FAIL_SYS_TOKEN_EMPTY 握手包）；
     - 一旦遇到登录跳转或 RGV587/人机验证，脚本立即暂停交由你本人处理或安全退出，绝不自动绕过任何验证码；
  3. 每条商品即时落盘 raw.jsonl + MD5 去重，采集结束后自动异步下载主页展示图并嵌入 Excel 左侧预览列。
"""

from __future__ import annotations

import asyncio
import json
import random
import time
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from urllib.parse import quote

import config
from loguru import logger
from utils.async_client import AsyncHttpClient
from utils.browser_client import BrowserClient
from utils.cleaners import (
    clean_text,
    extract_float,
    parse_chinese_sales,
    safe_filename,
    strip_html_tags,
)
from utils.storage import DataExporter

from spiders.base_template import BaseBrowserOrderSpider

YSL_KEYWORDS = ("ysl", "圣罗兰", "yves saint laurent")
MTOP_API_KEYWORD = "wirelessrecommend.recommend"
SEARCH_APP_ID = "34385"


def normalize_url(url: Optional[str]) -> str:
    if not url:
        return ""
    u = str(url).strip()
    if u.startswith("//"):
        return "https:" + u
    return u


def is_ysl_item(title: str, shop_name: str = "") -> bool:
    """二次过滤：确保保留的是 YSL / 圣罗兰相关商品，剔除搜索页混入的其他品牌广告"""
    haystack = f"{title} {shop_name}".lower()
    return any(kw in haystack for kw in YSL_KEYWORDS)


class OrderTaobaoYslSpider(BaseBrowserOrderSpider):
    TASK_NAME = "order_taobao_ysl"
    DEDUP_KEY = "item_id"

    # 黄灯人工协同关键配置：必须可见窗口且开启图片（否则登录二维码无法显示）
    HEADLESS = False
    NO_IMGS = False
    USER_DATA_DIR = config.OUTPUT_DIR / "tb_profile"
    LOCAL_PORT = 9522

    # 业务搜索配置（可按需修改关键词与过滤开关）
    SEARCH_KEYWORD = "YSL口红"
    ONLY_YSL_BRAND = True
    PAGE_DELAY_RANGE = (3.5, 6.5)

    COLUMN_RENAME = {
        "item_id": "商品ID",
        "title": "商品标题",
        "price": "价格(元)",
        "price_display": "价格展示",
        "sales_raw": "付款人数(原文)",
        "sales_num": "付款人数(数值)",
        "shop_name": "店铺名称",
        "location": "发货地",
        "image_url": "主页展示图链接",
        "local_image": "本地图片文件",
        "detail_url": "商品链接",
        "page_num": "来源页码",
    }
    TEXT_COLUMNS = ["item_id"]

    def __init__(
        self,
        max_pages: int = 5,
        target_count: int = 0,
        download_images: bool = True,
        embed_thumbnails: bool = True,
        image_concurrency: int = 6,
    ) -> None:
        super().__init__(max_pages=max_pages)
        self.target_count = max(0, target_count)
        self.download_images = download_images
        self.embed_thumbnails = embed_thumbnails
        self.image_concurrency = image_concurrency
        self.image_dir = config.OUTPUT_DIR / f"{self.TASK_NAME}_images"
        self.schema_sample_path = config.OUTPUT_DIR / f"{self.TASK_NAME}_schema_sample.json"

    @classmethod
    def build_search_url(cls, page: int) -> str:
        q_encoded = quote(cls.SEARCH_KEYWORD, safe="")
        return f"https://s.taobao.com/search?q={q_encoded}&tab=all&page={page}"

    @staticmethod
    def _is_final_mtop_packet(payload: Any) -> bool:
        """
        判断截获的 MTOP 包是否为真正的主搜索商品列表包（appId=34385）：
        - 页面会同时发出多个同名的侧边栏/推荐接口（appId=44124/57908 等），它们也返回 SUCCESS 但不含 itemsArray，必须跳过；
        - 首个包可能是 FAIL_SYS_TOKEN_EMPTY（换令牌握手），同样跳过；
        - 只有收到非空 itemsArray 或明确风控/登录信号时才立即返回。
        """
        if not isinstance(payload, dict):
            return False
        ret_str = " ".join(str(x) for x in (payload.get("ret") or []))
        if "FAIL_SYS_TOKEN_EMPTY" in ret_str:
            return False
        data = payload.get("data") or {}
        if isinstance(data, dict):
            items = data.get("itemsArray")
            if isinstance(items, list) and len(items) > 0:
                return True
        if any(flag in ret_str for flag in ("RGV587", "FAIL_SYS_USER_VALIDATE", "LOGIN", "SESSION_EXPIRED")):
            return True
        return False

    @staticmethod
    def _classify_response(payload: Any, current_url: str) -> tuple[str, Any]:
        """识别当前页面处于：正常数据(ok) / 需登录(login) / 人机风控(risk) / 空数据(empty)"""
        url_low = (current_url or "").lower()
        if "login.taobao.com" in url_low or "login.tmall.com" in url_low:
            return "login", "页面已跳转至淘宝登录页"
        if "punish" in url_low or "sec.taobao.com" in url_low:
            return "risk", "页面触发淘宝安全验证"

        if not isinstance(payload, dict):
            return "empty", "未截获到结构化 JSONP 响应（可能尚未完成登录或网络较慢）"

        ret_list = payload.get("ret") or []
        ret_str = " ".join(str(x) for x in ret_list)
        if any(flag in ret_str for flag in ("RGV587", "FAIL_SYS_USER_VALIDATE", "PUNISH")):
            return "risk", ret_str
        if any(flag in ret_str for flag in ("LOGIN", "SESSION_EXPIRED", "FAIL_SYS_TOKEN")):
            return "login", ret_str

        data = payload.get("data") or {}
        items = data.get("itemsArray") if isinstance(data, dict) else None
        if isinstance(items, list) and len(items) > 0:
            return "ok", items
        return "empty", ret_str or "itemsArray 为空"

    @staticmethod
    def _prompt_human_intervention(status: str, detail: str, page_num: int) -> bool:
        """
        合规人机协同暂停点：遇到登录或风控验证时交由用户本人在浏览器窗口处理。
        返回 True 表示用户已处理并要求重试本页；返回 False 表示安全终止采集。
        """
        print("\n" + "=" * 68)
        if status == "login":
            print(f"[需要你本人登录] 第 {page_num} 页触发登录要求：{detail}")
            print("操作步骤：")
            print("  1. 切换到弹出的 Chrome 窗口，用手机淘宝扫码或账号登录；")
            print("  2. 登录完成并看到正常页面后，回到本终端按【回车键】继续采集；")
            print("  3. 如果想先结束并导出已有数据，输入 q 后按回车。")
        elif status == "risk":
            print(f"[触发淘宝风控/验证 — 已自动暂停] 第 {page_num} 页：{detail}")
            print("说明：遵循合规规范，脚本绝不会自动绕过或破解人机验证。")
            print("  - 若你本人已在浏览器窗口完成页面提示，可按【回车键】重新尝试本页；")
            print("  - 若频繁弹出，建议直接输入 q 回车安全收手，已采数据会自动导出。")
        else:
            print(f"[第 {page_num} 页未拿到商品数据] 原因：{detail}")
            print("  - 请检查弹出 Chrome 窗口是否停在登录/提示页；")
            print("  - 确认页面正常后按【回车键】重试本页，或输入 q 回车结束并导出。")
        print("=" * 68)
        try:
            choice = input("请操作后按回车继续（输入 q 回车安全退出）> ").strip().lower()
        except EOFError:
            logger.warning("非交互式终端无法等待人工输入，安全结束采集")
            return False
        return choice != "q"

    def _save_schema_sample_once(self, first_raw_item: dict[str, Any]) -> None:
        """首次成功采集时保存 1 条脱敏原始商品字段样本，方便核对或微调字段映射"""
        if self.schema_sample_path.exists():
            return
        safe_sample = {
            "sample_keys": list(first_raw_item.keys()),
            "first_item": first_raw_item,
        }
        self.schema_sample_path.write_text(
            json.dumps(safe_sample, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        logger.info(f"已保存首条商品结构样本（用于核验字段映射）-> {self.schema_sample_path.name}")

    def _parse_item(self, raw: dict[str, Any], page_num: int) -> Optional[dict[str, Any]]:
        item_id = clean_text(str(raw.get("item_id") or raw.get("nid") or raw.get("itemId") or ""))
        title = strip_html_tags(raw.get("title") or raw.get("raw_title") or "")
        if not item_id or not title:
            return None

        shop_info = raw.get("shopInfo") if isinstance(raw.get("shopInfo"), dict) else {}
        shop_name = clean_text(str(raw.get("nick") or shop_info.get("title") or ""))

        if self.ONLY_YSL_BRAND and not is_ysl_item(title, shop_name):
            return None

        # 价格兼容多个常见字段
        price_show = raw.get("priceShow") if isinstance(raw.get("priceShow"), dict) else {}
        raw_price_val = (
            raw.get("price")
            or raw.get("priceWap")
            or price_show.get("price")
            or raw.get("view_price")
        )
        price = extract_float(str(raw_price_val) if raw_price_val is not None else None)
        if price is not None:
            price = round(price, 2)
            price_display = f"¥{price:g}"
        else:
            price_display = clean_text(str(raw_price_val or ""))

        # 付款人数（保留原文 + 转纯数字方便排序分析）
        sales_raw = clean_text(
            str(
                raw.get("realSales")
                or raw.get("view_sales")
                or raw.get("salesText")
                or raw.get("biz30day")
                or ""
            )
        )
        sales_num = parse_chinese_sales(sales_raw)

        # 主页展示图 URL 与本地文件名
        image_url = normalize_url(
            raw.get("pic_path") or raw.get("pic_url") or raw.get("imgUrl") or raw.get("pic") or ""
        )
        ext = PurePosixPath(image_url.split("?")[0]).suffix.lower()
        if ext not in (".jpg", ".jpeg", ".png", ".webp"):
            ext = ".jpg"
        img_filename = f"{item_id}_{safe_filename(title, max_len=40)}{ext}"
        local_image = f"{self.image_dir.name}/{img_filename}" if image_url else ""

        location = clean_text(str(raw.get("procity") or raw.get("item_loc") or ""))
        raw_detail_url = normalize_url(raw.get("auctionURL") or raw.get("detail_url") or "")
        if not raw_detail_url or "click.simba.taobao.com" in raw_detail_url:
            detail_url = f"https://item.taobao.com/item.htm?id={item_id}"
        else:
            detail_url = raw_detail_url

        return {
            "item_id": item_id,
            "title": title,
            "price": price,
            "price_display": price_display,
            "sales_raw": sales_raw,
            "sales_num": sales_num,
            "shop_name": shop_name,
            "location": location,
            "image_url": image_url,
            "local_image": local_image,
            "detail_url": detail_url,
            "page_num": page_num,
        }

    def _trigger_page_load(self, browser: BrowserClient, page_num: int, force_url: bool = False) -> Any:
        """
        第 1 页或重试时直接打开搜索 URL；第 2 页起优先慢速滚到底并点击页面「下一页」按钮，
        更贴近真人浏览习惯；找不到按钮时回退到 URL 翻页。
        """
        target_url = self.build_search_url(page_num)

        if page_num == 1 or force_url:
            return browser.listen_until(
                MTOP_API_KEYWORD,
                action=lambda p: p.get(target_url, timeout=20),
                predicate=self._is_final_mtop_packet,
                timeout=18.0,
                max_packets=25,
                unwrap_jsonp=True,
            )

        browser.scroll_to_bottom()
        time.sleep(random.uniform(0.8, 1.6))

        # 注意：淘宝搜索页顶部(next-small)和底部(next-medium)各有一套翻页按钮，
        # 滚到底部后必须精准选底部的 button.next-medium.next-next，避免误点滚出视口的顶部按钮！
        next_btn = (
            browser.page.ele("css:button.next-medium.next-next", timeout=3)
            or browser.page.ele("css:div.next-pagination.next-medium button.next-next", timeout=2)
            or browser.page.ele("css:button.next-next", timeout=2)
        )
        if next_btn:
            disabled = next_btn.attr("disabled")
            if disabled is not None and str(disabled).lower() not in ("false", "0"):
                logger.info("「下一页」按钮已置灰，已到达搜索结果末页")
                return {"ret": ["END_OF_PAGES"], "data": {"itemsArray": []}}
            return browser.listen_until(
                MTOP_API_KEYWORD,
                action=lambda _p: next_btn.click(by_js=True),
                predicate=self._is_final_mtop_packet,
                timeout=18.0,
                max_packets=25,
                unwrap_jsonp=True,
            )

        logger.debug(f"未找到翻页按钮，改用 URL 访问第 {page_num} 页")
        return browser.listen_until(
            MTOP_API_KEYWORD,
            action=lambda p: p.get(target_url, timeout=20),
            predicate=self._is_final_mtop_packet,
            timeout=18.0,
            max_packets=25,
            unwrap_jsonp=True,
        )

    def crawl(self, browser: BrowserClient) -> None:
        new_count = 0
        total_scanned = 0
        existing_count = len(self.storage.load_all_items())

        if self.target_count and existing_count >= self.target_count:
            logger.info(f"已有历史数据 {existing_count} 条，已满足目标条数 {self.target_count}，跳过采集")
            return

        for page_num in range(1, self.max_pages + 1):
            if page_num > 1:
                sleep_sec = random.uniform(*self.PAGE_DELAY_RANGE)
                logger.info(f"翻页前温和停顿 {sleep_sec:.1f}s，准备采集第 {page_num}/{self.max_pages} 页...")
                time.sleep(sleep_sec)

            force_url = page_num == 1
            while True:
                payload = self._trigger_page_load(browser, page_num=page_num, force_url=force_url)

                if isinstance(payload, dict) and payload.get("ret") == ["END_OF_PAGES"]:
                    logger.info("已到末页，结束翻页")
                    return

                status, detail = self._classify_response(payload, browser.page.url)
                if status == "ok":
                    raw_items: list[dict[str, Any]] = detail
                    if raw_items and isinstance(raw_items[0], dict):
                        self._save_schema_sample_once(raw_items[0])

                    page_matched = 0
                    page_saved = 0
                    reached_target = False
                    for raw in raw_items:
                        if not isinstance(raw, dict):
                            continue
                        total_scanned += 1
                        item = self._parse_item(raw, page_num=page_num)
                        if not item:
                            continue
                        page_matched += 1
                        if self.storage.save_item(item, unique_key=item["item_id"]):
                            page_saved += 1
                            new_count += 1
                            if self.target_count and (existing_count + new_count) >= self.target_count:
                                reached_target = True
                                break

                    logger.info(
                        f"第 {page_num}/{self.max_pages} 页完成 | 原始 {len(raw_items)} 条 "
                        f"-> 命中 YSL {page_matched} 条 -> 本次新增 {page_saved} 条 "
                        f"| 累计 {existing_count + new_count} 条"
                    )
                    if reached_target:
                        logger.success(f"已精准达成目标采集量 {self.target_count} 条，提前结束翻页！")
                        return
                    break

                # 需要人工登录或触发风控：交由用户决定继续或安全停止
                should_retry = self._prompt_human_intervention(status, str(detail), page_num)
                if not should_retry:
                    self.storage.record_failure(f"page_{page_num}", f"{status}: {detail}")
                    logger.info(
                        f"用户选择安全停止 | 累计扫描 {total_scanned} 条 | 本次新增 {new_count} 条"
                    )
                    return
                force_url = True

        logger.info(
            f"采集结束 | 累计扫描 {total_scanned} 条 | 本次新增 {new_count} 条 | "
            f"历史累计 {len(self.storage.load_all_items())} 条"
        )

    async def _download_all_images(self, items: list[dict[str, Any]]) -> tuple[int, int]:
        pairs: list[tuple[str, Path]] = []
        for it in items:
            url = it.get("image_url") or ""
            rel_path = it.get("local_image") or ""
            if url and rel_path:
                pairs.append((url, config.OUTPUT_DIR / rel_path))
        if not pairs:
            return 0, 0

        async with AsyncHttpClient(
            concurrency=self.image_concurrency,
            headers={"Referer": "https://s.taobao.com/"},
            delay_range=(0.05, 0.15),
        ) as async_client:
            return await async_client.download_files_batch(pairs, skip_existing=True)

    def export_deliverables(self) -> None:
        all_items = self.storage.load_all_items()
        if not all_items:
            logger.warning("暂无数据可导出（若尚未完成登录采集，请先登录并至少采完 1 页）")
            return

        # 导出阶段兜底清洗历史广告跳转长链，保证交付表商品链接统一干净
        for it in all_items:
            durl = str(it.get("detail_url") or "")
            iid = str(it.get("item_id") or "")
            if iid and (not durl or "click.simba.taobao.com" in durl):
                it["detail_url"] = f"https://item.taobao.com/item.htm?id={iid}"

        if self.download_images:
            logger.info(f"开始异步批量下载 {len(all_items)} 张商品主页展示图...")
            asyncio.run(self._download_all_images(all_items))

        _, xlsx_path, _ = DataExporter.export(
            items=all_items,
            task_name=self.TASK_NAME,
            dedup_subset=[self.DEDUP_KEY],
            column_rename=self.COLUMN_RENAME,
            text_columns=self.TEXT_COLUMNS,
            failed_count=self.storage.count_failures(),
        )
        if self.embed_thumbnails:
            DataExporter.embed_thumbnails(
                xlsx_path=xlsx_path,
                image_col_name="本地图片文件",
                preview_col_name="主页展示图预览",
                base_dir=config.OUTPUT_DIR,
            )
