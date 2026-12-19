"""
淘宝通用商品采集模板（基于本项目 01_crawler_starter 脚手架底座）

工作机制说明（为什么不是“暴力扫网页”）：
  - 本模块是标准的【协议数据包拦截 + 结构化清洗导出】Python 爬虫代码；
  - 浏览器（DrissionPage）只负责承载你本人的合法登录态并生成淘宝前端 MTOP 签名，
    爬虫直接从网络层拦截淘宝官方 JSONP 商品接口（wirelessrecommend.recommend / appId=34385），
    拿到完整结构化 JSON 后再进行字段筛选、商家过滤、去重落盘、异步下原图与 Excel 嵌缩略图；
  - 严格遵守合规边界：绝不破解/绕过任何验证码或滑块，若触发登录或 RGV587 提示会立刻暂停交由人工处理或安全停止。
"""

from __future__ import annotations

import asyncio
import json
import math
import random
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from urllib.parse import quote

# 便携式相对路径挂载 01_crawler_starter 公共底座（不硬编码任何盘符）
TAOBAO_DIR = Path(__file__).resolve().parent
REPO_ROOT = TAOBAO_DIR.parent
STARTER_DIR = REPO_ROOT / "01_crawler_starter"
if str(STARTER_DIR) not in sys.path:
    sys.path.insert(0, str(STARTER_DIR))

from loguru import logger  # noqa: E402

import config as starter_config  # noqa: E402
from utils.async_client import AsyncHttpClient  # noqa: E402
from utils.browser_client import BrowserClient  # noqa: E402
from utils.cleaners import (  # noqa: E402
    clean_text,
    extract_float,
    parse_chinese_sales,
    safe_filename,
    strip_html_tags,
)
from utils.storage import DataExporter, JsonlCheckpointStorage  # noqa: E402

MTOP_API_KEYWORD = "wirelessrecommend.recommend"
TAOBAO_OUTPUT_DIR = TAOBAO_DIR / "output"
DEFAULT_PROFILE_NAME = "tb_profile"

# 全部可选字段注册表（字段键 -> Excel/CSV 中文表头）
AVAILABLE_FIELDS: dict[str, str] = {
    "item_id": "商品ID",
    "title": "商品标题",
    "price": "价格(元)",
    "price_display": "价格展示",
    "sales_raw": "付款人数(原文)",
    "sales_num": "付款人数(数值)",
    "shop_name": "店铺名称",
    "shop_type": "店铺类型",
    "location": "发货地",
    "is_ad": "是否推广广告",
    "image_url": "主页展示图链接",
    "local_image": "本地图片文件",
    "detail_url": "商品链接",
    "page_num": "来源页码",
}

DEFAULT_FIELDS: list[str] = [
    "item_id",
    "title",
    "price",
    "price_display",
    "sales_raw",
    "sales_num",
    "shop_name",
    "shop_type",
    "location",
    "image_url",
    "local_image",
    "detail_url",
    "page_num",
]

# 淘宝搜索排序选项 -> (URL sort 参数, 页面排序按钮文本)
SORT_OPTIONS: dict[str, tuple[str, str]] = {
    "default": ("default", "综合"),
    "sale-desc": ("sale-desc", "销量"),
    "price-asc": ("price-asc", "价格从低到高"),
    "price-desc": ("price-desc", "价格从高到低"),
    "credit-desc": ("credit-desc", "信用"),
}


def normalize_url(url: Optional[str]) -> str:
    if not url:
        return ""
    u = str(url).strip()
    if u.startswith("//"):
        return "https:" + u
    return u


def make_task_slug(keyword: str, sort: str) -> str:
    base = safe_filename(f"tb_{keyword}_{sort}", max_len=48).replace(" ", "_")
    return base or "tb_search"


@dataclass
class TaobaoTaskConfig:
    """淘宝通用采集任务配置（可从 JSON 文件加载，也可由命令行覆盖）"""

    keyword: str
    task_name: str = ""
    sort: str = "default"                           # default | sale-desc | price-asc | price-desc | credit-desc
    limit: int = 100                                # 采集条数上限（0 表示不限，按 max_pages 采完）
    max_pages: int = 0                              # 最大翻页数（0 表示根据 limit 自动估算）
    fields: list[str] = field(default_factory=lambda: list(DEFAULT_FIELDS))

    # 商家与数据筛选条件
    shops: list[str] = field(default_factory=list)             # 商家白名单（店铺名包含任一词）
    exclude_shops: list[str] = field(default_factory=list)     # 商家黑名单
    tmall_only: bool = False                                   # 仅保留天猫店
    include_keywords: list[str] = field(default_factory=list)  # 标题/店铺必含词（任一命中）
    exclude_keywords: list[str] = field(default_factory=list)  # 标题排除词（命中即跳过）
    min_price: Optional[float] = None                          # 最低价格
    max_price: Optional[float] = None                          # 最高价格
    min_sales: Optional[int] = None                            # 最低付款人数
    no_ads: bool = False                                       # 是否剔除直通车推广广告(isP4p)

    # 导出与媒体配置
    sort_output: str = "auto"                       # auto | none | sales_desc | price_asc | price_desc
    download_images: bool = True
    embed_thumbnails: bool = True
    export_json: bool = False
    image_concurrency: int = 8

    # 浏览器运行参数
    headless: bool = False
    local_port: int = 9522
    delay_min: float = 3.0
    delay_max: float = 5.8
    profile_dir: str = ""                           # 留空默认复用 01_crawler_starter/output/tb_profile
    fresh: bool = False                             # True 时清理该任务历史断点重新采集

    def finalize(self) -> "TaobaoTaskConfig":
        self.keyword = clean_text(self.keyword)
        if not self.keyword:
            raise ValueError("keyword（搜索关键词）不能为空")
        if self.sort not in SORT_OPTIONS:
            raise ValueError(f"不支持的 sort='{self.sort}'，可选: {', '.join(SORT_OPTIONS.keys())}")
        if not self.task_name:
            self.task_name = make_task_slug(self.keyword, self.sort)
        if self.max_pages <= 0:
            # 每页约 44~51 条，留足冗余页数以应对去重/过滤损耗
            self.max_pages = max(3, math.ceil(max(self.limit, 40) / 30) + 3)
        if not self.fields:
            self.fields = list(DEFAULT_FIELDS)
        invalid_fields = [f for f in self.fields if f not in AVAILABLE_FIELDS]
        if invalid_fields:
            raise ValueError(
                f"存在不支持的字段: {invalid_fields}；可用字段: {list(AVAILABLE_FIELDS.keys())}"
            )
        if self.sort_output == "auto":
            if self.sort == "sale-desc":
                self.sort_output = "sales_desc"
            elif self.sort == "price-asc":
                self.sort_output = "price_asc"
            elif self.sort == "price-desc":
                self.sort_output = "price_desc"
            else:
                self.sort_output = "none"
        return self

    @classmethod
    def from_json(cls, path: Path) -> "TaobaoTaskConfig":
        raw = json.loads(path.read_text(encoding="utf-8"))
        valid_keys = cls.__dataclass_fields__.keys()
        filtered = {k: v for k, v in raw.items() if k in valid_keys}
        return cls(**filtered)


class UniversalTaobaoSpider:
    """淘宝通用可配置采集器（MTOP JSONP 接口监听 + 多维筛选 + 自由选列导出）"""

    def __init__(self, cfg: TaobaoTaskConfig) -> None:
        self.cfg = cfg.finalize()
        self.output_dir = TAOBAO_OUTPUT_DIR / self.cfg.task_name
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.image_dir = self.output_dir / f"{self.cfg.task_name}_images"
        self.schema_sample_path = self.output_dir / f"{self.cfg.task_name}_schema_sample.json"
        self.profile_dir = (
            Path(self.cfg.profile_dir)
            if self.cfg.profile_dir
            else starter_config.get_browser_profile_dir(DEFAULT_PROFILE_NAME)
        )

        if self.cfg.fresh:
            for name in (
                f"{self.cfg.task_name}_raw.jsonl",
                f"{self.cfg.task_name}_seen.txt",
                f"{self.cfg.task_name}_failed.txt",
            ):
                p = self.output_dir / name
                if p.exists():
                    p.unlink()
            logger.info(f"[{self.cfg.task_name}] --fresh 已清理历史断点，准备全新采集")

        self.storage = JsonlCheckpointStorage(self.cfg.task_name, output_dir=self.output_dir)

    def build_search_url(self) -> str:
        q_encoded = quote(self.cfg.keyword, safe="")
        sort_param, _ = SORT_OPTIONS[self.cfg.sort]
        base = f"https://s.taobao.com/search?q={q_encoded}&tab=all"
        if sort_param != "default":
            base += f"&sort={sort_param}"
        return base

    @staticmethod
    def _is_final_mtop_packet(payload: Any) -> bool:
        """仅接收包含真实商品列表 itemsArray 或明确登录/风控信号的包，跳过 44124 等推荐空包"""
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
        url_low = (current_url or "").lower()
        if "login.taobao.com" in url_low or "login.tmall.com" in url_low:
            return "login", "页面已跳转至淘宝登录页"
        if "punish" in url_low or "sec.taobao.com" in url_low:
            return "risk", "页面触发淘宝安全验证"
        if not isinstance(payload, dict):
            return "empty", "未截获到结构化商品 JSONP 数据包"

        ret_str = " ".join(str(x) for x in (payload.get("ret") or []))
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
    def _prompt_human(status: str, detail: str, page_num: int) -> bool:
        print("\n" + "=" * 68)
        if status == "login":
            print(f"[需要你本人登录] 第 {page_num} 页：{detail}")
            print("  请在弹出的 Chrome 窗口扫码登录淘宝，看到正常商品页后按【回车】继续，或输入 q 回车安全退出。")
        elif status == "risk":
            print(f"[触发淘宝风控/验证 — 已自动暂停] 第 {page_num} 页：{detail}")
            print("  遵循合规规范，脚本绝不自动绕过验证码。处理完后按【回车】继续，或输入 q 回车导出已有数据并退出。")
        else:
            print(f"[第 {page_num} 页未拿到商品数据] 原因：{detail}")
            print("  请查看 Chrome 窗口状态，确认正常后按【回车】重试，或输入 q 回车安全退出。")
        print("=" * 68)
        try:
            return input("操作后按回车继续（输入 q 回车安全退出）> ").strip().lower() != "q"
        except EOFError:
            logger.warning("非交互式终端无法等待人工输入，安全结束采集")
            return False

    def _save_schema_sample_once(self, first_item: dict[str, Any]) -> None:
        if self.schema_sample_path.exists():
            return
        self.schema_sample_path.write_text(
            json.dumps({"sample_keys": list(first_item.keys()), "first_item": first_item}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _parse_item(self, raw: dict[str, Any], page_num: int) -> Optional[dict[str, Any]]:
        item_id = clean_text(str(raw.get("item_id") or raw.get("nid") or raw.get("itemId") or ""))
        title = strip_html_tags(raw.get("title") or raw.get("raw_title") or "")
        if not item_id or not title:
            return None

        shop_info = raw.get("shopInfo") if isinstance(raw.get("shopInfo"), dict) else {}
        shop_name = clean_text(str(raw.get("nick") or shop_info.get("title") or ""))

        raw_detail_url = normalize_url(raw.get("auctionURL") or raw.get("detail_url") or "")
        icons_str = json.dumps(raw.get("icons") or raw.get("iconList") or [], ensure_ascii=False).lower()
        is_tmall = (
            "tmall.com" in raw_detail_url.lower()
            or "tmall" in icons_str
            or "天猫" in icons_str
            or "旗舰店" in shop_name
        )
        shop_type = "天猫" if is_tmall else "淘宝"

        if not raw_detail_url or "click.simba.taobao.com" in raw_detail_url:
            host = "detail.tmall.com" if is_tmall else "item.taobao.com"
            detail_url = f"https://{host}/item.htm?id={item_id}"
        else:
            detail_url = raw_detail_url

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

        is_ad_flag = str(raw.get("isP4p") or "").lower() == "true"
        is_ad = "是" if is_ad_flag else "否"

        image_url = normalize_url(
            raw.get("pic_path") or raw.get("pic_url") or raw.get("imgUrl") or raw.get("pic") or ""
        )
        ext = PurePosixPath(image_url.split("?")[0]).suffix.lower()
        if ext not in (".jpg", ".jpeg", ".png", ".webp"):
            ext = ".jpg"
        img_filename = f"{item_id}_{safe_filename(title, max_len=40)}{ext}"
        local_image = f"{self.image_dir.name}/{img_filename}" if image_url else ""

        location = clean_text(str(raw.get("procity") or raw.get("item_loc") or ""))

        return {
            "item_id": item_id,
            "title": title,
            "price": price,
            "price_display": price_display,
            "sales_raw": sales_raw,
            "sales_num": sales_num,
            "shop_name": shop_name,
            "shop_type": shop_type,
            "location": location,
            "is_ad": is_ad,
            "image_url": image_url,
            "local_image": local_image,
            "detail_url": detail_url,
            "page_num": page_num,
        }

    def matches_filters(self, item: dict[str, Any]) -> bool:
        """统一数据/商家/价格/销量/关键词多维过滤（采集与 --export-only 共用）"""
        cfg = self.cfg
        title_low = str(item.get("title") or "").lower()
        shop_low = str(item.get("shop_name") or "").lower()

        if cfg.no_ads and item.get("is_ad") == "是":
            return False
        if cfg.tmall_only and item.get("shop_type") != "天猫":
            return False
        if cfg.shops and not any(s.lower() in shop_low for s in cfg.shops):
            return False
        if cfg.exclude_shops and any(s.lower() in shop_low for s in cfg.exclude_shops):
            return False
        if cfg.include_keywords:
            haystack = f"{title_low} {shop_low}"
            if not any(kw.lower() in haystack for kw in cfg.include_keywords):
                return False
        if cfg.exclude_keywords and any(kw.lower() in title_low for kw in cfg.exclude_keywords):
            return False

        price = item.get("price")
        if cfg.min_price is not None and (price is None or price < cfg.min_price):
            return False
        if cfg.max_price is not None and (price is None or price > cfg.max_price):
            return False

        sales = item.get("sales_num")
        if cfg.min_sales is not None and (sales is None or sales < cfg.min_sales):
            return False
        return True

    def _click_sort_tab_if_needed(self, browser: BrowserClient) -> Any:
        """
        淘宝新版搜索页会忽略 URL 中的 &sort=sale-desc，默认保持「综合」高亮；
        必须点击页面真实排序标签（li.next-tabs-tab -> 销量）才能触发后端真正的销量降序接口！
        """
        if self.cfg.sort != "sale-desc":
            return None

        time.sleep(random.uniform(1.0, 1.8))
        sale_tab = (
            browser.page.ele("xpath://li[contains(@class,'next-tabs-tab')][.//text()[normalize-space()='销量']]", timeout=4)
            or browser.page.ele("xpath://div[contains(@class,'next-tabs-tab-inner') and normalize-space()='销量']", timeout=2)
        )
        if not sale_tab:
            logger.warning("未找到页面「销量」排序标签，保留当前页面结果")
            return None

        logger.info("点击页面「销量」排序标签，触发淘宝真·销量从高到低接口...")
        return browser.listen_until(
            MTOP_API_KEYWORD,
            action=lambda _p: sale_tab.click(by_js=True),
            predicate=self._is_final_mtop_packet,
            timeout=20.0,
            max_packets=25,
            unwrap_jsonp=True,
        )

    @staticmethod
    def _looks_sales_sorted(raw_items: list[dict[str, Any]]) -> bool:
        """检查前几条非广告商品是否已大致按销量从高到低排列"""
        non_ad_sales: list[int] = []
        for r in raw_items[:12]:
            if str(r.get("isP4p") or "").lower() == "true":
                continue
            s = parse_chinese_sales(str(r.get("realSales") or ""))
            if s is not None:
                non_ad_sales.append(s)
        if len(non_ad_sales) < 4:
            return True
        # 检查非递增比例（允许少量插卡抖动）
        desc_pairs = sum(1 for a, b in zip(non_ad_sales, non_ad_sales[1:]) if a >= b)
        return desc_pairs >= len(non_ad_sales) - 2

    def _trigger_page_load(self, browser: BrowserClient, page_num: int, force_url: bool = False) -> Any:
        target_url = self.build_search_url()
        if page_num == 1 or force_url:
            payload = browser.listen_until(
                MTOP_API_KEYWORD,
                action=lambda p: p.get(target_url, timeout=20),
                predicate=self._is_final_mtop_packet,
                timeout=20.0,
                max_packets=25,
                unwrap_jsonp=True,
            )
            # 若目标为销量降序，直接检测页面「销量」标签是否已激活，未激活则自动点击切换
            if self.cfg.sort == "sale-desc" and isinstance(payload, dict):
                status_chk, _ = self._classify_response(payload, browser.page.url)
                if status_chk == "ok":
                    active_text = browser.page.run_js(
                        "return (() => { const el = document.querySelector('li.next-tabs-tab.active'); return el ? (el.innerText || '').trim() : ''; })();"
                    )
                    if active_text != "销量":
                        sorted_payload = self._click_sort_tab_if_needed(browser)
                        if isinstance(sorted_payload, dict) and (sorted_payload.get("data") or {}).get("itemsArray"):
                            return sorted_payload
            return payload

        browser.scroll_to_bottom()
        time.sleep(random.uniform(0.8, 1.5))

        # 精准定位底部翻页栏的「下一页」按钮，避免误点顶部滚出视口的 next-small 按钮
        next_btn = (
            browser.page.ele("css:button.next-medium.next-next", timeout=3)
            or browser.page.ele("css:div.next-pagination.next-medium button.next-next", timeout=2)
            or browser.page.ele("css:button.next-next", timeout=2)
        )
        if not next_btn:
            logger.warning(f"第 {page_num} 页未找到底部「下一页」按钮，提前结束翻页")
            return {"ret": ["END_OF_PAGES"], "data": {"itemsArray": []}}

        disabled = next_btn.attr("disabled")
        if disabled is not None and str(disabled).lower() not in ("false", "0"):
            logger.info("「下一页」按钮已置灰，已到达搜索结果末页")
            return {"ret": ["END_OF_PAGES"], "data": {"itemsArray": []}}

        return browser.listen_until(
            MTOP_API_KEYWORD,
            action=lambda _p: next_btn.click(by_js=True),
            predicate=self._is_final_mtop_packet,
            timeout=20.0,
            max_packets=25,
            unwrap_jsonp=True,
        )

    def crawl(self) -> None:
        existing_count = len(self.storage.load_all_items())
        if self.cfg.limit and existing_count >= self.cfg.limit:
            logger.info(f"[{self.cfg.task_name}] 已有历史数据 {existing_count} 条，已达上限 {self.cfg.limit}，跳过采集")
            return

        logger.info(
            f"启动淘宝通用采集 [{self.cfg.task_name}] | 关键词: {self.cfg.keyword} | "
            f"排序: {self.cfg.sort} | 目标条数: {self.cfg.limit or '不限'} | 最大页数: {self.cfg.max_pages}"
        )

        new_count = 0
        total_scanned = 0

        with BrowserClient(
            headless=self.cfg.headless,
            no_imgs=False,
            user_data_dir=self.profile_dir,
            local_port=self.cfg.local_port,
        ) as browser:
            for page_num in range(1, self.cfg.max_pages + 1):
                if page_num > 1:
                    sleep_sec = random.uniform(self.cfg.delay_min, self.cfg.delay_max)
                    logger.info(f"翻页前温和停顿 {sleep_sec:.1f}s，准备采集第 {page_num}/{self.cfg.max_pages} 页...")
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
                        reached_limit = False
                        for raw in raw_items:
                            if not isinstance(raw, dict):
                                continue
                            total_scanned += 1
                            item = self._parse_item(raw, page_num=page_num)
                            if not item or not self.matches_filters(item):
                                continue
                            page_matched += 1
                            if self.storage.save_item(item, unique_key=item["item_id"]):
                                page_saved += 1
                                new_count += 1
                                if self.cfg.limit and (existing_count + new_count) >= self.cfg.limit:
                                    reached_limit = True
                                    break

                        logger.info(
                            f"第 {page_num}/{self.cfg.max_pages} 页完成 | 原始 {len(raw_items)} 条 "
                            f"-> 符合筛选 {page_matched} 条 -> 本次新增 {page_saved} 条 "
                            f"| 累计 {existing_count + new_count} 条"
                        )
                        if reached_limit:
                            logger.success(f"已精准达成目标采集量 {self.cfg.limit} 条，提前结束翻页！")
                            return
                        break

                    should_retry = self._prompt_human(status, str(detail), page_num)
                    if not should_retry:
                        self.storage.record_failure(f"page_{page_num}", f"{status}: {detail}")
                        logger.info(f"安全停止 | 累计扫描 {total_scanned} 条 | 本次新增 {new_count} 条")
                        return
                    force_url = page_num == 1

        logger.info(
            f"采集结束 | 累计扫描 {total_scanned} 条 | 本次新增 {new_count} 条 | "
            f"累计留存 {len(self.storage.load_all_items())} 条"
        )

    async def _download_all_images(self, items: list[dict[str, Any]]) -> tuple[int, int]:
        pairs: list[tuple[str, Path]] = []
        for it in items:
            url = it.get("image_url") or ""
            rel_path = it.get("local_image") or ""
            if url and rel_path:
                pairs.append((url, self.output_dir / rel_path))
        if not pairs:
            return 0, 0

        async with AsyncHttpClient(
            concurrency=self.cfg.image_concurrency,
            headers={"Referer": "https://s.taobao.com/"},
            delay_range=(0.04, 0.12),
        ) as async_client:
            return await async_client.download_files_batch(pairs, skip_existing=True)

    def _sort_items_for_export(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        mode = self.cfg.sort_output
        if mode == "sales_desc":
            return sorted(items, key=lambda x: (x.get("sales_num") if x.get("sales_num") is not None else -1), reverse=True)
        if mode == "price_asc":
            return sorted(items, key=lambda x: (x.get("price") if x.get("price") is not None else float("inf")))
        if mode == "price_desc":
            return sorted(items, key=lambda x: (x.get("price") if x.get("price") is not None else -1.0), reverse=True)
        return items

    def export_deliverables(self) -> Optional[tuple[Path, Path, Path]]:
        all_items = self.storage.load_all_items()
        if not all_items:
            logger.warning("暂无数据可导出")
            return None

        # 导出前二次过滤与按需排序（支持 --export-only 随时变更筛选条件和字段！）
        filtered = [it for it in all_items if self.matches_filters(it)]
        if not filtered:
            logger.warning("原始数据经当前筛选条件过滤后为空，请放宽商家/价格/销量条件后重试 --export-only")
            return None

        # 导出前清洗历史广告跳转长链
        for it in filtered:
            durl = str(it.get("detail_url") or "")
            iid = str(it.get("item_id") or "")
            if iid and (not durl or "click.simba.taobao.com" in durl):
                host = "detail.tmall.com" if it.get("shop_type") == "天猫" else "item.taobao.com"
                it["detail_url"] = f"https://{host}/item.htm?id={iid}"

        filtered = self._sort_items_for_export(filtered)
        if self.cfg.limit and len(filtered) > self.cfg.limit:
            filtered = filtered[: self.cfg.limit]

        # 是否需要下载图片（如果勾选了 local_image 或开启了嵌缩略图）
        need_local_image = self.cfg.download_images and (
            self.cfg.embed_thumbnails or "local_image" in self.cfg.fields or "image_url" in self.cfg.fields
        )
        if need_local_image:
            logger.info(f"开始异步批量下载 {len(filtered)} 张商品主页展示图...")
            asyncio.run(self._download_all_images(filtered))

        # 按用户选择的字段列表裁剪列与映射表头
        selected_fields = list(self.cfg.fields)
        if self.cfg.embed_thumbnails and "local_image" not in selected_fields:
            selected_fields.append("local_image")

        projected_rows = [{k: row.get(k) for k in selected_fields} for row in filtered]
        column_rename = {k: AVAILABLE_FIELDS[k] for k in selected_fields}
        text_columns = [c for c in ("item_id",) if c in selected_fields]
        dedup_subset = ["item_id"] if "item_id" in selected_fields else None

        csv_path, xlsx_path, report_path = DataExporter.export(
            items=projected_rows,
            task_name=self.cfg.task_name,
            output_dir=self.output_dir,
            dedup_subset=dedup_subset,
            column_rename=column_rename,
            text_columns=text_columns,
            failed_count=self.storage.count_failures(),
        )

        if self.cfg.embed_thumbnails and self.cfg.download_images:
            DataExporter.embed_thumbnails(
                xlsx_path=xlsx_path,
                image_col_name=AVAILABLE_FIELDS["local_image"],
                preview_col_name="主页展示图预览",
                base_dir=self.output_dir,
            )

        if self.cfg.export_json:
            json_path = self.output_dir / f"{self.cfg.task_name}_交付数据.json"
            json_path.write_text(json.dumps(projected_rows, ensure_ascii=False, indent=2), encoding="utf-8")
            logger.info(f"已额外导出 JSON: {json_path}")

        return csv_path, xlsx_path, report_path

    def run(self, export: bool = True, export_only: bool = False) -> None:
        if not export_only:
            self.crawl()
        if export:
            self.export_deliverables()


def login_and_persist(profile_dir: Optional[Path] = None, local_port: int = 9522) -> Path:
    """打开可见 Chrome 供用户扫码登录淘宝，并将登录态持久化到统一浏览器目录"""
    target_dir = profile_dir or starter_config.get_browser_profile_dir(DEFAULT_PROFILE_NAME)
    logger.info(f"启动淘宝登录持久化窗口 | 目录: {target_dir}")
    with BrowserClient(headless=False, no_imgs=False, user_data_dir=target_dir, local_port=local_port) as browser:
        browser.page.get("https://www.taobao.com/", timeout=20)
        print("\n" + "=" * 68)
        print(f"[淘宝持久化登录] 目录已指向: {target_dir}")
        print("  1. 请在弹出的 Chrome 窗口中完成淘宝扫码/账号登录；")
        print("  2. 确认首页已显示你的账号昵称后，回到本终端按【回车键】安全关闭并保存登录态。")
        print("=" * 68)
        try:
            input("登录完成后按回车保存并退出 > ")
        except EOFError:
            pass
    logger.success(f"淘宝登录态已持久化保存至: {target_dir}")
    return target_dir
