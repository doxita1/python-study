"""
订单脚本：B站会员购《初音未来》活动页手办价格与图片采集
目标网址：https://mall.bilibili.com/act/aicms/hzyqwaYvv.html

运行方式：
  python main.py --spider bili_miku
  python main.py --spider bili_miku --export-only   # 仅重新导出 Excel/CSV 与嵌入缩略图

核心逻辑：
  1. 请求活动页 HTML，动态解析 window.__initialState 中所有商品卡与瀑布流模块配置（taskId）；
  2. 调用会员购公开商品卡接口 https://show.bilibili.com/api/selection-c/v2/items/cardList 分页拉取全部商品；
  3. 精准筛选「初音未来」手办（比例手办/Q版手办/可动手办/景品手办，含雪未来/樱未来，剔除非手办周边及其他角色单人款）；
  4. 异步高并发批量下载高清原图至 output/order_bili_miku_images/；
  5. 通过 DataExporter 导出 utf-8-sig CSV、美化 Excel（含内嵌商品缩略图）及《数据质量报告》。
"""

from __future__ import annotations

import asyncio
import io
import json
import time
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from loguru import logger
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill

import config
from spiders.base_template import BaseOrderSpider
from utils.async_client import AsyncHttpClient
from utils.cleaners import clean_text, safe_filename
from utils.http_client import HttpClient
from utils.storage import DataExporter


FIGURE_CATE_MAP: dict[int, str] = {
    2313: "比例手办",
    2314: "Q版手办",
    2315: "可动手办",
    2316: "景品手办",
}

MIKU_KEYWORDS = ("初音", "樱未来", "雪未来", "miku")


def extract_initial_state(html: str) -> dict[str, Any]:
    """通过括号配对从活动页 HTML 中稳健提取 window.__initialState JSON"""
    marker = "window.__initialState"
    idx = html.find(marker)
    if idx == -1:
        raise ValueError("活动页 HTML 中未找到 window.__initialState")

    start = html.find("{", idx)
    if start == -1:
        raise ValueError("未找到 window.__initialState JSON 起始括号")

    depth = 0
    in_str = False
    escaped = False
    end = -1
    for pos in range(start, len(html)):
        ch = html[pos]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos + 1
                    break

    if end == -1:
        raise ValueError("window.__initialState JSON 括号未正确闭合")
    return json.loads(html[start:end])


def normalize_url(url: Optional[str]) -> str:
    if not url:
        return ""
    u = url.strip()
    if u.startswith("//"):
        return "https:" + u
    return u


def is_miku_figure(raw_item: dict[str, Any]) -> bool:
    """判断商品是否为「初音未来」手办（含雪未来/樱未来及初音合集，排除非手办周边及其他角色单人款）"""
    cate_id = raw_item.get("cateId")
    if cate_id not in FIGURE_CATE_MAP:
        return False

    name = clean_text(raw_item.get("name") or raw_item.get("nameAlias") or "")
    name_low = name.lower()

    # 排除《世界计划 缤纷舞台 feat.初音未来》中其他角色的独立手办（保留初音未来本人款）
    if "世界计划" in name and "无法歌唱的初音未来" not in name:
        return False

    return any(kw in name_low for kw in MIKU_KEYWORDS)


def format_price_display(price: float, max_price: float) -> str:
    def _fmt(val: float) -> str:
        return f"{val:g}"

    if max_price > price:
        return f"¥{_fmt(price)}~{_fmt(max_price)}"
    return f"¥{_fmt(price)}"


class OrderBiliMikuSpider(BaseOrderSpider):
    TASK_NAME = "order_bili_miku"
    DEDUP_KEY = "item_id"
    TEXT_COLUMNS = ["item_id"]
    COLUMN_RENAME = {
        "item_id": "商品ID",
        "name": "商品名称",
        "price": "价格(元)",
        "max_price": "最高价(元)",
        "price_display": "价格展示",
        "deposit_price": "预售定金(元)",
        "sale_mode": "售卖模式",
        "category": "手办品类",
        "sale_status": "售卖状态",
        "image_url": "图片链接",
        "local_image": "本地图片文件",
        "detail_url": "商品详情链接",
        "section": "活动页区块",
    }

    TARGET_URL = "https://mall.bilibili.com/act/aicms/hzyqwaYvv.html"
    CARD_LIST_API = "https://show.bilibili.com/api/selection-c/v2/items/cardList"

    def __init__(
        self,
        max_pages: int = 30,
        only_miku_figures: bool = True,
        download_images: bool = True,
        embed_thumbnails: bool = True,
        image_concurrency: int = 8,
    ) -> None:
        super().__init__(max_pages=max_pages)
        self.only_miku_figures = only_miku_figures
        self.download_images = download_images
        self.embed_thumbnails = embed_thumbnails
        self.image_concurrency = image_concurrency
        self.image_dir = config.OUTPUT_DIR / f"{self.TASK_NAME}_images"

    def _discover_modules(self, state: dict[str, Any]) -> list[dict[str, Any]]:
        """从 __initialState 动态提取所有商品卡与 feeds 瀑布流模块"""
        modules = state.get("modules") or {}
        order = state.get("async_com") or list(modules.keys())

        # 建立 tab 名称映射（例如：还原美貌 / 软萌相伴 / 宝藏书籍）
        tab_map: dict[str, str] = {}
        for mod in modules.values():
            if isinstance(mod, dict) and mod.get("tag") == "h5-shop-tabs-v2":
                for tb in (mod.get("config") or {}).get("tabs") or []:
                    tab_text = clean_text(tb.get("text"))
                    for eid in str(tb.get("elementId") or "").split(","):
                        if eid.strip():
                            tab_map[eid.strip()] = tab_text

        discovered: list[dict[str, Any]] = []
        seen_task_ids: set[str] = set()
        for mid in order:
            mod = modules.get(mid)
            if not isinstance(mod, dict):
                continue
            tag = mod.get("tag", "")
            if tag not in ("h5-goods-card", "h5-feeds-goods-card"):
                continue

            base = (mod.get("config") or {}).get("base") or {}
            task_id = str(base.get("taskId") or "").strip()
            if not task_id or task_id in seen_task_ids:
                continue
            seen_task_ids.add(task_id)

            sort_val = base.get("sort")
            sort_type = str(sort_val[0]) if isinstance(sort_val, list) and sort_val else "1"
            section = tab_map.get(mid) or ("活动底部商品流" if tag == "h5-feeds-goods-card" else "活动主推商品区")
            discovered.append(
                {
                    "module_id": mid,
                    "tag": tag,
                    "task_id": task_id,
                    "num": int(base.get("num") or 20),
                    "sort_type": sort_type,
                    "channel": str(base.get("channel") or "1"),
                    "section": section,
                }
            )
        return discovered

    def _fetch_module_items(
        self,
        client: HttpClient,
        mod: dict[str, Any],
        max_module_pages: int = 30,
    ) -> list[dict[str, Any]]:
        """分页拉取单个商品卡/瀑布流模块下的全部商品"""
        collected: list[dict[str, Any]] = []
        start_index = 0
        is_feeds = mod["tag"] == "h5-feeds-goods-card"

        for _ in range(max_module_pages):
            params: dict[str, Any] = {
                "taskId": mod["task_id"],
                "num": 20 if is_feeds else max(mod["num"], 20),
                "sortType": mod["sort_type"],
                "channel": mod["channel"],
                "needMask": 0,
                "startIndex": start_index,
                "_": int(time.time() * 1000),
            }
            if is_feeds:
                params["source"] = "h5-feeds-goods-card"
                params["singlePage"] = 1

            resp = client.get(
                self.CARD_LIST_API,
                params=params,
                headers={
                    "Referer": self.TARGET_URL,
                    "Origin": "https://mall.bilibili.com",
                },
            )
            payload = resp.json()
            data = payload.get("data") or {}
            batch = data.get("list") or []
            if not batch:
                break

            collected.extend(batch)
            can_switch = bool(data.get("canSwitch"))
            next_index = data.get("nextIndex")
            if not can_switch or next_index is None or next_index == start_index:
                break
            start_index = next_index

        return collected

    def _parse_item(self, raw: dict[str, Any], section: str) -> dict[str, Any]:
        item_id = str(raw.get("itemId") or "").strip()
        name = clean_text(raw.get("name") or raw.get("nameAlias") or "")
        price = round(float(raw.get("price") or 0), 2)
        max_price = round(float(raw.get("maxPrice") or price), 2)

        extra = raw.get("extraData") or {}
        item_type = extra.get("itemType")
        deposit_price: Optional[float] = None
        if item_type == 1:
            sale_mode = "定金预售"
            raw_dep = extra.get("depositPrice")
            if raw_dep is not None and float(raw_dep) > 0:
                deposit_price = round(float(raw_dep), 2)
        elif item_type == 2:
            sale_mode = "订金预售"
            raw_dep = extra.get("preDepositPrice")
            if raw_dep is not None and float(raw_dep) > 0:
                deposit_price = round(float(raw_dep), 2)
        else:
            sale_mode = "现货/全款"

        image_url = normalize_url(raw.get("cover") or raw.get("coverAlias") or "")
        ext = PurePosixPath(image_url.split("?")[0]).suffix.lower() or ".jpg"
        if ext not in (".jpg", ".jpeg", ".png", ".webp"):
            ext = ".jpg"

        img_filename = f"{item_id}_{safe_filename(name, max_len=45)}{ext}"
        local_image = f"{self.image_dir.name}/{img_filename}"

        cate_id = raw.get("cateId")
        category = FIGURE_CATE_MAP.get(cate_id, f"其他({cate_id})")

        return {
            "item_id": item_id,
            "name": name,
            "price": price,
            "max_price": max_price,
            "price_display": format_price_display(price, max_price),
            "deposit_price": deposit_price,
            "sale_mode": sale_mode,
            "category": category,
            "sale_status": clean_text(raw.get("saleStatusStr") or ""),
            "image_url": image_url,
            "local_image": local_image,
            "detail_url": f"https://mall.bilibili.com/detail.html#itemsId={item_id}",
            "section": section,
        }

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
            headers={"Referer": "https://mall.bilibili.com/"},
            delay_range=(0.03, 0.12),
            proxy_pool=self.proxy_pool,
        ) as async_client:
            return await async_client.download_files_batch(pairs, skip_existing=True)

    def _embed_excel_thumbnails(self, xlsx_path: Path) -> None:
        """在已生成的交付 Excel 左侧插入「商品预览图」列并嵌入高清压缩缩略图"""
        try:
            from openpyxl.drawing.image import Image as XLImage
            from PIL import Image as PILImage
        except ImportError:
            logger.warning("未安装 Pillow，跳过 Excel 内嵌缩略图（本地高清原图已正常下载）")
            return

        wb = load_workbook(xlsx_path)
        ws = wb.active

        # 防止重复插入预览列
        if ws.cell(row=1, column=1).value == "商品预览图":
            wb.close()
            return

        headers = [str(cell.value or "") for cell in ws[1]]
        try:
            local_img_col_idx = headers.index("本地图片文件") + 1
        except ValueError:
            wb.close()
            return

        # 在第 1 列前插入「商品预览图」列
        ws.insert_cols(1)
        local_img_col_idx += 1

        header_cell = ws.cell(row=1, column=1, value="商品预览图")
        header_cell.fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid")
        header_cell.font = Font(name="微软雅黑", size=11, bold=True, color="FFFFFF")
        header_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.column_dimensions["A"].width = 16
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions

        # openpyxl 保存时才会读取 BytesIO，需要保持引用直到 wb.save() 完成
        buffers: list[io.BytesIO] = []
        embedded_count = 0

        for row_idx in range(2, ws.max_row + 1):
            ws.row_dimensions[row_idx].height = 74
            rel_img = str(ws.cell(row=row_idx, column=local_img_col_idx).value or "").strip()
            if not rel_img:
                continue
            img_path = config.OUTPUT_DIR / rel_img
            if not img_path.exists() or img_path.stat().st_size == 0:
                continue
            try:
                with PILImage.open(img_path) as im:
                    im = im.convert("RGB")
                    im.thumbnail((88, 88), PILImage.Resampling.LANCZOS)
                    buf = io.BytesIO()
                    im.save(buf, format="JPEG", quality=85, optimize=True)
                    buf.seek(0)
                    buffers.append(buf)
                    xl_img = XLImage(buf)
                    xl_img.width = im.width
                    xl_img.height = im.height
                    ws.add_image(xl_img, f"A{row_idx}")
                    embedded_count += 1
            except Exception as exc:
                logger.warning(f"第 {row_idx} 行缩略图生成失败 ({img_path.name}): {exc}")

        wb.save(xlsx_path)
        for buf in buffers:
            buf.close()
        logger.success(f"Excel 已嵌入 {embedded_count} 张商品缩略图 -> {xlsx_path.name}")

    def export_deliverables(self) -> None:
        all_items = self.storage.load_all_items()
        if not all_items:
            logger.warning("暂无数据可导出")
            return

        if self.download_images:
            logger.info(f"开始异步批量下载 {len(all_items)} 张高清手办原图...")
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
            self._embed_excel_thumbnails(xlsx_path)

    def run(self, export: bool = True, export_only: bool = False) -> None:
        if export_only:
            logger.info(f"[{self.TASK_NAME}] 仅重新清洗导出已有数据...")
            self.export_deliverables()
            return

        logger.info(f"启动采集 [{self.TASK_NAME}] | 目标活动页: {self.TARGET_URL}")
        new_count = 0
        total_raw_unique: set[str] = set()
        max_module_pages = max(self.max_pages, 30)

        with HttpClient(
            delay_range=(0.15, 0.35),
            proxy_provider=self.proxy_pool.get_proxy,
        ) as client:
            resp = client.get(self.TARGET_URL)
            state = extract_initial_state(resp.text)
            modules = self._discover_modules(state)
            logger.info(f"活动页解析完成 | 发现 {len(modules)} 个商品模块")

            for mod in modules:
                try:
                    raw_items = self._fetch_module_items(client, mod, max_module_pages=max_module_pages)
                except Exception as exc:
                    logger.error(f"模块 {mod['module_id']} (taskId={mod['task_id']}) 拉取失败: {exc}")
                    self.storage.record_failure(f"task_{mod['task_id']}", str(exc))
                    continue

                matched_in_mod = 0
                for raw in raw_items:
                    item_id = str(raw.get("itemId") or "").strip()
                    if not item_id:
                        continue
                    total_raw_unique.add(item_id)

                    if self.only_miku_figures and not is_miku_figure(raw):
                        continue

                    matched_in_mod += 1
                    if self.storage.is_seen(item_id):
                        continue

                    parsed = self._parse_item(raw, section=mod["section"])
                    if self.storage.save_item(parsed, unique_key=item_id):
                        new_count += 1

                logger.info(
                    f"  模块 [{mod['section']}] taskId={mod['task_id']} | "
                    f"拉取 {len(raw_items)} 条 -> 命中初音手办 {matched_in_mod} 条"
                )

        logger.info(
            f"采集完成 | 活动页扫描去重商品: {len(total_raw_unique)} 条 | "
            f"本次新增入库: {new_count} 条 | 历史累计: {len(self.storage.load_all_items())} 条"
        )
        if export:
            self.export_deliverables()
