"""商业级数据存储与交付导出模块：JSONL 断点落盘 + 质量验收报告 + Excel/CSV 导出 + 可选 MySQL/Mongo 落库"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any, Iterable, Optional

import config
import pandas as pd
from loguru import logger
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

# Excel 非法 XML 控制字符正则（防止 openpyxl 写入时抛出 IllegalCharacterError）
ILLEGAL_EXCEL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f]")


def clean_cell_value(value: Any) -> Any:
    """清理单元格字符串中的非法控制字符和首尾多余空白"""
    if isinstance(value, str):
        value = ILLEGAL_EXCEL_CHARS_RE.sub("", value)
        return value.strip()
    if isinstance(value, list):
        return " / ".join(str(clean_cell_value(v)) for v in value if v is not None)
    return value


def make_md5(key: str) -> str:
    return hashlib.md5(key.encode("utf-8")).hexdigest()


class JsonlCheckpointStorage:
    """
    接单核心防丢数据存储器：
    - 每采一条立刻追加写入 raw.jsonl，断网/报错不丢历史数据；
    - 通过 seen.txt 持久化 MD5 指纹，重启脚本自动断点续爬；
    - 失败 URL 自动记录到 failed.txt，方便事后补爬与核验。
    """

    def __init__(self, task_name: str, output_dir: Path = config.OUTPUT_DIR) -> None:
        self.task_name = task_name
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.raw_path = self.output_dir / f"{task_name}_raw.jsonl"
        self.seen_path = self.output_dir / f"{task_name}_seen.txt"
        self.failed_path = self.output_dir / f"{task_name}_failed.txt"

        self.seen_keys: set[str] = self._load_seen()
        logger.info(
            f"初始化断点存储 [{task_name}] | 已有历史去重记录: {len(self.seen_keys)} 条"
        )

    def _load_seen(self) -> set[str]:
        if not self.seen_path.exists():
            return set()
        return {
            line.strip()
            for line in self.seen_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }

    def is_seen(self, unique_key: str) -> bool:
        """判断该唯一标识（如详情页 URL 或商品 ID）是否已采集过"""
        return make_md5(str(unique_key)) in self.seen_keys

    def save_item(self, item: dict[str, Any], unique_key: Optional[str] = None) -> bool:
        """写入单条记录并更新断点指纹。返回 True 表示新增，False 表示重复跳过"""
        fp: Optional[str] = None
        if unique_key is not None:
            fp = make_md5(str(unique_key))
            if fp in self.seen_keys:
                return False

        with self.raw_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")

        if fp is not None:
            self.seen_keys.add(fp)
            with self.seen_path.open("a", encoding="utf-8") as f:
                f.write(fp + "\n")
        return True

    def record_failure(self, target: str, reason: str = "") -> None:
        with self.failed_path.open("a", encoding="utf-8") as f:
            f.write(f"{target}\t{reason}\n")

    def load_failures(self) -> list[str]:
        if not self.failed_path.exists():
            return []
        seen = set()
        urls: list[str] = []
        for line in self.failed_path.read_text(encoding="utf-8").splitlines():
            part = line.split("\t", 1)[0].strip()
            if part and part not in seen:
                seen.add(part)
                urls.append(part)
        return urls

    def count_failures(self) -> int:
        return len(self.load_failures())

    def load_all_items(self) -> list[dict[str, Any]]:
        if not self.raw_path.exists():
            return []
        items: list[dict[str, Any]] = []
        with self.raw_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    items.append(json.loads(line))
        return items


class DataExporter:
    """将原始 JSONL 清洗去重，输出商业交付级 CSV（utf-8-sig）、美化 Excel 与《数据质量验收报告》"""

    @staticmethod
    def _estimate_display_width(text: str) -> int:
        return sum(2 if ord(ch) > 127 else 1 for ch in text)

    @classmethod
    def export(
        cls,
        items: list[dict[str, Any]],
        task_name: str,
        output_dir: Path = config.OUTPUT_DIR,
        dedup_subset: Optional[list[str]] = None,
        column_rename: Optional[dict[str, str]] = None,
        text_columns: Optional[Iterable[str]] = None,
        failed_count: int = 0,
    ) -> tuple[Path, Path, Path]:
        if not items:
            raise ValueError("没有可导出的数据记录！")

        cleaned_rows = [
            {k: clean_cell_value(v) for k, v in row.items()} for row in items
        ]
        df = pd.DataFrame(cleaned_rows)

        before_count = len(df)
        if dedup_subset:
            valid_cols = [c for c in dedup_subset if c in df.columns]
            if valid_cols:
                df = df.drop_duplicates(subset=valid_cols, keep="first")
        else:
            df = df.drop_duplicates()

        if text_columns:
            for col in text_columns:
                if col in df.columns:
                    df[col] = df[col].astype(str)

        if column_rename:
            df = df.rename(columns=column_rename)

        output_dir.mkdir(parents=True, exist_ok=True)
        csv_path = output_dir / f"{task_name}_交付数据.csv"
        xlsx_path = output_dir / f"{task_name}_交付数据.xlsx"
        report_path = output_dir / f"{task_name}_数据质量报告.txt"

        # 1. 导出 CSV（必须 utf-8-sig，防止 Windows Excel 双击乱码）
        df.to_csv(csv_path, index=False, encoding="utf-8-sig")

        # 2. 导出 Excel 并美化排版
        df.to_excel(xlsx_path, index=False, engine="openpyxl")
        renamed_text_cols = {
            column_rename.get(c, c) if column_rename else c
            for c in (text_columns or ())
        }
        cls._style_workbook(xlsx_path, text_columns=renamed_text_cols)

        # 3. 生成数据质量自检验收报告（发给客户极显专业，也便于自己交付前抽检）
        cls._write_quality_report(
            df=df,
            report_path=report_path,
            task_name=task_name,
            raw_count=before_count,
            failed_count=failed_count,
        )

        logger.success(
            f"交付物生成完成！原始 {before_count} 条 -> 去重后 {len(df)} 条\n"
            f"  CSV     : {csv_path}\n"
            f"  Excel   : {xlsx_path}\n"
            f"  质量报告: {report_path}"
        )
        return csv_path, xlsx_path, report_path

    @classmethod
    def _write_quality_report(
        cls,
        df: pd.DataFrame,
        report_path: Path,
        task_name: str,
        raw_count: int,
        failed_count: int,
    ) -> None:
        total = len(df)
        lines = [
            f"================ 数据交付质量自检报告 ================",
            f"任务名称  : {task_name}",
            f"生成时间  : {dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"原始记录数: {raw_count} 条",
            f"去重后条数: {total} 条（剔除重复 {raw_count - total} 条）",
            f"字段总列数: {len(df.columns)} 列",
            f"异常失败数: {failed_count} 条",
            "",
            "--- 各字段完整度统计 ---",
        ]
        for col in df.columns:
            series = df[col]
            empty_mask = series.isna() | (series.astype(str).str.strip() == "")
            empty_cnt = int(empty_mask.sum())
            fill_rate = ((total - empty_cnt) / total * 100) if total else 0.0
            lines.append(
                f"  {col:<18} | 非空: {total - empty_cnt:>6} | 缺失: {empty_cnt:>5} | 完整率: {fill_rate:5.1f}%"
            )
        lines.append("======================================================")
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    @classmethod
    def _style_workbook(cls, xlsx_path: Path, text_columns: set[str]) -> None:
        wb = load_workbook(xlsx_path)
        ws = wb.active
        ws.title = "采集数据"

        header_fill = PatternFill(
            start_color="1F4E78", end_color="1F4E78", fill_type="solid"
        )
        header_font = Font(name="微软雅黑", size=11, bold=True, color="FFFFFF")
        body_font = Font(name="微软雅黑", size=10)

        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        ws.row_dimensions[1].height = 24

        headers: list[str] = []
        for cell in ws[1]:
            headers.append(str(cell.value or ""))
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center")

        for col_idx, col_cells in enumerate(
            ws.iter_cols(min_row=1, max_row=ws.max_row), start=1
        ):
            col_name = headers[col_idx - 1]
            max_width = cls._estimate_display_width(col_name) + 4
            for cell in col_cells[1:]:
                cell.font = body_font
                cell.alignment = Alignment(vertical="center", wrap_text=False)
                if col_name in text_columns:
                    cell.number_format = "@"
                val_str = str(cell.value or "")
                first_line = val_str.splitlines()[0] if val_str else ""
                max_width = max(
                    max_width, min(cls._estimate_display_width(first_line) + 3, 55)
                )

            ws.column_dimensions[get_column_letter(col_idx)].width = max(
                10, min(max_width, 55)
            )

        wb.save(xlsx_path)

    @classmethod
    def embed_thumbnails(
        cls,
        xlsx_path: Path,
        image_col_name: str = "本地图片文件",
        preview_col_name: str = "商品预览图",
        base_dir: Path = config.OUTPUT_DIR,
        thumb_size: tuple[int, int] = (88, 88),
        row_height: float = 74.0,
    ) -> int:
        """在已导出的交付 Excel 最左侧插入缩略图列（适用于电商/商品类订单交付加分项）"""
        try:
            from openpyxl.drawing.image import Image as XLImage
            from PIL import Image as PILImage
        except ImportError:
            logger.warning("未安装 Pillow，跳过 Excel 内嵌缩略图（本地原图已保留）")
            return 0

        wb = load_workbook(xlsx_path)
        ws = wb.active

        if ws.cell(row=1, column=1).value == preview_col_name:
            wb.close()
            return 0

        headers = [str(cell.value or "") for cell in ws[1]]
        try:
            local_img_col_idx = headers.index(image_col_name) + 1
        except ValueError:
            wb.close()
            logger.warning(f"Excel 中未找到图片路径列 [{image_col_name}]，跳过嵌图")
            return 0

        ws.insert_cols(1)
        local_img_col_idx += 1

        header_cell = ws.cell(row=1, column=1, value=preview_col_name)
        header_cell.fill = PatternFill(
            start_color="1F4E78", end_color="1F4E78", fill_type="solid"
        )
        header_cell.font = Font(name="微软雅黑", size=11, bold=True, color="FFFFFF")
        header_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.column_dimensions["A"].width = 16
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions

        # openpyxl 保存时才会读取内存流，必须保持 BytesIO 打开直到 wb.save() 结束
        buffers: list[io.BytesIO] = []
        embedded_count = 0
        try:
            for row_idx in range(2, ws.max_row + 1):
                ws.row_dimensions[row_idx].height = row_height
                rel_img = str(
                    ws.cell(row=row_idx, column=local_img_col_idx).value or ""
                ).strip()
                if not rel_img:
                    continue
                img_path = Path(rel_img)
                if not img_path.is_absolute():
                    img_path = base_dir / img_path
                if not img_path.exists() or img_path.stat().st_size == 0:
                    continue
                try:
                    with PILImage.open(img_path) as im:
                        im = im.convert("RGB")
                        im.thumbnail(thumb_size, PILImage.Resampling.LANCZOS)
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
                    logger.warning(
                        f"第 {row_idx} 行缩略图生成失败 ({img_path.name}): {exc}"
                    )

            wb.save(xlsx_path)
        finally:
            for buf in buffers:
                buf.close()

        logger.success(
            f"Excel 已嵌入 {embedded_count} 张商品缩略图 -> {xlsx_path.name}"
        )
        return embedded_count


class MySQLSink:
    """可选 MySQL 批量入库器（基于 DBUtils 连接池，需要入库时再实例化）"""

    def __init__(self, table_name: str) -> None:
        import pymysql
        from dbutils.pooled_db import PooledDB

        self.table_name = table_name
        self.pool = PooledDB(
            creator=pymysql, maxconnections=8, blocking=True, **config.MYSQL_CONFIG
        )

    def ensure_table(self, create_sql: str) -> None:
        conn = self.pool.connection()
        try:
            with conn.cursor() as cur:
                cur.execute(create_sql)
            conn.commit()
        finally:
            conn.close()

    def insert_many(self, items: list[dict[str, Any]]) -> int:
        if not items:
            return 0
        cols = list(items[0].keys())
        col_sql = ", ".join(f"`{c}`" for c in cols)
        placeholders = ", ".join(["%s"] * len(cols))
        sql = f"INSERT IGNORE INTO `{self.table_name}` ({col_sql}) VALUES ({placeholders})"
        rows = [tuple(clean_cell_value(item.get(c)) for c in cols) for item in items]

        conn = self.pool.connection()
        try:
            with conn.cursor() as cur:
                affected = cur.executemany(sql, rows)
            conn.commit()
            logger.success(f"MySQL 入库完成 [{self.table_name}] | 写入 {affected} 条")
            return affected
        finally:
            conn.close()


class MongoSink:
    """可选 MongoDB 幂等入库器（按唯一键 upsert，天然防重）"""

    def __init__(self, collection_name: str) -> None:
        import pymongo

        self.client = pymongo.MongoClient(config.MONGO_URI)
        self.collection = self.client[config.MONGO_DB][collection_name]

    def upsert_many(
        self, items: list[dict[str, Any]], unique_field: str = "url"
    ) -> int:
        from pymongo import UpdateOne

        ops = []
        for item in items:
            key_val = item.get(unique_field)
            if key_val is None:
                continue
            ops.append(UpdateOne({unique_field: key_val}, {"$set": item}, upsert=True))
        if not ops:
            return 0
        result = self.collection.bulk_write(ops, ordered=False)
        total = result.upserted_count + result.modified_count
        logger.success(
            f"MongoDB 写入完成 | 新增 {result.upserted_count} / 更新 {result.modified_count}"
        )
        return total

    def close(self) -> None:
        self.client.close()
